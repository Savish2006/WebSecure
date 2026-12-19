"""Run a fresh WebSecure scan and bounded ZAP passive scan concurrently."""

import json
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait

from .db import get_db, set_db_user
from .jobs import _run_scan
from .zap_comparison import ZapClient, ZapError, compare_findings, normalize_url
from .job_controls import JobCancelled, LeaseLost

logger = logging.getLogger(__name__)


def _get_db_for_user(user_id):
    db = get_db()
    set_db_user(db, user_id)
    return db


def _persist_results(db, comparison_id, user_id, custom, zap, on_saving=None, before_write=None):
    results = compare_findings(custom, zap)
    if before_write:
        before_write(db)
    if on_saving:
        on_saving()
    if before_write:
        before_write(db)
    db.execute(
        "UPDATE scanner_comparisons SET custom_findings=?, zap_findings=?, common_findings=?, "
        "only_custom_findings=?, only_zap_findings=? WHERE id=? AND user_id=?",
        (json.dumps(results["custom"]), json.dumps(results["zap"]),
         json.dumps(results["exact_matches"] + results["probable_matches"]),
         json.dumps(results["only_custom"]), json.dumps(results["only_zap"]), comparison_id, user_id),
    )
    for match_type, key in (("Exact Match", "exact_matches"), ("Probable Match", "probable_matches")):
        for item in results[key]:
            db.execute(
                "INSERT OR IGNORE INTO scanner_comparison_findings "
                "(comparison_id, category, finding_type, affected_url, custom_severity, zap_severity, custom_evidence, zap_evidence) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (comparison_id, "Common" if match_type == "Exact Match" else match_type,
                 item["custom_name"], item["custom_url"], item["custom_severity"], item["zap_severity"],
                 item["custom_evidence"], item["zap_evidence"]),
            )
    for category, key in (("Only WebSecure AI", "only_custom"), ("Only OWASP ZAP", "only_zap")):
        for item in results[key]:
            db.execute(
                "INSERT OR IGNORE INTO scanner_comparison_findings "
                "(comparison_id, category, finding_type, affected_url, custom_severity, zap_severity, custom_evidence, zap_evidence) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (comparison_id, category, item["name"], item["affected_url"],
                 item["severity"] if key == "only_custom" else None,
                 item["severity"] if key == "only_zap" else None,
                 item["evidence"] if key == "only_custom" else None,
                 item["evidence"] if key == "only_zap" else None),
            )
    return results


def _run_comparison(app, comparison_id, scan_id, user_id, target, cancel_check=None,
                    run_custom_scan=True, lease_guard=None):
    started = time.monotonic()
    websecure_started = started
    zap_started = started
    custom_result = {"done": False, "success": False, "findings": [], "error": None}
    zap_result = {"done": False, "success": False, "findings": [], "error": None}

    def run_custom():
        if run_custom_scan:
            if cancel_check is None:
                _run_scan(app, scan_id, user_id, target)
            else:
                _run_scan(app, scan_id, user_id, target, cancel_check=cancel_check,
                          lease_guard=lease_guard)
        with app.app_context():
            db = _get_db_for_user(user_id)
            scan = db.execute("SELECT status, crawler_error FROM scans WHERE id=? AND user_id=?", (scan_id, user_id)).fetchone()
            rows = db.execute("SELECT check_name name, page_url affected_url, severity, evidence, description, "
                              "recommended_solution FROM scan_findings WHERE scan_id=? AND user_id=? ORDER BY id",
                              (scan_id, user_id)).fetchall()
            return scan, [dict(row) for row in rows]

    def run_zap():
        with app.app_context():
            def report(stage, discovered_pages=None):
                if cancel_check and cancel_check():
                    raise JobCancelled("Cancelled by the user.")
                db = _get_db_for_user(user_id)
                if lease_guard:
                    lease_guard(db)
                if discovered_pages is None:
                    db.execute("UPDATE scanner_comparisons SET progress_stage=?, zap_status=? WHERE id=? AND user_id=?",
                               (stage, stage, comparison_id, user_id))
                else:
                    db.execute("UPDATE scanner_comparisons SET progress_stage=?, zap_status=?, "
                               "zap_pages_discovered=? WHERE id=? AND user_id=?",
                               (stage, stage, discovered_pages, comparison_id, user_id))
                db.commit()
            client = ZapClient(app.config["ZAP_API_URL"], app.config["ZAP_API_KEY"],
                               timeout=app.config["ZAP_TIMEOUT_SECONDS"],
                               scan_timeout=app.config["ZAP_SCAN_TIMEOUT_SECONDS"],
                               max_pages=app.config["ZAP_MAX_PAGES"])
            return client.scan(target, app.config["AUTHORIZED_SCAN_DOMAINS"], progress_callback=report)

    with app.app_context():
        db = _get_db_for_user(user_id)
        if lease_guard:
            lease_guard(db)
        db.execute("UPDATE scanner_comparisons SET status='Running', progress_stage='Initializing scanners', "
                   "websecure_status=?, zap_status='Initializing scanners' WHERE id=? AND user_id=?",
                   ("Running" if run_custom_scan else "Completed", comparison_id, user_id))
        db.commit()

    try:
        with ThreadPoolExecutor(max_workers=2, thread_name_prefix=f"comparison-{comparison_id}") as pool:
            custom_future = pool.submit(run_custom)
            zap_future = pool.submit(run_zap)
            while not (custom_future.done() and zap_future.done()):
                wait((custom_future, zap_future), timeout=0.2)
                if cancel_check and cancel_check():
                    raise JobCancelled("Cancelled by the user.")
                with app.app_context():
                    db = _get_db_for_user(user_id)
                    if custom_future.done() and not custom_result["done"]:
                        custom_result["done"] = True
                        custom_result["seconds"] = time.monotonic() - websecure_started
                        try:
                            scan, custom_result["findings"] = custom_future.result()
                            custom_result["success"] = scan is not None and scan["status"] == "Completed"
                            if not custom_result["success"]:
                                custom_result["error"] = (scan["crawler_error"] if scan else None) or "WebSecure scan failed."
                        except (LeaseLost, JobCancelled):
                            raise
                        except Exception as exc:
                            logger.error("WebSecure comparison scan failed scan_id=%s error_type=%s",
                                         scan_id, type(exc).__name__)
                            custom_result["error"] = "WebSecure scan failed unexpectedly."
                        if lease_guard:
                            lease_guard(db)
                        db.execute("UPDATE scanner_comparisons SET websecure_status=?, websecure_seconds=? WHERE id=? AND user_id=?",
                                   ("Completed" if custom_result["success"] else "Failed", custom_result["seconds"], comparison_id, user_id))
                    if zap_future.done() and not zap_result["done"]:
                        zap_result["done"] = True
                        zap_result["seconds"] = time.monotonic() - zap_started
                        try:
                            zap_result["findings"] = zap_future.result()
                            zap_result["success"] = True
                        except (LeaseLost, JobCancelled):
                            raise
                        except Exception as exc:
                            if not isinstance(exc, ZapError):
                                logger.error("OWASP ZAP comparison %s failed unexpectedly: error_type=%s",
                                             comparison_id, type(exc).__name__)
                            zap_result["error"] = str(exc) if isinstance(exc, ZapError) else "OWASP ZAP passive scan failed unexpectedly."
                        if lease_guard:
                            lease_guard(db)
                        db.execute("UPDATE scanner_comparisons SET zap_status=?, zap_seconds=? WHERE id=? AND user_id=?",
                                   ("Completed" if zap_result["success"] else "Failed", zap_result["seconds"], comparison_id, user_id))
                    stage = db.execute("SELECT crawl_message FROM scans WHERE id=? AND user_id=?", (scan_id, user_id)).fetchone()
                    custom_label = "Collecting findings" if custom_result["done"] else ((stage["crawl_message"] if stage else None) or "Crawling target")
                    if not zap_result["done"]:
                        current = db.execute("SELECT zap_status FROM scanner_comparisons WHERE id=? AND user_id=?",
                                             (comparison_id, user_id)).fetchone()
                        zap_label = current["zap_status"] if current else "Initializing scanners"
                    else:
                        zap_label = "Collecting findings"
                    if lease_guard:
                        lease_guard(db)
                    db.execute("UPDATE scanner_comparisons SET progress_stage=? WHERE id=? AND user_id=?",
                               (f"WebSecure: {custom_label} · ZAP: {zap_label}", comparison_id, user_id))
                    db.commit()

        with app.app_context():
            comparison_started = time.monotonic()
            db = _get_db_for_user(user_id)

            def report_saving():
                if lease_guard:
                    lease_guard(db)
                db.execute("UPDATE scanner_comparisons SET progress_stage='Saving comparison' "
                           "WHERE id=? AND user_id=?", (comparison_id, user_id))
                db.commit()

            if lease_guard:
                lease_guard(db)
            db.execute("UPDATE scanner_comparisons SET progress_stage='Comparing findings' WHERE id=? AND user_id=?",
                       (comparison_id, user_id))
            db.commit()
            results = _persist_results(db, comparison_id, user_id,
                                       custom_result["findings"] if custom_result["success"] else [],
                                       zap_result["findings"] if zap_result["success"] else [],
                                       on_saving=report_saving, before_write=lease_guard)
            success_count = int(custom_result["success"]) + int(zap_result["success"])
            status = "Completed" if success_count == 2 else ("Partial" if success_count == 1 else "Failed")
            errors = [error for error in (custom_result["error"], zap_result["error"]) if error]
            comparison_elapsed = time.monotonic() - comparison_started
            total_elapsed = time.monotonic() - started
            if lease_guard:
                lease_guard(db)
            db.execute("UPDATE scanner_comparisons SET status=?, progress_stage=?, error_message=?, "
                       "comparison_seconds=?, total_seconds=? WHERE id=? AND user_id=?",
                       (status, "Completed" if status == "Completed" else status,
                        " ".join(errors) or None, comparison_elapsed, total_elapsed, comparison_id, user_id))
            db.commit()
            logger.info("Comparison %s finished status=%s custom=%d zap=%d exact=%d probable=%d duration=%.3fs",
                        comparison_id, status, len(results["custom"]), len(results["zap"]),
                        len(results["exact_matches"]), len(results["probable_matches"]), total_elapsed)
    except JobCancelled:
        if lease_guard:
            raise
        with app.app_context():
            db = _get_db_for_user(user_id)
            db.execute("UPDATE scanner_comparisons SET status='Cancelled', progress_stage='Cancelled', "
                       "error_message=NULL WHERE id=? AND user_id=?", (comparison_id, user_id))
            db.commit()
    except LeaseLost:
        raise
    except Exception as exc:
        logger.error("Comparison job %s failed unexpectedly: error_type=%s", comparison_id, type(exc).__name__)
        with app.app_context():
            db = _get_db_for_user(user_id)
            if lease_guard:
                lease_guard(db)
            db.execute("UPDATE scanner_comparisons SET status='Failed', progress_stage='Failed', "
                       "error_message='The comparison could not be completed due to an internal error.' "
                       "WHERE id=? AND user_id=?", (comparison_id, user_id))
            db.commit()


def start_comparison(app, comparison_id, scan_id, user_id, target):
    if app.config.get("BACKGROUND_JOB_MODE") == "database":
        raise RuntimeError("Durable-mode comparisons must be enqueued with their records in one transaction.")
    worker = threading.Thread(target=_run_comparison, args=(app, comparison_id, scan_id, user_id, target),
                              name=f"websecure-comparison-{comparison_id}", daemon=True)
    worker.start()
    return worker
