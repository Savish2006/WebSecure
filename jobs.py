"""Scan execution stages shared by the local runner and durable worker."""

import threading
import time
import hashlib

from .crawler import CrawlerError, crawl_site
from .db import get_db, set_db_user
from .scanner import ScanError, scan_site
from .vulnerability import make_finding, probe_authorized_local_reflections
from .payloads import probe_crawl_payloads
from .job_controls import JobCancelled, LeaseLost


def _run_scan(app, scan_id, user_id, url, cancel_check=None, lease_guard=None):
    with app.app_context():
        db = get_db()
        set_db_user(db, user_id)
        if lease_guard:
            lease_guard(db)
        db.execute("UPDATE scans SET status = 'Running', crawl_progress = 0, crawl_pages_done = 0, "
                   "crawl_current_url = NULL, crawl_message = 'Running passive security checks' "
                   "WHERE id = ? AND user_id = ?", (scan_id, user_id))
        db.commit()
        try:
            if cancel_check and cancel_check():
                raise JobCancelled("Cancelled by the user.")
            passive_result = scan_site(
                url,
                authorized_domains=app.config["AUTHORIZED_SCAN_DOMAINS"],
                max_pages=app.config["CRAWL_MAX_PAGES"],
                max_depth=app.config["CRAWL_MAX_DEPTH"],
                timeout=app.config["SCAN_TIMEOUT_SECONDS"],
                max_redirects=app.config["SCAN_MAX_REDIRECTS"],
                byte_limit=app.config["SCAN_MAX_RESPONSE_BYTES"],
                request_delay=app.config["CRAWL_REQUEST_DELAY_SECONDS"],
                cancel_check=cancel_check,
            )
            if lease_guard:
                lease_guard(db)
            _save_findings(db, scan_id, user_id, [
                make_finding(
                    item["check_name"], item["page_url"],
                    f"The response did not include the {item['check_name']} protection.",
                    item["evidence"], item["severity"],
                    "Configure the recommended HTTP security header on the web server.", "high",
                ) for item in passive_result.findings
            ])
            db.execute("UPDATE scans SET passed_checks = ?, crawl_message = ? "
                       "WHERE id = ? AND user_id = ?",
                       (passive_result.passed_checks,
                        "Discovering pages, links, and forms", scan_id, user_id))
            db.commit()

            if cancel_check and cancel_check():
                raise JobCancelled("Cancelled by the user.")

            if app.config["CRAWL_REQUEST_DELAY_SECONDS"] > 0:
                time.sleep(app.config["CRAWL_REQUEST_DELAY_SECONDS"])

            def report_progress(update):
                if cancel_check and cancel_check():
                    raise JobCancelled("Cancelled by the user.")
                if lease_guard:
                    lease_guard(db)
                progress = min(99, int(update["pages_done"] * 100 / update["max_pages"]))
                db.execute("UPDATE scans SET crawl_progress = ?, crawl_pages_done = ?, crawl_current_url = ?, "
                           "crawl_message = ? WHERE id = ? AND user_id = ?",
                           (progress, update["pages_done"], update["current_url"],
                            f"Crawled {update['pages_done']} of {update['max_pages']} page slots · depth {update['depth']}",
                            scan_id, user_id))
                db.commit()

            crawl_result = crawl_site(
                url,
                authorized_domains=app.config["AUTHORIZED_SCAN_DOMAINS"],
                max_depth=app.config["CRAWL_MAX_DEPTH"],
                max_pages=app.config["CRAWL_MAX_PAGES"],
                timeout=app.config["SCAN_TIMEOUT_SECONDS"],
                max_redirects=app.config["SCAN_MAX_REDIRECTS"],
                max_response_bytes=app.config["SCAN_MAX_RESPONSE_BYTES"],
                request_delay=app.config["CRAWL_REQUEST_DELAY_SECONDS"],
                progress_callback=report_progress,
                cancel_check=cancel_check,
            )
            if app.config["XSS_MAX_PROBES"] and app.config["AUTHORIZED_LOCAL_LAB_ORIGINS"]:
                if cancel_check and cancel_check():
                    raise JobCancelled("Cancelled by the user.")
                if lease_guard:
                    lease_guard(db)
                db.execute("UPDATE scans SET crawl_message = 'Checking harmless reflection indicators' "
                           "WHERE id = ? AND user_id = ?", (scan_id, user_id))
                db.commit()
                crawl_result.findings.extend(probe_authorized_local_reflections(
                    crawl_result.pages,
                    authorized_lab_origins=app.config["AUTHORIZED_LOCAL_LAB_ORIGINS"],
                    authorized_domains=app.config["AUTHORIZED_SCAN_DOMAINS"],
                    timeout=app.config["SCAN_TIMEOUT_SECONDS"],
                    max_redirects=app.config["SCAN_MAX_REDIRECTS"],
                    max_response_bytes=app.config["SCAN_MAX_RESPONSE_BYTES"],
                    request_delay=app.config["CRAWL_REQUEST_DELAY_SECONDS"],
                    max_probes=app.config["XSS_MAX_PROBES"],
                    cancel_check=cancel_check,
                ))
            if app.config["PAYLOAD_TEST_MAX_REQUESTS"] and app.config["AUTHORIZED_LOCAL_LAB_ORIGINS"]:
                if cancel_check and cancel_check():
                    raise JobCancelled("Cancelled by the user.")
                if lease_guard:
                    lease_guard(db)
                db.execute("UPDATE scans SET crawl_message = 'Running bounded local payload indicators' "
                           "WHERE id = ? AND user_id = ?", (scan_id, user_id))
                db.commit()
                payload_result = probe_crawl_payloads(
                    crawl_result.pages,
                    crawl_result.forms,
                    target_url=url,
                    authorized_lab_origins=app.config["AUTHORIZED_LOCAL_LAB_ORIGINS"],
                    authorized_domains=app.config["AUTHORIZED_SCAN_DOMAINS"],
                    timeout=app.config["SCAN_TIMEOUT_SECONDS"],
                    max_response_bytes=app.config["SCAN_MAX_RESPONSE_BYTES"],
                    request_delay=app.config["PAYLOAD_TEST_REQUEST_DELAY_SECONDS"],
                    max_requests=app.config["PAYLOAD_TEST_MAX_REQUESTS"],
                    cancel_check=cancel_check,
                )
                crawl_result.findings.extend(payload_result.findings)
                app.logger.info(
                    "Payload checks completed for scan %s: %d requests, %d findings, %d POST forms skipped%s",
                    scan_id, payload_result.requests_sent, len(payload_result.findings),
                    payload_result.skipped_post_forms,
                    ", request cap reached" if payload_result.truncated else "",
                )
            if cancel_check and cancel_check():
                raise JobCancelled("Cancelled by the user.")
            if lease_guard:
                lease_guard(db)
            _save_findings(db, scan_id, user_id, crawl_result.findings)
            _save_crawl_result(db, scan_id, user_id, crawl_result)
            findings_count = db.execute("SELECT COUNT(*) FROM scan_findings WHERE scan_id = ? AND user_id = ?",
                                        (scan_id, user_id)).fetchone()[0]
            db.execute("UPDATE scans SET status = 'Completed', pages_discovered = ?, findings_count = ?, crawl_progress = 100, "
                       "crawl_pages_done = ?, crawl_current_url = NULL, crawl_message = 'Crawl completed', "
                       "error_message = NULL, crawler_error = NULL WHERE id = ? AND user_id = ?",
                       (len(crawl_result.pages), findings_count, len(crawl_result.pages), scan_id, user_id))
            db.commit()
        except JobCancelled:
            db.rollback()
            if lease_guard:
                raise
            db.execute("UPDATE scans SET status='Cancelled', error_message=NULL, crawler_error=NULL, "
                       "crawl_message='Scan cancelled', crawl_current_url=NULL WHERE id=? AND user_id=?",
                       (scan_id, user_id))
            db.commit()
        except LeaseLost:
            db.rollback()
            raise
        except (ScanError, CrawlerError) as exc:
            db.rollback()
            if lease_guard:
                lease_guard(db)
            finding_count = db.execute("SELECT COUNT(*) FROM scan_findings WHERE scan_id = ? AND user_id = ?",
                                       (scan_id, user_id)).fetchone()[0]
            db.execute("UPDATE scans SET status = 'Failed', findings_count = ?, error_message = ?, crawler_error = ?, "
                       "crawl_message = 'Crawl failed', crawl_current_url = NULL WHERE id = ? AND user_id = ?",
                       (finding_count, str(exc), str(exc), scan_id, user_id))
            db.commit()
        except Exception:
            db.rollback()
            if lease_guard:
                lease_guard(db)
            app.logger.error("Scan failed unexpectedly scan_id=%s", scan_id)
            finding_count = db.execute("SELECT COUNT(*) FROM scan_findings WHERE scan_id = ? AND user_id = ?",
                                       (scan_id, user_id)).fetchone()[0]
            db.execute("UPDATE scans SET status = 'Failed', findings_count = ?, error_message = ?, crawler_error = ?, "
                       "crawl_message = 'Crawl failed', crawl_current_url = NULL WHERE id = ? AND user_id = ?",
                       (finding_count, "The scan could not be completed due to an internal error.",
                        "The scan could not be completed due to an internal error.", scan_id, user_id))
            db.commit()


def _save_crawl_result(db, scan_id, user_id, result):
    owned = db.execute("SELECT id FROM scans WHERE id = ? AND user_id = ?", (scan_id, user_id)).fetchone()
    if owned is None:
        raise RuntimeError("Scan owner was not found.")
    db.execute("DELETE FROM scan_pages WHERE scan_id = ?", (scan_id,))
    page_ids = {}
    for page in result.pages:
        cursor = db.execute("INSERT INTO scan_pages (scan_id, url, title, status_code, content_type, depth) "
                            "VALUES (?, ?, ?, ?, ?, ?)",
                            (scan_id, page["url"], page["title"], page["status_code"],
                             page["content_type"], page["depth"]))
        page_ids[page["url"]] = cursor.lastrowid
    for link in result.links:
        source_page_id = page_ids.get(link["source_url"])
        if source_page_id is None:
            continue
        db.execute("INSERT INTO scan_links (scan_id, source_page_id, url, label, is_internal, followed, "
                   "status_code, is_broken, skip_reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (scan_id, source_page_id, link["url"], link["label"], int(link["is_internal"]),
                    int(link["followed"]), link["status_code"], int(link["is_broken"]), link["skip_reason"]))
    for form in result.forms:
        page_id = page_ids.get(form["page_url"])
        if page_id is None:
            continue
        cursor = db.execute("INSERT INTO scan_forms (scan_id, page_id, action, method) VALUES (?, ?, ?, ?)",
                            (scan_id, page_id, form["action"], form["method"]))
        for position, field in enumerate(form["fields"]):
            db.execute("INSERT INTO scan_form_fields (form_id, name, field_type, required, position) "
                       "VALUES (?, ?, ?, ?, ?)",
                       (cursor.lastrowid, field["name"], field["type"], int(field["required"]), position))


def _save_findings(db, scan_id, user_id, findings):
    for finding in findings:
        name = finding.get("name") or finding.get("check_name") or "Security finding"
        url = finding.get("affected_url") or finding.get("page_url") or ""
        dedupe_key = hashlib.sha256(f"{name.casefold()}|{url}".encode("utf-8")).hexdigest()
        exists = db.execute("SELECT 1 FROM scan_findings WHERE scan_id = ? AND page_url = ? AND lower(check_name) = ?",
                            (scan_id, url, name.casefold())).fetchone()
        if exists:
            continue
        db.execute(
            "INSERT OR IGNORE INTO scan_findings "
            "(scan_id, user_id, page_url, check_name, severity, evidence, description, "
            "recommended_solution, detected_at, confidence, dedupe_key) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (scan_id, user_id, url, name, str(finding.get("severity", "Low")).capitalize(),
             finding.get("evidence", ""), finding.get("description", ""),
             finding.get("recommended_solution", ""), finding.get("detected_at"),
             str(finding.get("confidence", "Medium")).capitalize(), dedupe_key),
        )


def start_scan(app, scan_id, user_id, url):
    if app.config.get("BACKGROUND_JOB_MODE") == "database":
        raise RuntimeError("Durable-mode scans must be enqueued with their scan row in one transaction.")
    worker = threading.Thread(target=_run_scan, args=(app, scan_id, user_id, url),
                              name=f"websecure-scan-{scan_id}", daemon=True)
    worker.start()
    return worker
