"""Transactional, Postgres-backed job outbox/queue helpers.

SQLite uses the same table locally. Production workers claim rows with
FOR UPDATE SKIP LOCKED and a renewable lease; queue messages contain IDs only.
"""

from enum import Enum

from .job_controls import JobCancelled, LeaseLost


class WorkerJobState(Enum):
    ACTIVE = "active"
    CANCELLED = "cancelled"
    LEASE_LOST = "lease_lost"


def enqueue_job(db, *, job_type, scan_id, comparison_id, user_id, max_attempts=3,
                comparison_mode="rescan"):
    if job_type not in {"scan", "comparison"}:
        raise ValueError("Unsupported background job type.")
    if comparison_mode not in {"rescan", "saved"}:
        raise ValueError("Unsupported comparison job mode.")
    key = f"{job_type}:{comparison_id if job_type == 'comparison' else scan_id}"
    db.execute(
        "INSERT OR IGNORE INTO background_jobs "
        "(job_type,comparison_mode,scan_id,comparison_id,user_id,idempotency_key,max_attempts) "
        "VALUES (?,?,?,?,?,?,?)",
        (job_type, comparison_mode, scan_id, comparison_id, user_id, key, max_attempts),
    )
    row = db.execute("SELECT id,status FROM background_jobs WHERE idempotency_key=? AND user_id=?",
                     (key, user_id)).fetchone()
    if row is None:
        raise RuntimeError("Could not confirm the queued job under the current user scope.")
    return row


def request_job_cancel(db, *, user_id, job_type, scan_id=None, comparison_id=None):
    if job_type == "comparison":
        cursor = db.execute(
            "UPDATE background_jobs SET cancel_requested_at=CURRENT_TIMESTAMP "
            "WHERE job_type=? AND comparison_id=? AND user_id=? "
            "AND status IN ('Pending','Retrying','Running') AND cancel_requested_at IS NULL",
            (job_type, comparison_id, user_id),
        )
    elif job_type == "scan":
        cursor = db.execute(
            "UPDATE background_jobs SET cancel_requested_at=CURRENT_TIMESTAMP "
            "WHERE job_type=? AND scan_id=? AND user_id=? "
            "AND status IN ('Pending','Retrying','Running') AND cancel_requested_at IS NULL",
            (job_type, scan_id, user_id),
        )
    else:
        return False
    if cursor.rowcount != 1:
        return False
    db.commit()
    return True
