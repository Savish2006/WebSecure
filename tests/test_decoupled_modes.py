import importlib
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from websecure import create_app
from websecure.db import get_db
from websecure.job_controls import JobCancelled, LeaseLost
from websecure.security import hash_password
from websecure.task_queue import JobCancelled as QueueJobCancelled, LeaseLost as QueueLeaseLost


class ConfigSelectionTests(unittest.TestCase):
    def _reload_config(self, env_updates):
        import websecure.config as config_mod
        keys = ("VERCEL", "DATABASE_BACKEND", "DATABASE_URL", "POSTGRES_URL", "BACKGROUND_JOB_MODE")
        saved = {k: os.environ.get(k) for k in keys}
        try:
            for k in keys:
                os.environ.pop(k, None)
            os.environ.update(env_updates)
            with patch("dotenv.load_dotenv"):
                reloaded = importlib.reload(config_mod)
            return (
                reloaded.Config.IS_VERCEL,
                reloaded.Config.DATABASE_BACKEND,
                reloaded.Config.BACKGROUND_JOB_MODE,
            )
        finally:
            for k in keys:
                if saved[k] is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = saved[k]
            importlib.reload(config_mod)

    def test_vercel_does_not_force_database_job_mode(self):
        is_vercel, backend, job_mode = self._reload_config({"VERCEL": "1"})
        self.assertTrue(is_vercel)
        self.assertEqual(backend, "postgres")
        self.assertEqual(job_mode, "thread")

    def test_database_backend_and_job_mode_are_independent(self):
        _, backend, job_mode = self._reload_config({
            "DATABASE_BACKEND": "sqlite",
            "BACKGROUND_JOB_MODE": "database",
        })
        self.assertEqual((backend, job_mode), ("sqlite", "database"))

        _, backend, job_mode = self._reload_config({
            "DATABASE_BACKEND": "postgres",
            "BACKGROUND_JOB_MODE": "thread",
        })
        self.assertEqual((backend, job_mode), ("postgres", "thread"))

    def test_invalid_job_mode_falls_back_to_thread(self):
        _, _, job_mode = self._reload_config({"BACKGROUND_JOB_MODE": "unexpected"})
        self.assertEqual(job_mode, "thread")

    def test_database_backend_accepts_valid_values_and_preserves_unset_default(self):
        _, backend, _ = self._reload_config({})
        self.assertEqual(backend, "sqlite")

        _, backend, _ = self._reload_config({"DATABASE_URL": "postgresql://localhost/test"})
        self.assertEqual(backend, "postgres")

        _, backend, _ = self._reload_config({"DATABASE_BACKEND": "  Postgres  "})
        self.assertEqual(backend, "postgres")

        _, backend, _ = self._reload_config({"DATABASE_BACKEND": " SQLite "})
        self.assertEqual(backend, "sqlite")

    def test_database_backend_rejects_empty_postgresql_and_invalid_values(self):
        for bad_value in ("", "   ", "postgresql", "mysql"):
            with self.subTest(bad_value=bad_value):
                with self.assertRaises(RuntimeError):
                    self._reload_config({"DATABASE_BACKEND": bad_value})


class ExceptionCompatibilityTests(unittest.TestCase):
    def test_task_queue_reexports_job_controls_exceptions(self):
        self.assertIs(QueueJobCancelled, JobCancelled)
        self.assertIs(QueueLeaseLost, LeaseLost)

    def test_non_worker_modules_do_not_require_task_queue_on_import(self):
        with patch.dict(sys.modules, {"websecure.task_queue": None}):
            import websecure.comparison_jobs as comparison_jobs
            import websecure.crawler as crawler
            import websecure.jobs as jobs
            import websecure.main as main
            import websecure.payloads as payloads
            import websecure.scanner as scanner
            import websecure.vulnerability as vulnerability

            for mod in (main, jobs, comparison_jobs, scanner, crawler, vulnerability, payloads):
                importlib.reload(mod)


class ThreadModeRouteAndSessionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.app = create_app({
            "TESTING": True,
            "SECRET_KEY": "decoupled-test-secret-material-long-enough",
            "DATABASE_BACKEND": "sqlite",
            "DATABASE_PATH": str(Path(self.temp.name) / "decoupled.sqlite3"),
            "BACKGROUND_JOB_MODE": "thread",
        })
        self.client = self.app.test_client()
        with self.app.app_context():
            db = get_db()
            self.user_id = db.execute(
                "INSERT INTO users(name, email, password_hash) VALUES (?, ?, ?)",
                ("Alice", "Alice.Mixed@Example.Invalid", hash_password("correct-horse-battery-staple")),
            ).lastrowid
            self.scan_id = db.execute(
                "INSERT INTO scans(user_id, target, url, status) VALUES (?, ?, ?, 'Pending')",
                (self.user_id, "http://127.0.0.1:1/", "http://127.0.0.1:1/"),
            ).lastrowid
            self.comparison_id = db.execute(
                "INSERT INTO scanner_comparisons(scan_id, user_id, target_url, status) VALUES (?, ?, ?, 'Pending')",
                (self.scan_id, self.user_id, "http://127.0.0.1:1/"),
            ).lastrowid
            db.commit()

    def tearDown(self):
        self.temp.cleanup()

    def _authenticate(self, user_id=None):
        with self.client.session_transaction() as sess:
            sess["user_id"] = self.user_id if user_id is None else user_id

    def _csrf(self, path="/dashboard"):
        resp = self.client.get(path)
        self.assertEqual(resp.status_code, 200)
        return re.search(rb'name="csrf_token" value="([^"]+)"', resp.data).group(1).decode()

    def test_cancel_routes_return_409_in_thread_mode_without_background_jobs_table(self):
        with self.app.app_context():
            db = get_db()
            db.execute("DROP TABLE background_jobs")
            db.commit()

        self._authenticate()
        csrf = self._csrf("/dashboard")

        scan_resp = self.client.post(f"/scans/{self.scan_id}/cancel", data={"csrf_token": csrf})
        self.assertEqual(scan_resp.status_code, 409)
        self.assertIn(b"not enabled", scan_resp.data)

        comp_resp = self.client.post(f"/comparison/{self.comparison_id}/cancel", data={"csrf_token": csrf})
        self.assertEqual(comp_resp.status_code, 409)
        self.assertIn(b"not enabled", comp_resp.data)

    def test_valid_session_is_preserved_and_stale_session_is_cleared(self):
        self._authenticate(self.user_id)
        ok_resp = self.client.get("/dashboard")
        self.assertEqual(ok_resp.status_code, 200)

        self._authenticate(999999)
        stale_resp = self.client.get("/dashboard", follow_redirects=False)
        self.assertEqual(stale_resp.status_code, 302)
        self.assertIn("/auth/login", stale_resp.location)
        with self.client.session_transaction() as sess:
            self.assertNotIn("user_id", sess)

    def test_invalid_string_and_boolean_session_ids_are_cleared_without_querying_users(self):
        for invalid_id in ("not-an-int", True, False):
            self._authenticate(invalid_id)
            with patch("websecure.security.get_db") as mock_get_db:
                resp = self.client.get("/dashboard", follow_redirects=False)
                mock_get_db.assert_not_called()
            self.assertEqual(resp.status_code, 302)
            self.assertIn("/auth/login", resp.location)
            with self.client.session_transaction() as sess:
                self.assertNotIn("user_id", sess)

        self._authenticate(self.user_id)
        ok_resp = self.client.get("/dashboard")
        self.assertEqual(ok_resp.status_code, 200)

    def test_case_insensitive_email_login(self):
        login_page = self.client.get("/auth/login")
        self.assertEqual(login_page.status_code, 200)
        csrf = re.search(rb'name="csrf_token" value="([^"]+)"', login_page.data).group(1).decode()

        resp = self.client.post(
            "/auth/login",
            data={
                "csrf_token": csrf,
                "email": "alice.mixed@example.invalid",
                "password": "correct-horse-battery-staple",
            },
            follow_redirects=False,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/dashboard", resp.location)


if __name__ == "__main__":
    unittest.main()
