import os
import math
import secrets
from pathlib import Path
from dotenv import load_dotenv


PACKAGE_DIR = Path(__file__).resolve().parent
# In the local workspace, keep using the existing project-root .env and
# instance directory. In a Vercel deployment the package files are the root.
_workspace_root = PACKAGE_DIR.parent
BASE_DIR = (_workspace_root if (_workspace_root / "websecure" / "__init__.py").resolve()
            == (PACKAGE_DIR / "__init__.py").resolve() else PACKAGE_DIR)
load_dotenv(BASE_DIR / ".env", override=False)
IS_VERCEL = os.getenv("VERCEL", "").strip() == "1"
RUNTIME_DIR = Path(os.getenv("WEBSECURE_RUNTIME_DIR", "/tmp/websecure")) if IS_VERCEL else BASE_DIR / "instance"


def _load_secret_key():
    """Use configured signing material or create a persistent local key."""
    configured = (os.getenv("SECRET_KEY") or "").strip()
    placeholders = {
        "replace-with-a-long-random-secret",
        "dev-only-change-this-secret-before-deploying",
    }
    if configured and configured not in placeholders:
        if len(configured) < 32:
            raise RuntimeError("SECRET_KEY must contain at least 32 characters.")
        return configured

    key_path = RUNTIME_DIR / ".websecure-secret-key"
    key_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(str(key_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        key = key_path.read_text(encoding="utf-8").strip()
        if len(key) < 40:
            raise RuntimeError("The local Flask signing key file is invalid; remove it to generate a new key.") from None
        return key

    key = secrets.token_urlsafe(48)
    with os.fdopen(descriptor, "w", encoding="utf-8") as key_file:
        key_file.write(key + "\n")
    return key


def _database_backend(is_vercel, database_url):
    raw = os.getenv("DATABASE_BACKEND")
    if raw is None:
        return "postgres" if is_vercel or database_url else "sqlite"
    backend = raw.strip().lower()
    if backend not in {"sqlite", "postgres"}:
        raise RuntimeError("Invalid DATABASE_BACKEND value; expected 'sqlite' or 'postgres'.")
    return backend


def _background_job_mode():
    mode = os.getenv("BACKGROUND_JOB_MODE", "thread").strip().lower()
    return mode if mode in {"thread", "database"} else "thread"


def _bounded_int(name, default, minimum, maximum):
    try:
        value = int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(maximum, value))


def _bounded_float(name, default, minimum, maximum):
    try:
        value = float(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        value = default
    if not math.isfinite(value):
        value = default
    return max(minimum, min(maximum, value))


class Config:
    IS_VERCEL = IS_VERCEL
    INSTANCE_PATH = str(RUNTIME_DIR) if IS_VERCEL else None
    SECRET_KEY = _load_secret_key()
    DATABASE_PATH = os.getenv("DATABASE_PATH", str(RUNTIME_DIR / "websecure.sqlite3"))
    # Neon integrations commonly expose DATABASE_URL (pooled) and some
    # existing Vercel projects expose the pooled value as POSTGRES_URL.
    # Prefer the app's generic name when both are present.
    DATABASE_URL = (os.getenv("DATABASE_URL") or os.getenv("POSTGRES_URL") or "").strip()
    DATABASE_BACKEND = _database_backend(IS_VERCEL, DATABASE_URL)
    # Keep job execution mode independent of database backend and hosting
    # platform; durable database queuing is an explicit opt-in.
    BACKGROUND_JOB_MODE = _background_job_mode()
    JOB_POLL_SECONDS = _bounded_float("JOB_POLL_SECONDS", 2.0, 0.2, 30.0)
    JOB_POLL_ERROR_BASE_SECONDS = _bounded_float("JOB_POLL_ERROR_BASE_SECONDS", 1.0, 0.2, 30.0)
    JOB_POLL_ERROR_MAX_SECONDS = _bounded_float("JOB_POLL_ERROR_MAX_SECONDS", 30.0, 1.0, 300.0)
    JOB_LEASE_SECONDS = _bounded_int("JOB_LEASE_SECONDS", 120, 30, 900)
    JOB_MAX_ATTEMPTS = _bounded_int("JOB_MAX_ATTEMPTS", 3, 1, 10)
    JOB_RETRY_BASE_SECONDS = _bounded_float("JOB_RETRY_BASE_SECONDS", 10.0, 1.0, 300.0)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.getenv("COOKIE_SECURE", "0") == "1"
    PERMANENT_SESSION_LIFETIME = 60 * 60 * 8
    AUTHORIZED_SCAN_DOMAINS = os.getenv("AUTHORIZED_SCAN_DOMAINS", "")
    SCAN_MAX_PAGES = 10
    SCAN_TIMEOUT_SECONDS = 4
    SCAN_MAX_REDIRECTS = 3
    SCAN_MAX_RESPONSE_BYTES = 1_000_000
    CRAWL_MAX_DEPTH = 2
    CRAWL_MAX_PAGES = 10
    CRAWL_REQUEST_DELAY_SECONDS = 0.2
    AUTHORIZED_LOCAL_LAB_ORIGINS = os.getenv("AUTHORIZED_LOCAL_LAB_ORIGINS", "")
    XSS_MAX_PROBES = 3
    PAYLOAD_TEST_MAX_REQUESTS = _bounded_int("PAYLOAD_TEST_MAX_REQUESTS", 80, 0, 500)
    PAYLOAD_TEST_REQUEST_DELAY_SECONDS = _bounded_float("PAYLOAD_TEST_REQUEST_DELAY_SECONDS", 0.2, 0.0, 5.0)
    ZAP_API_URL = os.getenv("ZAP_API_URL", "")
    ZAP_API_KEY = (os.getenv("ZAP_API_KEY") or "").strip()
    ZAP_TIMEOUT_SECONDS = 5
    ZAP_SCAN_TIMEOUT_SECONDS = 60
    ZAP_MAX_PAGES = 10
    OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
    OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "phi3.5:latest")
    OLLAMA_TIMEOUT_SECONDS = int(os.getenv("OLLAMA_TIMEOUT_SECONDS", "300"))
    OLLAMA_KEEP_ALIVE = os.getenv("OLLAMA_KEEP_ALIVE", "10m")
    GEMINI_API_KEY = (os.getenv("GEMINI_API_KEY") or "").strip()
    GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip()
    GEMINI_TIMEOUT_SECONDS = int(os.getenv("GEMINI_TIMEOUT_SECONDS", "25"))
    GEMINI_MAX_RETRIES = _bounded_int("GEMINI_MAX_RETRIES", 2, 0, 4)
    GEMINI_RETRY_BASE_SECONDS = _bounded_float("GEMINI_RETRY_BASE_SECONDS", 0.3, 0.0, 10.0)
    GEMINI_RETRY_MAX_SECONDS = _bounded_float("GEMINI_RETRY_MAX_SECONDS", 2.0, 0.0, 30.0)

