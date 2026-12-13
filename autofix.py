"""Safe helpers for staged, user-approved source-code remediation."""
import hashlib
import json
import re


MAX_SOURCE_BYTES = 30_000
ALLOWED_SUFFIXES = {".py", ".js", ".ts", ".jsx", ".tsx", ".html", ".htm", ".jinja", ".jinja2", ".css", ".php", ".java", ".go", ".rb", ".cs", ".sql", ".conf", ".ini", ".yaml", ".yml", ".json"}
SECRET_PATTERNS = (
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.I),
    re.compile(r"(?i)\b(?:api[_-]?key|secret[_-]?key|password|passwd|access[_-]?token)\s*[:=]\s*['\"](?!your_|replace_|example|changeme)[^'\"]{8,}['\"]"),
    re.compile(r"(?i)\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
)


class AutoFixInputError(ValueError):
    pass


def validate_source(filename, content):
    """Validate in-memory source; never use the supplied name as a filesystem path."""
    safe_name = str(filename or "").replace("\\", "/").split("/")[-1][:120]
    if not safe_name or "." not in safe_name or "." + safe_name.rsplit(".", 1)[-1].lower() not in ALLOWED_SUFFIXES:
        raise AutoFixInputError("Upload a supported source or configuration file.")
    if not isinstance(content, bytes) or not content or len(content) > MAX_SOURCE_BYTES:
        raise AutoFixInputError("The source file must be between 1 byte and 30 KB.")
    if b"\x00" in content:
        raise AutoFixInputError("Binary files are not supported.")
    try:
        source = content.decode("utf-8")
    except UnicodeDecodeError:
        raise AutoFixInputError("Save the source file as UTF-8 text and try again.") from None
    if any(pattern.search(source) for pattern in SECRET_PATTERNS):
        raise AutoFixInputError("The file appears to contain a secret. Remove credentials and tokens before uploading.")
    return safe_name, source


def parse_suggestion(answer):
    """Accept a constrained JSON suggestion; reject missing or ambiguous patches."""
    text = answer.strip()
    if text.startswith("```"):
        text = re.sub(r"\A```(?:json)?\s*|\s*```\Z", "", text, flags=re.I)
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        raise AutoFixInputError("The local model did not return a usable structured patch. Try again with a smaller source excerpt.") from None
    required = ("why", "fix_summary", "vulnerable_code", "fixed_code", "explanation")
    if not isinstance(data, dict) or any(not isinstance(data.get(key), str) or not data[key].strip() for key in required):
        raise AutoFixInputError("The local model's suggestion was incomplete. No patch was saved; please retry.")
    before, after = data["vulnerable_code"], data["fixed_code"]
    if before == after or len(before) > 12_000 or len(after) > 12_000:
        raise AutoFixInputError("The local model returned an invalid patch. No changes were made.")
    return {key: data[key].strip() for key in required}


def make_patch(source, before, after):
    if source.count(before) != 1:
        raise AutoFixInputError("The suggested vulnerable code must match exactly once in the uploaded source. No change was applied.")
    return source.replace(before, after, 1)


def sha256(content):
    return hashlib.sha256(content).hexdigest()


def verify_patch(vulnerability, before, after, resulting_source):
    """Conservative static checks only. Never executes user code or claims dynamic safety."""
    if before in resulting_source or resulting_source.count(after) != 1:
        return "Unresolved", "The exact before/after comparison did not pass."
    kind = vulnerability.casefold()
    fixed = after.casefold()
    if "sql" in kind or "injection" in kind:
        query_call = re.search(
            r"\b(?:execute|executemany)\s*\(\s*([rub]*)['\"](.*?)['\"]\s*,\s*(?:\(|[a-z_])",
            after, re.I | re.S)
        # Only verify literal SQL passed alongside a separate parameter argument.
        # Dynamic query variables, f-strings and concatenation remain unverified.
        ok = bool(query_call and "f" not in query_call.group(1).lower()
                  and not re.search(r"\+", query_call.group(2))
                  and re.search(r"\?|%s|:[a-z_]\w*", query_call.group(2), re.I))
        detail = "Parameterized query pattern found in the replacement." if ok else "The replacement lacks a recognized parameter binding pattern."
    elif "xss" in kind or "cross-site scripting" in kind:
        ok = (any(token in fixed for token in ("html.escape", "markupsafe.escape", ".textcontent", "text_content"))
              and "innerhtml" not in fixed and "dangerouslysetinnerhtml" not in fixed)
        detail = "A recognized output-encoding or safe text-DOM API appears in the replacement." if ok else "No recognized output-encoding or safe text-DOM API was found."
    elif "csrf" in kind:
        ok = any(token in fixed for token in ("csrf_token", "csrfprotect", "csrf_protect", "csrfprotect", "csrfmiddlewaretoken"))
        detail = "A CSRF token or validation pattern appears in the replacement." if ok else "No recognized CSRF token/validation pattern was found."
    elif any(token in kind for token in ("header", "misconfiguration", "cookie", "https", "configuration")):
        ok = any(token in fixed for token in ("content-security-policy", "x-content-type-options", "strict-transport-security", "secure", "httponly", "samesite", "session_cookie"))
        detail = "A relevant secure header/cookie configuration appears in the replacement." if ok else "No recognized secure configuration directive was found."
    else:
        return "Partially Verified", "The exact replacement is present, but this finding type has no static verifier. Review and test it manually."
    return ("Verified", detail + " This is a static check; run the application's security tests before deployment.") if ok else ("Unresolved", detail)
