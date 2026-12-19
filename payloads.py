"""Bounded payload indicators for explicitly authorized local training labs only."""

import ipaddress
import re
import time
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from .crawler import CrawlerError, fetch_authorized_response
from .job_controls import JobCancelled
from .vulnerability import make_finding, is_authorized_local_lab, SENSITIVE_QUERY_NAME


SQLI_PAYLOADS = ("' OR '1'='1' --", "' OR '1'='1", "'", "' --")
XSS_PAYLOADS = ("<script>alert('XSS')</script>", '"><script>alert(1)</script>')
OPEN_REDIRECT_PAYLOADS = ("https://evil-example.com", "//evil-example.com")
PAYLOADS = SQLI_PAYLOADS + XSS_PAYLOADS + OPEN_REDIRECT_PAYLOADS

SQL_ERROR_PATTERNS = (
    re.compile(r"you have an error in your sql syntax", re.I),
    re.compile(r"sqlite3\.OperationalError", re.I),
    re.compile(r"unclosed quotation mark", re.I),
    re.compile(r"sql syntax", re.I),
    re.compile(r"sqlite(?:3)?(?:\.OperationalError| error|Exception)", re.I),
    re.compile(r"PG::\w+|PostgreSQL.*ERROR|syntax error at or near", re.I),
    re.compile(r"ORA-\d{5}|SqlException|mysqli?_error", re.I),
)


@dataclass
class PayloadProbeResult:
    findings: list = field(default_factory=list)
    requests_sent: int = 0
    skipped_post_forms: int = 0
    truncated: bool = False


def _normalized_host(url):
    try:
        host = (urlsplit(url).hostname or "").rstrip(".").lower()
        return host.encode("idna").decode("ascii")
    except (ValueError, UnicodeError):
        return ""


def _is_external_redirect(target_url, tested_url, location):
    try:
        destination = urlsplit(urljoin(tested_url, str(location)))
        if destination.scheme.lower() not in {"http", "https"}:
            return False
        return bool(destination.hostname and _normalized_host(target_url) != _normalized_host(
            urlunsplit((destination.scheme, destination.netloc, destination.path, destination.query, ""))))
    except ValueError:
        return False


def _make_payload_finding(kind, method, url, field_name, payload, evidence, severity, solution):
    name = f"{kind} ({method} field: {field_name})"
    return make_finding(name, url,
                        f"A local authorized {method} probe produced evidence consistent with {kind.lower()}. "
                        "This is an indicator for review, not proof that every attack path is exploitable.",
                        f"{evidence} Payload: {payload!r}", severity, solution, "high")


def _analyze_response(target_url, affected_url, tested_url, method, field_name, payload, status, headers, body):
    text = body.decode("utf-8", errors="replace") if isinstance(body, bytes) else str(body or "")
    findings = []
    if payload in SQLI_PAYLOADS:
        for pattern in SQL_ERROR_PATTERNS:
            match = pattern.search(text)
            if match:
                findings.append(_make_payload_finding(
                    "SQL Injection", method, affected_url, field_name, payload,
                    f"Response contained database error indicator {match.group(0)[:180]!r} after a local probe.",
                    "critical", "Use parameterized queries and return generic client errors; keep database details in protected server logs.",
                ))
                break
    elif payload in XSS_PAYLOADS and payload in text:
        findings.append(_make_payload_finding(
            "Reflected XSS", method, affected_url, field_name, payload,
            f"The exact payload appeared unescaped in the HTTP {status} response body.", "high",
            "Apply context-aware output encoding and use safe DOM APIs such as textContent for untrusted values.",
        ))
    elif payload in OPEN_REDIRECT_PAYLOADS:
        location = headers.get("location") or headers.get("Location") or ""
        if status in {301, 302, 303, 307, 308} and _is_external_redirect(target_url, tested_url, location):
            findings.append(_make_payload_finding(
                "Open Redirect", method, affected_url, field_name, payload,
                f"HTTP {status} Location header points outside the target domain: {str(location)[:500]!r}.",
                "medium", "Validate redirect targets against a strict same-origin or explicit destination allow-list.",
            ))
    return findings


def _send_probe(url, method, data, target_url, authorized_domains, timeout, max_response_bytes,
                request_delay, result, max_requests):
    if result.requests_sent >= max_requests:
        result.truncated = True
        return None
    result.requests_sent += 1
    try:
        return fetch_authorized_response(
            url, authorized_domains, timeout=timeout, byte_limit=max_response_bytes,
            request_delay=request_delay, method=method, data=data, expected_origin=target_url,
        )
    except CrawlerError:
        return None


def probe_crawl_payloads(pages, forms, *, target_url, authorized_lab_origins,
                         authorized_domains="", timeout=4, max_response_bytes=1_000_000,
                         request_delay=0.2, max_requests=80, cancel_check=None):
    """Probe crawler-discovered inputs only on an explicitly configured loopback origin.

    GET parameters can be tested directly. POST forms are submitted only when the form
    owner sets data-websecure-safe-test="true" on an intentionally side-effect-free lab form.
    Redirect responses are inspected but never followed.
    """
    result = PayloadProbeResult()
    limit = max(0, min(500, int(max_requests)))
    if limit == 0 or not is_authorized_local_lab(target_url, authorized_lab_origins):
        return result
    findings_by_key = {}

    def check_cancelled():
        if cancel_check and cancel_check():
            raise JobCancelled("Cancelled by the user.")

    def test_value(url, method, field_name, payload, data=None, affected_url=None):
        check_cancelled()
        response = _send_probe(url, method, data, target_url, authorized_domains, timeout,
                               max_response_bytes, request_delay, result, limit)
        if response is None:
            return
        tested_url, status, headers, body = response
        for finding in _analyze_response(target_url, affected_url or url, tested_url,
                                         method, field_name, payload, status, headers, body):
            key = (finding["name"], finding["affected_url"])
            findings_by_key.setdefault(key, finding)

    seen_query_inputs = set()
    for page in pages or []:
        check_cancelled()
        page_url = str(page.get("url") or "")
        if not is_authorized_local_lab(page_url, authorized_lab_origins):
            continue
        parsed = urlsplit(page_url)
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        for index, (name, value) in enumerate(pairs):
            check_cancelled()
            if result.requests_sent >= limit:
                result.truncated = True
                break
            if not name or SENSITIVE_QUERY_NAME.search(name):
                continue
            key = (page_url, index, name)
            if key in seen_query_inputs:
                continue
            seen_query_inputs.add(key)
            for payload in PAYLOADS:
                check_cancelled()
                if result.requests_sent >= limit:
                    result.truncated = True
                    break
                changed = list(pairs)
                # Redirect destinations must be a valid URL to test the Location header;
                # SQL and XSS probes remain appended to the discovered value.
                injected_value = payload if payload in OPEN_REDIRECT_PAYLOADS else f"{value}{payload}"
                changed[index] = (name, injected_value)
                probe_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/",
                                       urlencode(changed, doseq=True), ""))
                test_value(probe_url, "GET", name, payload, affected_url=page_url)

    for form in forms or []:
        check_cancelled()
        page_url = str(form.get("page_url") or target_url)
        action = urljoin(page_url, str(form.get("action") or page_url))
        if not is_authorized_local_lab(action, authorized_lab_origins):
            continue
        method = str(form.get("method", "GET")).upper()
        if method == "POST" and not form.get("payload_test_opt_in"):
            result.skipped_post_forms += 1
            continue
        if method not in {"GET", "POST"}:
            continue
        for field in form.get("fields", []):
            check_cancelled()
            if result.requests_sent >= limit:
                result.truncated = True
                break
            field_name = str(field.get("name") or "")[:200]
            field_type = str(field.get("type") or "").lower()
            if not field_name or field_type not in {"text", "textarea", "password"}:
                continue
            if SENSITIVE_QUERY_NAME.search(field_name) and not (method == "POST" and field_type == "password"):
                continue
            for payload in PAYLOADS:
                check_cancelled()
                if result.requests_sent >= limit:
                    result.truncated = True
                    break
                if method == "POST":
                    test_value(action, "POST", field_name, payload, data={field_name: payload},
                               affected_url=action)
                else:
                    parsed_action = urlsplit(action)
                    query = parse_qsl(parsed_action.query, keep_blank_values=True)
                    query.append((field_name, payload))
                    get_url = urlunsplit((parsed_action.scheme, parsed_action.netloc,
                                          parsed_action.path or "/", urlencode(query, doseq=True), ""))
                    test_value(get_url, "GET", field_name, payload, affected_url=action)

    result.findings = list(findings_by_key.values())
    return result
