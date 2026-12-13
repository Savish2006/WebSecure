"""Bounded OWASP ZAP passive scan integration and strict finding comparison."""

import ipaddress
import json
import re
import time
import uuid
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import requests

from .scanner import ScanError, validate_target

SENSITIVE_QUERY = re.compile(r"(?:password|passwd|secret|token|api[-_]?key|auth|cookie|session|credential|signature|access[-_]?key)", re.I)
SENSITIVE_TEXT = re.compile(r"(?i)\b(password|passwd|secret|token|api[-_]?key|authorization|cookie|session|credential|signature|access[-_]?key)(\s*[=:]\s*)([^&\s,;<>\"']+)")
SENSITIVE_HEADER = re.compile(r"(?im)\b(authorization|cookie|set-cookie)(\s*:\s*)[^\r\n]+")


def _redact_text(value, limit=2000):
    text = SENSITIVE_HEADER.sub(r"\1\2[redacted]", str(value or ""))
    return SENSITIVE_TEXT.sub(r"\1\2[redacted]", text)[:limit]


class ZapError(RuntimeError):
    """Safe-to-display ZAP connection, API, or timeout error."""


def normalize_severity(value):
    value = str(value or "").strip().lower()
    if value.isdigit():
        value = {"0": "informational", "1": "low", "2": "medium", "3": "high", "4": "critical"}.get(value, "")
    value = value.split("(", 1)[0].strip()
    return {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}.get(value, "Informational")


def _normalized_type(value):
    return re.sub(r"[^a-z0-9]+", " ", str(value or "").casefold()).strip()


_VULNERABILITY_ALIASES = {}


def _register_aliases(category, *aliases):
    for alias in aliases:
        _VULNERABILITY_ALIASES[_normalized_type(alias)] = category


# Deliberately explicit aliases: broad/fuzzy matching can merge unrelated issues.
_register_aliases("content_security_policy", "Content Security Policy", "Content Security Policy (CSP) Header Not Set",
                  "Content Security Policy Header Not Set", "CSP Header Not Set", "CSP Header Missing",
                  "Missing Content Security Policy", "Missing CSP")
_register_aliases("mime_sniffing_protection", "X-Content-Type-Options Header Missing",
                  "X-Content-Type-Options Header Not Set", "Missing X-Content-Type-Options", "MIME Sniffing Protection")
_register_aliases("frame_embedding_protection", "X-Frame-Options Header Not Set", "X-Frame-Options Header Missing",
                  "Missing X-Frame-Options", "Frame Embedding Protection", "Missing Anti-clickjacking Header")
_register_aliases("http_strict_transport_security", "Strict-Transport-Security Header Not Set",
                  "Strict Transport Security Header Missing", "Missing HSTS", "HSTS Header Not Set",
                  "HTTP Strict Transport Security")
_register_aliases("referrer_policy", "Referrer-Policy Header Not Set", "Referrer Policy Header Missing",
                  "Missing Referrer-Policy", "Referrer Policy")
_register_aliases("permissions_policy", "Permissions-Policy Header Not Set", "Permissions Policy Header Missing",
                  "Missing Permissions-Policy", "Browser Permissions Policy")
_register_aliases("reflected_xss", "Reflected XSS", "Reflected Cross-Site Scripting", "Cross-Site Scripting (Reflected)")
_register_aliases("stored_xss", "Stored XSS", "Stored Cross-Site Scripting", "Cross-Site Scripting (Persistent)")
_register_aliases("unspecified_xss", "Cross-Site Scripting", "Cross Site Scripting", "XSS")
_register_aliases("blind_sql_injection", "Blind SQL Injection", "Blind SQLi")
_register_aliases("sql_injection", "SQL Injection", "SQLi", "SQL Injection Vulnerability")
_register_aliases("sql_error_disclosure", "SQL Error Disclosure", "Database Error Disclosure",
                  "SQL Database Error Disclosure", "Database Error Message Disclosure")
_register_aliases("unencrypted_http_transport", "Unencrypted HTTP Transport", "Insecure HTTP",
                  "Cleartext Transmission of Sensitive Information")
_register_aliases("legacy_tls_protocol", "Legacy TLS Protocol", "TLS Version 1.0", "TLS Version 1.1")
_register_aliases("csrf", "CSRF", "Cross-Site Request Forgery", "Cross Site Request Forgery",
                  "CSRF Token Not Visible In Markup", "Anti-CSRF Tokens Check", "Absence of Anti-CSRF Tokens")
_register_aliases("cookie_secure_flag", "Cookie Missing Secure Flag", "Cookie Without Secure Flag",
                  "Insecure Cookie Secure Flag", "Cookie No Secure Flag")
_register_aliases("cookie_httponly_flag", "Cookie Missing HttpOnly Flag", "Cookie Without HttpOnly Flag",
                  "Insecure Cookie HttpOnly Flag", "Cookie No HttpOnly Flag")
_register_aliases("cookie_samesite_flag", "Cookie Missing SameSite Attribute", "Cookie Without SameSite Attribute",
                  "Insecure Cookie SameSite Attribute", "Cookie No SameSite Attribute")
_register_aliases("cors_misconfiguration", "CORS Misconfiguration", "Cross-Origin Resource Sharing Misconfiguration")
_register_aliases("directory_listing", "Directory Listing", "Directory Browsing")
_register_aliases("server_version_disclosure", "Server Version Disclosure", "Server Banner Disclosure")

_CATEGORY_LABELS = {
    "content_security_policy": "Content Security Policy",
    "mime_sniffing_protection": "MIME Sniffing Protection",
    "frame_embedding_protection": "Frame Embedding Protection",
    "http_strict_transport_security": "HTTP Strict Transport Security",
    "referrer_policy": "Referrer Policy",
    "permissions_policy": "Permissions Policy",
    "reflected_xss": "Reflected Cross-Site Scripting",
    "stored_xss": "Stored Cross-Site Scripting",
    "unspecified_xss": "Cross-Site Scripting (unspecified type)",
    "blind_sql_injection": "Blind SQL Injection",
    "sql_injection": "SQL Injection",
    "sql_error_disclosure": "SQL Error Disclosure",
    "csrf": "Cross-Site Request Forgery",
    "cookie_secure_flag": "Cookie Secure Flag",
    "cookie_httponly_flag": "Cookie HttpOnly Flag",
    "cookie_samesite_flag": "Cookie SameSite Attribute",
    "cors_misconfiguration": "CORS Misconfiguration",
    "directory_listing": "Directory Listing",
    "server_version_disclosure": "Server Version Disclosure",
    "unencrypted_http_transport": "Unencrypted HTTP Transport",
    "legacy_tls_protocol": "Legacy TLS Protocol",
}


def canonical_vulnerability(name):
    """Return a conservative canonical category; unknown labels match only exact text."""
    normalized = _normalized_type(name)
    if re.fullmatch(r"cookie .+ missing httponly", normalized):
        return "cookie_httponly_flag"
    if re.fullmatch(r"cookie .+ missing secure", normalized):
        return "cookie_secure_flag"
    if re.fullmatch(r"cookie .+ missing samesite", normalized):
        return "cookie_samesite_flag"
    if re.fullmatch(r"form \d+ csrf token not visible in markup", normalized):
        return "csrf"
    if "reflected without html escaping" in normalized and "not confirmed xss" in normalized:
        return "xss_reflection_indicator"
    category = _VULNERABILITY_ALIASES.get(normalized)
    return category or (f"unmapped:{normalized}" if normalized else "")


def _category_label(category):
    if category in _CATEGORY_LABELS:
        return _CATEGORY_LABELS[category]
    return category.removeprefix("unmapped:").title()


_TRACKING_QUERY_KEYS = {"gclid", "fbclid", "msclkid", "utm_campaign", "utm_content", "utm_medium",
                        "utm_source", "utm_term"}


def _sensitive_query_present(value):
    try:
        parsed = urlsplit(str(value or ""))
        fields = parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=128)
    except (ValueError, UnicodeError):
        return True
    return any(SENSITIVE_QUERY.search(key) for key, _ in fields)


def normalize_url(value):
    """Create a safe endpoint key: normalize host/port/query, remove fragments, redact secrets."""
    try:
        raw = str(value or "")
        if len(raw) > 5000:
            return ""
        parsed = urlsplit(raw)
        if parsed.username is not None or parsed.password is not None:
            return ""
        host = (parsed.hostname or "").rstrip(".")
        if parsed.scheme.lower() not in {"http", "https"} or not host:
            return ""
        port = parsed.port
        try:
            host = ipaddress.ip_address(host).compressed
        except ValueError:
            host = host.encode("idna").decode("ascii").lower()
        path = re.sub(r"%([0-9a-fA-F]{2})", lambda match: "%" + match.group(1).upper(), parsed.path or "/")
        query_fields = parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=128)
    except (ValueError, UnicodeError):
        return ""
    default = (parsed.scheme.lower() == "http" and port == 80) or (parsed.scheme.lower() == "https" and port == 443)
    netloc = f"[{host}]" if ":" in host else host
    if port and not default:
        netloc += f":{port}"
    safe_query = [(key, "[redacted]" if SENSITIVE_QUERY.search(key) else item)
                  for key, item in query_fields if key.casefold() not in _TRACKING_QUERY_KEYS]
    query = urlencode(sorted(safe_query, key=lambda pair: (pair[0].casefold(), pair[0], pair[1])))
    return urlunsplit((parsed.scheme.lower(), netloc, path, query, ""))


def findings_match_key(finding):
    name = finding.get("name") or finding.get("type") or ""
    raw_url = finding.get("affected_url") or finding.get("url") or finding.get("page_url")
    return canonical_vulnerability(name), "" if _sensitive_query_present(raw_url) else normalize_url(raw_url)


def compare_findings(custom_findings, zap_findings):
    """Classify exact, conservative probable, and scanner-only results one-to-one."""
    custom = _dedupe_findings(custom_findings)
    zap = _dedupe_findings(zap_findings)
    custom_keys = [findings_match_key(item) for item in custom]
    zap_keys = [findings_match_key(item) for item in zap]
    zap_by_key = {key: index for index, key in enumerate(zap_keys) if key[1]}
    used_custom, used_zap = set(), set()
    exact_matches = []
    for custom_index, key in enumerate(custom_keys):
        zap_index = zap_by_key.get(key) if key[1] else None
        if zap_index is None:
            continue
        used_custom.add(custom_index)
        used_zap.add(zap_index)
        exact_matches.append(_match_record(custom[custom_index], zap[zap_index], "Exact Match", 100))

    probable_candidates = []
    for custom_index, left in enumerate(custom):
        if custom_index in used_custom or not _is_known_category(left["canonical_id"]):
            continue
        for zap_index, right in enumerate(zap):
            if zap_index in used_zap or left["canonical_id"] != right["canonical_id"] or not _is_known_category(right["canonical_id"]):
                continue
            confidence = _probable_endpoint_confidence(left["affected_url"], right["affected_url"])
            if confidence:
                probable_candidates.append((confidence, custom_index, zap_index))
    probable_matches = []
    for confidence, custom_index, zap_index in sorted(probable_candidates, key=lambda item: (-item[0], item[1], item[2])):
        if custom_index in used_custom or zap_index in used_zap:
            continue
        used_custom.add(custom_index)
        used_zap.add(zap_index)
        probable_matches.append(_match_record(custom[custom_index], zap[zap_index], "Probable Match", confidence))

    only_custom = [{**item, "source": "WebSecure AI"} for index, item in enumerate(custom) if index not in used_custom]
    only_zap = [{**item, "source": "OWASP ZAP"} for index, item in enumerate(zap) if index not in used_zap]
    return {"custom": custom, "zap": zap, "exact_matches": exact_matches,
            "probable_matches": probable_matches, "common": exact_matches,
            "only_custom": only_custom, "only_zap": only_zap}


def _is_known_category(category):
    return bool(category) and not category.startswith("unmapped:")


def _probable_endpoint_confidence(custom_url, zap_url):
    if _sensitive_query_present(custom_url) or _sensitive_query_present(zap_url):
        return 0
    left, right = urlsplit(normalize_url(custom_url)), urlsplit(normalize_url(zap_url))
    if not left.scheme or (left.scheme, left.netloc, left.path.rstrip("/") or "/") != (
            right.scheme, right.netloc, right.path.rstrip("/") or "/"):
        return 0
    if normalize_url(custom_url) == normalize_url(zap_url):
        return 0
    left_params = {key.casefold() for key, _ in parse_qsl(left.query, keep_blank_values=True)}
    right_params = {key.casefold() for key, _ in parse_qsl(right.query, keep_blank_values=True)}
    if left_params and right_params:
        union = left_params | right_params
        overlap = len(left_params & right_params) / len(union) if union else 0
        return min(92, 80 + round(12 * overlap))
    return 84


def _match_record(left, right, match_type, confidence):
    return {"name": left["name"], "finding_type": left["name"],
            "custom_name": left["name"], "zap_name": right["name"],
            "custom_original_names": left.get("original_names", [left["name"]]),
            "zap_original_names": right.get("original_names", [right["name"]]),
            "canonical_category": left["canonical_category"],
            "affected_url": left["affected_url"], "custom_url": left["affected_url"],
            "zap_url": right["affected_url"], "match_type": match_type,
            "confidence": confidence,
            "confidence_level": "Exact" if confidence == 100 else ("High" if confidence >= 90 else "Moderate"),
            "custom_severity": left["severity"], "zap_severity": right["severity"],
            "custom_evidence": left["evidence"], "zap_evidence": right["evidence"],
            "severity_match": left["severity"] == right["severity"], "source": "Both"}


def _dedupe_findings(findings):
    unique = {}
    for item in findings:
        name = str(item.get("name") or item.get("type") or "Unknown finding").strip()[:300]
        original_url = item.get("affected_url") or item.get("url") or item.get("page_url")
        affected_url = normalize_url(original_url)
        category = canonical_vulnerability(name)
        if not category or not affected_url:
            continue
        match_url = "" if _sensitive_query_present(original_url) else affected_url
        key = (category, match_url) if match_url else (category, "sensitive-url", affected_url)
        evidence = _redact_text(item.get("evidence") or "No evidence supplied by scanner.")
        if key in unique:
            existing = unique[key]
            if name not in existing["original_names"]:
                existing["original_names"].append(name)
            if evidence not in existing["evidences"]:
                existing["evidences"].append(evidence)
                existing["evidence"] = "\n---\n".join(existing["evidences"])
            if _severity_rank(normalize_severity(item.get("severity") or item.get("risk") or item.get("riskdesc"))) > _severity_rank(existing["severity"]):
                existing["severity"] = normalize_severity(item.get("severity") or item.get("risk") or item.get("riskdesc"))
            continue
        unique[key] = {
            "name": name, "original_names": [name], "canonical_id": category,
            "canonical_category": _category_label(category), "affected_url": affected_url,
            "severity": normalize_severity(item.get("severity") or item.get("risk") or item.get("riskdesc")),
            "evidence": evidence, "evidences": [evidence],
            "description": _redact_text(item.get("description")),
            "recommended_solution": _redact_text(item.get("recommended_solution") or item.get("solution")),
        }
    return list(unique.values())


def _severity_rank(value):
    return {"Informational": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}.get(value, 0)


def parse_zap_alerts(payload, target_url, authorized_domains=""):
    if not isinstance(payload, dict) or not isinstance(payload.get("alerts"), list):
        raise ZapError("OWASP ZAP returned an unexpected alerts response.")
    target, _host, _ips = validate_target(target_url, authorized_domains, resolve=False)
    parsed_target = urlsplit(target)
    target_origin = (parsed_target.scheme, parsed_target.hostname, parsed_target.port or (443 if parsed_target.scheme == "https" else 80))
    root = parsed_target.path.rstrip("/") or "/"
    result = []
    for alert in payload["alerts"]:
        if not isinstance(alert, dict):
            continue
        # ZAP source IDs: 1=active, 2=manual, 3=passive. Ignore unknown sources
        # so old/manual/active alerts from a shared ZAP instance are not presented
        # as results of this passive comparison.
        source = str(alert.get("sourceid", alert.get("sourceId", alert.get("source", "")))).casefold()
        if source not in {"3", "passive", "passive scanner"}:
            continue
        alert_url = normalize_url(alert.get("url"))
        if not alert_url:
            continue
        candidate = urlsplit(alert_url)
        candidate_origin = (candidate.scheme, candidate.hostname, candidate.port or (443 if candidate.scheme == "https" else 80))
        if candidate_origin != target_origin or (root != "/" and candidate.path.rstrip("/") != root and not candidate.path.startswith(root + "/")):
            continue
        name = str(alert.get("name") or "OWASP ZAP finding")[:300]
        result.append({"name": name, "affected_url": alert_url,
                       "severity": normalize_severity(alert.get("risk") or alert.get("riskdesc")),
                       "evidence": _redact_text(alert.get("evidence") or alert.get("param") or "ZAP alert; no specific evidence supplied."),
                       "description": _redact_text(alert.get("description")),
                       "recommended_solution": _redact_text(alert.get("solution"))})
    return _dedupe_findings(result)


def _loopback_api_base(api_url, timeout):
    try:
        parsed = urlsplit(api_url.strip())
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError
        validate_target(urlunsplit((parsed.scheme, parsed.netloc, "/", "", "")), timeout=timeout)
        if parsed.hostname.lower() not in {"localhost", "localhost.localdomain"}:
            ip = ipaddress.ip_address(parsed.hostname)
            if not ip.is_loopback:
                raise ValueError
        return api_url.rstrip("/")
    except (ValueError, ScanError):
        raise ZapError("OWASP ZAP API URL must point to a local ZAP service over HTTP or HTTPS.") from None


class ZapClient:
    """Use ZAP API for an in-scope, bounded spider and passive scan only."""

    def __init__(self, api_url, api_key, timeout=5, scan_timeout=60, max_pages=10, poll_interval=0.25, session=None):
        if not api_url:
            raise ZapError("OWASP ZAP API URL is missing. Install and start local OWASP ZAP, then set ZAP_API_URL=http://127.0.0.1:8080 in the project .env file.")
        api_key = str(api_key or "").strip()
        if api_key.casefold() in {"", "null", "none", "undefined"}:
            raise ZapError("OWASP ZAP API key is missing. Set the key shown in ZAP under Tools → Options → API as ZAP_API_KEY in the project .env file.")
        self.timeout = max(1, min(int(timeout), 15))
        # Retain scan_timeout in the signature for existing callers, but do not
        # use it as a whole-scan deadline: each scanner runs until it reports done.
        self.max_pages = max(1, min(int(max_pages), 25))
        self.poll_interval = max(0.1, min(float(poll_interval), 2))
        self.base = _loopback_api_base(api_url, self.timeout)
        self.key = api_key
        self.session = session or requests.Session()

    def _api(self, component, kind, operation, params=None):
        values = params or {}
        try:
            response = self.session.get(f"{self.base}/JSON/{component}/{kind}/{operation}/", params=values,
                                        headers={"X-ZAP-API-Key": self.key},
                                        timeout=self.timeout, allow_redirects=False)
            response.raise_for_status()
            data = response.json()
        except (requests.RequestException, ValueError):
            raise ZapError("Could not connect to the local OWASP ZAP API or parse its response. Check that ZAP is running and its API allows localhost access.") from None
        if isinstance(data, dict) and ("code" in data or "Exception" in data):
            raise ZapError("OWASP ZAP rejected the API request. Check its API key and installed spider/passive-scan add-ons.")
        return data

    def scan(self, target_url, authorized_domains="", progress_callback=None):
        target, _host, _addresses = validate_target(target_url, authorized_domains, timeout=self.timeout)
        parsed = urlsplit(target)
        if any(SENSITIVE_QUERY.search(key) for key, _value in parse_qsl(parsed.query, keep_blank_values=True)):
            raise ZapError("Remove credential-like query parameters from the target URL before comparing it with ZAP.")
        context_name = "WebSecureAI-" + uuid.uuid4().hex[:12]
        origin = f"{parsed.scheme}://{parsed.netloc}"
        base_path = parsed.path.rstrip("/") or "/"
        scope = re.escape(origin) + (r"/.*" if base_path == "/" else re.escape(base_path) + r"(?:/.*)?") + r"(?:\?.*)?$"
        excluded = r"(?i)^" + re.escape(origin) + r"/.*(?:logout|signout|delete|remove|payment|checkout|purchase|transfer|unsubscribe)(?:/|\?|$).*"
        context_created = False
        def report(stage, discovered_pages=None):
            if progress_callback:
                if discovered_pages is None:
                    progress_callback(stage)
                else:
                    progress_callback(stage, discovered_pages=discovered_pages)
        try:
            self._api("core", "view", "version")
            self._api("context", "action", "newContext", {"contextName": context_name})
            context_created = True
            self._api("context", "action", "includeInContext", {"contextName": context_name, "regex": scope})
            self._api("context", "action", "excludeFromContext", {"contextName": context_name, "regex": excluded})
            self._api("pscan", "action", "setScanOnlyInScope", {"onlyInScope": "true"})
            start = self._api("spider", "action", "scan", {"url": target, "maxChildren": self.max_pages,
                             "recurse": "true", "contextName": context_name, "subtreeOnly": "true"})
            scan_id = str(start.get(" scan") or start.get("scan") or start.get("scanId") or "") if isinstance(start, dict) else ""
            if not scan_id:
                raise ZapError("OWASP ZAP did not start the bounded spider scan.")
            report("OWASP ZAP passive crawl")
            page_limit_requested = False
            last_page_check = 0.0
            while True:
                status = self._api("spider", "view", "status", {"scanId": scan_id})
                now = time.monotonic()
                if not page_limit_requested and now - last_page_check >= self.poll_interval:
                    last_page_check = now
                    pages = self._api("spider", "view", "results", {"scanId": scan_id})
                    discovered = pages.get("results", []) if isinstance(pages, dict) else []
                    report("OWASP ZAP passive crawl", len(set(discovered)))
                    if len(set(discovered)) >= self.max_pages:
                        self._api("spider", "action", "stop", {"scanId": scan_id})
                        page_limit_requested = True
                if int(status.get("status", -1)) >= 100:
                    break
                time.sleep(self.poll_interval)
            report("OWASP ZAP passive analysis")
            while True:
                remaining = self._api("pscan", "view", "recordsToScan").get("recordsToScan", "0")
                if int(remaining) <= 0:
                    break
                time.sleep(self.poll_interval)
            report("Collecting OWASP ZAP findings")
            # Filter by this run's uniquely named context and paginate all alerts;
            # a single fixed-size API response silently truncated large targets.
            page_size = 1000
            offset = 0
            raw_alerts = []
            previous_page_signature = None
            while True:
                page = self._api("alert", "view", "alerts", {"baseurl": target, "start": str(offset),
                                                                "count": str(page_size), "contextName": context_name})
                if not isinstance(page, dict) or not isinstance(page.get("alerts"), list):
                    raise ZapError("OWASP ZAP returned an unexpected alerts response.")
                entries = page["alerts"]
                signature = json.dumps(entries, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
                if entries and signature == previous_page_signature:
                    raise ZapError("OWASP ZAP did not advance alert pagination; results may be incomplete.")
                raw_alerts.extend(entries)
                if len(entries) < page_size:
                    break
                previous_page_signature = signature
                offset += len(entries)
            return parse_zap_alerts({"alerts": raw_alerts}, target, authorized_domains)
        finally:
            if context_created:
                try:
                    self._api("context", "action", "removeContext", {"contextName": context_name})
                except ZapError:
                    pass
