"""Read-only, bounded site crawler with explicit scope and DNS pinning."""

import ipaddress
import time
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests
from bs4 import BeautifulSoup
from requests.adapters import HTTPAdapter
from urllib3 import connection, connectionpool, poolmanager
from urllib3.exceptions import NewConnectionError
from urllib3.util import connection as urllib3_connection

from .scanner import ScanError, validate_target
from .job_controls import JobCancelled
from .url_policy import is_state_changing_url


class CrawlerError(ValueError):
    pass


@dataclass
class CrawlResult:
    pages: list = field(default_factory=list)
    links: list = field(default_factory=list)
    forms: list = field(default_factory=list)
    findings: list = field(default_factory=list)


class _PinnedHTTPConnection(connection.HTTPConnection):
    def __init__(self, *args, pinned_ip=None, **kwargs):
        self.pinned_ip = pinned_ip
        super().__init__(*args, **kwargs)

    def _new_conn(self):
        try:
            return urllib3_connection.create_connection(
                (self.pinned_ip, self.port), self.timeout,
                source_address=self.source_address, socket_options=self.socket_options,
            )
        except OSError as exc:
            raise NewConnectionError(self, f"Pinned address connection failed: {exc}") from exc


class _PinnedHTTPSConnection(connection.HTTPSConnection):
    def __init__(self, *args, pinned_ip=None, **kwargs):
        self.pinned_ip = pinned_ip
        super().__init__(*args, **kwargs)

    def _new_conn(self):
        try:
            return urllib3_connection.create_connection(
                (self.pinned_ip, self.port), self.timeout,
                source_address=self.source_address, socket_options=self.socket_options,
            )
        except OSError as exc:
            raise NewConnectionError(self, f"Pinned address connection failed: {exc}") from exc


class _PinnedHTTPPool(connectionpool.HTTPConnectionPool):
    ConnectionCls = _PinnedHTTPConnection


class _PinnedHTTPSPool(connectionpool.HTTPSConnectionPool):
    ConnectionCls = _PinnedHTTPSConnection


class _PinnedPoolManager(poolmanager.PoolManager):
    pool_classes_by_scheme = {"http": _PinnedHTTPPool, "https": _PinnedHTTPSPool}

    def __init__(self, *args, pinned_ip, **kwargs):
        self.pinned_ip = pinned_ip
        super().__init__(*args, **kwargs)
        self.pool_classes_by_scheme = {"http": _PinnedHTTPPool, "https": _PinnedHTTPSPool}

    def _new_pool(self, scheme, host, port, request_context=None):
        context = dict(request_context or self.connection_pool_kw)
        context["pinned_ip"] = self.pinned_ip
        return super()._new_pool(scheme, host, port, context)


class _PinnedAdapter(HTTPAdapter):
    def __init__(self, pinned_ip):
        self.pinned_ip = pinned_ip
        super().__init__(max_retries=0, pool_connections=1, pool_maxsize=1)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        self.poolmanager = _PinnedPoolManager(
            num_pools=connections, maxsize=maxsize, block=block,
            pinned_ip=self.pinned_ip, **pool_kwargs,
        )


def _canonical_url(url, authorized_domains, timeout, resolve=False):
    try:
        normalized, host, addresses = validate_target(
            url, authorized_domains, timeout=timeout, resolve=resolve
        )
    except ScanError as exc:
        raise CrawlerError(str(exc)) from None
    return normalized, host, addresses


def _origin(url):
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    return host, port


def _safe_redirect_url(current_url, location, expected_origin, authorized_domains, timeout):
    redirected, host, _addresses = _canonical_url(
        urljoin(current_url, location), authorized_domains, timeout, resolve=False
    )
    if _origin(redirected) != expected_origin or host != expected_origin[0]:
        raise CrawlerError("Redirect outside the authorized crawl origin was blocked.")
    if is_state_changing_url(redirected):
        raise CrawlerError("Redirect to a sign-out or state-changing URL was blocked.")
    return redirected


def _request_once(url, addresses, timeout, max_response_bytes, method="GET", data=None):
    # A fresh session and IP-pinned adapter prevent environment proxies and DNS rebinding.
    session = requests.Session()
    session.trust_env = False
    selected_ip = sorted(addresses, key=lambda value: (ipaddress.ip_address(value).version, value))[0]
    session.mount("http://", _PinnedAdapter(selected_ip))
    session.mount("https://", _PinnedAdapter(selected_ip))
    response = None
    try:
        response = session.request(
            method, url, data=data, timeout=(timeout, timeout), allow_redirects=False, stream=True,
            headers={"User-Agent": "WebSecureAI-Phase3/1.0 (authorized read-only crawler)",
                     "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
                     "Accept-Encoding": "identity"},
        )
        header_values = {str(key).lower(): value for key, value in response.headers.items()}
        try:
            cookie_values = response.raw.headers.getlist("Set-Cookie")
        except AttributeError:
            cookie_values = []
        if cookie_values:
            header_values["set-cookie"] = "\n".join(cookie_values)
        raw_connection = getattr(response.raw, "_connection", None)
        tls_socket = getattr(raw_connection, "sock", None)
        tls_version = getattr(tls_socket, "version", None) if urlsplit(url).scheme.lower() == "https" else None
        if callable(tls_version):
            try:
                header_values["x-websecure-tls-version"] = tls_version() or ""
            except OSError:
                pass
        declared_size = response.headers.get("Content-Length")
        if declared_size:
            try:
                if int(declared_size) > max_response_bytes:
                    raise CrawlerError("Response exceeded the configured size limit.")
            except ValueError:
                pass
        content = bytearray()
        for chunk in response.iter_content(chunk_size=8192):
            if not chunk:
                continue
            content.extend(chunk)
            if len(content) > max_response_bytes:
                raise CrawlerError("Response exceeded the configured size limit.")
        return response.status_code, header_values, bytes(content)
    except requests.RequestException as exc:
        raise CrawlerError(f"Could not fetch the authorized page: {type(exc).__name__}.") from None
    finally:
        if response is not None:
            response.close()
        session.close()


def _fetch(url, authorized_domains, timeout, byte_limit, redirect_limit, origin, request_delay):
    current = url
    for redirect_count in range(redirect_limit + 1):
        if redirect_count and request_delay > 0:
            time.sleep(request_delay)
        normalized, host, addresses = _canonical_url(current, authorized_domains, timeout, resolve=True)
        if _origin(normalized) != origin or host != origin[0]:
            raise CrawlerError("URL outside the authorized crawl origin was blocked.")
        if is_state_changing_url(normalized):
            raise CrawlerError("Sign-out and state-changing URLs are never requested.")
        status, headers, body = _request_once(normalized, addresses, timeout, byte_limit)
        if status in {301, 302, 303, 307, 308}:
            location = headers.get("Location") or headers.get("location")
            if not location:
                return normalized, status, headers, body
            if redirect_count >= redirect_limit:
                raise CrawlerError("The page exceeded the redirect limit.")
            current = _safe_redirect_url(normalized, location, origin, authorized_domains, timeout)
            continue
        return normalized, status, headers, body
    raise CrawlerError("The page exceeded the redirect limit.")


def _field_metadata(element, field_type):
    return {
        "name": str(element.get("name", ""))[:200],
        "type": field_type,
        "required": element.has_attr("required"),
    }


def _forms_for_page(soup, page_url):
    discovered = []
    for form in soup.find_all("form"):
        action = urljoin(page_url, str(form.get("action") or page_url))
        action = urlunsplit((*urlsplit(action)[:4], ""))
        fields = []
        for element in form.find_all(["input", "select", "textarea"]):
            tag = element.name.lower()
            kind = str(element.get("type", "text")).lower() if tag == "input" else tag
            fields.append(_field_metadata(element, kind))
        discovered.append({"action": action, "method": str(form.get("method", "get")).upper(),
                           "payload_test_opt_in": str(form.get("data-websecure-safe-test", "")).lower() == "true",
                           "fields": fields})
    return discovered


def _links_for_page(soup, page_url, origin, authorized_domains, timeout):
    links = []
    for anchor in soup.find_all(["a", "area"], href=True):
        raw_href = str(anchor.get("href", "")).strip()
        if not raw_href:
            continue
        absolute = urljoin(page_url, raw_href)
        try:
            normalized, host, _ = _canonical_url(absolute, authorized_domains, timeout, resolve=False)
        except CrawlerError:
            continue
        same_origin = _origin(normalized) == origin and host == origin[0]
        reason = None
        followed = False
        if not same_origin:
            reason = "outside crawl origin"
        elif is_state_changing_url(normalized):
            reason = "potentially state-changing URL"
        else:
            followed = True
        links.append({
            "source_url": page_url,
            "url": normalized,
            "label": anchor.get_text(" ", strip=True)[:250],
            "is_internal": same_origin,
            "followed": followed,
            "status_code": None,
            "is_broken": False,
            "skip_reason": reason,
        })
    return links


def crawl_site(url, authorized_domains="", max_depth=2, max_pages=10, timeout=4,
               max_redirects=3, max_response_bytes=1_000_000, request_delay=0.2,
               progress_callback=None, cancel_check=None):
    """Crawl same-origin HTML pages with GET only; forms are discovered, never submitted."""
    from .vulnerability import (analyze_html_forms, detect_cookie_flags, detect_http_security_headers,
                                detect_https_configuration, detect_sql_error_disclosure)
    start_url, _start_host, _ = _canonical_url(url, authorized_domains, timeout, resolve=False)
    origin = _origin(start_url)
    if is_state_changing_url(start_url):
        raise CrawlerError("The starting URL appears to sign out or change website state.")
    queue = deque([(start_url, 0)])
    scheduled = {start_url}
    result = CrawlResult()
    fetched = {}
    request_number = 0

    while queue and len(result.pages) < max_pages:
        if cancel_check and cancel_check():
            raise JobCancelled("Cancelled by the user.")
        current, depth = queue.popleft()
        if request_number and request_delay > 0:
            time.sleep(request_delay)
        request_number += 1
        if current in fetched:
            continue
        final_url, status, headers, body = _fetch(
            current, authorized_domains, timeout, max_response_bytes, max_redirects, origin, request_delay
        )
        if cancel_check and cancel_check():
            raise JobCancelled("Cancelled by the user.")
        if final_url in fetched:
            fetched[current] = fetched[final_url]
            continue
        content_type = str(headers.get("Content-Type", headers.get("content-type", "")))[:200]
        is_html = "html" in content_type.lower()
        soup = BeautifulSoup(body, "html.parser") if is_html else BeautifulSoup("", "html.parser")
        title = soup.title.get_text(" ", strip=True)[:300] if soup.title else ""
        page = {"url": final_url, "title": title, "status_code": status,
                "content_type": content_type, "depth": depth}
        result.pages.append(page)
        fetched[final_url] = status
        fetched[current] = status
        scheduled.add(final_url)

        page_links = _links_for_page(soup, final_url, origin, authorized_domains, timeout) if is_html else []
        for link in page_links:
            if link["is_internal"] and link["followed"]:
                if depth >= max_depth:
                    link["followed"] = False
                    link["skip_reason"] = "maximum crawl depth reached"
                elif len(result.pages) + len(queue) >= max_pages:
                    link["followed"] = False
                    link["skip_reason"] = "maximum page limit reached"
                elif link["url"] in scheduled:
                    link["followed"] = False
                    link["skip_reason"] = "duplicate URL"
                else:
                    scheduled.add(link["url"])
                    queue.append((link["url"], depth + 1))
            if link["url"] in fetched:
                link["status_code"] = fetched[link["url"]]
                link["is_broken"] = fetched[link["url"]] >= 400
            result.links.append(link)

        page_forms = _forms_for_page(soup, final_url) if is_html else []
        result.forms.extend({"page_url": final_url, **form} for form in page_forms)
        result.findings.extend(detect_http_security_headers(final_url, status, headers))
        result.findings.extend(detect_cookie_flags(final_url, headers.get("set-cookie", "")))
        result.findings.extend(detect_https_configuration(
            final_url, headers.get("x-websecure-tls-version")
        ))
        result.findings.extend(detect_sql_error_disclosure(
            final_url, body.decode("utf-8", errors="replace")
        ))
        result.findings.extend(analyze_html_forms(final_url, page_forms))

        if progress_callback:
            progress_callback({"pages_done": len(result.pages), "max_pages": max_pages,
                               "current_url": final_url, "depth": depth, "title": title})

    for link in result.links:
        if link["url"] in fetched:
            link["status_code"] = fetched[link["url"]]
            link["is_broken"] = fetched[link["url"]] >= 400
    return result


def fetch_authorized_page(url, authorized_domains="", timeout=4, byte_limit=1_000_000,
                          redirect_limit=3, request_delay=0.2):
    """Fetch one validated same-origin page with manual redirect and DNS checks."""
    normalized, host, _ = _canonical_url(url, authorized_domains, timeout, resolve=False)
    if is_state_changing_url(normalized):
        raise CrawlerError("Sign-out and state-changing URLs are never requested.")
    return _fetch(normalized, authorized_domains, timeout, byte_limit, redirect_limit,
                  _origin(normalized), request_delay)


def fetch_authorized_response(url, authorized_domains="", timeout=4, byte_limit=1_000_000,
                              request_delay=0.2, method="GET", data=None, expected_origin=None):
    """Fetch one pinned, in-scope response without following any redirect."""
    method = str(method).upper()
    if method not in {"GET", "POST"}:
        raise CrawlerError("Only GET and explicitly opted-in POST test requests are supported.")
    normalized, host, addresses = _canonical_url(url, authorized_domains, timeout, resolve=True)
    if expected_origin is not None and _origin(normalized) != _origin(expected_origin):
        raise CrawlerError("Payload test outside the authorized target origin was blocked.")
    if is_state_changing_url(normalized):
        raise CrawlerError("Payload test to a state-changing URL was blocked.")
    if request_delay > 0:
        time.sleep(request_delay)
    status, headers, body = _request_once(normalized, addresses, timeout, byte_limit,
                                         method=method, data=data)
    return normalized, status, headers, body
