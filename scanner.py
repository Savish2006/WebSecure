"""Bounded, same-host passive crawler for explicitly authorized targets."""

import http.client
import ipaddress
import queue
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

from .job_controls import JobCancelled
from .url_policy import is_state_changing_url


class ScanError(ValueError):
    pass


@dataclass
class ScanResult:
    pages_discovered: int
    findings: list
    passed_checks: int


class LinkParser(HTMLParser):
    def __init__(self, max_links=100):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.max_links = max_links

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            href = dict(attrs).get("href")
            if href and len(self.links) < self.max_links:
                self.links.append(href)


def _configured_hosts(configured):
    values = configured.split(",") if isinstance(configured, str) else (configured or [])
    hosts = set()
    for value in values:
        host = str(value).strip().rstrip(".").lower()
        if host:
            try:
                hosts.add(host.encode("idna").decode("ascii"))
            except UnicodeError:
                continue
    return hosts


def _resolve_with_timeout(host, port, timeout):
    result = queue.Queue(maxsize=1)

    def resolve():
        try:
            result.put((True, socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))
        except OSError as exc:
            result.put((False, exc))

    threading.Thread(target=resolve, daemon=True).start()
    try:
        success, value = result.get(timeout=timeout)
    except queue.Empty:
        raise ScanError("The host lookup exceeded the scan timeout.") from None
    if not success:
        raise ScanError("The host could not be resolved.") from None
    return value


def validate_target(url, authorized_domains="", timeout=4, resolve=True):
    if not isinstance(url, str) or not url.strip() or len(url) > 2048:
        raise ScanError("Enter a valid website URL (up to 2048 characters).")
    raw = url.strip()
    try:
        parsed = urlsplit(raw)
        host = (parsed.hostname or "").rstrip(".").lower().encode("idna").decode("ascii")
        port = parsed.port
    except (ValueError, UnicodeError):
        raise ScanError("The URL is malformed.") from None
    if parsed.scheme.lower() not in {"http", "https"} or not host:
        raise ScanError("Only complete http:// or https:// URLs are accepted.")
    if parsed.username is not None or parsed.password is not None:
        raise ScanError("URLs containing credentials are not accepted.")
    if parsed.fragment:
        parsed = parsed._replace(fragment="")
    local_names = {"localhost", "localhost.localdomain"}
    local_ip = False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        local_ip = ip.is_loopback
        if not local_ip:
            raise ScanError("Only localhost IP literals are accepted; use an explicitly allowlisted domain.")
        addresses = {host}
    else:
        if host not in local_names and host not in _configured_hosts(authorized_domains):
            raise ScanError("This host is not allowlisted. Add an authorized domain in AUTHORIZED_SCAN_DOMAINS.") from None
    if port is not None and not local_ip and host not in local_names and port != (443 if parsed.scheme.lower() == "https" else 80):
        raise ScanError("Only standard HTTP and HTTPS ports are allowed for public domains.")

    if not resolve:
        addresses = set()
    elif host in local_names:
        addresses = {"127.0.0.1", "::1"}
    else:
        try:
            resolved = _resolve_with_timeout(host, port or (443 if parsed.scheme == "https" else 80), timeout)
            addresses = {item[4][0].split("%", 1)[0] for item in resolved}
        except (OSError, socket.gaierror):
            raise ScanError("The host could not be resolved.") from None
        if not addresses:
            raise ScanError("The host did not resolve to an IP address.")
        for address in addresses:
            try:
                ip = ipaddress.ip_address(address)
            except ValueError:
                raise ScanError("The host resolved to an invalid IP address.") from None
            if (local_ip and not ip.is_loopback) or (not local_ip and not ip.is_global):
                raise ScanError("The host resolves to a private, reserved, or non-public IP address.")

    path = parsed.path or "/"
    canonical = urlunsplit((parsed.scheme.lower(), parsed.netloc, path, parsed.query, ""))
    return canonical, host, addresses


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port, ip, timeout):
        super().__init__(host, port, timeout=timeout)
        self.ip = ip

    def connect(self):
        self.sock = socket.create_connection((self.ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, ip, timeout):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self.ip = ip

    def connect(self):
        raw_socket = socket.create_connection((self.ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw_socket, server_hostname=self.host)


def _fetch(url, authorized_domains, timeout, byte_limit, expected_host, redirect_limit, request_delay):
    current = url
    for redirect_count in range(redirect_limit + 1):
        if redirect_count and request_delay > 0:
            time.sleep(request_delay)
        current, host, addresses = validate_target(current, authorized_domains, timeout)
        if host != expected_host:
            raise ScanError("Redirects outside the original authorized host are blocked.")
        parsed = urlsplit(current)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        ip = sorted(addresses, key=lambda address: (ipaddress.ip_address(address).version, address))[0]
        conn_class = _PinnedHTTPSConnection if parsed.scheme == "https" else _PinnedHTTPConnection
        connection = conn_class(host, port, ip, timeout)
        path = urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
        default_port = (parsed.scheme == "https" and port == 443) or (parsed.scheme == "http" and port == 80)
        host_header_name = f"[{host}]" if ":" in host else host
        host_header = host_header_name if default_port else f"{host_header_name}:{port}"
        try:
            connection.request("GET", path, headers={
                "Host": host_header,
                "User-Agent": "WebSecureAI-Phase2/1.0 (authorized passive security check)",
                "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
                "Accept-Encoding": "identity",
                "Connection": "close",
            })
            response = connection.getresponse()
            headers = {key.lower(): value for key, value in response.getheaders()}
            body = response.read(byte_limit + 1)
            if len(body) > byte_limit:
                raise ScanError("A page exceeded the configured response-size limit.")
            if response.status in {301, 302, 303, 307, 308}:
                location = headers.get("location")
                if not location:
                    return current, response.status, headers, b""
                if redirect_count >= redirect_limit:
                    raise ScanError("The page exceeded the redirect limit.")
                current = urljoin(current, location)
                continue
            return current, response.status, headers, body
        except (OSError, http.client.HTTPException, ssl.SSLError, TimeoutError) as exc:
            raise ScanError(f"Could not fetch the authorized page: {type(exc).__name__}.") from None
        finally:
            connection.close()
    raise ScanError("The page exceeded the redirect limit.")


SECURITY_HEADERS = (
    ("content-security-policy", "Content Security Policy", "medium"),
    ("x-content-type-options", "MIME sniffing protection", "low"),
    ("x-frame-options", "Frame embedding protection", "low"),
    ("referrer-policy", "Referrer policy", "low"),
)


def scan_site(url, authorized_domains="", max_pages=10, max_depth=2, timeout=4, max_redirects=3,
              byte_limit=1_000_000, request_delay=0.2, cancel_check=None):
    normalized, origin_host, _ = validate_target(url, authorized_domains, timeout, resolve=False)
    queue = [(normalized, 0)]
    requested = set()
    discovered = set()
    findings = []
    passed = 0
    request_count = 0
    while queue and len(discovered) < max_pages:
        if cancel_check and cancel_check():
            raise JobCancelled("Cancelled by the user.")
        current, depth = queue.pop(0)
        validated, current_host, _ = validate_target(current, authorized_domains, timeout, resolve=False)
        if current_host != origin_host or validated in requested:
            continue
        requested.add(validated)
        if request_count and request_delay > 0:
            time.sleep(request_delay)
        request_count += 1
        final_url, status, headers, body = _fetch(
            validated, authorized_domains, timeout, byte_limit, origin_host, max_redirects, request_delay
        )
        if cancel_check and cancel_check():
            raise JobCancelled("Cancelled by the user.")
        discovered.add(final_url)
        checks = list(SECURITY_HEADERS)
        if urlsplit(final_url).scheme == "https":
            checks.append(("strict-transport-security", "HTTP Strict Transport Security", "medium"))
        for header, label, severity in checks:
            if header in headers and headers[header].strip():
                passed += 1
            else:
                findings.append({"page_url": final_url, "check_name": label, "severity": severity,
                                 "evidence": f"HTTP {status} response did not include {header}."})
        if "html" in headers.get("content-type", "").lower() and status < 400 and depth < max_depth:
            parser = LinkParser(max_links=100)
            try:
                parser.feed(body.decode("utf-8", errors="replace"))
            except Exception:
                continue
            for href in parser.links:
                try:
                    candidate, host, _ = validate_target(urljoin(final_url, href), authorized_domains,
                                                         timeout, resolve=False)
                except ScanError:
                    continue
                if host == origin_host and candidate not in requested and candidate not in discovered \
                        and all(queued_url != candidate for queued_url, _queued_depth in queue):
                    if is_state_changing_url(candidate):
                        continue
                    queue.append((candidate, depth + 1))
    return ScanResult(pages_discovered=len(discovered), findings=findings, passed_checks=passed)
