"""Small keep-alive HTTP client used by the scanner.

Only the standard library is used.  Redirects are deliberately not followed:
a redirect is evidence, not something a detector should silently walk past.
"""

from __future__ import annotations

import http.client
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_BODY = 1_000_000
_CHARSET = re.compile(r"charset\s*=\s*[\"']?([^;\"'\s]+)", re.IGNORECASE)


@dataclass
class Response:
    status: int
    reason: str
    headers: dict[str, str]
    body: bytes
    text: str
    elapsed: float
    truncated: bool = False
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None


def _charset(content_type: str | None) -> str:
    if not content_type:
        return "utf-8"
    match = _CHARSET.search(content_type)
    if not match:
        return "utf-8"
    candidate = match.group(1).strip().lower()
    try:
        "".encode(candidate)
    except LookupError:
        return "utf-8"
    return candidate


def _host_header(host: str, port: int, default_port: int) -> str:
    shown = f"[{host}]" if ":" in host and not host.startswith("[") else host
    if port != default_port:
        shown = f"{shown}:{port}"
    return shown


class HttpSession:
    """A per-thread keep-alive session.

    Each worker owns one instance, so there is no shared socket state between
    threads.  A failed request is retried once on a fresh connection when the
    peer closed an idle keep-alive socket.
    """

    def __init__(
        self,
        base_url: str,
        timeout: float = 10.0,
        verify: bool = True,
        user_agent: str = "STYX-VEIN/0.1",
    ) -> None:
        parts = urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("base_url must be an absolute http(s) URL")
        self.scheme = parts.scheme
        self.host = parts.hostname
        self.port = parts.port or (443 if self.scheme == "https" else 80)
        self.timeout = float(timeout)
        self.verify = bool(verify)
        self.user_agent = user_agent
        self._default_port = 443 if self.scheme == "https" else 80
        self._host_header = _host_header(self.host, self.port, self._default_port)
        self._conn: http.client.HTTPConnection | None = None
        self._lock = threading.Lock()

    def _connect(self) -> http.client.HTTPConnection:
        if self.scheme == "https":
            context = ssl.create_default_context()
            if not self.verify:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            return http.client.HTTPSConnection(
                self.host, self.port, timeout=self.timeout, context=context
            )
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                finally:
                    self._conn = None

    def request(
        self,
        method: str,
        target: str,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> Response:
        headers = dict(headers or {})
        headers.setdefault("Host", self._host_header)
        headers.setdefault("User-Agent", self.user_agent)
        headers.setdefault("Accept", "*/*")
        headers.setdefault("Connection", "keep-alive")
        if body is not None:
            headers.setdefault("Content-Length", str(len(body)))

        last_error = "request failed"
        retryable = method.upper() in {"GET", "HEAD", "OPTIONS"}
        for attempt in range(2):
            start = time.perf_counter()
            try:
                with self._lock:
                    if self._conn is None:
                        self._conn = self._connect()
                    conn = self._conn
                conn.putrequest(
                    method.upper(), target, skip_host=True, skip_accept_encoding=True
                )
                for name, value in headers.items():
                    conn.putheader(name, value)
                conn.endheaders(body)
                response = conn.getresponse()
                raw = response.read(MAX_BODY + 1)
                elapsed = time.perf_counter() - start
                truncated = len(raw) > MAX_BODY
                if truncated:
                    raw = raw[:MAX_BODY]
                text = raw.decode(_charset(response.headers.get("Content-Type")), errors="replace")
                return Response(
                    status=response.status,
                    reason=response.reason or "",
                    headers={key.lower(): value for key, value in response.getheaders()},
                    body=raw,
                    text=text,
                    elapsed=elapsed,
                    truncated=truncated,
                )
            except (http.client.RemoteDisconnected, http.client.CannotSendRequest,
                    BrokenPipeError, ConnectionResetError) as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                self.close()
                if attempt == 0 and retryable:
                    continue
            except (TimeoutError, socket.timeout) as exc:
                elapsed = time.perf_counter() - start
                self.close()
                return Response(0, "", {}, b"", "", elapsed, error=f"timeout: {exc}")
            except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
                elapsed = time.perf_counter() - start
                self.close()
                return Response(
                    0, "", {}, b"", "", elapsed, error=f"{type(exc).__name__}: {exc}"
                )
        return Response(0, "", {}, b"", "", 0.0, error=last_error)
