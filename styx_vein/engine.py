"""Scan engine for STYX-VEIN.

The engine tests one or more URL/body parameters with error-, boolean- and
time-based probes.  It never extracts data and never changes a target: every
probe is a read-only request.  Findings are signals, not proof of a full
exploit chain.
"""

from __future__ import annotations

import difflib
import fnmatch
import html
import ipaddress
import random
import re
import statistics
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from . import __version__
from .http import HttpSession, Response
from .payloads import (
    BOOLEAN_PAIRS,
    ERROR_PAYLOADS,
    ERROR_SIGNATURES,
    build_time_payloads,
)

MAX_ERRORS = 6


class ScopeError(ValueError):
    """Raised when a target is outside the explicitly allowed scope."""


class ScanError(RuntimeError):
    """Raised when a scan cannot produce a meaningful baseline."""


class BudgetExceeded(ScanError):
    """Raised internally when the request budget is exhausted."""


@dataclass(frozen=True)
class Point:
    location: str
    name: str
    index: int
    original: str
    label: str


@dataclass
class Finding:
    parameter: str
    location: str
    technique: str
    confidence: str
    payload: str
    evidence: str
    dbms: str | None = None
    target: str = ""

    def as_dict(self) -> dict:
        return {
            "target": self.target,
            "parameter": self.parameter,
            "location": self.location,
            "technique": self.technique,
            "confidence": self.confidence,
            "payload": self.payload,
            "evidence": self.evidence,
            "dbms": self.dbms,
        }


@dataclass
class ScanResult:
    target: str
    method: str
    techniques: str
    started_at: str
    duration: float
    requests: int
    findings: list[Finding]
    baseline: dict
    points: list[str]
    errors: list[str]
    scope: str
    targets: list[str] = field(default_factory=list)
    tool: str = "STYX-VEIN"
    version: str = __version__

    def as_dict(self) -> dict:
        return {
            "tool": self.tool,
            "version": self.version,
            "target": self.target,
            "targets": self.targets or [self.target],
            "method": self.method,
            "techniques": self.techniques,
            "started_at": self.started_at,
            "duration_seconds": round(self.duration, 4),
            "requests": self.requests,
            "scope": self.scope,
            "baseline": self.baseline,
            "points": self.points,
            "findings": [finding.as_dict() for finding in self.findings],
            "errors": self.errors,
            "disclaimer": (
                "Detection only. A finding is evidence of an injection signal, "
                "not proof of exploitability. Use only on systems you are "
                "explicitly authorized to test."
            ),
        }


@dataclass
class PointOutcome:
    point: Point
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    requests: int = 0
    elapsed: float = 0.0


class Target:
    """A parsed URL/post body with one or more injection points."""

    def __init__(
        self,
        url: str,
        data: str | None = None,
        headers: dict[str, str] | None = None,
        method: str | None = None,
    ) -> None:
        self.raw_url = url
        self.data = data
        self.headers = dict(headers or {})
        self.method = (method or ("POST" if data is not None else "GET")).upper()

        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("URL must be an absolute http(s) URL")
        self.base_url = f"{parts.scheme}://{parts.netloc}"
        self.host = parts.hostname

        self.url_marker = "*" in url
        self.data_marker = data is not None and "*" in data
        self.query_pairs: list[tuple[str, str]] = (
            [] if self.url_marker else parse_qsl(parts.query, keep_blank_values=True)
        )
        self.body_pairs: list[tuple[str, str]] = (
            []
            if self.data_marker or data is None
            else parse_qsl(data, keep_blank_values=True)
        )

        self.points: list[Point] = []
        self._build_points()

    def _build_points(self) -> None:
        if self.url_marker:
            self.points.append(Point("path", "URL*", 0, "*", "URL*"))
        else:
            self._add_pairs("query", self.query_pairs)

        if self.data_marker:
            self.points.append(Point("body", "DATA*", 0, "*", "DATA*"))
        elif self.data is not None:
            self._add_pairs("body", self.body_pairs)

        if not self.points:
            raise ValueError(
                "No injection points found. Add a query parameter, use --data, "
                "or mark the point with * (for example ?id=1*)."
            )

    def _add_pairs(self, location: str, pairs: list[tuple[str, str]]) -> None:
        counts: dict[str, int] = {}
        for key, _ in pairs:
            counts[key] = counts.get(key, 0) + 1
        for index, (key, value) in enumerate(pairs):
            label = key if counts[key] == 1 else f"{key}[{index}]"
            self.points.append(Point(location, key, index, value, label))

    def point_labels(self) -> list[str]:
        return [f"{point.label} ({point.location})" for point in self.points]

    def key(self) -> tuple[str, str, str | None]:
        return self.method, self.raw_url, self.data

    def build(self, point: Point, payload: str) -> tuple[str, str, str | None]:
        """Return ``(method, url, body)`` for one probe."""
        method = self.method or "GET"

        if point.location == "path":
            url = self.raw_url.replace("*", quote(payload, safe=""))
            body = self._body_with_default()
            return method, url, body

        if point.location == "query":
            parts = urlsplit(self.raw_url)
            pairs = list(self.query_pairs)
            pairs[point.index] = (point.name, payload)
            query = urlencode(pairs, doseq=True, quote_via=quote)
            url = urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))
            body = self._body_with_default()
            return method, url, body

        if point.location == "body":
            if self.data_marker:
                body = self.data.replace("*", quote(payload, safe="")) if self.data else None
            else:
                pairs = list(self.body_pairs)
                pairs[point.index] = (point.name, payload)
                body = urlencode(pairs, doseq=True, quote_via=quote)
            url = self.raw_url.replace("*", "") if self.url_marker else self.raw_url
            return method, url, body

        raise ValueError(f"unknown injection point: {point.location}")

    def _body_with_default(self) -> str | None:
        if self.data is None:
            return None
        if self.data_marker:
            return self.data.replace("*", "")
        return self.data

    def baseline_request(self) -> tuple[str, str, str | None]:
        url = self.raw_url.replace("*", "") if self.url_marker else self.raw_url
        body = self.data
        if body is not None and self.data_marker:
            body = body.replace("*", "")
        return self.method or "GET", url, body


def _is_loopback(host: str) -> bool:
    host = (host or "").strip().rstrip(".").lower()
    if host in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_scope(
    url: str, allow_hosts: list[str] | tuple[str, ...] = (), authorized: bool = False
) -> str:
    """Return a human-readable scope description or raise :class:`ScopeError`."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ScopeError("Target must be an absolute http(s) URL.")
    host = parts.hostname
    if _is_loopback(host):
        return f"loopback only ({host})"
    if not authorized:
        raise ScopeError(
            "Refusing a non-loopback target without --authorized. "
            "Only test systems you own or have written permission to test."
        )
    if not allow_hosts:
        raise ScopeError(
            "Non-loopback target requires --allow-host <host> (or a matching "
            "wildcard) in addition to --authorized."
        )
    for pattern in allow_hosts:
        if fnmatch.fnmatch(host.lower(), pattern.lower()):
            return f"authorized host ({host}) matched by {pattern!r}"
    raise ScopeError(
        f"Host {host!r} is not in --allow-host. Refusing to send requests."
    )


class RateLimiter:
    def __init__(
        self, rate: float, delay: float = 0.0, jitter: float = 0.0
    ) -> None:
        self.interval = 0.0 if rate <= 0 else 1.0 / float(rate)
        self.delay = max(0.0, float(delay))
        self.jitter = max(0.0, float(jitter))
        self._next = time.monotonic()
        self._lock = threading.Lock()

    def wait(self) -> None:
        if self.interval <= 0 and not self.delay and not self.jitter:
            return
        with self._lock:
            now = time.monotonic()
            if self._next > now:
                time.sleep(self._next - now)
                now = time.monotonic()
            self._next = now + self.interval
        if self.delay or self.jitter:
            time.sleep(self.delay + random.uniform(0.0, self.jitter))


class RequestBudget:
    def __init__(self, limit: int) -> None:
        self.limit = int(limit)
        self.count = 0
        self._lock = threading.Lock()

    def take(self) -> None:
        with self._lock:
            if self.count >= self.limit:
                raise BudgetExceeded(f"request budget exhausted ({self.limit})")
            self.count += 1


def combine_results(
    results: list[ScanResult], target: str | None = None
) -> ScanResult:
    """Merge per-target results into one reportable result."""
    if not results:
        raise ValueError("no scan results to combine")
    if len(results) == 1:
        result = results[0]
        if not result.targets:
            result.targets = [result.target]
        return result

    findings = [finding for result in results for finding in result.findings]
    errors: list[str] = []
    for result in results:
        for error in result.errors:
            if error not in errors:
                errors.append(error)

    methods = {result.method for result in results}
    targets = [result.target for result in results]
    return ScanResult(
        target=target or results[0].target,
        method=methods.pop() if len(methods) == 1 else "MULTI",
        techniques=results[0].techniques,
        started_at=results[0].started_at,
        duration=sum(result.duration for result in results),
        requests=sum(result.requests for result in results),
        findings=findings,
        baseline=results[0].baseline,
        points=[
            f"{point} @ {result.target}"
            for result in results
            for point in result.points
        ],
        errors=errors,
        scope=results[0].scope,
        targets=targets,
    )


def _similarity(left: str, right: str) -> float:
    if left == right:
        return 1.0
    if not left or not right:
        return 0.0
    left = left[:20_000]
    right = right[:20_000]
    if abs(len(left) - len(right)) > max(len(left), len(right)) * 0.85:
        return 0.0
    return difflib.SequenceMatcher(None, left, right, autojunk=False).ratio()


_TAG = re.compile(r"<[^>]+>")


def _match_error(text: str, baseline: str) -> tuple[str, str, str] | None:
    low = text.lower()
    baseline_low = baseline.lower()
    for dbms, signatures in ERROR_SIGNATURES.items():
        for signature in signatures:
            if signature in low and signature not in baseline_low:
                index = low.find(signature)
                snippet = _TAG.sub(" ", text[max(0, index - 55): index + 105])
                snippet = " ".join(html.unescape(snippet).split())
                return dbms, signature, snippet[:160]
    return None


def _short_error(response: Response) -> str:
    return response.error or "request failed"


class Scanner:
    def __init__(
        self,
        target: Target,
        techniques: str = "EB",
        threads: int = 6,
        rate: float = 25.0,
        timeout: float = 10.0,
        max_requests: int = 800,
        time_sec: float = 2.0,
        verify: bool = True,
        user_agent: str = "STYX-VEIN/0.3",
        scope: str = "loopback only",
        proxy: str | None = None,
        delay: float = 0.0,
        jitter: float = 0.0,
        limiter: RateLimiter | None = None,
        budget: RequestBudget | None = None,
        on_point_done=None,
    ) -> None:
        self.target = target
        self.techniques = "".join(dict.fromkeys(techniques.upper()))
        if not set(self.techniques) <= set("EBT") or not self.techniques:
            raise ValueError("techniques must be a non-empty subset of E, B, T")
        self.threads = max(1, int(threads))
        self.rate = limiter or RateLimiter(rate, delay, jitter)
        self.timeout = float(timeout)
        self.budget = budget or RequestBudget(max_requests)
        self.time_sec = float(time_sec)
        self.verify = bool(verify)
        self.user_agent = user_agent
        self.scope = scope
        self.proxy = proxy
        self.on_point_done = on_point_done

        self.baseline_text = ""
        self.baseline_status = 0
        self.baseline_length = 0
        self.baseline_time = 0.0
        self._budget_hit = False

    def _session(self) -> HttpSession:
        return HttpSession(
            self.target.base_url,
            timeout=self.timeout,
            verify=self.verify,
            user_agent=self.user_agent,
            proxy=self.proxy,
        )

    def _request_raw(
        self, session: HttpSession, method: str, url: str, body: str | None
    ) -> Response:
        parts = urlsplit(url)
        target = parts.path or "/"
        if parts.query:
            target += "?" + parts.query
        headers = dict(self.target.headers)
        payload = body.encode("utf-8") if isinstance(body, str) else body
        if payload is not None:
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        self.rate.wait()
        self.budget.take()
        return session.request(method, target, headers, payload)

    def _request(self, session: HttpSession, point: Point, payload: str) -> Response:
        method, url, body = self.target.build(point, payload)
        return self._request_raw(session, method, url, body)

    def _baseline(self, session: HttpSession) -> list[Response]:
        responses: list[Response] = []
        last_error = ""
        for _ in range(3):
            response = self._request_raw(session, *self.target.baseline_request())
            if response.error:
                last_error = response.error
                continue
            responses.append(response)
        if not responses:
            raise ScanError(f"Could not obtain a baseline response: {last_error}")
        return responses

    def scan(self) -> ScanResult:
        started = time.perf_counter()
        started_at = datetime.now(timezone.utc).isoformat()
        requests_before = self.budget.count
        errors: list[str] = []

        baseline_session = self._session()
        try:
            baselines = self._baseline(baseline_session)
        finally:
            baseline_session.close()

        first = baselines[0]
        self.baseline_text = first.text
        self.baseline_status = first.status
        self.baseline_length = len(first.text)
        self.baseline_time = statistics.median(response.elapsed for response in baselines)

        outcomes: list[PointOutcome] = []
        with ThreadPoolExecutor(max_workers=min(self.threads, len(self.target.points))) as pool:
            futures = {
                pool.submit(self._scan_point, point): point for point in self.target.points
            }
            for future in as_completed(futures):
                try:
                    outcome = future.result()
                except Exception as exc:  # defensive: keep the rest of the scan alive
                    point = futures[future]
                    outcome = PointOutcome(point=point, errors=[f"{type(exc).__name__}: {exc}"])
                outcomes.append(outcome)
                if self.on_point_done:
                    self.on_point_done(
                        outcome.point.label,
                        outcome.requests,
                        len(outcome.findings),
                        outcome.elapsed,
                    )

        findings: list[Finding] = []
        for outcome in outcomes:
            findings.extend(outcome.findings)
            for message in outcome.errors:
                if message not in errors and len(errors) < MAX_ERRORS:
                    errors.append(message)

        if self._budget_hit:
            exhausted = f"request budget exhausted after {self.budget.count} requests"
            if exhausted not in errors and len(errors) < MAX_ERRORS:
                errors.append(exhausted)

        for finding in findings:
            if not finding.target:
                finding.target = self.target.raw_url
        findings.sort(
            key=lambda finding: (finding.parameter, finding.technique)
        )
        return ScanResult(
            target=self.target.raw_url,
            method=self.target.method,
            techniques=self.techniques,
            started_at=started_at,
            duration=time.perf_counter() - started,
            requests=self.budget.count - requests_before,
            findings=findings,
            baseline={
                "status": self.baseline_status,
                "length": self.baseline_length,
                "median_seconds": round(self.baseline_time, 4),
            },
            points=self.target.point_labels(),
            errors=errors,
            scope=self.scope,
            targets=[self.target.raw_url],
        )

    def _scan_point(self, point: Point) -> PointOutcome:
        session = self._session()
        findings: list[Finding] = []
        errors: list[str] = []
        before = self.budget.count
        started = time.perf_counter()
        try:
            if "E" in self.techniques:
                findings.extend(self._error_scan(session, point, errors))
            if not findings and "B" in self.techniques:
                findings.extend(self._boolean_scan(session, point, errors))
            if not findings and "T" in self.techniques:
                findings.extend(self._time_scan(session, point, errors))
        except BudgetExceeded as exc:
            self._budget_hit = True
            errors.append(str(exc))
        finally:
            session.close()
        return PointOutcome(
            point=point,
            findings=findings,
            errors=errors,
            requests=self.budget.count - before,
            elapsed=time.perf_counter() - started,
        )

    def _error_scan(
        self, session: HttpSession, point: Point, errors: list[str]
    ) -> list[Finding]:
        for payload in ERROR_PAYLOADS:
            response = self._request(session, point, payload)
            if response.error:
                self._note_error(errors, _short_error(response))
                continue
            match = _match_error(response.text, self.baseline_text)
            if match:
                dbms, signature, snippet = match
                return [
                    Finding(
                        parameter=point.label,
                        location=point.location,
                        technique="error",
                        confidence="HIGH",
                        payload=payload,
                        evidence=f"{dbms} error signature '{signature}': {snippet}",
                        dbms=dbms,
                    )
                ]
        return []

    def _boolean_scan(
        self, session: HttpSession, point: Point, errors: list[str]
    ) -> list[Finding]:
        hits: list[tuple[str, str, str, float, float, float, float]] = []
        for true_payload, false_payload, label in BOOLEAN_PAIRS:
            true_response = self._request(session, point, true_payload)
            false_response = self._request(session, point, false_payload)
            if true_response.error or false_response.error:
                self._note_error(
                    errors,
                    _short_error(true_response) if true_response.error else _short_error(false_response),
                )
                continue
            if true_response.status != false_response.status:
                continue
            if _match_error(true_response.text, self.baseline_text):
                continue
            if _match_error(false_response.text, self.baseline_text):
                continue

            sim_true = _similarity(self.baseline_text, true_response.text)
            sim_false = _similarity(self.baseline_text, false_response.text)
            sim_between = _similarity(true_response.text, false_response.text)
            len_true = abs(len(true_response.text) - self.baseline_length) / max(
                self.baseline_length, 1
            )
            len_false = abs(len(false_response.text) - self.baseline_length) / max(
                self.baseline_length, 1
            )
            strong = (
                sim_true >= 0.97
                and sim_false <= 0.92
                and sim_between <= 0.94
                and (sim_true - sim_false) >= 0.06
            ) or (
                len_true <= 0.03
                and len_false >= 0.10
                and sim_between <= 0.90
            )
            if strong:
                hits.append(
                    (label, true_payload, false_payload, sim_true, sim_false, sim_between, len_false)
                )

        if not hits:
            return []
        best = max(hits, key=lambda hit: (hit[3] - hit[4]) + hit[6])
        confidence = "HIGH" if len(hits) >= 2 else "MEDIUM"
        if len(hits) == 1 and (best[3] - best[4]) < 0.15:
            return []
        return [
            Finding(
                parameter=point.label,
                location=point.location,
                technique="boolean",
                confidence=confidence,
                payload=f"{best[1]}  /  {best[2]}",
                evidence=(
                    f"{best[0]}: true/false similarity to baseline "
                    f"{best[3]:.2f}/{best[4]:.2f}; {len(hits)} consistent pair(s)"
                ),
            )
        ]

    def _time_scan(
        self, session: HttpSession, point: Point, errors: list[str]
    ) -> list[Finding]:
        threshold = max(0.35, self.time_sec * 0.6)
        for dbms, payload in build_time_payloads(self.time_sec):
            elapsed: list[float] = []
            usable = True
            for _ in range(2):
                response = self._request(session, point, payload)
                if response.error or response.status != self.baseline_status:
                    usable = False
                    if response.error:
                        self._note_error(errors, _short_error(response))
                    break
                elapsed.append(response.elapsed)
            if usable and len(elapsed) == 2 and all(
                value >= self.baseline_time + threshold for value in elapsed
            ):
                return [
                    Finding(
                        parameter=point.label,
                        location=point.location,
                        technique="time",
                        confidence="HIGH",
                        payload=payload,
                        evidence=(
                            f"{dbms} delay {min(elapsed):.2f}s vs baseline "
                            f"{self.baseline_time:.2f}s"
                        ),
                        dbms=dbms,
                    )
                ]
        return []

    @staticmethod
    def _note_error(errors: list[str], message: str) -> None:
        if message and message not in errors and len(errors) < MAX_ERRORS:
            errors.append(message)
