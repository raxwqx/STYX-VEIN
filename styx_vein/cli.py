"""Command-line interface for STYX-VEIN."""

from __future__ import annotations

import argparse
import base64
import sys
import time
import traceback
from urllib.parse import urlsplit

from . import __version__
from . import ui
from .crawl import Crawler
from .engine import (
    RateLimiter,
    RequestBudget,
    Scanner,
    ScopeError,
    ScanError,
    Target,
    check_scope,
    combine_results,
)
from .report import write_csv, write_json, write_markdown, write_sarif

TECHNIQUE_NAMES = {
    "E": "error",
    "B": "boolean",
    "T": "time",
}
CONFIDENCE_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}


def _parse_headers(values: list[str] | None) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw in values or []:
        if ":" not in raw:
            raise ValueError(f"header must look like 'Name: value': {raw!r}")
        name, value = raw.split(":", 1)
        name = name.strip()
        if not name:
            raise ValueError(f"header name is empty: {raw!r}")
        headers[name] = value.strip()
    return headers


def _technique_text(techniques: str) -> str:
    return " + ".join(TECHNIQUE_NAMES[letter] for letter in techniques)


def _mask_proxy(proxy: str) -> str:
    parts = urlsplit(proxy)
    if parts.username is None:
        return proxy
    host = parts.hostname or ""
    if parts.port:
        host = f"{host}:{parts.port}"
    return f"http://***@{host}"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="styx-vein",
        description=(
            "STYX-VEIN — authorized SQL injection detection from the terminal. "
            "Detection only: no data extraction, no file access, no shell."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=r"""
examples:
  # local demo lab (start demo/vulnerable_server.py first)
  styx-vein -u "http://127.0.0.1:8799/product?id=1"

  # a marked injection point
  styx-vein -u "http://127.0.0.1:8799/product?id=1*" --technique EB

  # form POST
  styx-vein -u "http://127.0.0.1:8799/login" \
            --data "username=admin&password=x"

  # crawl a local site, discover forms and scan every parameter
  styx-vein -u "http://127.0.0.1:8799/" --crawl --crawl-pages 10

  # authenticated crawl through a proxy
  styx-vein -u "http://127.0.0.1:8799/" --crawl \
            --auth admin:s3cr3t --proxy http://127.0.0.1:8080

  # fast local scan + JSON evidence
  styx-vein -u "http://127.0.0.1:8799/product?id=1" --turbo --json out.json

  # authorized remote host through an intercepting proxy
  styx-vein -u "https://staging.example.test/item?id=1" \
            --authorized --allow-host staging.example.test \
            --proxy http://127.0.0.1:8080

  # CI-friendly outputs
  styx-vein -u "http://127.0.0.1:8799/product?id=1" \
            --sarif out.sarif --md report.md --json out.json

safety:
  Loopback targets need no extra flags. Anything else is refused unless you
  pass --authorized and a matching --allow-host. The tool sends a bounded
  number of diagnostic requests and has no load-testing features.
""",
    )
    parser.add_argument("-u", "--url", help="Target URL; use * to mark one point.")
    parser.add_argument(
        "--data",
        help="Form-encoded POST body. Use * to mark one point instead of testing every field.",
    )
    parser.add_argument("--method", help="Override the HTTP method (default: GET, or POST with --data).")
    parser.add_argument(
        "--crawl",
        action="store_true",
        help="Crawl same-host pages, discover forms and scan their parameters.",
    )
    parser.add_argument(
        "--crawl-depth",
        type=int,
        default=2,
        help="Maximum link depth when crawling (0-4, default: 2).",
    )
    parser.add_argument(
        "--crawl-pages",
        type=int,
        default=12,
        help="Maximum HTML pages fetched while crawling (1-50, default: 12).",
    )
    parser.add_argument("--cookie", help="Cookie header value.")
    auth = parser.add_mutually_exclusive_group()
    auth.add_argument(
        "--auth",
        metavar="USER:PASS",
        help="HTTP Basic authentication credentials.",
    )
    auth.add_argument(
        "--bearer",
        metavar="TOKEN",
        help="Bearer token for the Authorization header.",
    )
    parser.add_argument(
        "--header",
        action="append",
        default=[],
        metavar="NAME: VALUE",
        help="Extra request header; repeatable.",
    )
    parser.add_argument(
        "--technique",
        default="EB",
        metavar="EBT",
        help="Detection techniques: E=error, B=boolean, T=time (default: EB).",
    )
    parser.add_argument("--threads", type=int, default=6, help="Parallel parameters (1-32, default: 6).")
    parser.add_argument("--rate", type=float, default=25.0, help="Global request rate per second (1-200, default: 25).")
    parser.add_argument(
        "--delay",
        type=float,
        default=0.0,
        help="Extra fixed delay between requests in seconds (0-5, default: 0).",
    )
    parser.add_argument(
        "--jitter",
        type=float,
        default=0.0,
        help="Extra random delay between requests in seconds (0-5, default: 0).",
    )
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout in seconds (default: 10).")
    parser.add_argument("--max-requests", type=int, default=800, help="Hard request budget (10-5000, default: 800).")
    parser.add_argument("--time-sec", type=float, default=2.0, help="Delay used by time-based probes (default: 2).")
    parser.add_argument(
        "--turbo",
        action="store_true",
        help="Loopback-only preset: 16 workers and 100 req/s.",
    )
    parser.add_argument("--insecure", action="store_true", help="Do not verify TLS certificates.")
    parser.add_argument(
        "--proxy",
        metavar="URL",
        help="HTTP proxy for requests, e.g. http://127.0.0.1:8080 or http://user:pass@host:port.",
    )
    parser.add_argument(
        "--min-confidence",
        choices=("LOW", "MEDIUM", "HIGH"),
        default="LOW",
        help="Only report findings at or above this confidence (default: LOW).",
    )
    parser.add_argument("--user-agent", default=f"STYX-VEIN/{__version__} (authorized testing)", help="User-Agent header.")
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Explicitly confirm written authorization for a non-loopback target.",
    )
    parser.add_argument(
        "--allow-host",
        action="append",
        default=[],
        metavar="HOST",
        help="Allowed non-loopback host or wildcard; repeatable.",
    )
    parser.add_argument("--json", dest="json_path", help="Write JSON evidence to this path.")
    parser.add_argument("--csv", dest="csv_path", help="Write CSV findings to this path.")
    parser.add_argument("--md", dest="md_path", help="Write a Markdown report to this path.")
    parser.add_argument("--sarif", dest="sarif_path", help="Write a SARIF 2.1.0 log to this path.")
    parser.add_argument("--quiet", action="store_true", help="Suppress the banner and progress lines.")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colour.")
    parser.add_argument("--batch", action="store_true", help="Never prompt; --url is required.")
    parser.add_argument("--debug", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--version", action="version", version=f"STYX-VEIN {__version__}")
    return parser


def _prompt(args: argparse.Namespace) -> bool:
    """Fill missing values interactively. Return False when there is no input."""
    if not sys.stdin.isatty():
        return False
    if not args.quiet:
        ui.rule()
        ui.info("interactive mode — press Ctrl+C to stop")
    try:
        url = input(ui.c("URL> ", ui.CYAN)).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    if not url:
        return False
    args.url = url

    if args.data is None:
        try:
            data = input(ui.c("POST data (blank for GET)> ", ui.CYAN)).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return False
        args.data = data or None

    try:
        technique = input(
            ui.c("techniques [E]rror/[B]oolean/[T]ime (default EB)> ", ui.CYAN)
        ).strip().upper()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    if technique:
        args.technique = technique

    try:
        turbo = input(ui.c("turbo mode for loopback? [y/N]> ", ui.CYAN)).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    if turbo in {"y", "yes"}:
        args.turbo = True
    return True


def _validate(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    args.technique = "".join(dict.fromkeys(args.technique.upper()))
    if not args.technique or not set(args.technique) <= set("EBT"):
        parser.error("--technique must be a non-empty combination of E, B and T")
    if not 1 <= args.threads <= 32:
        parser.error("--threads must be between 1 and 32")
    if not 1 <= args.rate <= 200:
        parser.error("--rate must be between 1 and 200")
    if not 0 <= args.delay <= 5:
        parser.error("--delay must be between 0 and 5 seconds")
    if not 0 <= args.jitter <= 5:
        parser.error("--jitter must be between 0 and 5 seconds")
    if not 0 <= args.crawl_depth <= 4:
        parser.error("--crawl-depth must be between 0 and 4")
    if not 1 <= args.crawl_pages <= 50:
        parser.error("--crawl-pages must be between 1 and 50")
    if args.auth and ":" not in args.auth:
        parser.error("--auth must look like USER:PASS")
    if not 1 <= args.timeout <= 60:
        parser.error("--timeout must be between 1 and 60 seconds")
    if not 10 <= args.max_requests <= 5000:
        parser.error("--max-requests must be between 10 and 5000")
    if not 0.1 <= args.time_sec <= 10:
        parser.error("--time-sec must be between 0.1 and 10 seconds")
    if args.method and (not args.method.strip() or any(ch.isspace() for ch in args.method)):
        parser.error("--method must be a single HTTP method token")
    if args.proxy:
        parts = urlsplit(args.proxy)
        if parts.scheme != "http" or not parts.hostname:
            parser.error("--proxy must be an http://[user:pass@]host:port URL")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    ui.set_colour(not args.no_color)

    if not args.quiet:
        ui.banner()

    if not args.url:
        if args.batch or not _prompt(args):
            parser.error("--url is required (or run without --batch in a terminal)")

    _validate(args, parser)

    overall_start = time.perf_counter()
    try:
        headers = _parse_headers(args.header)
        if args.cookie:
            headers["Cookie"] = args.cookie
        if args.auth:
            token = base64.b64encode(args.auth.encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {token}"
        elif args.bearer:
            headers["Authorization"] = f"Bearer {args.bearer}"

        scope = check_scope(args.url, args.allow_host, args.authorized)
        if args.turbo:
            if "loopback" not in scope:
                raise ScopeError("--turbo is loopback-only")
            args.threads = max(args.threads, 16)
            args.rate = max(args.rate, 100.0)

        initial_target: Target | None = None
        initial_error = ""
        try:
            initial_target = Target(args.url, args.data, headers, args.method)
        except ValueError as exc:
            if not args.crawl:
                raise
            initial_error = str(exc)

        limiter = RateLimiter(args.rate, args.delay, args.jitter)
        budget = RequestBudget(args.max_requests)

        crawl_targets: list[Target] = []
        crawl_pages = 0
        crawl_requests = 0
        if args.crawl:
            def on_crawl_page(url: str, status: int, pages: int, limit: int) -> None:
                if not args.quiet:
                    ui.info(f"crawl {pages}/{limit} · HTTP {status} · {url}")

            crawler = Crawler(
                args.url.replace("*", ""),
                headers=headers,
                timeout=args.timeout,
                verify=not args.insecure,
                user_agent=args.user_agent,
                proxy=args.proxy,
                limiter=limiter,
                budget=budget,
                max_pages=args.crawl_pages,
                depth=args.crawl_depth,
                on_page=on_crawl_page,
            )
            crawl_outcome = crawler.run()
            crawl_targets = crawl_outcome.targets
            crawl_pages = crawl_outcome.pages
            crawl_requests = crawl_outcome.requests
            if not args.quiet:
                for error in crawl_outcome.errors[:3]:
                    ui.warn(error)

        targets: list[Target] = []
        seen: set[tuple[str, str, str | None]] = set()
        candidates = [initial_target] if initial_target is not None else []
        candidates.extend(crawl_targets)
        for candidate in candidates:
            if candidate is None:
                continue
            key = candidate.key()
            if key in seen:
                continue
            seen.add(key)
            targets.append(candidate)

        if not targets:
            detail = f" ({initial_error})" if initial_error else ""
            raise ValueError(
                "No injection points discovered"
                f"{detail}. Add a query parameter, use --data, or run --crawl "
                "against a page with links or forms."
            )
    except (ScopeError, ValueError) as exc:
        ui.fail(str(exc))
        return 2

    if not args.quiet:
        ui.info(f"target   {args.url}")
        if initial_target is not None:
            ui.info(f"method   {initial_target.method}")
            ui.info(f"points   {', '.join(initial_target.point_labels())}")
        if args.crawl:
            ui.info(
                f"crawl    {crawl_pages} page(s) · {len(targets)} target(s) · "
                f"depth {args.crawl_depth} · {crawl_requests} request(s)"
            )
        ui.info(
            f"mode     {_technique_text(args.technique)} · {args.threads} workers · "
            f"{args.rate:g} req/s · budget {args.max_requests}"
        )
        if args.delay or args.jitter:
            ui.info(f"pacing   delay {args.delay:g}s · jitter {args.jitter:g}s")
        ui.info(f"scope    {scope}")
        if args.proxy:
            ui.info(f"proxy    {_mask_proxy(args.proxy)}")
        ui.info(f"filter   confidence >= {args.min_confidence}")
        if args.turbo:
            ui.warn("turbo preset enabled (loopback only)")
        ui.rule()

    results = []
    try:
        for index, target in enumerate(targets, 1):
            if budget.count >= budget.limit:
                if not args.quiet:
                    ui.warn("request budget exhausted before the next target")
                break
            if not args.quiet and len(targets) > 1:
                ui.info(f"scan {index}/{len(targets)} · {target.method} {target.raw_url}")

            def on_point_done(
                label: str,
                requests: int,
                findings: int,
                elapsed: float,
                _target: Target = target,
            ) -> None:
                if not args.quiet:
                    prefix = f"{_target.raw_url} · " if len(targets) > 1 else ""
                    ui.point_done(prefix + label, requests, findings, elapsed)

            scanner = Scanner(
                target,
                techniques=args.technique,
                threads=args.threads,
                rate=args.rate,
                timeout=args.timeout,
                max_requests=args.max_requests,
                time_sec=args.time_sec,
                verify=not args.insecure,
                user_agent=args.user_agent,
                scope=scope,
                proxy=args.proxy,
                limiter=limiter,
                budget=budget,
                on_point_done=on_point_done,
            )
            try:
                results.append(scanner.scan())
            except ScanError as exc:
                if len(targets) == 1:
                    raise
                if not args.quiet:
                    ui.warn(f"skip {target.raw_url}: {exc}")
    except KeyboardInterrupt:
        ui.warn("interrupted")
        return 130
    except ScanError as exc:
        ui.fail(str(exc))
        return 2
    except Exception as exc:  # pragma: no cover - last-resort CLI guard
        ui.fail(f"unexpected error: {type(exc).__name__}: {exc}")
        if args.debug:
            traceback.print_exc()
        return 2

    if not results:
        ui.fail(
            "No target could be scanned. Increase --max-requests or reduce "
            "--crawl-pages."
        )
        return 2

    result = combine_results(results, target=args.url)
    result.requests = budget.count
    result.duration = time.perf_counter() - overall_start

    threshold = CONFIDENCE_RANK[args.min_confidence]
    result.findings = [
        finding
        for finding in result.findings
        if CONFIDENCE_RANK.get(finding.confidence.upper(), 0) >= threshold
    ]

    show_target = len(result.targets) > 1
    if args.quiet:
        for finding in result.findings:
            prefix = f"{finding.target} · " if show_target else ""
            ui.ok(
                f"{prefix}{finding.parameter} ({finding.location}) "
                f"{finding.technique}/{finding.confidence}: {finding.evidence}"
            )
    else:
        ui.findings(result.findings, show_target=show_target)
        ui.summary(result.requests, result.duration, len(result.findings))
    for message in result.errors:
        if not args.quiet:
            ui.warn(message)

    if args.json_path:
        path = write_json(result, args.json_path)
        if not args.quiet:
            ui.ok(f"JSON evidence: {path}")
    if args.csv_path:
        path = write_csv(result, args.csv_path)
        if not args.quiet:
            ui.ok(f"CSV evidence: {path}")
    if args.md_path:
        path = write_markdown(result, args.md_path)
        if not args.quiet:
            ui.ok(f"Markdown report: {path}")
    if args.sarif_path:
        path = write_sarif(result, args.sarif_path)
        if not args.quiet:
            ui.ok(f"SARIF log: {path}")

    return 1 if result.findings else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
