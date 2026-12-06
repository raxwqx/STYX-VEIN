"""Command-line interface for STYX-VEIN."""

from __future__ import annotations

import argparse
import sys
import traceback
from urllib.parse import urlsplit

from . import __version__
from . import ui
from .engine import Scanner, ScopeError, ScanError, Target, check_scope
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
    parser.add_argument("--cookie", help="Cookie header value.")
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

    try:
        headers = _parse_headers(args.header)
        if args.cookie:
            headers["Cookie"] = args.cookie
        scope = check_scope(args.url, args.allow_host, args.authorized)
        if args.turbo:
            if "loopback" not in scope:
                raise ScopeError("--turbo is loopback-only")
            args.threads = max(args.threads, 16)
            args.rate = max(args.rate, 100.0)
        target = Target(args.url, args.data, headers, args.method)
    except (ScopeError, ValueError) as exc:
        ui.fail(str(exc))
        return 2

    if not args.quiet:
        ui.info(f"target   {args.url}")
        ui.info(f"method   {target.method}")
        ui.info(f"points   {', '.join(target.point_labels())}")
        ui.info(
            f"mode     {_technique_text(args.technique)} · {args.threads} workers · "
            f"{args.rate:g} req/s · budget {args.max_requests}"
        )
        ui.info(f"scope    {scope}")
        if args.proxy:
            ui.info(f"proxy    {_mask_proxy(args.proxy)}")
        ui.info(f"filter   confidence >= {args.min_confidence}")
        if args.turbo:
            ui.warn("turbo preset enabled (loopback only)")
        ui.rule()

    def on_point_done(label: str, requests: int, findings: int, elapsed: float) -> None:
        if not args.quiet:
            ui.point_done(label, requests, findings, elapsed)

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
        on_point_done=on_point_done,
    )

    try:
        result = scanner.scan()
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

    threshold = CONFIDENCE_RANK[args.min_confidence]
    result.findings = [
        finding
        for finding in result.findings
        if CONFIDENCE_RANK.get(finding.confidence.upper(), 0) >= threshold
    ]

    if args.quiet:
        for finding in result.findings:
            ui.ok(
                f"{finding.parameter} ({finding.location}) "
                f"{finding.technique}/{finding.confidence}: {finding.evidence}"
            )
    else:
        ui.findings(result.findings)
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
