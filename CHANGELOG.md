# Changelog

All notable changes to STYX-VEIN are documented here. The project follows
[Semantic Versioning](https://semver.org/).

## [0.3.0] — 2026-12-06

### Added

- Bounded, same-origin crawling with `--crawl`, `--crawl-depth` and
  `--crawl-pages`.
- Automatic discovery and scanning of links with query parameters and HTML
  forms, including GET and POST forms.
- `--auth USER:PASS` for HTTP Basic authentication and `--bearer TOKEN` for
  bearer tokens.
- `--delay` and `--jitter` for paced requests in sensitive environments.
- Multi-target scanning with `targets` in JSON, a target column in CSV and
  Markdown, and per-finding target locations in SARIF.
- Scope, destructive-path and request-budget guards for crawling.
- Tests for crawl discovery, crawl scanning, Basic auth and combined reports.

### Changed

- The demo lab now includes HTML forms and a Basic-auth endpoint for testing.
- Per-scan request accounting now works correctly with a shared budget.
- The findings table shows the target when a scan covers multiple URLs.

## [0.2.0] — 2026-12-06

### Added

- `--proxy` support for HTTP proxies, including `user:pass@` credentials and
  HTTPS tunnelling via `CONNECT`.
- Markdown reports with `--md` and SARIF 2.1.0 logs with `--sarif`.
- `--min-confidence` filter for `LOW`, `MEDIUM` and `HIGH` findings.
- English `README.md` and Turkish `README.tr.md`.
- `CHANGELOG.md`, `CONTRIBUTING.md` and expanded package metadata.
- Tests for proxy routing, Markdown output and SARIF output.

### Changed

- Package version is now `0.2.0`.
- Proxy credentials are masked in terminal output.
- Documentation now covers installation, usage, outputs and CI integration.

## [0.1.0] — 2026-12-06

### Added

- Error-, boolean- and time-based SQL injection detection.
- Query, path-marker and form POST targets.
- Loopback-first scope guard with `--authorized` and `--allow-host`.
- Keep-alive HTTP client, request budget, rate limiter and `--turbo` preset.
- Terminal UI, JSON/CSV evidence and an intentionally vulnerable demo lab.
