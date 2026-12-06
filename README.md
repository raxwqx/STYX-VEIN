# STYX-VEIN

[![Tests](https://github.com/raxwqx/STYX-VEIN/actions/workflows/tests.yml/badge.svg)](https://github.com/raxwqx/STYX-VEIN/actions/workflows/tests.yml)
[![Release](https://img.shields.io/github/v/release/raxwqx/STYX-VEIN?style=flat-square&color=2ea043)](https://github.com/raxwqx/STYX-VEIN/releases)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-3776AB?style=flat-square&logo=python&logoColor=white)](#requirements)
[![License](https://img.shields.io/github/license/raxwqx/STYX-VEIN?style=flat-square&color=blue)](LICENSE)
[![Runtime dependencies](https://img.shields.io/badge/runtime%20dependencies-0-2ea043?style=flat-square)](#requirements)
[![Platform](https://img.shields.io/badge/platform-linux%20%7C%20macOS%20%7C%20windows-555?style=flat-square)](#requirements)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-6f42c1?style=flat-square)](#outputs)
[![Scope](https://img.shields.io/badge/scope-authorized%20targets%20only-critical?style=flat-square)](#scope-and-authorization)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen?style=flat-square)](#contributing)
[![GitHub stars](https://img.shields.io/github/stars/raxwqx/STYX-VEIN?style=flat-square&color=e3b341)](https://github.com/raxwqx/STYX-VEIN/stargazers)

**English** · [Türkçe](README.tr.md)

> Fast, dependency-free SQL injection **detection** for the terminal.
> Built for authorized security testing, lab work and CI checks.

```text
███████╗████████╗██╗   ██╗██╗  ██╗    ██╗   ██╗███████╗██╗███╗   ██╗
██╔════╝╚══██╔══╝╚██╗ ██╔╝╚██╗██╔╝    ██║   ██║██╔════╝██║████╗  ██║
███████╗   ██║    ╚████╔╝  ╚███╔╝     ██║   ██║█████╗  ██║██╔██╗ ██║
╚════██║   ██║     ╚██╔╝   ██╔██╗     ╚██╗ ██╔╝██╔══╝  ██║██║╚██╗██║
███████║   ██║      ██║   ██╔╝ ██╗     ╚████╔╝ ███████╗██║██║ ╚████║
╚══════╝   ╚═╝      ╚═╝   ╚═╝  ╚═╝      ╚═══╝  ╚══════╝╚═╝╚═╝  ╚═══╝
  STYX-VEIN  //  authorized SQL injection detection
  loopback-first  ·  detection only  ·  no exploitation
```

STYX-VEIN probes URL parameters, marked injection points and form bodies with
**error-based**, **boolean-based** and optional **time-based** tests. It can
also crawl a site to discover links and forms. It reports evidence and exits
with a CI-friendly code. It does **not** extract data, read or write files, run
OS commands, escalate privileges or modify the target.

---

## Contents

- [Why STYX-VEIN](#why-styx-vein)
- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Usage](#usage)
- [Detection techniques](#detection-techniques)
- [Command reference](#command-reference)
- [Outputs](#outputs)
- [Scope and authorization](#scope-and-authorization)
- [Performance and limits](#performance-and-limits)
- [Project layout](#project-layout)
- [Testing](#testing)
- [Limitations](#limitations)
- [Contributing](#contributing)
- [License](#license)

---

## Why STYX-VEIN

Most SQL injection scanners are either heavy frameworks or black boxes. STYX-VEIN
is deliberately small:

- **One command, one target.** Paste a URL, get a clear answer.
- **Standard library only.** No pip dependencies, no service, no database.
- **Conservative detection.** A hit needs repeatable evidence, not one weird
  response.
- **Safe by default.** Loopback is the default scope; remote targets need two
  explicit flags.
- **Readable evidence.** Human terminal output plus JSON, CSV, Markdown and
  SARIF for automation.

---

## Features

| Feature | Description |
|:--|:--|
| **Three detection engines** | Error signatures for SQLite, MySQL, PostgreSQL, MSSQL and Oracle; boolean response diffing; optional time delays. |
| **Fast local scans** | Keep-alive HTTP, thread pool, shared rate limiter and the loopback-only `--turbo` preset. |
| **Flexible targets** | Query strings, `*`-marked path/query points, form-encoded POST bodies and custom methods. |
| **Bounded crawling** | `--crawl` follows same-host links, discovers GET/POST forms and scans their parameters, with page and depth limits. |
| **Auth and pacing** | HTTP Basic auth, bearer tokens, and `--delay`/`--jitter` for polite scans. |
| **Scope guard** | Loopback allowed by default; non-loopback targets require `--authorized` **and** a matching `--allow-host`. |
| **Four report formats** | JSON evidence, CSV rows, a Markdown report and SARIF 2.1.0 for CI dashboards. |
| **Confidence filter** | Report only `LOW`, `MEDIUM` or `HIGH` confidence signals with `--min-confidence`. |
| **HTTP proxy support** | Route probes through Burp, ZAP or another intercepting proxy with `--proxy`. |
| **TLS controls** | Custom User-Agent, extra headers, cookies and `--insecure` for lab certificates. |
| **31 tests** | Real end-to-end tests against a bundled vulnerable lab server. |

---

## Requirements

- **Python 3.11+**
- Linux, macOS or Windows
- No runtime dependencies
- No build tools needed for the source checkout

---

## Installation

### Option 1 — pipx (recommended for CLI use)

```console
$ pipx install git+https://github.com/raxwqx/STYX-VEIN.git
$ styx-vein --version
STYX-VEIN 0.3.0
```

### Option 2 — pip in a virtual environment

```console
$ git clone https://github.com/raxwqx/STYX-VEIN.git
$ cd STYX-VEIN
$ python3 -m venv .venv
$ . .venv/bin/activate          # Windows: .venv\Scripts\activate
$ pip install -e .
$ styx-vein --version
```

### Option 3 — run without installing

```console
$ git clone https://github.com/raxwqx/STYX-VEIN.git
$ cd STYX-VEIN
$ python3 -m styx_vein --version
# or
$ ./styx-vein --version
```

---

## Quick start

The repository ships with an **intentionally vulnerable local lab**. It binds
to loopback only and must never be deployed.

Terminal 1 — start the lab:

```console
$ python3 demo/vulnerable_server.py
STYX-VEIN demo lab — intentionally vulnerable, loopback only
  http://127.0.0.1:8799/product?id=1
  http://127.0.0.1:8799/safe?id=1
  http://127.0.0.1:8799/time?id=1
  POST /login  username=admin&password=x
Press Ctrl+C to stop.
```

Terminal 2 — scan it:

```console
$ styx-vein -u "http://127.0.0.1:8799/product?id=1"
```

Example result:

```text
[*] target   http://127.0.0.1:8799/product?id=1
[*] points   id (query)
[*] mode     error + boolean · 6 workers · 25 req/s · budget 800
[*] scope    loopback only (127.0.0.1)
──────────────────────────────────────────────────────────────
[+] id: 4 req · 0.01s · 1 finding(s)
╭────────────────────────────────────────────────────────────╮
│ FINDINGS                                                   │
├────────────────────────────────────────────────────────────┤
│ PARAM   TECH    CONF   EVIDENCE                            │
│ id      error   HIGH   sqlite error signature ...          │
╰────────────────────────────────────────────────────────────╯

[*] 4 requests in 0.14s
[+] 1 finding(s) recorded
```

Run the safe endpoint to see a clean result:

```console
$ styx-vein -u "http://127.0.0.1:8799/safe?id=1" --technique EB
[*] no findings
```

Or let the crawler find the lab's links and forms:

```console
$ styx-vein -u "http://127.0.0.1:8799/" --crawl
```

---

## Usage

### Interactive mode

No arguments? STYX-VEIN asks for the essentials:

```console
$ styx-vein
URL> http://127.0.0.1:8799/product?id=1
POST data (blank for GET)>
techniques [E]rror/[B]oolean/[T]ime (default EB)>
turbo mode for loopback? [y/N]> y
```

### Common commands

```console
# Error-based only — fastest
$ styx-vein -u "http://127.0.0.1:8799/product?id=1" --technique E

# Boolean + time-based, 3-second delay
$ styx-vein -u "http://127.0.0.1:8799/product?id=1" --technique BT --time-sec 3

# Mark the exact injection point
$ styx-vein -u "http://127.0.0.1:8799/product?id=1*" --technique EB

# POST form
$ styx-vein -u "http://127.0.0.1:8799/login" \
            --data "username=admin&password=x"

# Authenticated request
$ styx-vein -u "http://127.0.0.1:8799/product?id=1" \
            --cookie "session=abc123" \
            --header "X-Lab: styx"

# Fast local scan with every report format
$ styx-vein -u "http://127.0.0.1:8799/product?id=1" --turbo \
            --json out/vein.json --csv out/vein.csv \
            --md out/vein.md --sarif out/vein.sarif

# High-confidence findings only
$ styx-vein -u "http://127.0.0.1:8799/product?id=1" --min-confidence HIGH
```

### Crawl a site

Point `--crawl` at a page and STYX-VEIN follows same-host links, discovers HTML
forms, and scans every query parameter and form field it finds:

```console
$ styx-vein -u "http://127.0.0.1:8799/" --crawl --crawl-pages 10 --crawl-depth 2
```

Crawling is bounded and conservative:

- exact same host and port only;
- at most `--crawl-pages` pages (default 12) and `--crawl-depth` links deep
  (default 2);
- at most 40 discovered targets per scan;
- links that look destructive (`logout`, `delete`, `remove`, `reset`, ...) are
  skipped;
- redirects are not followed, and every crawl request consumes the same
  `--max-requests` budget and rate limit as the scan.

The crawler reads static HTML. It does not execute JavaScript, so client-side
rendered links and forms are not discovered.

### Authenticated and paced scans

```console
# HTTP Basic auth
$ styx-vein -u "http://127.0.0.1:8799/basic?id=1" --auth admin:s3cr3t

# Bearer token
$ styx-vein -u "https://staging.example.test/item?id=1" \
            --bearer "$TOKEN" --authorized --allow-host staging.example.test

# Slow down on a sensitive staging system
$ styx-vein -u "https://staging.example.test/item?id=1" \
            --authorized --allow-host staging.example.test \
            --rate 5 --delay 0.4 --jitter 0.3
```

`--auth` and `--bearer` are mutually exclusive. Credentials are used only for
the request headers and are never written to reports.

### Through an intercepting proxy

```console
$ styx-vein -u "http://127.0.0.1:8799/product?id=1" \
            --proxy http://127.0.0.1:8080
```

Proxy credentials can be embedded:

```console
$ styx-vein -u "http://127.0.0.1:8799/product?id=1" \
            --proxy http://user:pass@127.0.0.1:8080
```

Credentials are masked in terminal output. The proxy receives the same bounded
number of probes as a direct scan.

### Authorized remote target

Both flags are required, and the host must match exactly or via a wildcard:

```console
$ styx-vein -u "https://staging.example.test/item?id=1" \
            --authorized --allow-host staging.example.test
```

### Speed presets

| Preset | Workers | Rate | Scope |
|:--|--:|--:|:--|
| default | 6 | 25 req/s | any allowed target |
| `--turbo` | 16 | 100 req/s | **loopback only** |
| manual | `--threads` | `--rate` | any allowed target |

`--threads` and `--rate` are hard-capped at 32 and 200 req/s. `--max-requests`
sets a hard request budget for the whole scan (default: 800).

---

## Detection techniques

| Flag | Technique | What it does | Confidence |
|:--|:--|:--|:--|
| `E` | Error-based | Sends quote/paren probes and looks for DB error signatures that were absent from the baseline. | `HIGH` |
| `B` | Boolean-based | Compares true/false payload pairs against the baseline using response similarity and length. Requires repeatable difference. | `MEDIUM`–`HIGH` |
| `T` | Time-based | Runs DB-specific delay payloads twice and compares response time with the baseline median. | `HIGH` |

Techniques run in order per parameter. Once a parameter produces a finding, the
remaining techniques are skipped for that parameter. Use `--technique EB`,
`--technique BT` or `--technique EBT` to choose.

<details>
<summary><strong>How the boolean check avoids false positives</strong></summary>

<br>

For each payload pair, STYX-VEIN records the similarity of the *true* response
to the baseline, the similarity of the *false* response to the baseline, and the
similarity between the two responses.

A pair counts as strong only when the true response stays very close to the
baseline, the false response clearly diverges, and the difference is consistent.
The parameter is reported only when at least one strong pair exists, and a
single marginal pair is discarded. Dynamic pages and WAFs can still cause false
positives or false negatives; findings are signals, not proof.

</details>

---

## Command reference

| Option | Description |
|:--|:--|
| `-u, --url URL` | Target URL; `*` marks one injection point. |
| `--data BODY` | Form-encoded POST body; `*` marks one field. |
| `--method METHOD` | Override the HTTP method. |
| `--crawl` | Discover same-host links and forms. |
| `--crawl-depth N` | Link depth for crawling, `0`–`4` (default: 2). |
| `--crawl-pages N` | Maximum HTML pages fetched, `1`–`50` (default: 12). |
| `--cookie VALUE` | Cookie header. |
| `--header "Name: value"` | Extra header; repeatable. |
| `--auth USER:PASS` | HTTP Basic authentication. |
| `--bearer TOKEN` | Bearer token authentication. |
| `--user-agent VALUE` | Custom User-Agent. |
| `--technique EBT` | `E` error, `B` boolean, `T` time (default: `EB`). |
| `--threads N` | Parallel parameters, `1`–`32` (default: 6). |
| `--rate N` | Global requests per second, `1`–`200` (default: 25). |
| `--delay SECONDS` | Fixed delay between requests, `0`–`5`. |
| `--jitter SECONDS` | Extra random delay, `0`–`5`. |
| `--timeout SECONDS` | Per-request timeout, `1`–`60` (default: 10). |
| `--max-requests N` | Hard request budget, `10`–`5000` (default: 800). |
| `--time-sec SECONDS` | Delay for time-based probes (default: 2). |
| `--turbo` | Loopback-only preset: 16 workers, 100 req/s. |
| `--proxy URL` | HTTP proxy, optionally `http://user:pass@host:port`. |
| `--insecure` | Disable TLS certificate verification. |
| `--authorized` | Confirm written authorization for a remote target. |
| `--allow-host HOST` | Remote host allowlist; repeatable and wildcard-aware. |
| `--min-confidence LEVEL` | `LOW`, `MEDIUM` or `HIGH` (default: `LOW`). |
| `--json PATH` | Write JSON evidence. |
| `--csv PATH` | Write CSV findings. |
| `--md PATH` | Write a Markdown report. |
| `--sarif PATH` | Write a SARIF 2.1.0 log. |
| `--quiet` | Suppress banner and progress output. |
| `--no-color` | Disable ANSI colour. |
| `--batch` | Never prompt; `--url` is required. |
| `--version` | Print the version and exit. |

---

## Outputs

| Format | Flag | Best for |
|:--|:--|:--|
| Terminal | default | Interactive triage |
| JSON | `--json PATH` | Full evidence, automation |
| CSV | `--csv PATH` | Spreadsheets, ticketing |
| Markdown | `--md PATH` | Reports, pull requests, notes |
| SARIF | `--sarif PATH` | GitHub code scanning, CI dashboards |

Exit codes:

| Code | Meaning |
|--:|:--|
| `0` | Scan completed, no findings |
| `1` | Scan completed, at least one finding |
| `2` | Usage, scope, target or baseline error |
| `130` | Interrupted with `Ctrl+C` |

Every finding includes the parameter, location, technique, confidence, payload,
evidence, and DBMS when known. Reports contain the target URL; review them
before sharing.

---

## Scope and authorization

STYX-VEIN is built for **authorized** testing only.

- `localhost`, `127.0.0.1` and `::1` are allowed without extra flags.
- Any other host is refused unless **both** `--authorized` and a matching
  `--allow-host` are present.
- `--allow-host` accepts exact hosts and shell-style wildcards such as
  `*.staging.example.test`.
- `--turbo` is refused for non-loopback targets.
- `--crawl` stays on the start host and port and skips destructive-looking
  paths.
- There are no load-testing or denial-of-service features.

> ⚖️ Testing a system without written permission may be illegal. You are
> responsible for staying inside your authorization scope.

See [SECURITY.md](SECURITY.md) for vulnerability reporting and responsible-use
guidance.

---

## Performance and limits

- **Keep-alive connections** reuse one socket per worker.
- **Thread pool** scans independent parameters in parallel.
- **Global rate limiter** applies across all workers, not per worker.
- **Request budget** stops the scan cleanly when exhausted.
- **Response cap** is 1 MB per response; redirects are not followed.
- **One retry** on a closed idle keep-alive socket for safe methods.
- **Baseline** is sampled three times; time-based checks require two slow
  responses.
- **Crawling** is capped by pages, depth, target count and the shared request
  budget; crawl requests count toward the same total as probes.

These limits keep scans predictable for labs and staging systems. Raise them
deliberately, not accidentally.

---

## Project layout

```text
STYX-VEIN/
├── styx_vein/
│   ├── cli.py          # arguments, interactive mode, output wiring
│   ├── crawl.py        # bounded same-origin crawling and form discovery
│   ├── engine.py       # target parsing, scope guard, scan engine
│   ├── http.py         # keep-alive client and proxy support
│   ├── payloads.py     # small detection probes and error signatures
│   ├── report.py       # JSON, CSV, Markdown and SARIF writers
│   └── ui.py           # banner, colours, progress and findings table
├── demo/
│   └── vulnerable_server.py   # intentionally vulnerable loopback lab
├── tests/
│   └── test_styx_vein.py      # end-to-end and unit tests
├── .github/workflows/tests.yml
├── pyproject.toml
└── README.md
```

---

## Testing

```console
$ python3 -m unittest discover -s tests -v
```

The suite starts a real loopback server and covers error, boolean and time
detection, POST bodies, `*` markers, a parameterized safe endpoint, crawl
discovery, form scanning, Basic auth, proxy routing, the request budget, scope
rules, report formats, multi-target reports, and CLI errors.

Continuous integration runs the same suite on Python 3.11, 3.12 and 3.13.

---

## Limitations

- This is **not sqlmap**. It does not dump data, read or write files, open
  shells, escalate privileges, or automate WAF bypass.
- The crawler reads static HTML only; JavaScript-rendered links, SPAs and
  authenticated client-side routes are not discovered.
- It does not submit JavaScript-driven forms or bypass CAPTCHAs.
- Findings depend on runtime behaviour. Custom error pages, caching, WAFs and
  highly dynamic content can cause false positives or false negatives.
- No scanner is perfect. Treat findings as leads for manual verification.
- The demo server is intentionally insecure and loopback-only. Do not deploy it.

---

## Contributing

Issues and pull requests are welcome. Please:

1. Keep the project dependency-free unless there is a strong reason.
2. Add or update tests for behaviour changes.
3. Run `python3 -m unittest discover -s tests -v` before opening a PR.
4. Keep detection conservative; do not add data-extraction or exploitation
   features.

For security issues in STYX-VEIN itself, use GitHub's private vulnerability
reporting instead of a public issue.

---

## License

[MIT](LICENSE) © 2026 raxwqx
