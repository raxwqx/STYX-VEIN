# Contributing to STYX-VEIN

Thanks for taking the time to improve the project.

## Before you start

- Read the scope in [README.md](README.md) and [SECURITY.md](SECURITY.md).
- Keep the tool focused on **detection**. Data extraction, file access, shell
  execution, privilege escalation and WAF-bypass automation are out of scope.
- For security issues in STYX-VEIN itself, use GitHub's private vulnerability
  reporting instead of a public issue.

## Development setup

```console
$ git clone https://github.com/raxwqx/STYX-VEIN.git
$ cd STYX-VEIN
$ python3 -m venv .venv
$ . .venv/bin/activate
$ pip install -e .
```

No runtime dependencies are required. Please avoid adding one unless there is a
strong, documented reason.

## Tests

```console
$ python3 -m unittest discover -s tests -v
```

The suite runs against a real loopback server and must pass on Python 3.11,
3.12 and 3.13. Add tests for every behaviour change, including new flags and
report formats.

## Style

- Follow the existing module layout and naming.
- Keep functions small and standard-library oriented.
- Prefer clear evidence over aggressive detection.
- Update `README.md`, `README.tr.md` and `CHANGELOG.md` when user-facing
  behaviour changes.

## Pull requests

1. Keep the change focused.
2. Describe the motivation and the test coverage.
3. Confirm that the full test suite passes.
4. Do not include target URLs, credentials or scan results from systems you are
   not allowed to share.
