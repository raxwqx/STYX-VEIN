# Security policy

STYX-VEIN is a **detection** tool for systems you own or have explicit written
permission to test. It is not an exploitation framework and it does not
perform denial-of-service or load testing.

## Reporting a vulnerability in STYX-VEIN

Please use GitHub's private vulnerability reporting / Security Advisories for
this repository. Do not open a public issue with a working exploit against a
third-party system.

## Responsible use

- Only test targets inside your authorization scope.
- Non-loopback targets require `--authorized` and a matching `--allow-host`.
- Keep `--max-requests` and `--rate` conservative.
- Do not use this project to attack, overload, or exfiltrate data from a
  system you do not own.
- Reports contain target URLs; review them before publishing.
