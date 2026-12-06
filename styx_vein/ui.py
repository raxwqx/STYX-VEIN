"""Terminal presentation for STYX-VEIN.

The UI is deliberately dependency-free: ANSI colour, a hand-drawn banner and
plain text tables.  Colour is disabled automatically when stdout is not a TTY
or when ``NO_COLOR`` is set.
"""

from __future__ import annotations

import os
import re
import shutil
import sys
import threading

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[96m"
BLUE = "\033[94m"
CREAM = "\033[97m"
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
MAGENTA = "\033[95m"
GREY = "\033[90m"

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_LOCK = threading.Lock()
_COLOUR = bool(sys.stdout.isatty() and "NO_COLOR" not in os.environ)


def set_colour(enabled: bool) -> None:
    global _COLOUR
    _COLOUR = bool(enabled) and sys.stdout.isatty() and "NO_COLOR" not in os.environ


def colour_enabled() -> bool:
    return _COLOUR


def c(text: object, code: str) -> str:
    text = str(text)
    return f"{code}{text}{RESET}" if _COLOUR else text


def visible_len(text: str) -> int:
    return len(_ANSI.sub("", text))


def fit(text: object, width: int) -> str:
    """Truncate or pad *text* to *width* visible terminal cells."""
    text = str(text)
    plain = _ANSI.sub("", text)
    if len(plain) <= width:
        return text + " " * (width - len(plain))
    # Truncate the visible portion while keeping simple ANSI prefixes intact.
    if text == plain:
        return plain[: max(0, width - 1)] + "…"
    return plain[: max(0, width - 1)] + "…"


def terminal_width(default: int = 86) -> int:
    return min(max(shutil.get_terminal_size((default, 24)).columns, 48), default)


def out(text: object = "") -> None:
    with _LOCK:
        print(text, flush=True)


def banner() -> None:
    art = r"""
███████╗████████╗██╗   ██╗██╗  ██╗    ██╗   ██╗███████╗██╗███╗   ██╗
██╔════╝╚══██╔══╝╚██╗ ██╔╝╚██╗██╔╝    ██║   ██║██╔════╝██║████╗  ██║
███████╗   ██║    ╚████╔╝  ╚███╔╝     ██║   ██║█████╗  ██║██╔██╗ ██║
╚════██║   ██║     ╚██╔╝   ██╔██╗     ╚██╗ ██╔╝██╔══╝  ██║██║╚██╗██║
███████║   ██║      ██║   ██╔╝ ██╗     ╚████╔╝ ███████╗██║██║ ╚████║
╚══════╝   ╚═╝      ╚═╝   ╚═╝  ╚═╝      ╚═══╝  ╚══════╝╚═╝╚═╝  ╚═══╝
"""
    palette = (CYAN, CYAN, BLUE, BLUE, CREAM, CREAM)
    out()
    for index, line in enumerate(art.strip("\n").splitlines()):
        out(c(line, palette[index % len(palette)]))
    out(c("  STYX-VEIN  //  authorized SQL injection detection", GREY))
    out(c("  loopback-first  ·  detection only  ·  no exploitation", GREY))
    out()


def rule(code: str = GREY) -> None:
    out(c("─" * terminal_width(), code))


def info(message: str) -> None:
    out(f"{c('[*]', CYAN)} {message}")


def ok(message: str) -> None:
    out(f"{c('[+]', GREEN)} {message}")


def warn(message: str) -> None:
    out(f"{c('[!]', YELLOW)} {message}")


def fail(message: str) -> None:
    out(f"{c('[-]', RED)} {message}")


def point_start(label: str) -> None:
    out(f"{c('[*]', CYAN)} testing {c(label, BOLD)}")


def point_done(label: str, requests: int, findings: int, elapsed: float) -> None:
    marker = c("[+]", GREEN) if findings else c("[-]", GREY)
    detail = f"{requests} req · {elapsed:.2f}s"
    if findings:
        detail += f" · {c(str(findings) + ' finding(s)', GREEN)}"
    else:
        detail += " · no finding"
    out(f"{marker} {label}: {detail}")


def box(title: str, lines: list[str], code: str = CYAN) -> None:
    width = terminal_width()
    inner = width - 4
    out(c("╭" + "─" * (width - 2) + "╮", code))
    out(c("│ ", code) + c(fit(title, inner), BOLD) + c(" │", code))
    out(c("├" + "─" * (width - 2) + "┤", code))
    for line in lines:
        out(c("│ ", code) + fit(line, inner) + c(" │", code))
    out(c("╰" + "─" * (width - 2) + "╯", code))


def _target_label(url: str) -> str:
    """Show path and query so several targets fit in one table."""
    raw = str(url).split("://", 1)[-1]
    slash = raw.find("/")
    if slash >= 0:
        return raw[slash:]
    return raw


def findings(findings: list, show_target: bool = False) -> None:
    if not findings:
        return
    width = terminal_width()
    inner = width - 4
    if show_target:
        headers = ("TARGET", "PARAM", "TECH", "CONF", "EVIDENCE")
        target_width = min(24, max(10, inner // 3))
        param_width = min(14, max(8, inner // 5))
        widths = (
            target_width,
            param_width,
            8,
            6,
            max(10, inner - target_width - param_width - 18),
        )
    else:
        headers = ("PARAM", "TECH", "CONF", "EVIDENCE")
        widths = (18, 9, 8, inner - 39)
    header = " ".join(fit(head, column).rstrip() for head, column in zip(headers, widths))
    lines = [c(fit(header, inner), BOLD), "─" * inner]
    for finding in findings:
        evidence = " ".join(str(finding.evidence).split())
        cells = [
            str(finding.parameter),
            str(finding.technique),
            str(finding.confidence),
            evidence,
        ]
        if show_target:
            cells.insert(0, _target_label(finding.target))
        row = " ".join(fit(cell, column) for cell, column in zip(cells, widths))
        colour = RED if finding.confidence == "HIGH" else YELLOW
        lines.append(c(fit(row, inner), colour))
    box("FINDINGS", lines)


def summary(requests: int, elapsed: float, finding_count: int) -> None:
    rate = requests / elapsed if elapsed > 0 else 0.0
    out()
    out(
        f"{c('[*]', CYAN)} {requests} requests in {elapsed:.2f}s "
        f"({rate:.1f} req/s)"
    )
    if finding_count:
        ok(f"{finding_count} finding(s) recorded")
    else:
        warn("no injection detected with the selected techniques")
        out(c("    This is not proof that the target is safe.", GREY))
    out()
