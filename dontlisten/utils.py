"""Utility helpers for DontListen."""

from __future__ import annotations

import sys

# ANSI color codes
_COLORS = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "red": "\033[91m",
    "green": "\033[92m",
    "yellow": "\033[93m",
    "blue": "\033[94m",
    "cyan": "\033[96m",
    "dim": "\033[2m",
}

# Disable colors if not a TTY
if not sys.stderr.isatty():
    _COLORS = {k: "" for k in _COLORS}


def _c(text: str, color: str) -> str:
    return f"{_COLORS.get(color, '')}{text}{_COLORS['reset']}"


def info(msg: str) -> None:
    print(f"{_c('ℹ', 'blue')} {msg}", file=sys.stderr)


def success(msg: str) -> None:
    print(f"{_c('✓', 'green')} {msg}", file=sys.stderr)


def warning(msg: str) -> None:
    print(f"{_c('⚠', 'yellow')} {msg}", file=sys.stderr)


def error(msg: str) -> None:
    print(f"{_c('✗', 'red')} {msg}", file=sys.stderr)


def detail(msg: str) -> None:
    print(f"  {_c('→', 'dim')} {msg}", file=sys.stderr)


def header(msg: str) -> None:
    print(f"\n{_c(msg, 'bold')}", file=sys.stderr)


def banner() -> None:
    """Print the DontListen banner."""
    b = _c("DontListen", "bold")
    tag = _c("PDF Prompt Injection Remover", "cyan")
    print(f"\n  🛡️  {b} — {tag}\n", file=sys.stderr)
