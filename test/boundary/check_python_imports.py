#!/usr/bin/env python3
"""Static CI boundary check: Python services may not import network clients.

Usage: check_python_imports.py <services_dir>
Exits 0 when no banned import is found (or the directory does not exist yet).
"""
from __future__ import annotations

import ast
import pathlib
import sys

BANNED_ROOTS = {
    "aiohttp",
    "ftplib",
    "http",
    "httpx",
    "requests",
    "smtplib",
    "socket",
    "telnetlib",
    "urllib",
    "urllib3",
    "websockets",
    "xmlrpc",
}


def banned_for(module: str | None) -> bool:
    if not module:
        return False
    root = module.split(".", 1)[0]
    return root in BANNED_ROOTS


def check_file(path: pathlib.Path) -> list[str]:
    findings: list[str] = []
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except SyntaxError as exc:
        return [f"{path}:{exc.lineno}: syntax error: {exc.msg}"]
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if banned_for(alias.name):
                    findings.append(f"{path}:{node.lineno}: banned import {alias.name!r}")
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and banned_for(node.module):
                findings.append(f"{path}:{node.lineno}: banned from-import {node.module!r}")
        elif isinstance(node, ast.Call):
            # Catch `importlib.import_module("requests")` and `__import__("httpx")`.
            func = node.func
            name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
            if name in {"__import__", "import_module"} and node.args:
                arg = node.args[0]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and banned_for(arg.value):
                    findings.append(f"{path}:{node.lineno}: banned dynamic import {arg.value!r}")
    return findings


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: check_python_imports.py <services_dir>", file=sys.stderr)
        return 2
    root = pathlib.Path(sys.argv[1])
    if not root.exists():
        print(f"OK: {root} does not exist yet (no Python services to scan)")
        return 0
    findings: list[str] = []
    files = sorted(root.rglob("*.py"))
    for path in files:
        findings.extend(check_file(path))
    if findings:
        for line in findings:
            print(line, file=sys.stderr)
        return 1
    print(f"OK: scanned {len(files)} Python file(s) under {root}; no banned network imports")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
