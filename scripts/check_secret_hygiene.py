#!/usr/bin/env python3
"""Scan tracked working-tree inputs for secret material and symlinks."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules"}
SECRET_RULES = [
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", re.I)),
    ("credential_assignment", re.compile(r"\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\b\s*[:=]\s*['\"]?([^\s'\"]{8,})", re.I)),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("generic_bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{20,}", re.I)),
    ("cloud_access_key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
]
FORBIDDEN_SUFFIXES = {".pfx", ".p12", ".key"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".")
    parser.add_argument("--extra-file", action="append", default=[])
    parser.add_argument("--out")
    args = parser.parse_args()
    root = Path(os.path.abspath(args.root))
    files: set[Path] = set()
    symlinks: list[str] = []
    if root.is_symlink():
        symlinks.append(str(root))
    for base, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in list(dirs):
            p = Path(base) / name
            if p.is_symlink():
                symlinks.append(str(p))
                dirs.remove(name)
        for name in names:
            p = Path(base) / name
            if p.is_symlink():
                symlinks.append(str(p))
            else:
                files.add(p)
    for item in args.extra_file:
        p = Path(os.path.abspath(item))
        if p.is_symlink():
            symlinks.append(str(p))
        elif p.is_file():
            files.add(p)
        else:
            symlinks.append(f"{p} (missing extra file)")

    violations: list[dict[str, Any]] = []
    for path in sorted(files, key=str):
        if path.suffix.lower() in FORBIDDEN_SUFFIXES:
            violations.append({"path": str(path), "type": "forbidden_secret_file", "rule": path.suffix.lower()})
            continue
        try:
            raw = path.read_bytes()
            if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
                content = raw.decode("utf-16", errors="replace")
            elif b"\x00" in raw[:8192]:
                continue  # Non-text binaries have no useful source lines to inspect.
            else:
                content = raw.decode("utf-8", errors="replace")
        except OSError as exc:
            violations.append({"path": str(path), "type": "unreadable_file", "rule": str(exc)})
            continue
        for rule, pattern in SECRET_RULES:
            for match in pattern.finditer(content):
                line = content.count("\n", 0, match.start()) + 1
                violations.append({"path": str(path), "line": line, "type": "secret_material", "rule": rule})
    violations.extend({"path": p, "type": "symlink", "rule": "symlinks are forbidden"} for p in symlinks)
    result = {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
              "status": "FAIL" if violations else "PASS", "files_scanned": len(files),
              "violations": violations, "symlinks": symlinks}
    rendered = json.dumps(result, indent=2) + "\n"
    print(rendered, end="")
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
