#!/usr/bin/env python3
"""Merge release evidence inputs and write a portable bundle plus SHA256SUMS."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def load_json(path: str | None, label: str) -> dict[str, Any] | None:
    if path is None:
        return None
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read {label} JSON {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{label} JSON must be an object: {path}")
    return value


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--out-evidence", required=True)
    parser.add_argument("--out-bundle", required=True)
    parser.add_argument("--out-sums", required=True)
    for opt in ("windows-verify", "diff", "clamav", "vt", "hygiene", "release-check"):
        parser.add_argument("--" + opt, dest=opt.replace("-", "_"))
    args = parser.parse_args()
    try:
        source = load_json(args.manifest, "manifest") or {}
        evidence = dict(source.get("evidence", source))
        # A plain upstream manifest is also accepted as the source for upstream metadata.
        upstream = evidence.get("upstream")
        if not isinstance(upstream, dict) and isinstance(source.get("upstream"), dict):
            upstream = source["upstream"]
        evidence.setdefault("schema_version", 1)
        evidence["generated_at"] = datetime.now(timezone.utc).isoformat()
        evidence.setdefault("msi_release_status", "pending_workflow")
        evidence.setdefault("upstream", upstream or {})
        evidence.setdefault("release", {})
        evidence.setdefault("certificate", {})
        evidence.setdefault("signatures", {})
        evidence.setdefault("content_diff", {})
        evidence.setdefault("scans", [])
        evidence.setdefault("secret_hygiene", {"status": "not_available", "files_scanned": 0, "violations": [], "symlinks": [], "reason": "hygiene input was not supplied"})

        windows = load_json(args.windows_verify, "Windows verification")
        if windows is not None:
            evidence["signatures"] = windows.get("signatures", windows)
            if windows.get("msi_sha256"):
                evidence.setdefault("release", {})["msi_sha256"] = windows["msi_sha256"]
        diff = load_json(args.diff, "content diff")
        if diff is not None:
            evidence["content_diff"] = diff.get("content_diff", diff)
        hygiene = load_json(args.hygiene, "secret hygiene")
        if hygiene is not None:
            evidence["secret_hygiene"] = hygiene
        release_check = load_json(args.release_check, "release check")
        if release_check is not None:
            evidence["release_check"] = release_check

        for tool, path in (("ClamAV", args.clamav), ("VirusTotal", args.vt)):
            scan = load_json(path, tool) if path else None
            if scan is None:
                evidence["scans"].append({"tool": tool, "status": "not_available", "reason": "no scan result file was supplied", "raw_output": ""})
            else:
                normalized = dict(scan)
                normalized.setdefault("tool", tool)
                normalized.setdefault("status", "not_available")
                normalized.setdefault("reason", "scanner result did not provide a reason")
                normalized.setdefault("raw_output", "")
                evidence["scans"].append(normalized)

        out_evidence = Path(args.out_evidence)
        out_bundle = Path(args.out_bundle)
        out_sums = Path(args.out_sums)
        out_evidence.parent.mkdir(parents=True, exist_ok=True)
        out_bundle.parent.mkdir(parents=True, exist_ok=True)
        out_sums.parent.mkdir(parents=True, exist_ok=True)
        encoded = json.dumps(evidence, indent=2, sort_keys=True) + "\n"
        out_evidence.write_text(encoded, encoding="utf-8")
        bundle = {"schema_version": 1, "generated_at": evidence["generated_at"], "evidence": evidence}
        out_bundle.write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        paths = sorted({out_evidence.resolve(), out_bundle.resolve()}, key=str)
        lines = [f"{sha256(path)}  {path.name}" for path in paths]
        out_sums.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(json.dumps({"status": "PASS", "evidence": str(out_evidence), "bundle": str(out_bundle), "sums": str(out_sums), "checksummed_files": [p.name for p in paths]}, indent=2))
        return 0
    except (ValueError, OSError) as exc:
        print(f"render_evidence_bundle: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
