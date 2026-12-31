#!/usr/bin/env python3
"""Validate release inputs, pinned upstream facts, JSON schemas, and symlinks."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PINNED = {
    "repo": "https://github.com/walidboulanouar/freefall",
    "tag": "v0.6.0",
    "commit_sha": "fa158a33c32015ba89e0bc81e23e38678ca09824",
    "msi_filename": "Freefall-windows-x64.msi",
    "msi_size_bytes": 32535026,
    "msi_sha256": "6795e48baee6554bd25886a5c4e91b0bb867da5b51d295b5095bde0b54660b4a",
}
ACTION_PINS = {
    "actions/checkout": "3d3c42e5aac5ba805825da76410c181273ba90b1",
    "actions/setup-python": "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
    "actions/upload-artifact": "cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    "actions/download-artifact": "9000827ccba6bdab643e8b6fd33ac0654aef8333",
}
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_evidence(value: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(value, dict):
        return ["data/evidence.json must contain a JSON object"]
    for key in ("schema_version", "generated_at", "msi_release_status", "upstream", "release", "certificate", "signatures", "content_diff", "scans", "secret_hygiene"):
        if key not in value:
            errors.append(f"data/evidence.json missing {key}")
    if value.get("msi_release_status") not in {"published", "pending_workflow", "blocked_no_gh_auth"}:
        errors.append("data/evidence.json has invalid msi_release_status")
    if not isinstance(value.get("scans"), list):
        errors.append("data/evidence.json scans must be an array")
    if isinstance(value.get("scans"), list):
        for i, scan in enumerate(value["scans"]):
            if not isinstance(scan, dict) or not all(k in scan for k in ("tool", "status")):
                errors.append(f"data/evidence.json scans[{i}] must have tool and status")
    for group in ("upstream", "release", "certificate", "signatures", "content_diff", "secret_hygiene"):
        if group in value and not isinstance(value[group], dict):
            errors.append(f"data/evidence.json {group} must be an object")
    return errors


def validate_reviews(value: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(value, dict) or not isinstance(value.get("reviews"), list):
        return ["data/reviews.json must be an object with a reviews array"]
    allowed = {"security-auditor", "code-reviewer", "red-team-review"}
    seen: set[str] = set()
    for i, review in enumerate(value["reviews"]):
        if not isinstance(review, dict):
            errors.append(f"data/reviews.json reviews[{i}] must be an object")
            continue
        for key in ("id", "name", "role", "report_path", "verdict", "summary", "scope_files", "categories", "findings"):
            if key not in review:
                errors.append(f"data/reviews.json reviews[{i}] missing {key}")
        if review.get("id") not in allowed:
            errors.append(f"data/reviews.json reviews[{i}] has invalid id")
        elif review["id"] in seen:
            errors.append(f"data/reviews.json duplicate review id {review['id']}")
        else:
            seen.add(review["id"])
        if not isinstance(review.get("categories", []), list) or not isinstance(review.get("findings", []), list):
            errors.append(f"data/reviews.json reviews[{i}] categories and findings must be arrays")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".")
    parser.add_argument("--json", dest="json_out")
    args = parser.parse_args()
    root = Path(os.path.abspath(args.root))
    checks: list[dict[str, Any]] = []
    errors: list[str] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "status": "PASS" if ok else "FAIL", "detail": detail})
        if not ok:
            errors.append(detail)

    required = [
        "data/upstream-manifest.json",
        ".github/workflows/build-signed-msi.yml",
        "scripts/validate_inputs.py",
        "scripts/vt_hash_lookup.py",
        "scripts/check_secret_hygiene.py",
        "scripts/render_evidence_bundle.py",
    ]
    missing = [p for p in required if not (root / p).is_file()]
    record("required_files", not missing, "all required files present" if not missing else "missing: " + ", ".join(missing))

    workflow_path = root / ".github/workflows/build-signed-msi.yml"
    if workflow_path.is_file():
        wf_text = workflow_path.read_text(encoding="utf-8")
        uses_matches = re.findall(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", wf_text, flags=re.M)
        wf_errors: list[str] = []
        if not uses_matches:
            wf_errors.append("no uses: action references found in workflow")
        for ref in uses_matches:
            if "@" not in ref:
                wf_errors.append(f"unpinned action reference: {ref}")
                continue
            action_name, sha = ref.rsplit("@", 1)
            expected_sha = ACTION_PINS.get(action_name)
            if not expected_sha:
                wf_errors.append(f"action not in pinned manifest: {ref}")
            elif sha != expected_sha:
                wf_errors.append(f"workflow pin drift for {action_name}: expected {expected_sha}, got {sha}")
        # Check for expression injection inside run: blocks
        in_run = False
        run_indent = 0
        for lineno, line in enumerate(wf_text.splitlines(), 1):
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if in_run and stripped and indent <= run_indent:
                in_run = False
            if re.match(r"^(?:-\s*)?run:\s*", stripped):
                after = re.sub(r"^(?:-\s*)?run:\s*", "", stripped)
                if "${{" in after:
                    wf_errors.append(f"workflow line {lineno}: expression interpolation inside run:")
                in_run = after in {"|", ">", "|-", ">-"}
                run_indent = indent
            elif in_run and "${{" in line:
                wf_errors.append(f"workflow line {lineno}: expression interpolation inside run: block")
        record("workflow_action_pins", not wf_errors, "; ".join(wf_errors) or f"all {len(uses_matches)} workflow action references match manifest 40-char SHA pins with zero run: expression interpolation")

    manifest_path = root / "data/upstream-manifest.json"
    manifest: Any = None
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            upstream = manifest.get("upstream", {}) if isinstance(manifest, dict) else {}
            differences = [f"{k}: expected {v!r}, got {upstream.get(k)!r}" for k, v in PINNED.items() if upstream.get(k) != v]
            action_differences = [f"{k}: expected {v}, got {(manifest.get('actions') or {}).get(k)}" for k, v in ACTION_PINS.items() if (manifest.get("actions") or {}).get(k) != v]
            record("upstream_pins", not differences and not action_differences, "; ".join(differences + action_differences) or "upstream and action pins match")
            record("manifest_digest_shape", bool(HEX64.fullmatch(str(upstream.get("msi_sha256", "")))), "MSI SHA-256 is valid" if HEX64.fullmatch(str(upstream.get("msi_sha256", ""))) else "manifest MSI SHA-256 is malformed")
        except (OSError, json.JSONDecodeError) as exc:
            record("upstream_manifest_json", False, f"cannot parse upstream manifest: {exc}")

    for rel, validator in (("data/evidence.json", validate_evidence), ("data/reviews.json", validate_reviews)):
        path = root / rel
        if not path.exists():
            checks.append({"check": rel, "status": "WARN", "detail": "not present yet"})
            continue
        try:
            schema_errors = validator(json.loads(path.read_text(encoding="utf-8")))
            record(rel, not schema_errors, "; ".join(schema_errors) or "schema valid")
        except (OSError, json.JSONDecodeError) as exc:
            record(rel, False, f"cannot parse {rel}: {exc}")

    # Verify a locally supplied upstream MSI only when present; never download during validation.
    msi = root / "Freefall-windows-x64.msi"
    if msi.exists():
        good = msi.is_file() and msi.stat().st_size == PINNED["msi_size_bytes"] and sha256_file(msi) == PINNED["msi_sha256"]
        record("local_upstream_msi", good, "local MSI size and SHA-256 match upstream" if good else "local MSI size or SHA-256 differs from upstream")

    symlinks = []
    for base, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in dirs + files:
            candidate = Path(base) / name
            if candidate.is_symlink():
                symlinks.append(str(candidate.relative_to(root)))
    record("symlinks", not symlinks, "no symlinks found" if not symlinks else "symlinks: " + ", ".join(symlinks))
    result = {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(), "status": "FAIL" if errors else "PASS", "checks": checks, "errors": errors}
    print(json.dumps(result, indent=2))
    if args.json_out:
        json_path = Path(args.json_out)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
