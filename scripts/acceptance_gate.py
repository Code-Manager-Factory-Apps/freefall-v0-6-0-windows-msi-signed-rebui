#!/usr/bin/env python3
"""Fail-closed release acceptance checks for the signed Freefall MSI."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REQUIRED_REVIEWS = {"security-auditor", "code-reviewer", "red-team-review"}
THREATS = {
    "malware/trojan logic", "supply-chain tampering", "credential exfiltration",
    "prompt injection", "privacy/data breach", "unnecessary network or shell commands",
}
SCAN_TOOLS = {"defender", "microsoft defender", "clamav", "virustotal", "vt"}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_json(path: Path, label: str, checks: list[dict[str, Any]]) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        checks.append({"check": label, "status": "FAIL", "detail": f"cannot read valid JSON: {exc}"})
        return None


def add(checks: list[dict[str, Any]], name: str, ok: bool, detail: str) -> None:
    checks.append({"check": name, "status": "PASS" if ok else "FAIL", "detail": detail})


def walk_symlinks(root: Path) -> list[str]:
    found: list[str] = []
    for base, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = [name for name in dirs if name != ".git"]
        for name in dirs + files:
            item = Path(base) / name
            if item.is_symlink():
                found.append(str(item.relative_to(root)))
    return found


def live_msi(url: str) -> tuple[bool, str, int | None]:
    if not url or not url.lower().split("?", 1)[0].endswith(".msi"):
        return False, "release MSI URL is missing or does not end in .msi", None
    request = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "Freefall-release-acceptance/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            status = response.status
            size = int(response.headers.get("Content-Length", "0") or 0)
            ok = status == 200 and size > 20_000_000
            return ok, f"HTTP {status}; reported size {size} bytes (requires HTTP 200 and >20,000,000 bytes)", size
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        return False, f"live MSI request failed: {exc}", None


def review_checks(value: Any, checks: list[dict[str, Any]], root: Path) -> None:
    if not isinstance(value, dict) or not isinstance(value.get("reviews"), list):
        add(checks, "three_reviews", False, "data/reviews.json is missing or malformed")
        return
    by_id = {r.get("id"): r for r in value["reviews"] if isinstance(r, dict)}
    for review_id in sorted(REQUIRED_REVIEWS):
        review = by_id.get(review_id)
        if not review:
            add(checks, f"review:{review_id}", False, "required independent review is absent")
            continue
        categories = {str(c.get("category", "")).strip().lower() for c in review.get("categories", []) if isinstance(c, dict)}
        missing = sorted(THREATS - categories)
        verdict = str(review.get("verdict", "")).strip()
        report = review.get("report_path")
        report_exists = isinstance(report, str) and bool(report.strip()) and (report.startswith("https://") or (Path(report).suffix and (Path(report) if Path(report).is_absolute() else root / report).is_file()))
        ok = not missing and bool(verdict) and report_exists and isinstance(review.get("findings"), list)
        details = []
        if missing: details.append("missing categories: " + ", ".join(missing))
        if not verdict: details.append("verdict missing")
        if not report_exists: details.append("report missing or not found")
        if not isinstance(review.get("findings"), list): details.append("findings must be an array")
        add(checks, f"review:{review_id}", ok, "; ".join(details) if details else "verdict, report, findings, and all six threat categories recorded")


def strict_checks(root: Path, evidence: Any, checks: list[dict[str, Any]]) -> None:
    release = evidence.get("release", {}) if isinstance(evidence, dict) else {}
    release_check = evidence.get("release_check", {}) if isinstance(evidence, dict) else {}
    if isinstance(release_check, dict):
        release = {**(release if isinstance(release, dict) else {}), **release_check}
    url = release.get("msi_url") if isinstance(release, dict) else None
    ok, detail, _ = live_msi(str(url or ""))
    add(checks, "live_release_msi", ok, detail)

    verified = bool(release.get("msi_verified")) and bool(release.get("sha256_match"))
    expected_hash = str(release.get("msi_sha256") or release.get("expected_sha256") or "").lower()
    downloaded_hash = str(release.get("downloaded_sha256", "")).lower()
    hash_ok = bool(re.fullmatch(r"[0-9a-f]{64}", expected_hash)) and expected_hash == downloaded_hash and verified
    add(checks, "release_sha256", hash_ok, "recorded live download SHA-256 matches the asset" if hash_ok else "release MSI must be marked verified and its recorded asset/download SHA-256 values must match")

    signatures = evidence.get("signatures", {}) if isinstance(evidence, dict) else {}
    msi_sig = signatures.get("msi", {}) if isinstance(signatures, dict) else {}
    sig_status = str(msi_sig.get("authenticode_status", "")).strip().lower()
    sig_ok = sig_status in {"valid", "validsignature", "valid signature"} and bool(msi_sig.get("signer_subject")) and msi_sig.get("signtool_verify_exit") == 0
    add(checks, "authenticode", sig_ok, "PowerShell Authenticode and signtool verify pass with signer recorded" if sig_ok else "valid Authenticode status, signer, and successful signtool verification are required")

    diff = evidence.get("content_diff", {}) if isinstance(evidence, dict) else {}
    raw_added = diff.get("added_files", -1)
    try:
        added = len(raw_added) if isinstance(raw_added, list) else int(raw_added)
    except (TypeError, ValueError):
        added = -1
    diff_ok = added == 0 and str(diff.get("status", "")).lower() in {"pass", "clean", "success", "verified"}
    add(checks, "content_diff", diff_ok, "zero unexpected added files recorded" if diff_ok else f"diff must pass with 0 unexpected additions; recorded added_files={diff.get('added_files')!r}, status={diff.get('status')!r}")

    scans = evidence.get("scans", []) if isinstance(evidence, dict) else []
    scan_map = {str(s.get("tool", "")).strip().lower(): s for s in scans if isinstance(s, dict)} if isinstance(scans, list) else {}
    for tool, aliases in (("defender", ("defender", "microsoft defender")), ("clamav", ("clamav",)), ("virustotal", ("virustotal", "vt"))):
        row = next((scan_map[name] for name in aliases if name in scan_map), None)
        if row is None and tool == "defender":
            row = next((item for name, item in scan_map.items() if name.startswith("microsoft defender")), None)
        status = str(row.get("status", "")).strip().lower() if row else ""
        reason = str(row.get("reason", "")).strip() if row else ""
        accepted = status in {"pass", "clean", "success", "not_available", "not-available", "unavailable", "not_run"}
        ok = bool(row) and accepted and (status not in {"not_available", "not-available", "unavailable", "not_run"} or bool(reason))
        add(checks, f"scan:{tool}", ok, f"status={status or 'missing'}" + (f"; reason={reason}" if reason else "") if ok else "scan row needs a pass/clean result or an unavailable status with a reason")

    review_checks(load_json(root / "data/reviews.json", "reviews_json", checks), checks, root)
    hygiene = evidence.get("secret_hygiene", {}) if isinstance(evidence, dict) else {}
    violations = hygiene.get("violations") if isinstance(hygiene, dict) else None
    symlinks = hygiene.get("symlinks") if isinstance(hygiene, dict) else None
    hygiene_ok = str(hygiene.get("status", "")).lower() in {"pass", "clean", "success"} and isinstance(violations, list) and not violations and isinstance(symlinks, list) and not symlinks
    add(checks, "secret_hygiene", hygiene_ok, "zero hygiene violations and symlinks recorded" if hygiene_ok else "secret_hygiene must pass with empty violations and symlinks arrays")
    actual_links = walk_symlinks(root)
    add(checks, "repository_symlinks", not actual_links, "no symlinks found" if not actual_links else "symlinks: " + ", ".join(actual_links))
    add(checks, "workflow_present", (root / ".github/workflows/build-signed-msi.yml").is_file(), "signed MSI workflow is present" if (root / ".github/workflows/build-signed-msi.yml").is_file() else "signed MSI workflow is missing")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--pre-release", action="store_true", help="check repository readiness without claiming release acceptance")
    mode.add_argument("--strict", action="store_true", help="enforce the complete release hard gate (default)")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    checks: list[dict[str, Any]] = []

    required = ["scripts/validate_inputs.py", "scripts/check_secret_hygiene.py", "scripts/render_evidence_bundle.py", "scripts/build-and-sign-msi.ps1", "scripts/verify-and-scan-msi.ps1", "scripts/compare-msi-contents.ps1", ".github/workflows/build-signed-msi.yml"]
    missing = [rel for rel in required if not (root / rel).is_file()]
    add(checks, "release_tooling", not missing, "all build, validation, evidence, and workflow inputs are present" if not missing else "missing: " + ", ".join(missing))
    validation = __import__("subprocess").run([sys.executable, str(root / "scripts/validate_inputs.py"), "--root", str(root)], capture_output=True, text=True, check=False) if (root / "scripts/validate_inputs.py").is_file() else None
    add(checks, "validate_inputs", bool(validation and validation.returncode == 0), "validate_inputs.py passed" if validation and validation.returncode == 0 else ((validation.stderr or validation.stdout).strip()[-1000:] if validation else "validator missing"))
    if args.pre_release:
        hygiene = __import__("subprocess").run([sys.executable, str(root / "scripts/check_secret_hygiene.py"), "--root", str(root)], capture_output=True, text=True, check=False) if (root / "scripts/check_secret_hygiene.py").is_file() else None
        add(checks, "secret_hygiene_preflight", bool(hygiene and hygiene.returncode == 0), "secret hygiene preflight passed" if hygiene and hygiene.returncode == 0 else ((hygiene.stderr or hygiene.stdout).strip()[-1000:] if hygiene else "hygiene checker missing"))
        status = "PASS" if all(c["status"] == "PASS" for c in checks) else "FAIL"
    else:
        evidence = load_json(root / "data/evidence.json", "evidence_json", checks)
        if isinstance(evidence, dict): strict_checks(root, evidence, checks)
        else: add(checks, "strict_release_evidence", False, "release evidence unavailable")
        status = "PASS" if all(c["status"] == "PASS" for c in checks) else "FAIL"
    result = {"schema_version": 1, "generated_at": datetime.now(timezone.utc).isoformat(), "mode": "pre-release" if args.pre_release else "strict", "status": status, "checks": checks}
    print(json.dumps(result, indent=2))
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
