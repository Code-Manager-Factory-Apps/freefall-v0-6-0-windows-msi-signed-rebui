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


UPSTREAM_SHA256 = "6795e48baee6554bd25886a5c4e91b0bb867da5b51d295b5095bde0b54660b4a"


def live_msi(url: str) -> tuple[bool, str, int | None, str | None]:
    if not url or not url.lower().split("?", 1)[0].endswith(".msi"):
        return False, "release MSI URL is missing or does not end in .msi", None, None
    request = urllib.request.Request(url, method="GET", headers={"User-Agent": "Freefall-release-acceptance/1.0"})
    try:
        digest = hashlib.sha256()
        size = 0
        with urllib.request.urlopen(request, timeout=120) as response:
            status = response.status
            if status != 200:
                return False, f"HTTP {status} downloading release MSI (requires HTTP 200)", None, None
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
                size += len(chunk)
        actual_sha = digest.hexdigest()
        ok = size > 20_000_000
        return ok, f"HTTP {status}; downloaded {size} bytes; live SHA-256={actual_sha} (requires HTTP 200 and >20,000,000 bytes)", size, actual_sha
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        return False, f"live MSI download failed: {exc}", None, None


def verify_signature_entry(sig: Any, label: str, expected_thumb: str | None = None, require_signed: bool = False) -> tuple[bool, str]:
    if not isinstance(sig, dict):
        return False, f"{label} signature record missing"
    if require_signed and sig.get("signed") is not True:
        return False, f"{label} must be marked signed=true"
    sig_status = str(sig.get("authenticode_status", "")).strip().lower()
    signer = str(sig.get("signer_subject") or "").strip()
    auth_out = str(sig.get("get_authenticode_output") or "").strip()
    signtool_exit = sig.get("signtool_verify_exit")
    signtool_out = str(sig.get("signtool_verify_output") or "").strip()
    thumb = str(sig.get("thumbprint") or "").strip().lower()
    problems: list[str] = []
    if sig_status not in {"valid", "validsignature", "valid signature"}:
        problems.append(f"authenticode_status={sig_status or 'missing'}")
    if not signer:
        problems.append("signer_subject missing")
    if not auth_out:
        problems.append("Get-AuthenticodeSignature transcript missing")
    if signtool_exit != 0:
        problems.append(f"signtool_verify_exit={signtool_exit!r}")
    if not signtool_out:
        problems.append("signtool verify /pa /v transcript missing")
    if expected_thumb and thumb != expected_thumb:
        problems.append(f"thumbprint mismatch ({thumb or 'missing'} != {expected_thumb})")
    if problems:
        return False, f"{label}: " + "; ".join(problems)
    return True, f"{label}: PowerShell Authenticode and signtool verify /pa /v transcripts pass with signer recorded"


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
    live_ok, detail, live_size, live_sha = live_msi(str(url or ""))
    add(checks, "live_release_msi", live_ok, detail)

    verified = bool(release.get("msi_verified")) and bool(release.get("sha256_match"))
    expected_hash = str(release.get("msi_sha256") or release.get("expected_sha256") or "").lower()
    downloaded_hash = str(release.get("downloaded_sha256", "")).lower()
    expected_size = release.get("msi_size_bytes")
    size_matches = expected_size is not None and live_size is not None and int(expected_size) == int(live_size)
    hash_ok = (
        live_ok
        and bool(re.fullmatch(r"[0-9a-f]{64}", expected_hash))
        and expected_hash == downloaded_hash
        and live_sha == expected_hash
        and size_matches
        and verified
    )
    add(
        checks,
        "release_sha256",
        hash_ok,
        "live downloaded MSI bytes and size match recorded SHA-256" if hash_ok else "must download release MSI bytes and match recorded SHA-256, downloaded_sha256, and msi_size_bytes",
    )

    cert = evidence.get("certificate", {}) if isinstance(evidence, dict) else {}
    cert_thumb = str(cert.get("thumbprint_sha1") or "").strip().lower() if isinstance(cert, dict) else ""
    cert_sha256 = str(cert.get("sha256_fingerprint") or "").strip().lower() if isinstance(cert, dict) else ""
    cer_path = str(cert.get("public_cer_path") or "").strip() if isinstance(cert, dict) else ""
    pem_path = str(cert.get("public_pem_path") or "").strip() if isinstance(cert, dict) else ""
    cert_files_ok = (
        bool(cer_path and (root / cer_path).is_file())
        and bool(pem_path and (root / pem_path).is_file())
        and bool(cert.get("subject"))
        and bool(re.fullmatch(r"[0-9a-f]{40}", cert_thumb))
        and bool(re.fullmatch(r"[0-9a-f]{64}", cert_sha256))
    )
    add(
        checks,
        "public_certificate",
        cert_files_ok,
        "published public .cer/.pem files and SHA-1/SHA-256 fingerprints verified" if cert_files_ok else "published .cer/.pem files and signer subject + SHA-1/SHA-256 fingerprints are required",
    )

    signatures = evidence.get("signatures", {}) if isinstance(evidence, dict) else {}
    msi_sig_ok, msi_sig_detail = verify_signature_entry(signatures.get("msi") if isinstance(signatures, dict) else None, "msi", cert_thumb or None, require_signed=False)
    add(checks, "authenticode_msi", msi_sig_ok, msi_sig_detail)
    client_sig_ok, client_sig_detail = verify_signature_entry(signatures.get("client_exe") if isinstance(signatures, dict) else None, "client_exe", cert_thumb or None, require_signed=True)
    add(checks, "authenticode_client_exe", client_sig_ok, client_sig_detail)

    diff = evidence.get("content_diff", {}) if isinstance(evidence, dict) else {}
    raw_added = diff.get("added_files")
    raw_removed = diff.get("removed_files")
    raw_modified = diff.get("modified_files")
    extracted = diff.get("extracted_files")
    total_files = diff.get("total_files")
    added = len(raw_added) if isinstance(raw_added, list) else -1
    removed = len(raw_removed) if isinstance(raw_removed, list) else -1
    extracted_ok = isinstance(extracted, list) and len(extracted) > 0 and total_files == len(extracted)
    modified_ok = isinstance(raw_modified, list) and (len(raw_modified) == 0 or diff.get("client_signing_only_verified") is True)
    diff_ok = (
        added == 0
        and removed == 0
        and extracted_ok
        and modified_ok
        and str(diff.get("status", "")).lower() in {"pass", "clean", "success", "verified"}
    )
    add(
        checks,
        "content_diff",
        diff_ok,
        f"extracted listing ({len(extracted) if isinstance(extracted, list) else 0} files) matches upstream with 0 unexpected changes and verified client signing-only delta"
        if diff_ok
        else f"diff must pass with non-empty extracted_files matching total_files, 0 added/removed, and client_signing_only_verified=true; recorded status={diff.get('status')!r}, total_files={total_files!r}, extracted={len(extracted) if isinstance(extracted, list) else 0}",
    )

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
        if ok and tool == "virustotal":
            lookup_url = str(row.get("lookup_url") or "")
            if UPSTREAM_SHA256 in lookup_url.lower():
                ok = False
                reason = "VirusTotal lookup_url targets upstream MSI hash instead of rebuilt signed MSI"
            elif lookup_url and expected_hash and expected_hash not in lookup_url.lower():
                ok = False
                reason = "VirusTotal lookup_url does not match rebuilt signed MSI SHA-256"
        add(checks, f"scan:{tool}", ok, f"status={status or 'missing'}" + (f"; reason={reason}" if reason else "") if ok else (reason or "scan row needs a pass/clean result or an unavailable status with a reason"))

    review_checks(load_json(root / "data/reviews.json", "reviews_json", checks), checks, root)
    hygiene = evidence.get("secret_hygiene", {}) if isinstance(evidence, dict) else {}
    violations = hygiene.get("violations") if isinstance(hygiene, dict) else None
    symlinks = hygiene.get("symlinks") if isinstance(hygiene, dict) else None
    hygiene_ok = str(hygiene.get("status", "")).lower() in {"pass", "clean", "success"} and isinstance(violations, list) and not violations and isinstance(symlinks, list) and not symlinks
    add(checks, "secret_hygiene", hygiene_ok, "zero hygiene violations and symlinks recorded" if hygiene_ok else "secret_hygiene must pass with empty violations and symlinks arrays")
    cleanup = evidence.get("build_cleanup", {}) if isinstance(evidence, dict) else {}
    cleanup_ok = isinstance(cleanup, dict) and cleanup.get("verified") is True and not cleanup.get("errors")
    add(checks, "signing_key_cleanup", cleanup_ok, "runner private key and temporary workspace cleanup verified" if cleanup_ok else "verified signing key and workspace cleanup record is required")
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
