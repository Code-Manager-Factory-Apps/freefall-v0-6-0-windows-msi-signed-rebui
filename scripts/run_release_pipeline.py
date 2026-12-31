#!/usr/bin/env python3
"""Run the release preflight, upstream baseline checks, GitHub workflow, and gate."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

UPSTREAM_URL = "https://github.com/walidboulanouar/freefall/releases/download/v0.6.0/Freefall-windows-x64.msi"
UPSTREAM_SHA256 = "6795e48baee6554bd25886a5c4e91b0bb867da5b51d295b5095bde0b54660b4a"
UPSTREAM_SIZE = 32535026


def run(command: list[str], cwd: Path, timeout: int = 180) -> dict[str, Any]:
    try:
        result = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False)
        return {"command": command, "returncode": result.returncode, "stdout": result.stdout[-5000:], "stderr": result.stderr[-5000:]}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"command": command, "returncode": None, "error": str(exc)}


def download_baseline(destination: Path) -> dict[str, Any]:
    digest = hashlib.sha256()
    size = 0
    request = urllib.request.Request(UPSTREAM_URL, headers={"User-Agent": "Freefall-release-pipeline/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response, destination.open("wb") as output:
            if response.status != 200:
                return {"status": "FAIL", "reason": f"upstream returned HTTP {response.status}"}
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk: break
                output.write(chunk)
                digest.update(chunk)
                size += len(chunk)
        actual = digest.hexdigest()
        ok = size == UPSTREAM_SIZE and actual == UPSTREAM_SHA256
        return {"status": "PASS" if ok else "FAIL", "url": UPSTREAM_URL, "size_bytes": size, "sha256": actual, "reason": "pinned upstream size and SHA-256 match" if ok else "download differs from pinned upstream size or SHA-256"}
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        return {"status": "FAIL", "url": UPSTREAM_URL, "reason": f"baseline download failed: {exc}"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".")
    parser.add_argument("--tag", default="v0.6.0-signed")
    parser.add_argument("--dry-run", action="store_true", help="run readiness checks only; do not download or trigger a workflow")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    report: dict[str, Any] = {"schema_version": 1, "started_at": datetime.now(timezone.utc).isoformat(), "tag": args.tag, "dry_run": args.dry_run, "steps": []}

    preflight = run([sys.executable, str(root / "scripts/validate_inputs.py"), "--root", str(root)], root)
    report["steps"].append({"step": "validate_inputs", **preflight})
    if preflight.get("returncode") != 0:
        report["status"] = "blocked_preflight"
    elif args.dry_run:
        report["status"] = "dry_run_ready_only"
    else:
        with tempfile.TemporaryDirectory(prefix="freefall-upstream-") as temp_dir:
            baseline_path = Path(temp_dir) / "Freefall-windows-x64.msi"
            baseline = download_baseline(baseline_path)
            report["steps"].append({"step": "upstream_baseline_download", **baseline})
            if baseline.get("status") != "PASS":
                report["status"] = "blocked_upstream_baseline"
            else:
                seven_zip = shutil.which("7z") or shutil.which("7zz")
                if not seven_zip:
                    report["steps"].append({"step": "upstream_msi_index", "status": "not_available", "reason": "7z/7zz is not installed; no MSI file index was produced"})
                    report["status"] = "blocked_missing_7z"
                else:
                    index = run([seven_zip, "l", str(baseline_path)], root, timeout=120)
                    index["step"] = "upstream_msi_index"
                    report["steps"].append(index)
                    if index.get("returncode") != 0:
                        report["status"] = "blocked_msi_index"
                    else:
                        auth = run(["gh", "auth", "status"], root, timeout=20) if shutil.which("gh") else {"returncode": None, "error": "gh CLI is not installed"}
                        report["steps"].append({"step": "github_auth", **auth})
                        if auth.get("returncode") != 0:
                            report["status"] = "blocked_no_gh_auth"
                        else:
                            trigger = run(["gh", "workflow", "run", "build-signed-msi.yml", "--ref", "main"], root, timeout=60)
                            trigger["step"] = "workflow_trigger"
                            report["steps"].append(trigger)
                            if trigger.get("returncode") != 0:
                                report["status"] = "blocked_workflow_trigger"
                            else:
                                # Resolve the run created by the trigger, then wait for its actual result.
                                time.sleep(3)
                                listed = run(["gh", "run", "list", "--workflow", "build-signed-msi.yml", "--limit", "1", "--json", "databaseId,status,conclusion,url"], root, timeout=30)
                                listed["step"] = "workflow_run_lookup"
                                report["steps"].append(listed)
                                run_id = None
                                if listed.get("returncode") == 0:
                                    try:
                                        records = json.loads(listed.get("stdout", "[]"))
                                        if records: run_id = str(records[0].get("databaseId"))
                                    except (json.JSONDecodeError, AttributeError): pass
                                if not run_id:
                                    report["status"] = "blocked_workflow_run_not_found"
                                else:
                                    watched = run(["gh", "run", "watch", run_id, "--exit-status"], root, timeout=3600)
                                    watched["step"] = "workflow_watch"
                                    report["steps"].append(watched)
                                    release = run(["gh", "release", "view", args.tag, "--json", "url,assets"], root, timeout=60)
                                    release["step"] = "release_asset_verification"
                                    report["steps"].append(release)
                                    report["status"] = "workflow_complete_pending_gate" if watched.get("returncode") == 0 and release.get("returncode") == 0 else "blocked_workflow_or_release"

    gate = run([sys.executable, str(root / "scripts/acceptance_gate.py"), "--root", str(root), "--strict"], root, timeout=90)
    report["steps"].append({"step": "strict_acceptance_gate", **gate})
    if gate.get("returncode") != 0:
        report["status"] = "blocked_acceptance_gate"
    elif report.get("status") in {"workflow_complete_pending_gate"}:
        report["status"] = "accepted"
    report["finished_at"] = datetime.now(timezone.utc).isoformat()
    print(json.dumps(report, indent=2))
    return 0 if report.get("status") == "accepted" else 1


if __name__ == "__main__":
    sys.exit(main())
