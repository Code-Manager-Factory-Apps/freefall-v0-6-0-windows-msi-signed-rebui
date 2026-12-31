#!/usr/bin/env python3
"""Look up an SHA-256 digest with VirusTotal v3 when an API key is available."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

API_ROOT = "https://www.virustotal.com/api/v3/files/"
GUI_ROOT = "https://www.virustotal.com/gui/file/"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    digest = args.sha256.lower()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        parser.error("--sha256 must be exactly 64 hexadecimal characters")
    result: dict[str, Any] = {
        "tool": "VirusTotal", "sha256": digest, "checked_at": datetime.now(timezone.utc).isoformat(),
        "lookup_url": GUI_ROOT + digest,
    }
    key = os.environ.get("VT_API_KEY", "").strip()
    if not key:
        result.update(status="not_available", reason="VT_API_KEY is not set; no VirusTotal API request was made")
    else:
        request = urllib.request.Request(API_ROOT + digest, headers={"x-apikey": key, "Accept": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                payload = json.loads(response.read().decode("utf-8"))
            attrs = payload.get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            result.update(status=("malicious" if malicious else "suspicious" if suspicious else "clean"),
                          reason="VirusTotal hash report retrieved", analysis_stats=stats,
                          engine_version=attrs.get("reputation"), permalink=result["lookup_url"])
        except urllib.error.HTTPError as exc:
            # 404 means the digest is not in VT; authentication/rate limit errors are recorded honestly.
            reason = "hash not present in VirusTotal" if exc.code == 404 else f"VirusTotal HTTP {exc.code}: {exc.reason}"
            result.update(status="not_available", reason=reason)
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            result.update(status="not_available", reason=f"VirusTotal request failed: {type(exc).__name__}: {exc}")
    Path(args.out).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
