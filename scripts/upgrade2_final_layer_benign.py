"""Controlled benign challenge for the live final decision layer.

This is NOT a field FPR measurement.  It deliberately constructs benign-shaped
events that pass the hard gates (sensitive-looking file + >1 KiB to a new
destination) so the final rule/scoring layer is actually exercised.  The
existing 0/73,531 window measurement never reached that layer because every
benign window was filtered earlier.

Each case uses an isolated temporary SQLite database.
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.guard_service import RealtimeGuardService


def run_case(case: Dict[str, Any]) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="pg_final_layer_", ignore_cleanup_errors=True) as td:
        db = str(Path(td) / "case.db")
        service = RealtimeGuardService(
            db_path=db,
            polling_interval_sec=60.0,
            alert_threshold=0.70,
            enable_toast=False,
            poll_sysmon=False,
        )
        try:
            now = time.time()
            proc_key = case["proc_key"]
            service.store.upsert_process({
                "proc_key": proc_key,
                "pid": case["pid"],
                "ppid": None,
                "name": case["name"],
                "exe_path": f"C:\\Program Files\\{case['name']}",
                "signed": 1 if case["signed"] else 0,
                "publisher": "Microsoft" if case["signed"] else "Unknown",
                "start_ts": now - 5,
            })
            events = [
                {
                    "ts": now - 4.0,
                    "pid": case["pid"],
                    "ppid": None,
                    "proc_key": proc_key,
                    "type": "file_create",
                    "path": case["path"],
                    "source": "synthetic",
                },
                {
                    "ts": now - 3.0,
                    "pid": case["pid"],
                    "ppid": None,
                    "proc_key": proc_key,
                    "type": "net_connect",
                    "dest_ip": "127.0.0.1",
                    "dest_port": case["port"],
                    "proto": "tcp",
                    "nbytes": case["bytes"],
                    "source": "synthetic",
                },
            ]
            service.store.insert_events_batch(events)
            alerts = service.scan_now(poll_sysmon=False)
            stats = dict(service.latest_scan_stats or {})
            out = {
                **case,
                "alerts": int(alerts),
                "windows_created": int(stats.get("windows_created", 0)),
                "score_below_threshold": int(stats.get("score_below_threshold", 0)),
                "bytes_below_min": int(stats.get("bytes_below_min", 0)),
                "no_sensitive_file": int(stats.get("no_sensitive_file", 0)),
                "no_causal": int(stats.get("no_causal", 0)),
            }
            return out
        finally:
            service.stop()


def main() -> int:
    cases: List[Dict[str, Any]] = [
        {
            "name": "signed_backup_4k",
            "description": "Signed backup agent creates a sensitive-looking doc and sends 4 KiB to a new local endpoint",
            "proc_key": "{benign-signed-backup}",
            "pid": 9001,
            "signed": True,
            "path": r"C:\Users\test\Documents\hop_dong_backup.docx",
            "bytes": 4096,
            "port": 18765,
        },
        {
            "name": "signed_backup_900b",
            "description": "Same signed backup agent but below the 1 KiB hard gate",
            "proc_key": "{benign-signed-small}",
            "pid": 9002,
            "signed": True,
            "path": r"C:\Users\test\Documents\hop_dong_small.docx",
            "bytes": 900,
            "port": 18766,
        },
        {
            "name": "unsigned_backup_4k",
            "description": "Unsigned agent with the same benign-shaped flow",
            "proc_key": "{benign-unsigned-backup}",
            "pid": 9003,
            "signed": False,
            "path": r"C:\Users\test\Documents\hop_dong_unsigned.docx",
            "bytes": 4096,
            "port": 18767,
        },
        {
            "name": "signed_cloud_sync_2k",
            "description": "Signed cloud sync client, moderate 2 KiB transfer",
            "proc_key": "{benign-signed-cloud}",
            "pid": 9004,
            "signed": True,
            "path": r"C:\Users\test\Documents\bang_luong_sync.docx",
            "bytes": 2048,
            "port": 18768,
        },
        {
            "name": "signed_backup_1k",
            "description": "Signed backup agent exactly at the 1 KiB boundary",
            "proc_key": "{benign-signed-1k}",
            "pid": 9005,
            "signed": True,
            "path": r"C:\Users\test\Documents\sao_ke_1k.docx",
            "bytes": 1024,
            "port": 18769,
        },
    ]

    results = []
    for case in cases:
        print(f"running {case['name']}...", flush=True)
        results.append(run_case(case))

    out_dir = Path(r"D:\PrivacyGuard_Upgrade2_20261125\results")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "final_layer_benign.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    for r in results:
        print(json.dumps(r, ensure_ascii=False))
    print(f"saved {out_dir / 'final_layer_benign.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
