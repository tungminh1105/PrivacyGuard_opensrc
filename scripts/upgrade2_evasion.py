"""Measured evasion checks for the current live rule-based detector.

These are controlled, local-only scenarios.  They are not claims about all
possible evasion; they document three concrete ways the present hard gates can
be bypassed and give the exact funnel counter that fired.
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.guard_service import RealtimeGuardService


def _run(events_builder, processes_builder) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="pg_evasion_", ignore_cleanup_errors=True) as td:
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
            for proc in processes_builder(now):
                service.store.upsert_process(proc)
            service.store.insert_events_batch(events_builder(now))
            alerts = service.scan_now(poll_sysmon=False)
            stats = dict(service.latest_scan_stats or {})
            return {
                "alerts": int(alerts),
                "windows_created": int(stats.get("windows_created", 0)),
                "not_direct_actor": int(stats.get("not_direct_actor", 0)),
                "no_causal": int(stats.get("no_causal", 0)),
                "bytes_below_min": int(stats.get("bytes_below_min", 0)),
                "no_sensitive_file": int(stats.get("no_sensitive_file", 0)),
                "score_below_threshold": int(stats.get("score_below_threshold", 0)),
            }
        finally:
            service.stop()


def _proc(now: float, key: str, pid: int, signed: bool, name: str) -> Dict[str, Any]:
    return {
        "proc_key": key,
        "pid": pid,
        "ppid": None,
        "name": name,
        "exe_path": f"C:\\Program Files\\{name}",
        "signed": 1 if signed else 0,
        "publisher": "Microsoft" if signed else "Unknown",
        "start_ts": now - 5,
    }


def main() -> int:
    results = {}

    def low_bytes_events(now: float):
        return [
            {"ts": now - 4, "pid": 9101, "ppid": None, "proc_key": "{evasion-low-bytes}",
             "type": "file_create", "path": r"C:\Users\test\Documents\hop_dong.docx", "source": "synthetic"},
            {"ts": now - 3, "pid": 9101, "ppid": None, "proc_key": "{evasion-low-bytes}",
             "type": "net_connect", "dest_ip": "127.0.0.1", "dest_port": 18901,
             "proto": "tcp", "nbytes": 900, "source": "synthetic"},
        ]

    results["low_bytes_900"] = {
        "description": "Keep the exfiltration below the 1,024-byte hard gate",
        **_run(low_bytes_events, lambda now: [_proc(now, "{evasion-low-bytes}", 9101, False, "python.exe")]),
    }

    def split_events(now: float):
        return [
            {"ts": now - 4, "pid": 9102, "ppid": None, "proc_key": "{evasion-file-actor}",
             "type": "file_create", "path": r"C:\Users\test\Documents\hop_dong_split.docx", "source": "synthetic"},
            {"ts": now - 3, "pid": 9103, "ppid": None, "proc_key": "{evasion-net-actor}",
             "type": "net_connect", "dest_ip": "127.0.0.1", "dest_port": 18902,
             "proto": "tcp", "nbytes": 4096, "source": "synthetic"},
        ]

    results["split_actor_no_parent"] = {
        "description": "FileCreate and NetworkConnect come from two unrelated processes",
        **_run(
            split_events,
            lambda now: [
                _proc(now, "{evasion-file-actor}", 9102, False, "python.exe"),
                _proc(now, "{evasion-net-actor}", 9103, False, "curl.exe"),
            ],
        ),
    }

    def net_only_events(now: float):
        return [
            {"ts": now - 3, "pid": 9104, "ppid": None, "proc_key": "{evasion-net-only}",
             "type": "net_connect", "dest_ip": "127.0.0.1", "dest_port": 18903,
             "proto": "tcp", "nbytes": 4096, "source": "synthetic"},
        ]

    results["net_only_no_filecreate"] = {
        "description": "Only a network flow; sensitive data already exists and no FileCreate is observed",
        **_run(net_only_events, lambda now: [_proc(now, "{evasion-net-only}", 9104, False, "curl.exe")]),
    }

    out = Path(r"D:\PrivacyGuard_Upgrade2_20261125\results\evasion.json")
    out.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(results, ensure_ascii=False, indent=2))
    print(f"saved {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
