"""Shared UI helper functions for PrivacyGuard Dashboard and System Tray.

Handles:
- Unified 0-100 alert normalization across ANTI_SCAM and DATA_EXFIL categories
- Legacy alert fallback formatting for older DB records
- Real-time alert loading strictly from SQLite (never mixing ground_truth.csv)
- Safe one-click Anti-Scam demo trigger for end-users and judges
- Alert review/acknowledgement updates
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import time
from datetime import datetime
from typing import Any, Dict, List, Optional

from core.explain import format_bytes_human, sanitize_user_path
from core.paths import get_default_config_path, get_default_db_path, resolve_path

logger = logging.getLogger(__name__)


def _clamp_score_100(val: float) -> float:
    return round(max(0.0, min(100.0, float(val))), 1)


def severity_from_score_100(score_100: float) -> str:
    s = float(score_100)
    if s < 40.0:
        return "Thấp"
    if s < 65.0:
        return "Trung bình"
    if s < 85.0:
        return "Cao"
    return "Nghiêm trọng"


def normalize_alert_for_ui(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize an alert row or evidence dict into a unified 0-100 UI schema.

    Priority for score (0-100):
    1. If ANTI_SCAM: prefer evidence["score"] (or score_100), else raw["score"] * 100
    2. If DATA_EXFIL: convert raw["score"] (0.0-1.0) * 100 (or keep if > 1.0)
    """
    ev_raw = raw.get("evidence")
    if isinstance(ev_raw, str):
        try:
            ev = json.loads(ev_raw) if ev_raw.strip() else {}
        except Exception:
            ev = {}
    elif isinstance(ev_raw, dict):
        ev = dict(ev_raw)
    else:
        ev = dict(raw)

    detector = str(raw.get("detector") or ev.get("detector") or "RuleBased")
    category = str(ev.get("category") or raw.get("category") or "").strip().upper()
    if not category:
        if detector == "AntiScamEngine" or ev.get("scam_type"):
            category = "ANTI_SCAM"
        else:
            category = "DATA_EXFIL"

    # Compute unified 0-100 score
    if category == "ANTI_SCAM":
        if ev.get("score") is not None:
            sc_val = float(ev["score"])
            score_100 = _clamp_score_100(sc_val * 100.0 if sc_val <= 1.0 and raw.get("score") is not None and float(raw.get("score", 0)) == sc_val else sc_val)
        elif ev.get("score_100") is not None:
            score_100 = _clamp_score_100(float(ev["score_100"]))
        else:
            raw_sc = float(raw.get("score") or 0.0)
            score_100 = _clamp_score_100(raw_sc * 100.0 if raw_sc <= 1.0 else raw_sc)
    else:
        raw_sc = raw.get("score")
        if raw_sc is None:
            raw_sc = ev.get("score", 0.0)
        sc_float = float(raw_sc or 0.0)
        score_100 = _clamp_score_100(sc_float * 100.0 if sc_float <= 1.0 else sc_float)

    severity = str(raw.get("severity") or ev.get("severity") or ev.get("risk_level") or "").strip()
    if severity not in {"Thấp", "Trung bình", "Cao", "Nghiêm trọng"}:
        severity = severity_from_score_100(score_100)

    proc_name = str(ev.get("proc_name") or raw.get("proc_name") or "Ứng dụng")
    pid = ev.get("pid") if ev.get("pid") is not None else raw.get("pid", "N/A")
    dest_str = str(ev.get("dest_str") or raw.get("dest_str") or "")
    bytes_sent = int(ev.get("bytes_sent") or raw.get("bytes_sent") or 0)
    bytes_formatted = str(ev.get("bytes_formatted") or format_bytes_human(bytes_sent))
    sensitive_files = [
        sanitize_user_path(str(f))
        for f in (ev.get("sensitive_files") or raw.get("sensitive_files") or [])
        if f
    ]

    if category == "ANTI_SCAM":
        default_title = "Cảnh báo nguy cơ lừa đảo"
        default_summary = "Hệ thống phát hiện dấu hiệu lừa đảo trực tuyến hoặc tải tệp giả mạo."
        default_action = "Không mở tệp lạ, không nhập mật khẩu hoặc mã OTP."
    else:
        default_title = f"Cảnh báo: {proc_name} gửi dữ liệu ra ngoài"
        if bytes_sent > 0 and dest_str:
            default_summary = (
                f"Ứng dụng {proc_name} vừa gửi {bytes_formatted} dữ liệu tới {dest_str} "
                f"sau khi truy cập tệp quan trọng."
            )
        else:
            default_summary = ev.get("headline") or f"Ứng dụng {proc_name} có dấu hiệu truyền dữ liệu bất thường."
        default_action = "Đóng ứng dụng đáng ngờ và kiểm tra lại kết nối mạng."

    user_title = str(ev.get("user_title") or ev.get("headline") or default_title)
    user_summary = str(ev.get("user_summary") or ev.get("narrative") or default_summary)
    recommended_action = str(ev.get("recommended_action") or ev.get("advice") or default_action)

    ts_val = float(raw.get("ts") or ev.get("ts") or time.time())
    timestamp_str = str(ev.get("timestamp") or datetime.fromtimestamp(ts_val).strftime("%Y-%m-%d %H:%M:%S"))
    status = str(raw.get("status") or ev.get("status") or "new").strip().lower()

    exe_path = str(ev.get("exe_path") or "")
    firewall_cmd = ev.get("suggested_firewall_rule")
    if not firewall_cmd and exe_path:
        firewall_cmd = (
            f'netsh advfirewall firewall add rule name="PrivacyGuard Block {proc_name}" '
            f'dir=out action=block program="{exe_path}"'
        )

    return {
        "alert_id": raw.get("id") or ev.get("alert_id"),
        "ts": ts_val,
        "timestamp": timestamp_str,
        "proc_key": str(raw.get("proc_key") or ev.get("proc_key") or "unknown"),
        "proc_name": proc_name,
        "pid": pid,
        "exe_path": exe_path,
        "detector": detector,
        "category": category,
        "scam_type": ev.get("scam_type"),
        "score_100": score_100,
        "score": round(score_100 / 100.0, 4),
        "severity": severity,
        "risk_level": severity,
        "status": status,
        "user_title": user_title,
        "user_summary": user_summary,
        "recommended_action": recommended_action,
        "dest_str": dest_str,
        "bytes_sent": bytes_sent,
        "bytes_formatted": bytes_formatted,
        "sensitive_files": sensitive_files,
        "sample_files_summary": ev.get("sample_files_summary") or (
            ", ".join(os.path.basename(f) for f in sensitive_files[:3]) if sensitive_files else ""
        ),
        "has_causal_flow": bool(ev.get("has_causal_flow", False)),
        "causal_chain": ev.get("causal_chain") or [],
        "contributing_factors": ev.get("contributing_factors") or [],
        "suggested_firewall_rule": firewall_cmd or "",
        "scenario_name": ev.get("scenario_name") or (
            "Chống lừa đảo thời gian thực" if category == "ANTI_SCAM" else "Giám sát rò rỉ dữ liệu"
        ),
        "raw_evidence": ev,
    }


def load_realtime_alerts(
    db_path: Optional[str] = None,
    limit: int = 50,
) -> List[Dict[str, Any]]:
    """Load real-time alerts strictly from SQLite `alerts` table (never ground_truth.csv)."""
    target_db = db_path or get_default_db_path()
    if not target_db or not os.path.exists(target_db):
        return []

    alerts: List[Dict[str, Any]] = []
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = sqlite3.connect(target_db, timeout=3.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=3000;")
        cur = conn.cursor()
        cur.execute(
            "SELECT id, ts, proc_key, detector, score, severity, evidence, status "
            "FROM alerts ORDER BY id DESC LIMIT ?",
            (int(limit),),
        )
        for row in cur.fetchall():
            try:
                alerts.append(normalize_alert_for_ui(dict(row)))
            except Exception as exc:
                logger.debug("Skipping malformed alert row: %s", exc)
    except Exception as exc:
        logger.warning("Failed reading realtime alerts from %s: %s", target_db, exc)
    finally:
        if conn is not None:
            conn.close()
    return alerts


def mark_alerts_reviewed(db_path: Optional[str] = None) -> int:
    """Mark all 'new' alerts as 'reviewed' in SQLite."""
    target_db = db_path or get_default_db_path()
    if not target_db or not os.path.exists(target_db):
        return 0
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = sqlite3.connect(target_db)
        with conn:
            cur = conn.execute("UPDATE alerts SET status = 'reviewed' WHERE status = 'new'")
            return int(cur.rowcount or 0)
    except Exception as exc:
        logger.warning("Failed marking alerts reviewed: %s", exc)
        return 0
    finally:
        if conn is not None:
            conn.close()


def run_safe_anti_scam_demo(
    db_path: Optional[str] = None,
    config_path: Optional[str] = None,
    enable_toast: bool = True,
) -> int:
    """Safely trigger a synthetic Anti-Scam detection scenario and persist alerts.

    Creates only harmless text files in data/FakeDocuments and never executes
    any external binary or network payload.
    """
    from core.guard_service import RealtimeGuardService

    target_db = db_path or get_default_db_path()
    target_cfg = config_path or get_default_config_path()

    docs_dir = resolve_path(os.path.join("data", "FakeDocuments"))
    os.makedirs(docs_dir, exist_ok=True)
    sample_file = os.path.join(docs_dir, "VNeID_CapNhat_2026.exe")
    with open(sample_file, "w", encoding="ascii") as fh:
        fh.write("PRIVACYGUARD SAFE TEST FILE - NOT AN EXECUTABLE.\n")

    now = time.time()
    run_id = f"ui-scam-demo-{int(now * 1000)}"
    service = RealtimeGuardService(
        db_path=target_db,
        config_path=target_cfg,
        enable_toast=enable_toast,
        poll_sysmon=False,
    )
    service._monitoring_since = now - 300.0
    try:
        browser_pk = "{" + run_id + "-browser}"
        browser_pid = 43001
        service.store.upsert_process({
            "proc_key": browser_pk,
            "pid": browser_pid,
            "ppid": 40000,
            "name": "chrome.exe",
            "exe_path": "chrome.exe",
            "signed": 1,
            "publisher": "Google",
            "start_ts": now - 30.0,
            "end_ts": None,
        })
        service.store.insert_events_batch([{
            "ts": now - 20.0,
            "pid": browser_pid,
            "ppid": 40000,
            "proc_key": browser_pk,
            "type": "dns_query",
            "path": "dichvucong-vneid.xyz",
            "dest_ip": None,
            "dest_port": 53,
            "proto": "dns",
            "nbytes": 0,
            "source": "sysmon",
            "extra_json": {
                "query_name": "dichvucong-vneid.xyz",
                "query_results": "",
                "query_status": "0",
                "image": "chrome.exe",
            },
        }])
        service.store.upsert_file_zone({
            "path": sample_file,
            "host_domain": "dichvucong-vneid.xyz",
            "referrer_domain": "dichvucong-vneid.xyz",
            "zone_id": "3",
            "proc_key": browser_pk,
            "ts": now - 15.0,
        })
        service.store.insert_events_batch([{
            "ts": now - 15.0,
            "pid": browser_pid,
            "ppid": 40000,
            "proc_key": browser_pk,
            "type": "file_create",
            "path": sample_file,
            "dest_ip": None,
            "dest_port": None,
            "proto": None,
            "nbytes": 0,
            "source": "sysmon",
            "extra_json": {
                "zone": {
                    "host_domain": "dichvucong-vneid.xyz",
                    "referrer_domain": "dichvucong-vneid.xyz",
                    "zone_id": "3",
                }
            },
        }])
        remote_pk = "{" + run_id + "-remote}"
        remote_pid = 43002
        remote_exe = os.path.join(docs_dir, "UltraViewer_Setup.exe")
        service.store.upsert_process({
            "proc_key": remote_pk,
            "pid": remote_pid,
            "ppid": browser_pid,
            "name": "UltraViewer_Setup.exe",
            "exe_path": remote_exe,
            "signed": 0,
            "publisher": None,
            "start_ts": now - 5.0,
            "end_ts": None,
        })
        service.store.insert_events_batch([{
            "ts": now - 5.0,
            "pid": remote_pid,
            "ppid": browser_pid,
            "proc_key": remote_pk,
            "type": "proc_start",
            "path": remote_exe,
            "dest_ip": None,
            "dest_port": None,
            "proto": None,
            "nbytes": 0,
            "source": "sysmon",
            "extra_json": {"image": remote_exe},
        }])
        return int(service.scan_now(poll_sysmon=False))
    finally:
        service.stop()


def run_safe_data_exfil_demo(
    db_path: Optional[str] = None,
    config_path: Optional[str] = None,
    enable_toast: bool = True,
) -> int:
    """Safely trigger a synthetic Data Exfiltration alert through RealtimeGuardService.

    Creates only a harmless text file in data/FakeDocuments and injects telemetry
    into SQLite (no real network traffic or payload execution).
    """
    from core.guard_service import RealtimeGuardService

    target_db = db_path or get_default_db_path()
    target_cfg = config_path or get_default_config_path()

    docs_dir = resolve_path(os.path.join("data", "FakeDocuments"))
    os.makedirs(docs_dir, exist_ok=True)
    sample_file = os.path.join(docs_dir, "sao_ke_tai_khoan_demo.xlsx")
    with open(sample_file, "w", encoding="ascii") as fh:
        fh.write("PRIVACYGUARD SAFE EXFIL DEMO FILE.\n")

    now = time.time()
    run_id = f"ui-exfil-demo-{int(now * 1000)}"
    service = RealtimeGuardService(
        db_path=target_db,
        config_path=target_cfg,
        enable_toast=enable_toast,
        poll_sysmon=False,
    )
    service._monitoring_since = now - 300.0
    try:
        pk = "{" + run_id + "-proc}"
        pid = 44001
        service.store.upsert_process({
            "proc_key": pk,
            "pid": pid,
            "ppid": 40000,
            "name": "exfil_demo.exe",
            "exe_path": "exfil_demo.exe",
            "signed": 0,
            "publisher": None,
            "start_ts": now - 40.0,
            "end_ts": None,
        })
        service.store.insert_events_batch([
            {
                "ts": now - 25.0,
                "pid": pid,
                "ppid": 40000,
                "proc_key": pk,
                "type": "file_create",
                "path": sample_file,
                "dest_ip": None,
                "dest_port": None,
                "proto": None,
                "nbytes": 0,
                "source": "synthetic",
                "extra_json": {"image": "exfil_demo.exe"},
            },
            {
                "ts": now - 20.0,
                "pid": pid,
                "ppid": 40000,
                "proc_key": pk,
                "type": "net_connect",
                "path": "",
                "dest_ip": "127.0.0.1",
                "dest_port": 8765,
                "proto": "tcp",
                "nbytes": 8192,
                "source": "synthetic",
                "extra_json": {"image": "exfil_demo.exe", "src_port": 55123},
            },
        ])
        return int(service.scan_now(poll_sysmon=False))
    finally:
        service.stop()
