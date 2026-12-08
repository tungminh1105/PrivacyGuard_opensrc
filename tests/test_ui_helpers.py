"""Unit tests for PrivacyGuard No-Tech UI helpers & separation of live vs demo data."""

from __future__ import annotations

import json
import py_compile
import time
from pathlib import Path

from core.store import EventStore
from ui.helpers import (
    load_realtime_alerts,
    mark_alerts_reviewed,
    normalize_alert_for_ui,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_normalize_alert_score_0_to_100_for_anti_scam_and_data_exfil():
    scam_row = {
        "id": 10,
        "ts": time.time(),
        "proc_key": "{scam-1}",
        "detector": "AntiScamEngine",
        "score": 0.85,
        "severity": "Nghiêm trọng",
        "status": "new",
        "evidence": json.dumps({
            "category": "ANTI_SCAM",
            "scam_type": "FAKE_DOWNLOAD",
            "score": 85.0,
            "severity": "Nghiêm trọng",
            "user_title": "Cảnh báo tải tệp giả mạo",
            "user_summary": "Tệp VNeID_CapNhat_2026.exe có dấu hiệu giả mạo.",
            "recommended_action": "Không mở tệp này.",
            "proc_name": "chrome.exe",
            "pid": 1234,
        }),
    }
    norm_scam = normalize_alert_for_ui(scam_row)
    assert norm_scam["category"] == "ANTI_SCAM"
    assert norm_scam["score_100"] == 85.0
    assert norm_scam["severity"] == "Nghiêm trọng"
    assert norm_scam["user_title"] == "Cảnh báo tải tệp giả mạo"

    exfil_row = {
        "id": 11,
        "ts": time.time(),
        "proc_key": "{exfil-1}",
        "detector": "RuleBased",
        "score": 0.92,
        "severity": "Cao",
        "status": "new",
        "evidence": json.dumps({
            "category": "DATA_EXFIL",
            "proc_name": "python.exe",
            "pid": 5678,
            "bytes_sent": 4096,
            "dest_str": "127.0.0.1:8765",
        }),
    }
    norm_exfil = normalize_alert_for_ui(exfil_row)
    assert norm_exfil["category"] == "DATA_EXFIL"
    assert norm_exfil["score_100"] == 92.0
    assert norm_exfil["severity"] == "Cao"
    assert "python.exe" in norm_exfil["user_title"]


def test_normalize_legacy_alert_fallback_without_anti_scam_fields():
    legacy_row = {
        "id": 1,
        "ts": time.time(),
        "proc_key": "{legacy-1}",
        "detector": "RuleBased",
        "score": 0.75,
        "severity": "Cao",
        "status": "new",
        "evidence": json.dumps({
            "headline": "Tiến trình lạ đọc tệp bí mật",
            "narrative": "Ứng dụng legacy.exe đã đọc tệp và gửi ra ngoài.",
            "advice": "Ngắt kết nối mạng của ứng dụng này.",
            "proc_name": "legacy.exe",
            "pid": 999,
        }),
    }
    norm = normalize_alert_for_ui(legacy_row)
    assert norm["category"] == "DATA_EXFIL"
    assert norm["score_100"] == 75.0
    assert norm["user_title"] == "Tiến trình lạ đọc tệp bí mật"
    assert norm["user_summary"] == "Ứng dụng legacy.exe đã đọc tệp và gửi ra ngoài."
    assert norm["recommended_action"] == "Ngắt kết nối mạng của ứng dụng này."


def test_load_realtime_alerts_does_not_mix_ground_truth_csv(tmp_path):
    db_path = str(tmp_path / "empty_live.db")
    store = EventStore(db_path=db_path)
    store.close()

    # Even if ground_truth.csv exists in the repo, an empty live DB must yield []
    alerts = load_realtime_alerts(db_path=db_path)
    assert alerts == []

    # Inserting 1 real alert returns exactly 1 alert, and mark_alerts_reviewed updates it
    store = EventStore(db_path=db_path)
    store.insert_alert(
        ts=time.time(),
        proc_key="{live-1}",
        detector="AntiScamEngine",
        score=0.90,
        severity="Nghiêm trọng",
        evidence=json.dumps({
            "category": "ANTI_SCAM",
            "score": 90.0,
            "user_title": "Test Title",
            "user_summary": "Test Summary",
            "recommended_action": "Test Action",
        }),
        status="new",
    )
    store.close()

    loaded = load_realtime_alerts(db_path=db_path)
    assert len(loaded) == 1
    assert loaded[0]["score_100"] == 90.0
    assert loaded[0]["status"] == "new"

    updated = mark_alerts_reviewed(db_path=db_path)
    assert updated == 1
    loaded_after = load_realtime_alerts(db_path=db_path)
    assert loaded_after[0]["status"] == "reviewed"


def test_ui_and_tray_modules_compile_cleanly():
    py_compile.compile(str(PROJECT_ROOT / "ui" / "helpers.py"), doraise=True)
    py_compile.compile(str(PROJECT_ROOT / "ui" / "app.py"), doraise=True)
    py_compile.compile(str(PROJECT_ROOT / "ui" / "tray_app.py"), doraise=True)
