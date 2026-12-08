"""Unit tests for PrivacyGuard Native Desktop GUI (ui/desktop_app.py)."""

from __future__ import annotations

import json
import py_compile
import socket
import time
from pathlib import Path

import pytest

import cli
from core.store import EventStore
from ui.desktop_app import (
    FloatingAlertPopup,
    PrivacyGuardDesktopApp,
    compute_banner_state,
    try_signal_existing_instance,
)
from ui.helpers import (
    load_realtime_alerts,
    mark_alerts_reviewed,
    run_safe_anti_scam_demo,
    run_safe_data_exfil_demo,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_compute_banner_state_transitions():
    assert compute_banner_state([])["level"] == "safe"
    assert compute_banner_state([{"status": "reviewed", "severity": "Nghiêm trọng"}])["level"] == "safe"
    assert compute_banner_state([{"status": "new", "severity": "Trung bình"}])["level"] == "warn"
    assert compute_banner_state([{"status": "new", "severity": "Cao"}])["level"] == "danger"
    assert compute_banner_state([{"status": "new", "severity": "Nghiêm trọng"}])["level"] == "danger"


def test_desktop_app_lifecycle_close_to_tray_and_restore(tmp_path):
    db_path = str(tmp_path / "desktop_test.db")
    store = EventStore(db_path=db_path)
    store.insert_alert(
        ts=time.time(),
        proc_key="{desktop-scam-1}",
        detector="AntiScamEngine",
        score=0.85,
        severity="Nghiêm trọng",
        evidence=json.dumps({
            "category": "ANTI_SCAM",
            "scam_type": "FAKE_DOWNLOAD",
            "score": 85.0,
            "severity": "Nghiêm trọng",
            "user_title": "Cảnh báo tải tệp giả mạo VNeID",
            "user_summary": "Máy tính vừa tải tệp giả mạo từ web lạ.",
            "recommended_action": "Không mở tệp này.",
            "proc_name": "chrome.exe",
            "pid": 1234,
        }),
        status="new",
    )
    store.close()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        ipc_port = s.getsockname()[1]

    try:
        app = PrivacyGuardDesktopApp(
            db_path=db_path,
            start_guard=False,
            start_tray=False,
            enable_single_instance=True,
            ipc_port=ipc_port,
        )
    except Exception as exc:
        pytest.skip(f"Tkinter display unavailable in this environment: {exc}")

    try:
        app.toast_enabled_var.set(False)
        app.refresh_alerts(force=True)
        assert len(app._alerts) == 1
        assert app.tile_scam_val.cget("text") == "1"
        assert "NGUY CƠ" in app.banner_title_lbl.cget("text")

        # FloatingAlertPopup can be created and closed cleanly
        popup = FloatingAlertPopup(app.root, app._alerts[0], auto_close_ms=5000)
        assert popup.win.winfo_exists()
        popup.close()

        # Clicking X hides to tray instead of exiting
        app.hide_to_tray()
        assert app._exiting is False
        assert app.root.state() == "withdrawn"

        # Single-instance signal restores window
        assert try_signal_existing_instance(ipc_port) is True
        app.show_window()
        assert app.root.state() == "normal"

        # Mark reviewed returns banner to safe
        mark_alerts_reviewed(db_path)
        app.refresh_alerts(force=True)
        assert "AN TOÀN" in app.banner_title_lbl.cget("text")
    finally:
        app.exit_completely()


def test_e2e_scam_and_exfil_demos_create_both_categories(tmp_path):
    db_path = str(tmp_path / "e2e_dual.db")
    scam_created = run_safe_anti_scam_demo(db_path=db_path, enable_toast=False)
    exfil_created = run_safe_data_exfil_demo(db_path=db_path, enable_toast=False)
    assert scam_created >= 1
    assert exfil_created >= 1

    alerts = load_realtime_alerts(db_path=db_path)
    categories = {a["category"] for a in alerts}
    assert "ANTI_SCAM" in categories
    assert "DATA_EXFIL" in categories


def test_cli_supports_gui_and_desktop_subcommands():
    parser = cli.build_parser()
    args_gui = parser.parse_args(["gui"])
    assert args_gui.func is cli.cmd_gui
    args_desktop = parser.parse_args(["desktop"])
    assert args_desktop.func is cli.cmd_gui


def test_desktop_app_compiles_cleanly():
    py_compile.compile(str(PROJECT_ROOT / "ui" / "desktop_app.py"), doraise=True)
