"""Unit tests for Autonomous Realtime Multi-Sensor Anti-Scam Engine."""

from __future__ import annotations

import http.server
import os
import socketserver
import threading
import time

from core.realtime_sensors import (
    BrowserAndWindowSensor,
    ClipboardScamSensor,
    RealtimeDownloadWatcher,
    RealtimeSensorManager,
)
from core.scam_detector import ScamDetector
from core.store import EventStore
from ui.test_panel_app import FAKE_PHISHING_HTML


class _TempFakeHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = FAKE_PHISHING_HTML.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


def test_browser_sensor_detects_phishing_url_and_fake_webpage_html():
    detector = ScamDetector({})
    sensor = BrowserAndWindowSensor(detector)

    # 1. Phishing URL
    f_url = sensor.analyze_visited_url("http://dichvucong-vneid.xyz/login", fetch_html=False)
    assert f_url is not None
    assert f_url["scam_type"] == "PHISHING_URL"
    assert f_url["score"] >= 40.0

    # 2. Fake Webpage served on localhost (real HTTP fetch)
    with socketserver.TCPServer(("127.0.0.1", 0), _TempFakeHandler) as httpd:
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            f_page = sensor.analyze_visited_url(
                f"http://127.0.0.1:{port}/vneid-xacthuc",
                fetch_html=True,
            )
        finally:
            httpd.shutdown()
    assert f_page is not None
    assert f_page["scam_type"] == "FAKE_WEBPAGE"
    assert f_page["score"] >= 50.0

    # 3. Benign official URL must NOT alert
    f_benign = sensor.analyze_visited_url(
        "https://vietcombank.com.vn/vi-vn/ca-nhan",
        page_title="Vietcombank",
        fetch_html=False,
    )
    assert f_benign is None


def test_clipboard_sensor_detects_scam_message_and_url_and_ignores_benign():
    detector = ScamDetector({})
    sensor = ClipboardScamSensor(detector)

    scam_msg = (
        "THÔNG BÁO KHẨN từ Công an / VNeID: Tài khoản bị khóa, "
        "vui lòng nhập mã OTP tại http://dichvucong-vneid.xyz/xacthuc"
    )
    hits = sensor.analyze_text(scam_msg)
    types = {h["scam_type"] for h in hits}
    assert "SCAM_MESSAGE" in types
    assert "PHISHING_URL" in types

    benign_hits = sensor.analyze_text("Chào bạn, chiều nay 3h họp nhóm nhé!")
    assert benign_hits == []


def test_download_watcher_detects_new_fake_download_in_temp_dir(tmp_path):
    detector = ScamDetector({})
    dl_dir = tmp_path / "Downloads"
    dl_dir.mkdir()
    watcher = RealtimeDownloadWatcher(detector, watch_dirs=[str(dl_dir)])

    # Initial baseline poll
    assert watcher.poll() == []

    # Drop fake VNeID executable + Zone.Identifier
    fake_exe = dl_dir / "VNeID_CapNhat_2026.exe"
    fake_exe.write_text("SAFE DUMMY FILE", encoding="ascii")
    try:
        with open(f"{fake_exe}:Zone.Identifier", "w", encoding="ascii") as zf:
            zf.write(
                "[ZoneTransfer]\nZoneId=3\n"
                "HostUrl=http://dichvucong-vneid.xyz/VNeID_CapNhat_2026.exe\n"
            )
    except Exception:
        pass

    hits = watcher.poll()
    assert len(hits) == 1
    assert hits[0]["scam_type"] == "FAKE_DOWNLOAD"
    assert hits[0]["score"] >= 40.0

    # Benign document should not alert
    benign_doc = dl_dir / "bao_cao_thang_12.docx"
    benign_doc.write_text("Normal document", encoding="ascii")
    assert watcher.poll() == []


def test_realtime_sensor_manager_persists_and_deduplicates(tmp_path):
    db_path = str(tmp_path / "sensors_mgr.db")
    store = EventStore(db_path=db_path)
    detector = ScamDetector({})
    popped = []
    mgr = RealtimeSensorManager(
        store=store,
        scam_detector=detector,
        cooldown_sec=600.0,
        on_alert=lambda ev: popped.append(ev),
    )
    try:
        # Inject clipboard finding via monkeypatched poll
        mgr.clipboard_sensor.poll = lambda: mgr.clipboard_sensor.analyze_text(
            "Công an yêu cầu chuyển khoản ngay và gửi mã OTP!"
        )
        c1 = mgr.poll_all(now=time.time())
        assert c1 == 1
        assert len(popped) == 1
        assert store.count_alerts() == 1

        # Same signature within cooldown must not duplicate
        mgr.clipboard_sensor._last_text = ""
        c2 = mgr.poll_all(now=time.time() + 5.0)
        assert c2 == 0
        assert store.count_alerts() == 1
    finally:
        store.close()


def test_trusted_infra_domains_no_false_positives_and_user_whitelist(tmp_path):
    from collector.sysmon_collector import load_config

    cfg = load_config("config.yaml")
    detector = ScamDetector(cfg)
    now = time.time()

    # 1. Infrastructure / CDN / game-server domains must NOT alert via DL or DNS Event 22
    for benign_domain in (
        "p2p-sgp1.discovery.steamserver.net",
        "s3-ap-southeast-1.amazonaws.com",
        "cdn-01.static.zdn.vn",
    ):
        res = detector.analyze_url(benign_domain)
        assert res["is_phishing"] is False, f"{benign_domain} falsely flagged: {res}"
        assert res["score_100"] < 40.0

        pk = f"{{infra-{benign_domain}}}"
        events = [{
            "ts": now - 5.0,
            "pid": 61001,
            "ppid": 1000,
            "proc_key": pk,
            "type": "dns_query",
            "path": benign_domain,
            "dest_ip": None,
            "dest_port": 53,
            "proto": "dns",
            "nbytes": 0,
            "source": "sysmon",
            "extra_json": {"query_name": benign_domain, "image": "steam.exe"},
        }]
        assert detector.detect(events, [], [], now=now) == []

    # 2. Real phishing domains must STILL be caught
    for scam_domain in ("dichvucong-vneid.xyz", "vietcombank-xacthuc.top"):
        res = detector.analyze_url(scam_domain)
        assert res["is_phishing"] is True
        assert res["score_100"] >= 65.0

    # 3. User whitelist ("Tin cậy nguồn này") persists and suppresses future alerts,
    #    while 127.0.0.1 / localhost are never permanently whitelisted.
    db_path = str(tmp_path / "whitelist.db")
    store = EventStore(db_path=db_path)
    try:
        store.add_trusted_domain("custom-partner.xyz")
        store.add_trusted_domain("127.0.0.1")
        assert "127.0.0.1" not in store.get_trusted_domains()
        detector.set_user_trusted_domains(store.get_trusted_domains())
        assert detector.analyze_url("sub.custom-partner.xyz")["is_phishing"] is False
        assert store.clear_trusted_domains() == 1
    finally:
        store.close()


def test_repeat_local_fake_webpage_runs_each_alert(tmp_path):
    db_path = str(tmp_path / "repeat_local.db")
    store = EventStore(db_path=db_path)
    detector = ScamDetector({})
    popped = []
    mgr = RealtimeSensorManager(
        store=store,
        scam_detector=detector,
        cooldown_sec=600.0,
        on_alert=lambda ev: popped.append(ev),
    )
    try:
        with socketserver.TCPServer(("127.0.0.1", 0), _TempFakeHandler) as httpd:
            port = httpd.server_address[1]
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                f1 = mgr.browser_sensor.analyze_visited_url(
                    f"http://127.0.0.1:{port}/vneid-xacthuc?run=1001", fetch_html=True
                )
                f2 = mgr.browser_sensor.analyze_visited_url(
                    f"http://127.0.0.1:{port}/vneid-xacthuc?run=1002", fetch_html=True
                )
            finally:
                httpd.shutdown()
        assert f1 is not None and f2 is not None
        assert f1["scam_signature"] != f2["scam_signature"]
        assert mgr._emit_findings([f1, f2], time.time()) == 2
        assert len(popped) == 2
    finally:
        store.close()
