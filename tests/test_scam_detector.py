"""Tests for the realtime Anti-Scam engine (Prompt 1).

Covers:
1. PHISHING_DOMAIN (fake VNeID / public-service domain via DNS Event 22).
2. FAKE_DOWNLOAD (fake VNeID executable + Zone.Identifier + Event 11).
3. REMOTE_TAKEOVER (remote-control tool after an Internet download).
4. SUSPICIOUS_LOADER (browser -> powershell -enc / LOLBin chain).
5. Benign behaviour and severity boundaries.
6. Event 22 normallization + guard-service persistence with category=ANTI_SCAM.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List

import pytest

from collector.sysmon_collector import SysmonParser, load_config
from core.guard_service import RealtimeGuardService
from core.scam_detector import ScamDetector, severity_from_score_100
from core.store import EventStore


PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = PROJECT_ROOT / "config.yaml"


@pytest.fixture
def scam_config() -> Dict[str, Any]:
    return load_config(str(CONFIG_PATH))


def _proc(
    proc_key: str,
    name: str,
    exe_path: str,
    start_ts: float,
    pid: int = 1234,
    signed: int = 0,
) -> Dict[str, Any]:
    return {
        "proc_key": proc_key,
        "pid": pid,
        "ppid": 1000,
        "name": name,
        "exe_path": exe_path,
        "signed": signed,
        "publisher": None,
        "start_ts": start_ts,
        "end_ts": None,
    }


def _event(
    ts: float,
    proc_key: str,
    event_type: str,
    path: str = "",
    pid: int = 1234,
    extra: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    return {
        "ts": ts,
        "pid": pid,
        "ppid": 1000,
        "proc_key": proc_key,
        "type": event_type,
        "path": path,
        "dest_ip": None,
        "dest_port": 53 if event_type == "dns_query" else None,
        "proto": "dns" if event_type == "dns_query" else None,
        "nbytes": 0,
        "source": "sysmon",
        "extra_json": extra or {},
    }


def _by_type(alerts: List[Dict[str, Any]], scam_type: str) -> List[Dict[str, Any]]:
    return [a for a in alerts if a.get("scam_type") == scam_type]


def test_phishing_domain_detected_from_dns_event(scam_config):
    now = time.time()
    pk = "{scam-test-dns}"
    proc = _proc(
        pk,
        "chrome.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        now - 20.0,
        pid=41001,
        signed=1,
    )
    events = [
        _event(
            now - 5.0,
            pk,
            "dns_query",
            "dichvucong-vneid.xyz",
            pid=41001,
            extra={
                "query_name": "dichvucong-vneid.xyz",
                "query_results": "1.2.3.4;",
                "query_status": "0",
                "image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            },
        )
    ]

    alerts = ScamDetector(scam_config).detect(events, [proc], [], now=now)
    hits = _by_type(alerts, "PHISHING_DOMAIN")
    assert len(hits) == 1
    alert = hits[0]
    assert alert["category"] == "ANTI_SCAM"
    assert alert["score"] >= 40
    assert alert["severity"] in {"Trung bình", "Cao", "Nghiêm trọng"}
    assert "lừa đảo" in alert["user_title"].lower()
    assert "dichvucong-vneid.xyz" in alert["user_summary"]
    assert alert["recommended_action"]
    assert alert["evidence"]["category"] == "ANTI_SCAM"
    assert alert["evidence"]["scam_type"] == "PHISHING_DOMAIN"


def test_fake_vneid_download_detected(scam_config):
    now = time.time()
    pk = "{scam-test-download}"
    path = r"C:\Users\Test\Downloads\VNeID_CapNhat_2026.exe"
    proc = _proc(
        pk,
        "chrome.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        now - 30.0,
        pid=41002,
        signed=1,
    )
    zone = {
        "path": path,
        "host_domain": "dichvucong-vneid.xyz",
        "referrer_domain": "dichvucong-vneid.xyz",
        "zone_id": "3",
        "proc_key": pk,
        "ts": now - 10.0,
    }
    events = [
        _event(
            now - 10.0,
            pk,
            "file_create",
            path,
            pid=41002,
            extra={
                "zone": {
                    "host_domain": "dichvucong-vneid.xyz",
                    "referrer_domain": "dichvucong-vneid.xyz",
                    "zone_id": "3",
                }
            },
        )
    ]

    alerts = ScamDetector(scam_config).detect(events, [proc], [zone], now=now)
    hits = _by_type(alerts, "FAKE_DOWNLOAD")
    assert len(hits) == 1
    alert = hits[0]
    assert alert["category"] == "ANTI_SCAM"
    assert alert["score"] >= 65
    assert alert["severity"] in {"Cao", "Nghiêm trọng"}
    assert "VNeID" in alert["user_title"]
    assert "VNeID_CapNhat_2026.exe" in alert["user_summary"]
    assert "không mở" in alert["recommended_action"].lower()
    assert alert["evidence"]["file_path"] == path
    assert alert["evidence"]["zone_id"] == "3"


def test_remote_takeover_after_download_detected(scam_config):
    now = time.time()
    download_pk = "{scam-test-browser}"
    remote_pk = "{scam-test-remote}"
    remote_exe = r"C:\Users\Test\Downloads\UltraViewer_Setup.exe"
    browser = _proc(
        download_pk,
        "chrome.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        now - 40.0,
        pid=41003,
        signed=1,
    )
    remote = _proc(remote_pk, "UltraViewer.exe", remote_exe, now - 5.0, pid=41004)
    zone = {
        "path": r"C:\Users\Test\Downloads\fake_update.exe",
        "host_domain": "dichvucong-vneid.xyz",
        "referrer_domain": "dichvucong-vneid.xyz",
        "zone_id": "3",
        "proc_key": download_pk,
        "ts": now - 20.0,
    }
    events = [
        _event(
            now - 5.0,
            remote_pk,
            "proc_start",
            remote_exe,
            pid=41004,
            extra={"image": remote_exe},
        )
    ]

    alerts = ScamDetector(scam_config).detect(events, [browser, remote], [zone], now=now)
    hits = _by_type(alerts, "REMOTE_TAKEOVER")
    assert len(hits) == 1
    alert = hits[0]
    assert alert["category"] == "ANTI_SCAM"
    assert alert["score"] >= 40
    assert "điều khiển từ xa" in alert["user_title"].lower()
    assert "OTP" in alert["recommended_action"]
    assert alert["evidence"]["remote_tool"] == "ultraviewer"


def test_suspicious_loader_detected(scam_config):
    now = time.time()
    pk = "{scam-test-loader}"
    exe = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    proc = _proc(pk, "powershell.exe", exe, now - 5.0, pid=41005)
    event = _event(
        now - 5.0,
        pk,
        "proc_start",
        exe,
        pid=41005,
        extra={
            "image": exe,
            "command_line": "powershell.exe -NoP -W Hidden -Enc SQBFAFgA",
            "parent_image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        },
    )

    alerts = ScamDetector(scam_config).detect([event], [proc], [], now=now)
    hits = _by_type(alerts, "SUSPICIOUS_LOADER")
    assert len(hits) == 1
    alert = hits[0]
    assert alert["category"] == "ANTI_SCAM"
    assert alert["score"] >= 40
    assert "lệnh ẩn" in alert["user_title"].lower()
    assert "powershell" in alert["user_summary"].lower()
    assert alert["evidence"]["loader"] == "powershell.exe"
    assert alert["evidence"]["flags"]


def test_benign_activity_does_not_alert(scam_config):
    now = time.time()
    pk = "{scam-test-benign}"
    browser = _proc(
        pk,
        "chrome.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        now - 30.0,
        pid=41006,
        signed=1,
    )
    remote = _proc(
        "{scam-test-benign-remote}",
        "AnyDesk.exe",
        r"C:\Program Files\AnyDesk\AnyDesk.exe",
        now - 10.0,
        pid=41007,
        signed=1,
    )
    events = [
        _event(
            now - 20.0,
            pk,
            "dns_query",
            "www.google.com",
            pid=41006,
            extra={"query_name": "www.google.com", "query_results": "142.250.0.1;"},
        ),
        _event(
            now - 15.0,
            pk,
            "file_create",
            r"C:\Users\Test\Documents\report.docx",
            pid=41006,
        ),
        _event(
            now - 10.0,
            "{scam-test-benign-remote}",
            "proc_start",
            r"C:\Program Files\AnyDesk\AnyDesk.exe",
            pid=41007,
            extra={"image": r"C:\Program Files\AnyDesk\AnyDesk.exe"},
        ),
    ]
    # A normal installer from a trusted vendor should also stay below threshold.
    zone = {
        "path": r"C:\Users\Test\Downloads\setup.exe",
        "host_domain": "microsoft.com",
        "referrer_domain": "microsoft.com",
        "zone_id": "3",
        "proc_key": pk,
        "ts": now - 12.0,
    }
    events.append(
        _event(
            now - 12.0,
            pk,
            "file_create",
            r"C:\Users\Test\Downloads\setup.exe",
            pid=41006,
            extra={"zone": {"host_domain": "microsoft.com", "referrer_domain": "microsoft.com", "zone_id": "3"}},
        )
    )

    alerts = ScamDetector(scam_config).detect(events, [browser, remote], [zone], now=now)
    assert alerts == []


def test_severity_boundaries():
    assert severity_from_score_100(0) == "Thấp"
    assert severity_from_score_100(39.99) == "Thấp"
    assert severity_from_score_100(40) == "Trung bình"
    assert severity_from_score_100(64.99) == "Trung bình"
    assert severity_from_score_100(65) == "Cao"
    assert severity_from_score_100(84.99) == "Cao"
    assert severity_from_score_100(85) == "Nghiêm trọng"
    assert severity_from_score_100(100) == "Nghiêm trọng"


def test_sysmon_event_22_normalization_and_dns_noise_filter(scam_config):
    parser = SysmonParser(config=scam_config)
    xml = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>22</EventID>
        <EventRecordID>22001</EventRecordID>
        <TimeCreated SystemTime="2026-12-04T10:00:00.0000000Z" />
      </System>
      <EventData>
        <Data Name="RuleName"></Data>
        <Data Name="UtcTime">2026-12-04 10:00:00.000</Data>
        <Data Name="ProcessGuid">{11111111-1111-1111-1111-111111111111}</Data>
        <Data Name="ProcessId">41001</Data>
        <Data Name="QueryName">dichvucong-vneid.xyz</Data>
        <Data Name="QueryStatus">0</Data>
        <Data Name="QueryResults">type: 1 1.2.3.4;</Data>
        <Data Name="Image">C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe</Data>
      </EventData>
    </Event>"""
    ev, process, zone = parser.parse_xml_event(xml)
    assert process is None
    assert zone is None
    assert ev is not None
    assert ev["type"] == "dns_query"
    assert ev["path"] == "dichvucong-vneid.xyz"
    assert ev["dest_port"] == 53
    assert ev["proto"] == "dns"
    assert ev["dest_ip"] == "1.2.3.4"
    assert ev["extra_json"]["query_name"] == "dichvucong-vneid.xyz"
    assert ev["extra_json"]["image"].endswith("chrome.exe")

    noise_event = dict(ev)
    noise_event["path"] = "settings-win.data.microsoft.com"
    reason, pattern = parser.check_drop_reason(noise_event)
    assert reason == "drop_pattern"
    assert pattern.startswith("dns_noise:")


def test_guard_service_persists_anti_scam_alert(tmp_path):
    db_path = str(tmp_path / "guard_scam_test.db")
    now = time.time()
    pk = "{guard-scam-browser}"
    service = RealtimeGuardService(
        db_path=db_path,
        config_path=str(CONFIG_PATH),
        enable_toast=False,
        poll_sysmon=False,
    )
    # Replay synthetic context as if the guard had already been running.
    service._monitoring_since = now - 300.0
    try:
        service.store.upsert_process(_proc(
            pk,
            "chrome.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            now - 20.0,
            pid=42001,
            signed=1,
        ))
        service.store.insert_events_batch([
            _event(
                now - 5.0,
                pk,
                "dns_query",
                "dichvucong-vneid.xyz",
                pid=42001,
                extra={"query_name": "dichvucong-vneid.xyz", "query_results": "", "query_status": "0"},
            )
        ])
        created = service.scan_now(poll_sysmon=False)
        assert created >= 1
        alerts = service.store.get_alerts()
        anti = [a for a in alerts if a["detector"] == "AntiScamEngine"]
        assert anti
        alert = anti[0]
        assert alert["severity"] in {"Trung bình", "Cao", "Nghiêm trọng"}
        evidence = json.loads(alert["evidence"])
        assert evidence["category"] == "ANTI_SCAM"
        assert evidence["scam_type"] == "PHISHING_DOMAIN"
        assert evidence["user_title"]
        assert evidence["user_summary"]
        assert evidence["recommended_action"]
        assert 0.0 <= alert["score"] <= 1.0
    finally:
        service.stop()


def test_brand_lookalike_and_shared_hosting_detection(scam_config):
    det = ScamDetector(scam_config)

    # 1. Brand lookalike (homoglyph rn->m, digit substitution, typosquatting)
    for fake_domain in ("vietcornbank.com", "techc0mbank.net", "vietinbanck.com"):
        res = det.analyze_url(f"https://{fake_domain}")
        assert res["is_phishing"] is True, f"Missed lookalike {fake_domain}: {res}"
        assert res["score_100"] >= 45.0
        assert any("gần giống thương hiệu" in r.lower() for r in res["url_reasons"])

    # Also caught via pure DNS Event 22 even on .com TLD
    now = time.time()
    pk = "{scam-test-lookalike}"
    proc = _proc(pk, "nslookup.exe", r"C:\Windows\System32\nslookup.exe", now - 10.0, pid=43001)
    ev = _event(
        now - 3.0,
        pk,
        "dns_query",
        "vietcornbank.com",
        pid=43001,
        extra={"query_name": "vietcornbank.com", "query_results": ""},
    )
    dns_alerts = det.detect([ev], [proc], [], now=now)
    assert len(dns_alerts) >= 1
    assert dns_alerts[0]["score"] >= 45.0

    # 2. Shared-hosting phishing pages (brand + lure in path or subdomain)
    for sh_phish in (
        "https://sites.google.com/view/vietcombank-xacthuc-otp",
        "https://vneid-verify.pages.dev/login",
    ):
        res = det.analyze_url(sh_phish)
        assert res["is_phishing"] is True, f"Missed shared-hosting phishing {sh_phish}: {res}"
        assert res["score_100"] >= 45.0
        assert any("lưu trữ chung" in r.lower() for r in res["url_reasons"])

    # 3. Benign shared-hosting pages must NOT be flagged by rules
    for sh_benign in (
        "https://sites.google.com/view/lop-11a-tin-hoc",
        "https://docs.google.com/document/d/1234567890",
    ):
        h_score, _ = det._domain_risk(sh_benign)
        assert h_score == 0.0, f"Benign shared hosting flagged by rules: {sh_benign} -> {h_score}"
        res = det.analyze_url(sh_benign)
        assert res["is_phishing"] is False, f"Benign shared hosting flagged: {sh_benign} -> {res}"
