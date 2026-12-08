"""Autonomous Realtime Multi-Sensor Anti-Scam Engine for PrivacyGuard.

Runs 3 lightweight background sensors alongside Sysmon:
1. BrowserAndWindowSensor: monitors foreground browser windows (Chrome, Edge,
   CocCoc, Brave) and recent History SQLite snapshots (read-only temp copy)
   to detect phishing URLs and fake webpages via DLPhishingClassifier.
2. ClipboardScamSensor: polls Windows clipboard sequence number (~1s) and
   analyzes newly copied URLs or Vietnamese scam messages (impersonation + urgent
   OTP/transfer/app-install demands).
3. RealtimeDownloadWatcher: scans ~/Downloads and ~/Desktop (~1.5s) via
   os.scandir and inspects Zone.Identifier ADS for fake/malicious downloads.
"""

from __future__ import annotations

import ctypes
import json
import logging
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from core.paths import resolve_path
from core.scam_detector import ScamDetector, severity_from_score_100
from core.store import EventStore
from collector.sysmon_collector import parse_zone_identifier_content

logger = logging.getLogger("privacyguard.sensors")

WEBKIT_EPOCH_OFFSET = 11644473600

BROWSER_PROCESS_NAMES = {"chrome.exe", "msedge.exe", "coccoc.exe", "brave.exe", "firefox.exe"}

SCAM_IMPERSONATION_KEYWORDS = (
    "công an", "cong an", "viện kiểm sát", "vien kiem sat", "tòa án", "toa an",
    "cục thuế", "cuc thue", "vneid", "điện lực", "dien luc", "evn",
    "ngân hàng", "ngan hang", "vietcombank", "mbbank", "techcombank",
    "bidv", "agribank", "vietinbank", "bảo hiểm xã hội", "bhxh", "dịch vụ công", "dich vu cong",
)

SCAM_URGENT_KEYWORDS = (
    "mã otp", "otp", "chuyển khoản ngay", "chuyen khoan ngay", "chuyển tiền", "chuyen tien",
    "tài khoản bị khóa", "tai khoan bi khoa", "phong tỏa tài khoản", "phong toa",
    "cập nhật định danh", "cap nhat dinh danh", "xác thực sinh trắc học", "sinh trắc học",
    "cài app", "cai app", "tải ứng dụng", "tai ung dung", "cccd", "căn cước", "lệnh bắt",
)

URL_REGEX = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.IGNORECASE)


def _chrome_history_paths() -> List[Tuple[str, str]]:
    local_app = os.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), "AppData", "Local")
    candidates = [
        ("chrome.exe", os.path.join(local_app, "Google", "Chrome", "User Data", "Default", "History")),
        ("msedge.exe", os.path.join(local_app, "Microsoft", "Edge", "User Data", "Default", "History")),
        ("coccoc.exe", os.path.join(local_app, "CocCoc", "Browser", "User Data", "Default", "History")),
        ("brave.exe", os.path.join(local_app, "BraveSoftware", "Brave-Browser", "User Data", "Default", "History")),
    ]
    return [(name, p) for name, p in candidates if os.path.exists(p)]


def _read_clipboard_text_win32() -> str:
    if sys.platform != "win32":
        return ""
    try:
        import win32clipboard
        import win32con

        win32clipboard.OpenClipboard()
        try:
            if win32clipboard.IsClipboardFormatAvailable(win32con.CF_UNICODETEXT):
                data = win32clipboard.GetClipboardData(win32con.CF_UNICODETEXT)
                return str(data or "")
        finally:
            win32clipboard.CloseClipboard()
    except Exception:
        pass
    return ""


def _get_clipboard_seq_win32() -> int:
    if sys.platform != "win32":
        return 0
    try:
        return int(ctypes.windll.user32.GetClipboardSequenceNumber())
    except Exception:
        return 0


def _get_foreground_window_info() -> Tuple[str, str]:
    """Return (process_basename_lower, window_title) of the active Windows window."""
    if sys.platform != "win32":
        return "", ""
    try:
        import psutil
        import win32gui
        import win32process

        hwnd = win32gui.GetForegroundWindow()
        if not hwnd:
            return "", ""
        title = win32gui.GetWindowText(hwnd) or ""
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        proc_name = ""
        if pid:
            try:
                proc_name = os.path.basename(psutil.Process(pid).name()).lower()
            except Exception:
                proc_name = ""
        return proc_name, title
    except Exception:
        return "", ""


class BrowserAndWindowSensor:
    """Monitors browser History SQLite snapshots and foreground window titles."""

    def __init__(self, scam_detector: ScamDetector):
        self.scam_detector = scam_detector
        self._last_mtimes: Dict[str, Tuple[float, int]] = {}
        self._last_visit_ts: Dict[str, int] = {}
        self._seen_urls: Set[str] = set()
        self._last_title_checked: str = ""
        self._initialized = False

    def poll(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        cur_ts = now if now is not None else time.time()
        findings: List[Dict[str, Any]] = []

        # 1. Foreground window title check for active browsers
        proc_name, title = _get_foreground_window_info()
        if title and title != self._last_title_checked and proc_name in BROWSER_PROCESS_NAMES:
            self._last_title_checked = title
            t_low = title.lower()
            has_brand = any(b in t_low for b in self.scam_detector.brand_keywords)
            has_urgent = any(u in t_low for u in ("khẩn cấp", "xác thực", "otp", "cập nhật", "đăng nhập"))
            is_official_title = any(off in t_low for off in ("gov.vn", "chính thức"))
            if has_brand and has_urgent and not is_official_title:
                findings.append(self._build_finding(
                    scam_type="FAKE_WEBPAGE",
                    score=75.0,
                    proc_name=proc_name,
                    url_or_target=title,
                    user_title="Cảnh báo: Cửa sổ trình duyệt đang mở trang nghi giả mạo",
                    user_summary=(
                        f"Trình duyệt ({proc_name}) đang mở trang '{title[:80]}' có dấu hiệu giả mạo "
                        "thương hiệu hoặc yêu cầu xác thực khẩn cấp."
                    ),
                    recommended_action="Đóng ngay tab trình duyệt này, không nhập mật khẩu hoặc mã OTP.",
                    signature=f"BROWSER_TITLE|{title[:60].lower()}",
                    reasons=["Tiêu đề cửa sổ trình duyệt chứa thương hiệu + từ khóa khẩn cấp"],
                ))

        # 2. Browser History SQLite snapshot check (non-locking temp copy)
        for browser_name, hist_path in _chrome_history_paths():
            try:
                st = os.stat(hist_path)
                sig = (st.st_mtime, st.st_size)
                if not self._initialized:
                    self._last_mtimes[hist_path] = sig
                    self._last_visit_ts[hist_path] = int((cur_ts + WEBKIT_EPOCH_OFFSET) * 1_000_000)
                    continue
                if self._last_mtimes.get(hist_path) == sig:
                    continue
                self._last_mtimes[hist_path] = sig
                min_wk = self._last_visit_ts.get(
                    hist_path,
                    int((cur_ts - 20.0 + WEBKIT_EPOCH_OFFSET) * 1_000_000),
                )
                recent_rows, max_wk = self._read_recent_history(hist_path, min_wk)
                if max_wk > min_wk:
                    self._last_visit_ts[hist_path] = max_wk
                for url, page_title in recent_rows:
                    f = self.analyze_visited_url(
                        url,
                        page_title=page_title,
                        proc_name=browser_name,
                        fetch_html=True,
                        html_timeout=0.6,
                    )
                    if f is not None:
                        findings.append(f)
            except Exception as exc:
                logger.debug("Browser history poll error (%s): %s", hist_path, exc)

        self._initialized = True
        return findings

    @staticmethod
    def _read_recent_history(
        hist_path: str, min_webkit_ts: int
    ) -> Tuple[List[Tuple[str, str]], int]:
        rows: List[Tuple[str, str]] = []
        max_wk = min_webkit_ts
        tmp_fd, tmp_path = tempfile.mkstemp(prefix="pg_hist_", suffix=".db")
        os.close(tmp_fd)
        try:
            shutil.copy2(hist_path, tmp_path)
            conn = sqlite3.connect(f"file:{tmp_path}?mode=ro", uri=True, timeout=1.0)
            try:
                cur = conn.cursor()
                cur.execute(
                    "SELECT url, title, last_visit_time FROM urls "
                    "WHERE last_visit_time > ? ORDER BY last_visit_time DESC LIMIT 10",
                    (int(min_webkit_ts),),
                )
                for url, title, wk_ts in cur.fetchall():
                    wk_int = int(wk_ts or 0)
                    if wk_int > max_wk:
                        max_wk = wk_int
                    rows.append((str(url or ""), str(title or "")))
            finally:
                conn.close()
        finally:
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        return rows, max_wk

    def analyze_visited_url(
        self,
        url: str,
        page_title: str = "",
        proc_name: str = "chrome.exe",
        html_content: Optional[str] = None,
        fetch_html: bool = True,
        html_timeout: float = 0.6,
    ) -> Optional[Dict[str, Any]]:
        """Analyze a newly visited browser URL (+ optional/fetched HTML) via DLPhishingClassifier."""
        clean_url = (url or "").strip()
        if not clean_url or clean_url in self._seen_urls:
            return None
        if clean_url.startswith(("chrome://", "edge://", "about:", "file://")):
            return None
        if ":8501" in clean_url or ":47821" in clean_url:
            return None
        self._seen_urls.add(clean_url)

        # Fast path: evaluate URL + title first without any network I/O (< 1ms)
        title_html = (
            f"<html><head><title>{page_title}</title></head></html>"
            if (html_content is None and page_title)
            else html_content
        )
        res = self.scam_detector.analyze_url(
            clean_url,
            html_content=title_html,
            fetch_html=False,
        )
        fast_score = float(res.get("score_100") or 0.0)
        is_local = "127.0.0.1" in clean_url or "localhost" in clean_url

        # Only fetch HTML with short timeout (<= 0.6s) for local test pages or borderline URLs
        if html_content is None and fetch_html and (is_local or (25.0 <= fast_score < 65.0)):
            from core.dl_phishing_model import safe_fetch_html

            fetched = safe_fetch_html(clean_url, timeout=min(0.6, float(html_timeout)))
            if fetched:
                res = self.scam_detector.analyze_url(
                    clean_url,
                    html_content=fetched,
                    fetch_html=False,
                )

        if not res.get("is_phishing") or float(res.get("score_100") or 0.0) < 40.0:
            return None

        scam_type = str(res.get("scam_type") or "PHISHING_URL")
        reasons = list(res.get("url_reasons") or []) + list(res.get("html_reasons") or [])
        is_local_or_html = (
            "127.0.0.1" in clean_url
            or "localhost" in clean_url
            or clean_url.lower().split("?")[0].endswith((".html", ".htm"))
        )
        sig_target = clean_url if is_local_or_html else (res.get("host") or clean_url[:80])
        return self._build_finding(
            scam_type=scam_type,
            score=float(res["score_100"]),
            proc_name=proc_name,
            url_or_target=res.get("host") or clean_url,
            user_title=str(res.get("user_title") or "Cảnh báo trang web giả mạo"),
            user_summary=str(res.get("user_summary") or ""),
            recommended_action=str(res.get("recommended_action") or ""),
            signature=f"{scam_type}|{sig_target}",
            reasons=reasons,
            extra={
                "url": clean_url,
                "url_prob": res.get("url_prob"),
                "html_prob": res.get("html_prob"),
                "short_cooldown": is_local_or_html,
            },
        )

    @staticmethod
    def _build_finding(
        scam_type: str,
        score: float,
        proc_name: str,
        url_or_target: str,
        user_title: str,
        user_summary: str,
        recommended_action: str,
        signature: str,
        reasons: List[str],
        extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        sev = severity_from_score_100(score)
        ev = {
            "category": "ANTI_SCAM",
            "scam_type": scam_type,
            "score": round(score, 1),
            "severity": sev,
            "proc_name": proc_name,
            "pid": 0,
            "dest_str": url_or_target,
            "user_title": user_title,
            "user_summary": user_summary,
            "recommended_action": recommended_action,
            "scam_signature": signature,
            "contributing_factors": reasons,
            **(extra or {}),
        }
        return {
            "proc_key": f"{{sensor-browser-{proc_name}}}",
            "proc_name": proc_name,
            "pid": 0,
            "scam_type": scam_type,
            "score": round(score, 1),
            "severity": sev,
            "scam_signature": signature,
            "user_title": user_title,
            "user_summary": user_summary,
            "recommended_action": recommended_action,
            "evidence": ev,
        }


class ClipboardScamSensor:
    """Monitors Windows clipboard sequence number and detects copied scam URLs/messages."""

    def __init__(self, scam_detector: ScamDetector):
        self.scam_detector = scam_detector
        self._last_seq: int = _get_clipboard_seq_win32()
        self._last_text: str = ""

    def poll(self) -> List[Dict[str, Any]]:
        seq = _get_clipboard_seq_win32()
        if seq == 0 or seq == self._last_seq:
            return []
        self._last_seq = seq
        text = _read_clipboard_text_win32()
        return self.analyze_text(text)

    def analyze_text(self, text: str) -> List[Dict[str, Any]]:
        clean = (text or "").strip()
        if not clean or clean == self._last_text:
            return []
        self._last_text = clean

        findings: List[Dict[str, Any]] = []

        # 1. Check any URLs embedded in the copied text
        for raw_url in URL_REGEX.findall(clean)[:3]:
            res = self.scam_detector.analyze_url(raw_url, fetch_html=False)
            if res.get("is_phishing") and float(res.get("score_100") or 0.0) >= 40.0:
                score = float(res["score_100"])
                sev = severity_from_score_100(score)
                host = res.get("host") or raw_url
                sig = f"CLIPBOARD_URL|{host}"
                findings.append({
                    "proc_key": "{sensor-clipboard}",
                    "proc_name": "clipboard",
                    "pid": 0,
                    "scam_type": str(res.get("scam_type") or "PHISHING_URL"),
                    "score": score,
                    "severity": sev,
                    "scam_signature": sig,
                    "user_title": f"Cảnh báo: Bạn vừa copy đường link nghi lừa đảo ({host})",
                    "user_summary": (
                        f"Đường link '{host}' trong bộ nhớ tạm (Clipboard) có dấu hiệu giả mạo. "
                        "Không nên dán link này vào trình duyệt."
                    ),
                    "recommended_action": "Xóa tin nhắn chứa link này và không bấm mở link.",
                    "evidence": {
                        "category": "ANTI_SCAM",
                        "scam_type": str(res.get("scam_type") or "PHISHING_URL"),
                        "score": score,
                        "severity": sev,
                        "proc_name": "clipboard",
                        "dest_str": host,
                        "user_title": f"Cảnh báo: Bạn vừa copy đường link nghi lừa đảo ({host})",
                        "user_summary": (
                            f"Đường link '{host}' trong bộ nhớ tạm (Clipboard) có dấu hiệu giả mạo. "
                            "Không nên dán link này vào trình duyệt."
                        ),
                        "recommended_action": "Xóa tin nhắn chứa link này và không bấm mở link.",
                        "scam_signature": sig,
                        "contributing_factors": res.get("url_reasons", []),
                    },
                })

        # 2. Check multi-signal Vietnamese scam message (Impersonation + Urgent/OTP/Transfer)
        low = clean.lower()
        imp_hits = [kw for kw in SCAM_IMPERSONATION_KEYWORDS if kw in low]
        urg_hits = [kw for kw in SCAM_URGENT_KEYWORDS if kw in low]
        if imp_hits and urg_hits:
            score = min(95.0, 65.0 + 10.0 * min(3, len(imp_hits) + len(urg_hits) - 1))
            sev = severity_from_score_100(score)
            sig = f"SCAM_MESSAGE|{imp_hits[0]}|{urg_hits[0]}"
            findings.append({
                "proc_key": "{sensor-clipboard}",
                "proc_name": "clipboard",
                "pid": 0,
                "scam_type": "SCAM_MESSAGE",
                "score": score,
                "severity": sev,
                "scam_signature": sig,
                "user_title": "Cảnh báo: Nội dung bạn vừa copy có dấu hiệu tin nhắn lừa đảo",
                "user_summary": (
                    f"Tin nhắn mạo danh '{imp_hits[0]}' và yêu cầu khẩn cấp liên quan đến "
                    f"'{urg_hits[0]}'. Đây là kịch bản lừa đảo phổ biến qua Zalo/SMS."
                ),
                "recommended_action": (
                    "Tuyệt đối không làm theo hướng dẫn trong tin nhắn, không cài app lạ, "
                    "không đọc mã OTP và không chuyển tiền."
                ),
                "evidence": {
                    "category": "ANTI_SCAM",
                    "scam_type": "SCAM_MESSAGE",
                    "score": score,
                    "severity": sev,
                    "proc_name": "clipboard",
                    "dest_str": ", ".join(imp_hits[:2]),
                    "user_title": "Cảnh báo: Nội dung bạn vừa copy có dấu hiệu tin nhắn lừa đảo",
                    "user_summary": (
                        f"Tin nhắn mạo danh '{imp_hits[0]}' và yêu cầu khẩn cấp liên quan đến "
                        f"'{urg_hits[0]}'. Đây là kịch bản lừa đảo phổ biến qua Zalo/SMS."
                    ),
                    "recommended_action": (
                        "Tuyệt đối không làm theo hướng dẫn trong tin nhắn, không cài app lạ, "
                        "không đọc mã OTP và không chuyển tiền."
                    ),
                    "scam_signature": sig,
                    "contributing_factors": [
                        f"Mạo danh: {', '.join(imp_hits[:3])}",
                        f"Yêu cầu nhạy cảm: {', '.join(urg_hits[:3])}",
                    ],
                },
            })

        return findings


class RealtimeDownloadWatcher:
    """Watches ~/Downloads and ~/Desktop for newly downloaded risky files + Zone.Identifier."""

    def __init__(self, scam_detector: ScamDetector, watch_dirs: Optional[List[str]] = None):
        self.scam_detector = scam_detector
        if watch_dirs is not None:
            self.watch_dirs = watch_dirs
        else:
            home = os.path.expanduser("~")
            self.watch_dirs = [
                os.path.join(home, "Downloads"),
                os.path.join(home, "Desktop"),
            ]
        self._seen_files: Dict[str, Tuple[int, int]] = {}
        self._initialized = False

    def poll(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        cur_ts = now if now is not None else time.time()
        new_paths: List[str] = []

        for d in self.watch_dirs:
            if not d or not os.path.isdir(d):
                continue
            try:
                with os.scandir(d) as it:
                    for entry in it:
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        ext = os.path.splitext(entry.name)[1].lower()
                        if ext not in self.scam_detector.suspicious_extensions:
                            continue
                        st = entry.stat()
                        sig = (st.st_mtime_ns, st.st_size)
                        prev = self._seen_files.get(entry.path)
                        if prev != sig:
                            self._seen_files[entry.path] = sig
                            if self._initialized:
                                new_paths.append(entry.path)
            except Exception as exc:
                logger.debug("Download watcher scan error (%s): %s", d, exc)

        self._initialized = True
        findings: List[Dict[str, Any]] = []
        for path in new_paths:
            findings.extend(self.inspect_file(path, now=cur_ts))
        return findings

    def inspect_file(self, file_path: str, now: Optional[float] = None) -> List[Dict[str, Any]]:
        cur_ts = now if now is not None else time.time()
        zone_info: Dict[str, Any] = {}
        ads_path = f"{file_path}:Zone.Identifier"
        try:
            if os.path.exists(ads_path):
                with open(ads_path, "r", encoding="utf-8", errors="ignore") as zf:
                    zone_info = parse_zone_identifier_content(zf.read())
        except Exception:
            zone_info = {}

        pk = "{sensor-download}"
        events = [{
            "ts": cur_ts,
            "pid": 0,
            "ppid": 0,
            "proc_key": pk,
            "type": "file_create",
            "path": file_path,
            "dest_ip": None,
            "dest_port": None,
            "proto": None,
            "nbytes": 0,
            "source": "download_watcher",
            "extra_json": {"zone": zone_info},
        }]
        zones = []
        if zone_info:
            zones.append({
                "path": file_path,
                "host_domain": zone_info.get("host_domain", ""),
                "referrer_domain": zone_info.get("referrer_domain", ""),
                "zone_id": zone_info.get("zone_id", ""),
                "proc_key": pk,
                "ts": cur_ts,
            })
        alerts = self.scam_detector.detect(events=events, processes=[], file_zones=zones, now=cur_ts)
        return [a for a in alerts if a.get("scam_type") == "FAKE_DOWNLOAD"]


class RealtimeSensorManager:
    """Coordinates all autonomous sensors, deduplication, DB persistence, and callbacks."""

    def __init__(
        self,
        store: EventStore,
        scam_detector: ScamDetector,
        cooldown_sec: float = 600.0,
        on_alert: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        self.store = store
        self.scam_detector = scam_detector
        self.cooldown_sec = float(cooldown_sec)
        self.on_alert = on_alert

        self.browser_sensor = BrowserAndWindowSensor(scam_detector)
        self.clipboard_sensor = ClipboardScamSensor(scam_detector)
        self.download_watcher = RealtimeDownloadWatcher(scam_detector)
        self._recent_sigs: Dict[str, float] = {}
        self._lock = threading.Lock()

    def _emit_findings(self, findings: List[Dict[str, Any]], cur_ts: float) -> int:
        if not findings:
            return 0
        created = 0
        with self._lock:
            try:
                trusted = [
                    d for d in self.store.get_trusted_domains()
                    if d not in ("127.0.0.1", "localhost")
                ]
                self.scam_detector.set_user_trusted_domains(trusted)
            except Exception:
                pass
            for finding in findings:
                sig = str(finding.get("scam_signature") or "")
                if not sig:
                    continue
                ev = dict(finding.get("evidence") or {})
                is_short = bool(
                    ev.get("short_cooldown")
                    or "127.0.0.1" in sig
                    or "localhost" in sig
                    or ".html" in sig.lower()
                )
                eff_cooldown = 10.0 if is_short else self.cooldown_sec

                last_t = self._recent_sigs.get(sig)
                if last_t is not None and (cur_ts - last_t) < eff_cooldown:
                    continue
                if self.store.has_recent_scam_alert(sig, cooldown_sec=eff_cooldown, now=cur_ts):
                    self._recent_sigs[sig] = cur_ts
                    continue

                self._recent_sigs[sig] = cur_ts
                stored_score = max(0.0, min(1.0, float(finding.get("score", 0.0)) / 100.0))
                alert_id = self.store.insert_alert(
                    ts=cur_ts,
                    proc_key=str(finding.get("proc_key") or "{sensor}"),
                    detector="AntiScamEngine",
                    score=stored_score,
                    severity=str(finding.get("severity") or "Cao"),
                    evidence=json.dumps(ev, ensure_ascii=False),
                    status="new",
                )
                ev["alert_id"] = alert_id
                created += 1
                if self.on_alert is not None:
                    try:
                        self.on_alert(ev)
                    except Exception:
                        pass
        return created

    def poll_fast(self, now: Optional[float] = None) -> int:
        """Fast loop (0.4s): Clipboard + Downloads watcher only (zero network I/O)."""
        cur_ts = now if now is not None else time.time()
        findings: List[Dict[str, Any]] = []
        for fn in (
            lambda: self.clipboard_sensor.poll(),
            lambda: self.download_watcher.poll(now=cur_ts),
        ):
            try:
                findings.extend(fn())
            except Exception as exc:
                logger.debug("Fast sensor error: %s", exc)
        return self._emit_findings(findings, cur_ts)

    def poll_browser(self, now: Optional[float] = None) -> int:
        """Browser loop (1.2s): Browser History + Window Title sensor."""
        cur_ts = now if now is not None else time.time()
        findings: List[Dict[str, Any]] = []
        try:
            findings.extend(self.browser_sensor.poll(now=cur_ts))
        except Exception as exc:
            logger.debug("Browser sensor error: %s", exc)
        return self._emit_findings(findings, cur_ts)

    def poll_all(self, now: Optional[float] = None) -> int:
        cur_ts = now if now is not None else time.time()
        return self.poll_fast(now=cur_ts) + self.poll_browser(now=cur_ts)
