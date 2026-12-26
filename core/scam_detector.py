"""Realtime Anti-Scam scoring engine for PrivacyGuard.

This module is deliberately telemetry-only: it consumes normalized Sysmon
events already stored in SQLite (Event 1/3/11/22) plus Zone.Identifier download
metadata.  It does not open files, execute downloaded programs, or contact any
network destination.

The engine emits normalized alert dictionaries with a 0-100 risk score and
friendly Vietnamese fields for the end-user UI (Prompt 2).
"""

from __future__ import annotations

import logging
import os
import re
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

from core.dl_phishing_model import DLPhishingClassifier

logger = logging.getLogger(__name__)


DEFAULT_BRAND_KEYWORDS: List[str] = [
    "vneid", "dichvucong", "thue", "congan", "vietcombank", "techcombank",
    "bidv", "mbbank", "agribank", "vietinbank", "sacombank", "vpbank",
    "tpbank", "eximbank", "shinhan", "acb", "momo", "zalopay",
    "shopee", "lazada",
]

DEFAULT_GLOBAL_BRANDS: Tuple[str, ...] = (
    "paypal", "microsoft", "facebook", "instagram", "netflix", "amazon",
    "apple", "google", "binance", "metamask", "blockchain", "coinbase",
    "whatsapp", "telegram", "dropbox", "linkedin", "chase", "wellsfargo",
    "citibank", "hsbc", "steam", "roblox", "icloud", "outlook", "office365",
)

# Unified brand list used consistently across brand-keyword, lookalike, and shared-hosting rules
DEFAULT_LOOKALIKE_BRANDS: Tuple[str, ...] = tuple(
    dict.fromkeys(list(DEFAULT_BRAND_KEYWORDS) + list(DEFAULT_GLOBAL_BRANDS))
)

# Common English / IT / web-infrastructure words that must NOT be misclassified
# as brand typosquatting (e.g. "finance" != "binance", "cloud" != "icloud", "stream" != "steam").
COMMON_DICTIONARY_LABELS: frozenset[str] = frozenset({
    "finance", "financial", "cloud", "clouds", "stream", "streams", "storage",
    "service", "services", "support", "account", "accounts", "security",
    "payment", "payments", "banking", "trading", "capital", "digital",
    "network", "hosting", "browser", "connect", "express", "telecom",
    "company", "partner", "product", "project", "student", "teacher",
    "library", "hospital", "weather", "channel", "content", "archive",
    "default", "gateway", "manager", "monitor", "scanner", "tracker",
    "machine", "science", "history", "english", "vietnam", "central",
    "general", "special", "private", "premium", "primary", "national",
    "official", "personal", "business", "customer", "register", "download",
    "transfer", "exchange", "delivery", "shipping", "shopping", "learning",
    "training", "research", "solution", "platform", "software", "hardware",
    "database", "internet", "wireless", "calendar", "document", "feedback",
    "messages", "settings", "checkout", "invoices", "overview", "redirect",
    "resource", "schedule", "template", "portal", "server", "system",
    "mobile", "online", "global", "market", "credit", "invest", "media",
    "office", "school", "health", "travel", "social", "search", "update",
    "verify", "secure", "wallet", "crypto", "studio", "agency", "design",
    "energy", "estate", "family", "future", "garden", "growth", "impact",
    "income", "inside", "island", "leader", "living", "master", "member",
    "memory", "method", "modern", "moment", "motion", "native", "nature",
    "normal", "notice", "number", "object", "option", "orange", "origin",
    "output", "parent", "people", "period", "person", "planet", "player",
    "please", "pocket", "policy", "public", "purple", "record", "region",
    "remote", "repair", "report", "result", "retail", "return", "review",
    "reward", "rocket", "safety", "sample", "saving", "screen", "season",
    "second", "secret", "sector", "select", "seller", "senior", "series",
    "shadow", "shared", "shield", "signal", "silver", "simple", "single",
    "smooth", "soccer", "source", "speech", "spirit", "sports", "spring",
    "square", "stable", "status", "street", "strong", "submit", "summer",
    "supply", "switch", "symbol", "tablet", "talent", "target", "tennis",
    "thanks", "theory", "ticket", "timber", "timing", "tissue", "toggle",
    "tongue", "topics", "toward", "triple", "trophy", "tunnel", "turkey",
    "unique", "united", "unless", "unlike", "upload", "urgent", "useful",
    "valley", "values", "vendor", "verify", "versus", "vessel", "viewer",
    "violet", "virtue", "vision", "visual", "voices", "volume", "voting",
    "walker", "wealth", "weekly", "weight", "wheels", "widget", "window",
    "winner", "winter", "wisdom", "within", "wonder", "wooden", "worker",
    "worlds", "worthy", "writer", "yellow", "zealot", "zenith",
})

DEFAULT_RISKY_TLDS: List[str] = [
    ".xyz", ".top", ".vip", ".click", ".tk", ".online", ".site", ".cc",
    ".icu", ".buzz", ".loan", ".work", ".rest", ".cam", ".quest",
    ".monster", ".cfd", ".sbs", ".cyou",
]

DEFAULT_OFFICIAL_DOMAINS: List[str] = [
    "vneid.gov.vn", "dichvucong.gov.vn", "gdt.gov.vn", "mof.gov.vn",
    "congan.gov.vn", "vietcombank.com.vn", "techcombank.com.vn",
    "bidv.com.vn", "mbbank.com.vn", "agribank.com.vn", "vietinbank.vn",
    "momo.vn", "shopee.vn",
]

DEFAULT_TRUSTED_DOWNLOAD_DOMAINS: List[str] = [
    "microsoft.com", "google.com", "bluestacks.com", "adobe.com",
    "mozilla.org", "apple.com",
]

DEFAULT_TRUSTED_DOMAINS: List[str] = [
    "steamserver.net", "steampowered.com", "steamcommunity.com", "steamstatic.com",
    "valve.net", "discord.com", "discordapp.com", "discord.gg",
    "riotgames.com", "pvp.net", "garena.com", "garena.vn",
    "github.com", "githubusercontent.com", "googleapis.com", "gstatic.com",
    "google.com", "cloudflare.com", "cloudfront.net", "amazonaws.com",
    "akamaiedge.net", "akamaihd.net", "fastly.net", "azureedge.net",
    "zalo.me", "zdn.vn", "facebook.com", "fbcdn.net", "messenger.com",
    "tiktokcdn.com", "apple.com", "icloud.com", "nvidia.com", "intel.com",
    "openai.com", "anthropic.com",
]

COMMON_BENIGN_TLDS: Tuple[str, ...] = (".com", ".net", ".org", ".vn", ".io", ".dev")

DEFAULT_SHARED_HOSTING_HOSTS: Tuple[str, ...] = (
    "sites.google.com", "docs.google.com", "forms.gle", "storage.googleapis.com",
    "drive.google.com", "github.io", "gitlab.io", "pages.dev", "workers.dev",
    "vercel.app", "netlify.app", "web.app", "firebaseapp.com", "blogspot.com",
    "wordpress.com", "weebly.com", "wixsite.com", "notion.site", "canva.site",
    "azurewebsites.net", "herokuapp.com", "000webhostapp.com", "surge.sh",
    "glitch.me", "replit.app", "carrd.co", "s3.amazonaws.com", "duckdns.org",
    "ngrok.io", "ngrok-free.app", "trycloudflare.com", "r2.dev", "b-cdn.net",
    "ipfs.io", "cloudflare-ipfs.com", "mybluehost.me", "godaddysites.com",
)

# Shared-hosting platforms where all users share the exact same hostname (path-based).
# Hostname-only DL cannot distinguish benign vs phishing pages on these hosts.
PATH_BASED_SHARED_HOSTS: Tuple[str, ...] = (
    "sites.google.com", "docs.google.com", "drive.google.com",
    "forms.gle", "storage.googleapis.com", "s3.amazonaws.com",
    "ipfs.io", "cloudflare-ipfs.com",
)

DEFAULT_SHARED_HOSTING_LURE_TOKENS: Tuple[str, ...] = (
    "login", "signin", "sign-in", "log-in", "verify", "verification", "xacthuc",
    "capnhat", "otp", "banking", "account", "security", "confirm", "wallet",
    "recover", "support", "billing", "update", "password", "khuyenmai", "nhanqua",
    "auth", "authenticate", "secure", "validate", "unlock", "suspend", "alert",
    "webscr", "cmd", "client", "portal", "service", "reset", "kyc",
)

_CONFUSABLE_MULTI: Tuple[Tuple[str, str], ...] = (
    ("rn", "m"), ("vv", "w"), ("cl", "d"), ("ii", "u"),
)
_CONFUSABLE_SINGLE_L = str.maketrans("0134578@", "oleastba")
_CONFUSABLE_SINGLE_I = str.maketrans("0134578@", "oieastba")


def _normalize_confusables(text: str) -> Set[str]:
    t = (text or "").lower()
    out: Set[str] = set()
    for trans in (_CONFUSABLE_SINGLE_L, _CONFUSABLE_SINGLE_I):
        s1 = t.translate(trans)
        out.add(s1)
        s2 = s1
        for src, dst in _CONFUSABLE_MULTI:
            s2 = s2.replace(src, dst)
        out.add(s2)
    return out


def _damerau_levenshtein(a: str, b: str, max_dist: int = 2) -> int:
    la, lb = len(a), len(b)
    if abs(la - lb) > max_dist:
        return max_dist + 1
    if a == b:
        return 0
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        row_min = max_dist + 1
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            val = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                val = min(val, d[i - 2][j - 2] + 1)
            d[i][j] = val
            if val < row_min:
                row_min = val
        if row_min > max_dist:
            return max_dist + 1
    return d[la][lb]


def _has_confusable_cue(label: str) -> bool:
    t = label.lower()
    if any(ch in t for ch in "0134578@"):
        return True
    return any(src in t for src, _ in _CONFUSABLE_MULTI)


def detect_brand_lookalike(
    host: str,
    brands: Sequence[str] = DEFAULT_LOOKALIKE_BRANDS,
    min_brand_len: int = 6,
    max_dist_long: int = 2,
) -> List[Tuple[str, str, str]]:
    """Detect confusable/homoglyph and Damerau-Levenshtein brand lookalike labels.

    Excludes common dictionary/infrastructure words so generic labels (e.g.
    `finance`, `cloud`, `stream`) are never misclassified as brand impersonation.
    """
    labels = _labels(host)
    check_labels = labels[:-1] if len(labels) >= 2 else labels
    hits: List[Tuple[str, str, str]] = []
    for lbl in check_labels:
        if len(lbl) < 6 or lbl in COMMON_DICTIONARY_LABELS:
            continue
        has_conf = _has_confusable_cue(lbl)
        variants = _normalize_confusables(lbl) if has_conf else ()
        for brand in brands:
            b = brand.lower()
            if len(b) < min_brand_len:
                continue
            if lbl == b or (len(b) >= 6 and b in lbl):
                continue
            if has_conf and any(v == b or (len(b) >= 7 and b in v) for v in variants):
                hits.append((lbl, b, "confusable"))
                break
            allowed = 1 if len(b) <= 8 else max_dist_long
            if abs(len(lbl) - len(b)) <= allowed:
                dist = _damerau_levenshtein(lbl, b, max_dist=allowed)
                if 1 <= dist <= allowed:
                    hits.append((lbl, b, f"ed={dist}"))
                    break
    return hits

DEFAULT_SUSPICIOUS_DOWNLOAD_EXTENSIONS: List[str] = [
    ".exe", ".msi", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".lnk",
    ".apk", ".zip", ".rar", ".7z",
]

DEFAULT_ARCHIVE_EXTENSIONS: List[str] = [".zip", ".rar", ".7z"]

DEFAULT_SUSPICIOUS_FILENAME_KEYWORDS: List[str] = [
    "vneid", "capnhat", "hoadon", "baohiem", "thue", "nganhang",
    "xacthuc", "hoso", "dichvucong", "otp", "trungthuong", "nhanqua",
]

DEFAULT_SUSPICIOUS_DOMAIN_KEYWORDS: List[str] = [
    "login", "verify", "xacthuc", "capnhat", "hotro", "khuyenmai",
    "nhanqua", "trungthuong", "otp", "banking", "support", "security",
    "account",
]

DEFAULT_REMOTE_TOOLS: List[str] = [
    "ultraviewer", "anydesk", "teamviewer", "rustdesk", "screenconnect",
    "ammyy", "supremo",
]

DEFAULT_BROWSER_PROCESSES: List[str] = [
    "chrome.exe", "msedge.exe", "firefox.exe", "coccoc.exe",
    "zalo.exe", "telegram.exe",
]

DEFAULT_LOADER_PROCESSES: List[str] = [
    "powershell.exe", "pwsh.exe", "mshta.exe", "wscript.exe",
    "cscript.exe", "cmd.exe",
]

DEFAULT_LOADER_FLAGS: List[str] = [
    "-enc", "-encodedcommand", "iwr", "irm", "downloadstring",
    "invoke-webrequest", "invoke-restmethod", "frombase64string",
    "windowstyle hidden", "-w hidden", "bypass",
]

DEFAULT_DOWNLOAD_DIRS: List[str] = ["Downloads", "Desktop", "Temp", "FakeDocuments"]


def severity_from_score_100(score: float) -> str:
    """Map a 0-100 Anti-Scam score to the required Vietnamese severity label."""
    s = float(score)
    if s < 40.0:
        return "Thấp"
    if s < 65.0:
        return "Trung bình"
    if s < 85.0:
        return "Cao"
    return "Nghiêm trọng"


def _as_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _extra(event: Dict[str, Any]) -> Dict[str, Any]:
    raw = event.get("extra_json")
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            import json
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}
    return {}


def normalize_domain(value: Any) -> str:
    """Normalize a DNS name / URL into a lowercase hostname."""
    if value is None:
        return ""
    text = str(value).strip().lower().rstrip(".")
    if text in ("", "-", "unknown", "none", "null"):
        return ""
    if "://" in text:
        try:
            text = urlparse(text).hostname or ""
        except Exception:
            return ""
    else:
        text = text.split("/")[0].split(":")[0]
    return text.strip("[]").rstrip(".")


def _basename(value: Any) -> str:
    if not value:
        return ""
    return os.path.basename(str(value).replace("/", "\\")).strip().lower()


def _norm_path(value: Any) -> str:
    if not value:
        return ""
    return os.path.normpath(str(value).replace("/", "\\")).strip().lower()


def _domain_matches(domain: str, suffix: str) -> bool:
    d = normalize_domain(domain)
    s = normalize_domain(suffix).lstrip(".")
    if not d or not s:
        return False
    return d == s or d.endswith("." + s)


def _labels(domain: str) -> List[str]:
    return [p for p in re.split(r"[.\-_]+", normalize_domain(domain)) if p]


class ScamDetector:
    """Multi-signal Anti-Scam detector for the four requested scam patterns."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        cfg = self.config.get("scam_intel", {}) or {}

        self.alert_threshold = _as_float(cfg.get("alert_threshold"), 40.0)
        # Calibrated strictly on augmented validation split (PhishVN + PhiUSIIL + Tranco val)
        # so both val_all FPR (1.16%) and val_tranco FPR (2.62%) are <= 3.0%.
        self.ai_alert_threshold = _as_float(cfg.get("ai_alert_threshold"), 80.0)
        self.lookback_sec = _as_float(cfg.get("lookback_sec"), 600.0)
        self.remote_lookback_sec = _as_float(cfg.get("remote_lookback_sec"), 600.0)
        self.cooldown_sec = _as_float(cfg.get("cooldown_sec"), 600.0)

        self.brand_keywords = self._list(cfg, "brand_keywords", DEFAULT_BRAND_KEYWORDS)
        self.risky_tlds = self._list(cfg, "risky_tlds", DEFAULT_RISKY_TLDS)
        self.official_domains = self._list(cfg, "official_domains", DEFAULT_OFFICIAL_DOMAINS)
        self.trusted_download_domains = self._list(
            cfg, "trusted_download_domains", DEFAULT_TRUSTED_DOWNLOAD_DOMAINS
        )
        self.trusted_domains = self._list(
            cfg, "trusted_domains", DEFAULT_TRUSTED_DOMAINS
        )
        self.user_trusted_domains: Set[str] = set()
        self.scam_domains = self._list(cfg, "scam_domains", [])
        self.suspicious_extensions = self._list(
            cfg, "suspicious_download_extensions", DEFAULT_SUSPICIOUS_DOWNLOAD_EXTENSIONS
        )
        self.archive_extensions = self._list(
            cfg, "archive_extensions", DEFAULT_ARCHIVE_EXTENSIONS
        )
        self.suspicious_filename_keywords = self._list(
            cfg, "suspicious_filename_keywords", DEFAULT_SUSPICIOUS_FILENAME_KEYWORDS
        )
        self.suspicious_domain_keywords = self._list(
            cfg, "suspicious_domain_keywords", DEFAULT_SUSPICIOUS_DOMAIN_KEYWORDS
        )
        self.remote_tools = self._list(cfg, "remote_tools", DEFAULT_REMOTE_TOOLS)
        self.browser_processes = self._list(
            cfg, "browser_processes", DEFAULT_BROWSER_PROCESSES
        )
        self.loader_processes = self._list(
            cfg, "loader_processes", DEFAULT_LOADER_PROCESSES
        )
        self.loader_flags = self._list(cfg, "loader_flags", DEFAULT_LOADER_FLAGS)
        self.download_dirs = self._list(cfg, "download_dirs", DEFAULT_DOWNLOAD_DIRS)
        custom_lookalike = self._list(
            cfg, "lookalike_brands", DEFAULT_LOOKALIKE_BRANDS
        )
        # Unified brand list combining brand_keywords and lookalike_brands
        self.lookalike_brands = list(
            dict.fromkeys(list(self.brand_keywords) + list(custom_lookalike))
        )
        self.shared_hosting_hosts = self._list(
            cfg, "shared_hosting_hosts", DEFAULT_SHARED_HOSTING_HOSTS
        )
        self.shared_hosting_lure_tokens = self._list(
            cfg, "shared_hosting_lure_tokens", DEFAULT_SHARED_HOSTING_LURE_TOKENS
        )
        self.dl_classifier = DLPhishingClassifier()

    @staticmethod
    def _list(cfg: Dict[str, Any], key: str, default: Sequence[str]) -> List[str]:
        raw = cfg.get(key)
        if not isinstance(raw, list):
            raw = list(default)
        out: List[str] = []
        for item in raw:
            s = str(item).strip().lower()
            if s:
                out.append(s)
        return out

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def detect(
        self,
        events: List[Dict[str, Any]],
        processes: Optional[List[Dict[str, Any]]] = None,
        file_zones: Optional[List[Dict[str, Any]]] = None,
        now: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        """Return normalized Anti-Scam alert dictionaries, highest score first."""
        cur_ts = _as_float(now, time.time())
        events = events or []
        processes = processes or []
        file_zones = file_zones or []

        proc_map = self._process_map(processes)
        recent_events = [
            e for e in events
            if _as_float(e.get("ts"), 0.0) >= cur_ts - self.lookback_sec
        ]

        suspicious_domains = self._suspicious_domains(
            recent_events, file_zones, proc_map, cur_ts
        )
        downloads = self._download_records(recent_events, file_zones, proc_map, cur_ts)

        alerts: List[Dict[str, Any]] = []
        alerts.extend(suspicious_domains)
        alerts.extend(self._fake_download_alerts(downloads, proc_map, cur_ts))
        alerts.extend(
            self._remote_takeover_alerts(
                recent_events, downloads, suspicious_domains, proc_map, cur_ts
            )
        )
        alerts.extend(self._loader_alerts(recent_events, proc_map, cur_ts))

        # Keep one alert per signature (e.g. same domain seen by DNS and file zone).
        unique: Dict[str, Dict[str, Any]] = {}
        for alert in alerts:
            sig = str(alert.get("scam_signature") or "")
            if not sig:
                continue
            existing = unique.get(sig)
            if existing is None or _as_float(alert.get("score")) > _as_float(existing.get("score")):
                unique[sig] = alert

        return sorted(unique.values(), key=lambda a: _as_float(a.get("score")), reverse=True)

    def analyze_url(
        self,
        url_or_domain: str,
        html_content: Optional[str] = None,
        fetch_html: bool = False,
    ) -> Dict[str, Any]:
        """Analyze a URL and/or webpage HTML using the Dual-Branch DL model + heuristics."""
        dl_res = self.dl_classifier.predict(
            url_or_domain,
            html_content=html_content,
            fetch_html=fetch_html,
        )
        host = dl_res.get("host") or normalize_domain(url_or_domain)
        is_sh = bool(self._matched_shared_hosting(host))
        is_path_sh = self._is_path_based_shared_hosting(host)
        if self._is_trusted_domain(host) and not is_sh and not dl_res.get("html_reasons"):
            return {
                **dl_res,
                "score_100": 0.0,
                "severity": "Thấp",
                "is_phishing": False,
                "scam_type": "PHISHING_URL",
                "url_reasons": [],
                "html_reasons": [],
                "user_title": f"Liên kết tin cậy: {host or url_or_domain}",
                "user_summary": f"Tên miền '{host or url_or_domain}' thuộc danh sách tin cậy.",
                "recommended_action": "Không cần hành động thêm.",
            }
        h_score, h_reasons = self._domain_risk(url_or_domain)
        html_score = float(dl_res.get("html_prob") or 0.0) * 100.0 if dl_res.get("has_html") else 0.0
        dl_score = float(dl_res.get("score_100") or 0.0)
        if is_path_sh:
            # On path-based shared hosting (e.g. sites.google.com), all users share the same
            # hostname; score strictly from user-controlled path/query and HTML DOM signals.
            score = max(h_score, html_score)
            is_phishing = (h_score >= self.alert_threshold) or (html_score >= 50.0)
        else:
            score = max(dl_score, h_score, html_score)
            is_phishing = (
                (h_score >= self.alert_threshold)
                or (html_score >= 50.0)
                or (dl_score >= self.ai_alert_threshold)
            )
        url_reasons = list(dl_res.get("url_reasons") or [])
        for r in h_reasons:
            if r not in url_reasons:
                url_reasons.append(r)
        html_reasons = list(dl_res.get("html_reasons") or [])
        scam_type = str(dl_res.get("scam_type") or "PHISHING_URL")

        if is_phishing:
            if scam_type == "FAKE_WEBPAGE":
                user_title = f"Cảnh báo trang web giả mạo: {host or url_or_domain}"
                user_summary = (
                    f"AI phát hiện trang web tại '{host or url_or_domain}' có cấu trúc HTML giả mạo "
                    f"(độ tin cậy {score:.0f}/100)."
                )
            else:
                user_title = f"Cảnh báo đường link lừa đảo: {host or url_or_domain}"
                user_summary = (
                    f"AI phát hiện đường link '{host or url_or_domain}' có dấu hiệu giả mạo "
                    f"(độ tin cậy {score:.0f}/100)."
                )
            recommended_action = (
                "Không mở link, không nhập mật khẩu, mã OTP hay thông tin ngân hàng."
            )
        else:
            user_title = f"Liên kết an toàn: {host or url_or_domain}"
            user_summary = (
                f"Chưa phát hiện dấu hiệu lừa đảo từ link hoặc nội dung trang '{host or url_or_domain}' "
                f"(mức rủi ro {score:.0f}/100)."
            )
            recommended_action = "Bạn vẫn nên kiểm tra kỹ tên miền chính thức trước khi đăng nhập."

        return {
            **dl_res,
            "score_100": round(score, 1),
            "severity": severity_from_score_100(score),
            "is_phishing": is_phishing,
            "scam_type": scam_type,
            "url_reasons": url_reasons,
            "html_reasons": html_reasons,
            "user_title": user_title,
            "user_summary": user_summary,
            "recommended_action": recommended_action,
        }

    # ------------------------------------------------------------------
    # Process / telemetry helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _process_map(processes: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        for p in processes:
            pk = str(p.get("proc_key") or "").strip().lower()
            if pk:
                out[pk] = p
        return out

    def _proc_for_event(
        self, event: Dict[str, Any], proc_map: Dict[str, Dict[str, Any]]
    ) -> Dict[str, Any]:
        pk = str(event.get("proc_key") or "").strip().lower()
        p = dict(proc_map.get(pk) or {})
        extra = _extra(event)
        if not p.get("pid"):
            p["pid"] = event.get("pid")
        if not p.get("name"):
            image = extra.get("image") or event.get("path")
            p["name"] = _basename(image)
        if not p.get("exe_path"):
            p["exe_path"] = extra.get("image")
        return p

    def _is_official(self, domain: str) -> bool:
        d = normalize_domain(domain)
        if not d:
            return False
        if d.endswith(".gov.vn") or d.endswith(".edu.vn"):
            return True
        return any(_domain_matches(d, official) for official in self.official_domains)

    def set_user_trusted_domains(self, domains: Iterable[str]) -> None:
        self.user_trusted_domains = {
            normalize_domain(d) for d in domains if normalize_domain(d)
        }

    def _matched_shared_hosting(self, domain: str) -> str:
        d = normalize_domain(domain)
        if not d:
            return ""
        for sh in self.shared_hosting_hosts:
            if _domain_matches(d, sh):
                return sh
        return ""

    def _is_path_based_shared_hosting(self, domain: str) -> bool:
        d = normalize_domain(domain)
        if not d:
            return False
        return any(_domain_matches(d, sh) for sh in PATH_BASED_SHARED_HOSTS)

    def _is_trusted_domain(self, domain: str) -> bool:
        d = normalize_domain(domain)
        if not d:
            return False
        if self._matched_shared_hosting(d):
            return False
        if self._is_official(d):
            return True
        if any(_domain_matches(d, td) for td in self.trusted_domains):
            return True
        return any(_domain_matches(d, ud) for ud in self.user_trusted_domains)

    def _is_trusted_download(self, domain: str) -> bool:
        return any(_domain_matches(domain, trusted) for trusted in self.trusted_download_domains)

    def _shared_hosting_risk(self, url_or_domain: str) -> Tuple[float, List[str]]:
        text = str(url_or_domain or "").strip()
        if not text:
            return 0.0, []
        if "://" not in text:
            text = "http://" + text
        try:
            parsed = urlparse(text)
        except Exception:
            return 0.0, []
        host = (parsed.hostname or "").lower().rstrip(".")
        matched_sh = self._matched_shared_hosting(host)
        if not matched_sh:
            return 0.0, []

        sub_part = host[: -len(matched_sh)].rstrip(".") if host != matched_sh else ""
        path_query = (parsed.path or "") + ("?" + parsed.query if parsed.query else "")
        user_controlled = f"{sub_part} {path_query}".lower()
        tokens = [t for t in re.split(r"[^a-z0-9]+", user_controlled) if t]

        brand_hits = [
            b
            for b in self.lookalike_brands
            if b in tokens or (len(b) >= 6 and any(b in t for t in tokens))
        ]
        lookalike_sub = (
            detect_brand_lookalike(sub_part, self.lookalike_brands) if sub_part else []
        )
        lure_hits = [
            k
            for k in self.shared_hosting_lure_tokens
            if k in tokens or (len(k) >= 6 and any(k in t for t in tokens))
        ]

        reasons: List[str] = []
        if brand_hits or lookalike_sub:
            if brand_hits:
                reasons.append(
                    f"Trang đặt trên dịch vụ lưu trữ chung ({matched_sh}) chứa thương hiệu dễ bị mạo danh: "
                    + ", ".join(brand_hits[:3])
                )
            if lookalike_sub:
                reasons.append(
                    f"Tên miền phụ trên dịch vụ lưu trữ chung ({matched_sh}) viết gần giống thương hiệu: "
                    + ", ".join(f"{lbl}~{b}" for lbl, b, _ in lookalike_sub[:2])
                )
            if lure_hits:
                reasons.append(
                    "Đường dẫn chứa từ khóa dẫn dụ đăng nhập/xác thực: " + ", ".join(lure_hits[:3])
                )
                return 65.0, reasons
            return 45.0, reasons

        if len(lure_hits) >= 2:
            reasons.append(
                f"Trang trên dịch vụ lưu trữ chung ({matched_sh}) chứa nhiều từ khóa dẫn dụ: "
                + ", ".join(lure_hits[:3])
            )
            return 45.0, reasons

        return 0.0, []

    def _domain_risk(self, domain: str) -> Tuple[float, List[str]]:
        raw_input = str(domain or "").strip()
        d = normalize_domain(raw_input)
        if not d:
            return 0.0, []

        if self._matched_shared_hosting(d):
            return self._shared_hosting_risk(raw_input)

        if self._is_trusted_domain(d):
            return 0.0, []

        score = 0.0
        reasons: List[str] = []

        if any(_domain_matches(d, known) for known in self.scam_domains):
            score += 40.0
            reasons.append("Tên miền nằm trong danh sách lừa đảo đã biết")

        labels = _labels(d)
        brand_hits: List[str] = []
        for brand in self.brand_keywords:
            if brand in labels or (len(brand) >= 5 and any(brand in label for label in labels)):
                brand_hits.append(brand)
        if brand_hits:
            score += 30.0
            reasons.append("Tên miền chứa thương hiệu/dịch vụ dễ bị mạo danh: " + ", ".join(brand_hits))

        lookalike_hits = detect_brand_lookalike(d, self.lookalike_brands)
        if lookalike_hits:
            score += 45.0
            reasons.append(
                "Tên miền viết gần giống thương hiệu (typosquatting/homoglyph): "
                + ", ".join(f"{lbl}~{b} ({kind})" for lbl, b, kind in lookalike_hits[:2])
            )

        if any(d.endswith(tld) for tld in self.risky_tlds):
            score += 25.0
            reasons.append("Đuôi tên miền rủi ro cao")

        if "xn--" in d:
            score += 20.0
            reasons.append("Tên miền dùng punycode (dấu hiệu ngụy trang)")

        if "-" in d:
            score += 10.0
            reasons.append("Tên miền chứa dấu gạch ngang bất thường")

        keyword_hits = [k for k in self.suspicious_domain_keywords if k in d]
        if keyword_hits:
            score += 10.0
            reasons.append("Tên miền chứa từ khóa đánh lừa: " + ", ".join(keyword_hits[:3]))

        if len(d) > 40:
            score += 5.0
            reasons.append("Tên miền dài bất thường")

        if len(re.findall(r"\d", d)) >= 4:
            score += 5.0
            reasons.append("Tên miền chứa nhiều chữ số")

        return min(100.0, score), reasons

    def _recent_zones(
        self, file_zones: List[Dict[str, Any]], now: float
    ) -> List[Dict[str, Any]]:
        out = []
        for z in file_zones:
            ts = _as_float(z.get("ts"), 0.0)
            if ts and ts < now - self.lookback_sec:
                continue
            out.append(z)
        return out

    def _suspicious_domains(
        self,
        events: List[Dict[str, Any]],
        file_zones: List[Dict[str, Any]],
        proc_map: Dict[str, Dict[str, Any]],
        now: float,
    ) -> List[Dict[str, Any]]:
        """Scenario A: fake brand / public-service / banking phishing domains."""
        alerts: List[Dict[str, Any]] = []
        seen: Set[str] = set()

        def add_domain(
            domain: str,
            event: Optional[Dict[str, Any]],
            source: str,
            event_ts: float = 0.0,
        ) -> None:
            d = normalize_domain(domain)
            if not d or d in seen or self._is_trusted_domain(d):
                return
            heuristic_score, reasons = self._domain_risk(d)
            dl_res = self.dl_classifier.predict(d, html_content=None, fetch_html=False)
            dl_score = float(dl_res.get("score_100") or 0.0)
            is_path_sh = self._is_path_based_shared_hosting(d)
            if is_path_sh:
                score = heuristic_score
            else:
                score = max(heuristic_score, dl_score)
            for r in dl_res.get("url_reasons", []):
                if r not in reasons:
                    reasons.append(r)

            proc = self._proc_for_event(event or {}, proc_map)
            proc_name = str(proc.get("name") or "").lower()
            is_browser = proc_name in set(self.browser_processes)
            labels = _labels(d)
            brand_hits = [b for b in self.brand_keywords if b in labels or (len(b) >= 5 and any(b in lb for lb in labels))]
            lookalike_hits = detect_brand_lookalike(d, self.lookalike_brands)
            in_blacklist = any(_domain_matches(d, known) for known in self.scam_domains)

            # Pure DNS Event 22 from a non-browser process on a common TLD with no
            # brand impersonation, no lookalike, no punycode, and not blacklisted must not fire
            # High/Critical false positives (e.g., CDN/game/telemetry infrastructure).
            if (
                source == "dns"
                and not is_browser
                and any(d.endswith(tld) for tld in COMMON_BENIGN_TLDS)
                and not brand_hits
                and not lookalike_hits
                and "xn--" not in d
                and not in_blacklist
            ):
                return

            triggered = (heuristic_score >= self.alert_threshold) or (
                (not is_path_sh) and (dl_score >= self.ai_alert_threshold)
            )
            if not triggered:
                return
            seen.add(d)
            brand = next((b for b in self.brand_keywords if b in _labels(d)), "")
            if d in self.scam_domains:
                title = "Cảnh báo nguy cơ lừa đảo: Website lừa đảo đã biết"
            elif brand:
                title = f"Cảnh báo nguy cơ lừa đảo: Website giả mạo {brand.upper()}"
            else:
                title = "Cảnh báo nguy cơ lừa đảo: Website đáng ngờ"
            summary = (
                f"Máy tính vừa truy cập tên miền '{d}' có dấu hiệu giả mạo "
                f"(AI: {dl_score:.0f}/100). Kẻ lừa đảo có thể giả làm trang đăng nhập để lấy mật khẩu hoặc mã OTP."
            )
            if source == "file_zone":
                summary = (
                    f"Máy tính vừa tải tệp từ tên miền '{d}' có dấu hiệu giả mạo "
                    f"(AI: {dl_score:.0f}/100). Tệp này có thể được dùng để lừa bạn mở và nhập thông tin."
                )
            emitted_type = (
                "PHISHING_DOMAIN"
                if heuristic_score >= self.alert_threshold
                else str(dl_res.get("scam_type") or "PHISHING_URL")
            )
            alert = self._alert(
                scam_type=emitted_type,
                score=score,
                severity=severity_from_score_100(score),
                proc=proc,
                user_title=title,
                user_summary=summary,
                recommended_action=(
                    "Không nhập mật khẩu, mã OTP hay thông tin ngân hàng. "
                    "Đóng ngay tab/tệp vừa mở và kiểm tra lại địa chỉ website."
                ),
                signature=f"PHISHING_DOMAIN|{d}",
                indicators=reasons,
                dest_str=d,
                extra={
                    "domain": d,
                    "source": source,
                    "dl_scam_type": dl_res.get("scam_type"),
                    "phishing_prob": dl_res.get("phishing_prob"),
                    "url_prob": dl_res.get("url_prob"),
                    "html_prob": dl_res.get("html_prob"),
                    "_event_ts": event_ts,
                },
            )
            alert["_event_ts"] = event_ts
            alerts.append(alert)

        for ev in events:
            if ev.get("type") != "dns_query":
                continue
            extra = _extra(ev)
            add_domain(
                extra.get("query_name") or ev.get("path") or "",
                ev,
                "dns",
                _as_float(ev.get("ts"), 0.0),
            )

        for zone in self._recent_zones(file_zones, now):
            for key in ("host_domain", "referrer_domain"):
                add_domain(
                    zone.get(key) or "",
                    zone,
                    "file_zone",
                    _as_float(zone.get("ts"), 0.0),
                )

        return alerts

    def _download_records(
        self,
        events: List[Dict[str, Any]],
        file_zones: List[Dict[str, Any]],
        proc_map: Dict[str, Dict[str, Any]],
        now: float,
    ) -> List[Dict[str, Any]]:
        records: Dict[str, Dict[str, Any]] = {}

        def get_record(path: str) -> Dict[str, Any]:
            key = _norm_path(path)
            if key not in records:
                records[key] = {
                    "path": path,
                    "host_domain": "",
                    "referrer_domain": "",
                    "zone_id": "",
                    "ts": 0.0,
                    "proc_key": "",
                }
            return records[key]

        for zone in self._recent_zones(file_zones, now):
            path = zone.get("path")
            if not path:
                continue
            rec = get_record(path)
            rec.update({
                "host_domain": normalize_domain(zone.get("host_domain")),
                "referrer_domain": normalize_domain(zone.get("referrer_domain")),
                "zone_id": str(zone.get("zone_id") or "").strip(),
                "ts": max(_as_float(rec.get("ts"), 0.0), _as_float(zone.get("ts"), 0.0)),
                "proc_key": rec.get("proc_key") or zone.get("proc_key") or "",
            })

        for ev in events:
            if ev.get("type") != "file_create":
                continue
            path = ev.get("path")
            if not path:
                continue
            rec = get_record(path)
            rec["ts"] = max(_as_float(rec.get("ts"), 0.0), _as_float(ev.get("ts"), 0.0))
            rec["proc_key"] = rec.get("proc_key") or ev.get("proc_key") or ""
            zone = _extra(ev).get("zone") or {}
            if isinstance(zone, dict):
                rec["host_domain"] = rec.get("host_domain") or normalize_domain(zone.get("host_domain"))
                rec["referrer_domain"] = rec.get("referrer_domain") or normalize_domain(zone.get("referrer_domain"))
                rec["zone_id"] = rec.get("zone_id") or str(zone.get("zone_id") or "")

        return list(records.values())

    def _fake_download_alerts(
        self,
        downloads: List[Dict[str, Any]],
        proc_map: Dict[str, Dict[str, Any]],
        now: float,
    ) -> List[Dict[str, Any]]:
        """Scenario B: fake VNeID/bank/public-service files downloaded from the Internet."""
        alerts: List[Dict[str, Any]] = []

        for rec in downloads:
            path = str(rec.get("path") or "")
            if not path:
                continue
            path_norm = _norm_path(path)
            filename_display = os.path.basename(str(path).replace("/", "\\")).strip()
            filename = filename_display.lower()
            ext = os.path.splitext(filename)[1].lower()
            zone_id = str(rec.get("zone_id") or "").strip()
            host = normalize_domain(rec.get("host_domain"))
            referrer = normalize_domain(rec.get("referrer_domain"))
            domains = [d for d in (host, referrer) if d]
            domain_risk = max([self._domain_risk(d)[0] for d in domains] or [0.0])
            domain_reasons: List[str] = []
            for d in domains:
                _, reasons = self._domain_risk(d)
                domain_reasons.extend(reasons)
            domain_reasons = list(dict.fromkeys(domain_reasons))

            in_download_dir = any(part.lower() in path_norm for part in self.download_dirs)
            dangerous = ext in self.suspicious_extensions
            archive = ext in self.archive_extensions
            suspicious_name = any(k in filename for k in self.suspicious_filename_keywords)
            double_ext = bool(re.search(
                r"\.(?:pdf|docx?|xlsx?|pptx?|jpg|jpeg|png|txt)\.(?:exe|scr|bat|cmd|ps1|vbs|lnk|zip|rar)$",
                filename,
            ))
            trusted = any(self._is_trusted_download(d) for d in domains)

            executed = False
            for p in proc_map.values():
                exe = _norm_path(p.get("exe_path"))
                if exe and exe == path_norm:
                    executed = True
                    break
                if _basename(p.get("name")) == filename and _as_float(p.get("start_ts"), 0.0) >= _as_float(rec.get("ts"), 0.0) - 1.0:
                    executed = True
                    break

            score = 0.0
            reasons: List[str] = []
            if zone_id == "3":
                score += 15.0
                reasons.append("Tệp được tải từ Internet (ZoneId=3)")
            if in_download_dir:
                score += 10.0
                reasons.append("Tệp nằm trong thư mục tải về/màn hình làm việc")
            if dangerous:
                score += 10.0
                reasons.append(f"Đuôi tệp nguy hiểm: {ext}")
            if suspicious_name:
                score += 25.0
                reasons.append("Tên tệp chứa từ khóa mạo danh/dịch vụ quan trọng")
            if domain_risk >= self.alert_threshold:
                score += 25.0
                reasons.extend(domain_reasons)
            elif domain_risk > 0:
                score += 10.0
                reasons.extend(domain_reasons)
            if executed:
                score += 30.0
                reasons.append("Tệp vừa được chạy trên máy")
            if double_ext:
                score += 15.0
                reasons.append("Tên tệp có hai đuôi (ngụy trang tài liệu)")
            if archive and (suspicious_name or domain_risk >= self.alert_threshold or executed):
                score += 10.0
                reasons.append("Tệp nén có dấu hiệu đáng ngờ")
            if trusted and not suspicious_name and not executed:
                score -= 15.0
                reasons.append("Nguồn tải về thuộc danh sách tin cậy (giảm điểm)")

            score = max(0.0, min(100.0, score))
            if score < self.alert_threshold:
                continue

            if "vneid" in filename or "vneid" in " ".join(domains):
                title = "Cảnh báo nguy cơ lừa đảo: Phát hiện tệp giả mạo VNeID tải từ web lạ"
            elif any(k in filename for k in ("nganhang", "vietcombank", "techcombank", "bidv", "mbbank", "agribank")):
                title = "Cảnh báo nguy cơ lừa đảo: Phát hiện tệp giả mạo ngân hàng"
            else:
                title = "Cảnh báo nguy cơ lừa đảo: Tệp tải về có dấu hiệu giả mạo"

            source = host or referrer or "một trang web lạ"
            if executed:
                summary = (
                    f"Tệp '{filename_display}' vừa được chạy trên máy sau khi tải từ '{source}'. "
                    "Tệp này có dấu hiệu giả mạo và có thể đang cài phần mềm độc hại."
                )
                action = (
                    "Đóng ngay ứng dụng vừa mở. Không nhập mật khẩu/OTP; "
                    "chạy quét virus và kiểm tra lại tệp trước khi dùng."
                )
            else:
                summary = (
                    f"Máy tính vừa tải tệp '{filename_display}' từ '{source}'. "
                    "Tên tệp và nguồn tải có dấu hiệu giả mạo dịch vụ quan trọng."
                )
                action = (
                    "Tuyệt đối không mở tệp này, không đọc mã OTP và không chuyển tiền. "
                    "Hãy xóa tệp và chỉ tải từ website chính thức."
                )

            rec_proc = self._proc_for_event({"proc_key": rec.get("proc_key"), "pid": 0}, proc_map)
            alerts.append(self._alert(
                scam_type="FAKE_DOWNLOAD",
                score=score,
                severity=severity_from_score_100(score),
                proc=rec_proc,
                user_title=title,
                user_summary=summary,
                recommended_action=action,
                signature=f"FAKE_DOWNLOAD|{path_norm}|{host}",
                indicators=reasons,
                dest_str=source,
                extra={
                    "file_path": path,
                    "file_name": filename,
                    "host_domain": host,
                    "referrer_domain": referrer,
                    "zone_id": zone_id,
                    "executed": executed,
                },
            ))

        return alerts

    def _remote_takeover_alerts(
        self,
        events: List[Dict[str, Any]],
        downloads: List[Dict[str, Any]],
        suspicious_domains: List[Dict[str, Any]],
        proc_map: Dict[str, Dict[str, Any]],
        now: float,
    ) -> List[Dict[str, Any]]:
        """Scenario C: remote-control tool started after a suspicious download/DNS."""
        alerts: List[Dict[str, Any]] = []
        recent_downloads = []
        for d in downloads:
            if str(d.get("zone_id") or "").strip() != "3":
                continue
            if _as_float(d.get("ts"), 0.0) < now - self.remote_lookback_sec:
                continue
            domains = [
                normalize_domain(d.get("host_domain")),
                normalize_domain(d.get("referrer_domain")),
            ]
            domains = [dom for dom in domains if dom]
            if domains and all(self._is_trusted_download(dom) for dom in domains):
                continue
            recent_downloads.append(d)
        recent_dns = [
            d for d in suspicious_domains
            if _as_float(d.get("_event_ts"), 0.0) >= now - self.remote_lookback_sec
        ]

        for ev in events:
            if ev.get("type") != "proc_start":
                continue
            ev_ts = _as_float(ev.get("ts"), 0.0)
            if ev_ts < now - self.remote_lookback_sec:
                continue
            proc = self._proc_for_event(ev, proc_map)
            exe = str(proc.get("exe_path") or "")
            image = str(proc.get("name") or "")
            haystack = f"{exe} {image} {_extra(ev).get('image', '')}".lower()
            tool = next((t for t in self.remote_tools if t in haystack), None)
            if not tool:
                continue

            score = 30.0
            reasons = [f"Phần mềm điều khiển từ xa: {tool}"]
            in_download = any(part.lower() in _norm_path(exe) for part in self.download_dirs)
            if in_download:
                score += 20.0
                reasons.append("Chạy từ thư mục tải về/màn hình làm việc")
            if any(_as_float(d.get("ts"), 0.0) <= ev_ts for d in recent_downloads):
                score += 30.0
                reasons.append("Vừa có tệp tải từ Internet trước đó")
            if any(_as_float(d.get("_event_ts"), 0.0) <= ev_ts for d in recent_dns):
                score += 20.0
                reasons.append("Vừa truy cập tên miền đáng ngờ trước đó")
            if score < self.alert_threshold:
                continue

            title = "Cảnh báo nguy cơ lừa đảo: Phần mềm điều khiển từ xa vừa được bật"
            summary = (
                f"Ứng dụng '{tool}' vừa được bật sau khi máy có hoạt động tải file/truy cập web đáng ngờ. "
                "Kẻ lừa đảo có thể đang cố điều khiển máy bạn để lấy thông tin."
            )
            if in_download:
                summary = (
                    f"Ứng dụng '{tool}' đang chạy từ thư mục tải về. "
                    "Đây có thể là phần mềm điều khiển từ xa do kẻ lừa đảo dụ bạn cài."
                )
            alerts.append(self._alert(
                scam_type="REMOTE_TAKEOVER",
                score=min(100.0, score),
                severity=severity_from_score_100(score),
                proc=proc,
                user_title=title,
                user_summary=summary,
                recommended_action=(
                    "Đóng ngay phần mềm điều khiển từ xa, không đọc mã OTP và không chuyển tiền. "
                    "Nếu bạn không tự cài, hãy ngắt mạng và nhờ người tin cậy kiểm tra máy."
                ),
                signature=f"REMOTE_TAKEOVER|{ev.get('proc_key')}|{tool}",
                indicators=reasons,
                dest_str=exe or tool,
                extra={"remote_tool": tool, "in_download_dir": in_download},
            ))

        return alerts

    def _loader_alerts(
        self,
        events: List[Dict[str, Any]],
        proc_map: Dict[str, Dict[str, Any]],
        now: float,
    ) -> List[Dict[str, Any]]:
        """Scenario D: browser/download process launching a hidden LOLBin."""
        alerts: List[Dict[str, Any]] = []

        for ev in events:
            if ev.get("type") != "proc_start":
                continue
            ev_ts = _as_float(ev.get("ts"), 0.0)
            if ev_ts < now - self.remote_lookback_sec:
                continue
            proc = self._proc_for_event(ev, proc_map)
            exe = str(proc.get("exe_path") or "")
            name = _basename(proc.get("name") or exe)
            loader = next((p for p in self.loader_processes if p == name), None)
            if not loader:
                continue

            extra = _extra(ev)
            cmdline = str(extra.get("command_line") or "").lower()
            parent = str(extra.get("parent_image") or "").lower()
            parent_name = _basename(parent)
            flags = [f for f in self.loader_flags if f in cmdline]
            if not flags and loader == "cmd.exe" and "/c" in cmdline:
                nested = any(x in cmdline for x in ("powershell", "mshta", "wscript", "cscript", "certutil", "curl"))
                if nested:
                    flags.append("cmd /c chạy lệnh phụ")

            parent_is_browser = any(b in parent_name for b in self.browser_processes)
            in_download = any(part.lower() in _norm_path(exe) for part in self.download_dirs)
            parent_in_download = any(part.lower() in _norm_path(parent) for part in self.download_dirs)

            # Low-FPR gate: a bare "powershell -enc" from a background service
            # is common on managed machines. Only treat it as a scam loader when
            # there is a clear browser/download context (as requested in Prompt 1).
            if not (parent_is_browser or in_download or parent_in_download):
                continue
            if not flags and not parent_is_browser:
                continue

            score = 20.0
            reasons = [f"Tiến trình thực thi: {loader}"]
            if flags:
                score += 35.0
                reasons.append("Lệnh có tham số ẩn/tải mã: " + ", ".join(flags[:4]))
            if parent_is_browser:
                score += 15.0
                reasons.append(f"Tiến trình cha là trình duyệt/ứng dụng nhắn tin: {parent_name}")
            if in_download:
                score += 15.0
                reasons.append("Lệnh chạy từ thư mục tải về/màn hình làm việc")
            if parent_in_download:
                score += 10.0
                reasons.append("Tiến trình cha chạy từ thư mục tải về")
            if score < self.alert_threshold:
                continue

            title = "Cảnh báo nguy cơ lừa đảo: Phát hiện lệnh ẩn đáng ngờ trên máy"
            summary = (
                f"Một ứng dụng vừa chạy lệnh '{loader}' với tham số ẩn. "
                "Đây là cách mã độc thường được kích hoạt để tải hoặc chạy tệp lừa đảo."
            )
            alerts.append(self._alert(
                scam_type="SUSPICIOUS_LOADER",
                score=min(100.0, score),
                severity=severity_from_score_100(score),
                proc=proc,
                user_title=title,
                user_summary=summary,
                recommended_action=(
                    "Không bấm vào cửa sổ đang hiện, không nhập mật khẩu/OTP. "
                    "Đóng cửa sổ, ngắt mạng nếu cần và nhờ người tin cậy kiểm tra máy."
                ),
                signature=f"SUSPICIOUS_LOADER|{ev.get('proc_key')}|{loader}|{','.join(flags[:3])}",
                indicators=reasons,
                dest_str=exe or loader,
                extra={"loader": loader, "flags": flags, "parent_image": parent},
            ))

        return alerts

    # ------------------------------------------------------------------
    # Alert normalization
    # ------------------------------------------------------------------
    def _alert(
        self,
        scam_type: str,
        score: float,
        severity: str,
        proc: Dict[str, Any],
        user_title: str,
        user_summary: str,
        recommended_action: str,
        signature: str,
        indicators: List[str],
        dest_str: str,
        extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        proc_name = str(proc.get("name") or "unknown.exe")
        pid = proc.get("pid") or 0
        proc_key = str(proc.get("proc_key") or (f"{proc_name}:{pid}" if pid else "unknown"))
        risk_pct = int(round(float(score)))
        evidence: Dict[str, Any] = {
            "category": "ANTI_SCAM",
            "scam_type": scam_type,
            "user_title": user_title,
            "user_summary": user_summary,
            "recommended_action": recommended_action,
            "score": round(float(score), 2),
            "score_100": round(float(score), 2),
            "severity": severity,
            "risk_pct": risk_pct,
            "proc_name": proc_name,
            "pid": pid,
            "proc_key": proc_key,
            "detector": "AntiScamEngine",
            "scam_signature": signature,
            "indicators": list(dict.fromkeys(indicators)),
            "dest_str": dest_str,
            "sensitive_files": [],
            "sample_files_summary": dest_str,
            "bytes_sent": 0,
            "has_causal_flow": False,
            "causal_chain": [],
            "suggested_firewall_rule": "",
            "safety_warning": (
                "CẢNH BÁO AN TOÀN: Hệ thống chỉ hiển thị khuyến nghị, "
                "không tự động xóa tệp hoặc chặn ứng dụng."
            ),
        }
        if extra:
            evidence.update(extra)
        return {
            "detector": "AntiScamEngine",
            "category": "ANTI_SCAM",
            "scam_type": scam_type,
            "score": round(float(score), 2),
            "severity": severity,
            "proc_key": proc_key,
            "proc_name": proc_name,
            "pid": pid,
            "user_title": user_title,
            "user_summary": user_summary,
            "recommended_action": recommended_action,
            "scam_signature": signature,
            "evidence": evidence,
        }
