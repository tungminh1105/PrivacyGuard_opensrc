"""Dual-Branch Deep Learning Phishing Detector (URL 1D-CNN + Webpage HTML/DOM MLP).

Trained with PyTorch on PhishVN + PhiUSIIL schema data, exported to lightweight
NumPy weights (`models/artifacts/phishing_dl_weights.npz` + `vocab.json`) so
runtime inference inside PyInstaller `.exe` requires ONLY NumPy (< 5ms, no torch DLLs).
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import sys
import time
import urllib.request
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import numpy as np

from core.paths import resolve_path

logger = logging.getLogger(__name__)

MAX_URL_LEN = 160
NUM_TABULAR_FEATURES = 16

OFFICIAL_DOMAINS = (
    "vneid.gov.vn",
    "dichvucong.gov.vn",
    "gdt.gov.vn",
    "mof.gov.vn",
    "congan.gov.vn",
    "vietcombank.com.vn",
    "techcombank.com.vn",
    "bidv.com.vn",
    "mbbank.com.vn",
    "agribank.com.vn",
    "vietinbank.vn",
    "acb.com.vn",
    "vpbank.com.vn",
    "tpb.vn",
    "sacombank.com.vn",
    "momo.vn",
    "zalopay.vn",
    "shopee.vn",
    "lazada.vn",
    "tiki.vn",
    "google.com",
    "microsoft.com",
    "apple.com",
    "github.com",
    "facebook.com",
    "youtube.com",
    "vnexpress.net",
    "tuoitre.vn",
    "thanhnien.vn",
    "zalo.me",
)

BRAND_KEYWORDS = (
    "vneid",
    "dichvucong",
    "thue",
    "congan",
    "vietcombank",
    "techcombank",
    "bidv",
    "mbbank",
    "agribank",
    "vietinbank",
    "acb",
    "vpbank",
    "tpbank",
    "sacombank",
    "momo",
    "zalopay",
    "shopee",
    "lazada",
    "paypal",
    "apple",
    "microsoft",
    "google",
    "facebook",
)

RISKY_TLDS = (
    ".xyz", ".top", ".vip", ".click", ".tk", ".online", ".site", ".cc",
    ".icu", ".buzz", ".loan", ".work", ".rest", ".cam", ".quest",
    ".monster", ".cfd", ".sbs", ".cyou", ".gq", ".ml", ".cf",
)

SENSITIVE_HTML_KEYWORDS = (
    "otp",
    "mã xác thực",
    "ma xac thuc",
    "cccd",
    "căn cước",
    "can cuoc",
    "số thẻ",
    "so the",
    "cvv",
    "mật khẩu",
    "mat khau",
    "password",
    "chuyển tiền",
    "chuyen tien",
    "cập nhật khẩn",
    "cap nhat khan",
    "xác minh tài khoản",
    "xac minh tai khoan",
)

# High-risk phishing lure keywords (distinct from ordinary login words like "password"/"mật khẩu")
HIGH_RISK_HTML_LURE_KEYWORDS = (
    "otp",
    "mã xác thực",
    "ma xac thuc",
    "cccd",
    "căn cước",
    "can cuoc",
    "số thẻ",
    "so the",
    "cvv",
    "chuyển tiền",
    "chuyen tien",
    "cập nhật khẩn",
    "cap nhat khan",
    "xác minh tài khoản",
    "xac minh tai khoan",
)

SUSPICIOUS_DL_EXTS = (".exe", ".apk", ".msi", ".bat", ".cmd", ".ps1", ".scr", ".vbs", ".zip", ".rar")


def _sigmoid(x: np.ndarray) -> np.ndarray:
    x_clip = np.clip(x, -30.0, 30.0)
    return 1.0 / (1.0 + np.exp(-x_clip))


def _relu(x: np.ndarray) -> np.ndarray:
    return np.maximum(0.0, x)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = float(len(text))
    ent = 0.0
    for cnt in freq.values():
        p = cnt / n
        ent -= p * math.log2(p)
    return ent


def normalize_url_input(url_or_domain: str) -> str:
    text = (url_or_domain or "").strip()
    if not text:
        return ""
    if "://" not in text:
        return "http://" + text
    return text


def canonicalize_url_for_model(url_or_domain: str) -> str:
    """Canonicalize to lowercase hostname without scheme, leading www., port, or path/query.

    Prevents the 1D-CNN from exploiting dataset formatting artifacts (e.g. PhiUSIIL
    has 100% https, 100% www., and 0% path on benign URLs vs 27.2% path on phishing)
    and makes training features 100% identical to scheme/path-less Sysmon Event 22 DNS queries.
    """
    host = extract_host(url_or_domain)
    if host.startswith("www."):
        host = host[4:]
    return host.rstrip(".")


CCSLD_SECOND_LEVEL = frozenset({
    "com", "co", "gov", "go", "edu", "ac", "net", "org", "ne", "or",
    "mil", "gv", "int", "info", "biz", "nom", "name", "pro", "id",
})


def extract_root_domain(url_or_domain: str) -> str:
    """Extract registered root domain (handles 2-letter ccTLDs with standard second-level labels)."""
    host = extract_host(url_or_domain)
    if not host:
        return ""
    if host.startswith("www."):
        host = host[4:]
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        return host
    parts = [p for p in host.split(".") if p]
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in CCSLD_SECOND_LEVEL:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def extract_host(url: str) -> str:
    try:
        parsed = urlparse(normalize_url_input(url))
        return (parsed.hostname or "").lower().rstrip(".")
    except Exception:
        return ""


def is_official_host(host: str) -> bool:
    h = (host or "").lower().rstrip(".")
    if not h:
        return False
    if h.endswith(".gov.vn") or h.endswith(".edu.vn"):
        return True
    return any(h == d or h.endswith("." + d) for d in OFFICIAL_DOMAINS)


def encode_url_chars(url: str, vocab: Dict[str, int], max_len: int = MAX_URL_LEN) -> np.ndarray:
    """Encode URL string into fixed-length integer IDs (1D-CNN input)."""
    unk_id = vocab.get("<UNK>", 1)
    pad_id = vocab.get("<PAD>", 0)
    arr = np.full((max_len,), pad_id, dtype=np.int64)
    text = (url or "").strip().lower()[:max_len]
    for idx, ch in enumerate(text):
        arr[idx] = vocab.get(ch, unk_id)
    return arr


def extract_tabular_features(
    url: str,
    html_content: Optional[str] = None,
    use_official_domain: bool = True,
) -> Tuple[np.ndarray, List[str], List[str]]:
    """Extract 16 lexical & HTML/DOM features plus human reasons.

    Uses canonicalized URL (no scheme, no leading www.) so training and runtime
    features match identically and cannot exploit http/https or www. artifacts.
    """
    norm_url = normalize_url_input(url)
    canon_url = canonicalize_url_for_model(url)
    host = extract_host(norm_url)
    if host.startswith("www."):
        host = host[4:]
    html_text = (html_content or "").strip()
    html_lower = html_text.lower()

    url_reasons: List[str] = []
    html_reasons: List[str] = []

    url_len_norm = min(len(canon_url), 200) / 200.0
    domain_ent = min(_shannon_entropy(host), 5.0) / 5.0
    has_ip = 1.0 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host) else 0.0
    if has_ip:
        url_reasons.append("Địa chỉ dùng IP trực tiếp thay vì tên miền chính thức")

    n_subdomains = max(0, host.count(".") - 1) if host else 0
    subdomains_norm = min(n_subdomains, 5) / 5.0
    if n_subdomains >= 3:
        url_reasons.append(f"Tên miền có nhiều cấp phụ bất thường ({n_subdomains} tầng)")

    has_risky_tld = 1.0 if any(host.endswith(t) for t in RISKY_TLDS) else 0.0
    if has_risky_tld:
        url_reasons.append("Đuôi tên miền thuộc nhóm rủi ro cao (.xyz/.top/.vip/.tk...)")

    has_punycode = 1.0 if "xn--" in host else 0.0
    if has_punycode:
        url_reasons.append("Tên miền dùng ký tự mã hóa punycode (xn--) để ngụy trang")

    is_official = is_official_host(host)
    official = (1.0 if is_official else 0.0) if use_official_domain else 0.0
    labels = [p for p in re.split(r"[.\-_]+", host) if p]
    brand_hits = [b for b in BRAND_KEYWORDS if b in labels or (len(b) >= 5 and any(b in lb for lb in labels))]
    brand_typo = 1.0 if (brand_hits and not is_official) else 0.0
    if brand_typo:
        url_reasons.append("Tên miền giả mạo thương hiệu/dịch vụ: " + ", ".join(brand_hits[:3]))

    if "-" in host and not is_official:
        url_reasons.append("Tên miền chứa dấu gạch ngang bất thường")

    # Scheme (http/https) is intentionally zeroed so the model cannot cheat on
    # dataset formatting artifacts (e.g., PhiUSIIL 100% https benign) and matches
    # scheme-less Sysmon Event 22 DNS queries at runtime.
    is_https = 0.0

    has_html = 1.0 if len(html_lower) > 0 else 0.0

    # PhiUSIIL URLTitleMatchScore
    url_title_match = 0.0
    if has_html:
        title_m = re.search(r"<title[^>]*>(.*?)</title>", html_lower, re.DOTALL)
        if title_m:
            title_txt = re.sub(r"\s+", " ", title_m.group(1)).strip()
            host_tokens = {t for t in re.split(r"[.\-_]+", host) if len(t) >= 3 and t not in {"www", "com", "vn", "gov", "org", "net"}}
            title_tokens = {t for t in re.split(r"[\W_]+", title_txt) if len(t) >= 3}
            if host_tokens:
                overlap = len(host_tokens & title_tokens) / float(len(host_tokens))
                url_title_match = min(1.0, overlap)
            if url_title_match == 0.0 and not official:
                html_reasons.append("Tiêu đề trang (<title>) không khớp với tên miền truy cập")

    has_pwd = 1.0 if re.search(r'<input[^>]+type\s*=\s*["\']?password', html_lower) else 0.0
    if has_pwd and not official:
        html_reasons.append("Trang yêu cầu nhập mật khẩu (<input type='password'>)")

    kw_hits = [kw for kw in SENSITIVE_HTML_KEYWORDS if kw in html_lower]
    kw_ratio = min(len(kw_hits), 5) / 5.0
    if kw_hits and not official:
        html_reasons.append("Nội dung trang yêu cầu thông tin nhạy cảm (" + ", ".join(kw_hits[:3]) + ")")

    ext_form = 0.0
    for m in re.finditer(r'<form[^>]+action\s*=\s*["\']([^"\']+)["\']', html_lower):
        action = m.group(1).strip()
        if action.startswith("http"):
            act_host = extract_host(action)
            if act_host and act_host != host:
                ext_form = 1.0
                html_reasons.append(f"Biểu mẫu gửi dữ liệu sang tên miền khác ({act_host})")
                break

    hidden_iframe = 0.0
    if re.search(r"<iframe[^>]*(display\s*:\s*none|width\s*=\s*['\"]?0|hidden)", html_lower) or any(
        fn in html_lower for fn in ("eval(", "atob(", "fromcharcode")
    ):
        hidden_iframe = 1.0
        if not official:
            html_reasons.append("Phát hiện thẻ <iframe> ẩn hoặc mã JavaScript che giấu")

    dl_link = 1.0 if any(ext in html_lower for ext in SUSPICIOUS_DL_EXTS) else 0.0
    if dl_link and not official:
        html_reasons.append("Trang chứa liên kết tải tệp thực thi/cài đặt đáng ngờ")

    vec = np.array(
        [
            url_len_norm,
            domain_ent,
            has_ip,
            subdomains_norm,
            has_risky_tld,
            has_punycode,
            brand_typo,
            is_https,
            has_html,
            url_title_match,
            has_pwd,
            kw_ratio,
            ext_form,
            hidden_iframe,
            dl_link,
            official,
        ],
        dtype=np.float32,
    )
    return vec, url_reasons, html_reasons


def safe_fetch_html(url: str, timeout: float = 2.5, max_bytes: int = 65536) -> Optional[str]:
    """Safely fetch limited HTML text for analysis (no JS execution, short timeout)."""
    norm = normalize_url_input(url)
    if not norm.lower().startswith(("http://", "https://")):
        return None
    try:
        req = urllib.request.Request(
            norm,
            headers={"User-Agent": "PrivacyGuard-Scanner/1.0"},
        )
        host = extract_host(norm)
        if host in ("127.0.0.1", "localhost"):
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            ctx = opener.open(req, timeout=timeout)
        else:
            ctx = urllib.request.urlopen(req, timeout=timeout)
        with ctx as resp:
            ctype = str(resp.headers.get("Content-Type") or "").lower()
            if ctype and ("html" not in ctype and "text" not in ctype):
                return None
            raw = resp.read(max_bytes)
            return raw.decode("utf-8", errors="replace")
    except Exception:
        return None


def _get_artifact_path(filename: str) -> str:
    if hasattr(sys, "_MEIPASS"):
        meipass_p = os.path.join(sys._MEIPASS, "models", "artifacts", filename)
        if os.path.exists(meipass_p):
            return meipass_p
    return resolve_path(os.path.join("models", "artifacts", filename))


class DLPhishingClassifier:
    """Pure-NumPy runtime inference engine for the Dual-Branch Phishing DL model."""

    def __init__(
        self,
        weights_path: Optional[str] = None,
        vocab_path: Optional[str] = None,
        use_official_domain: Optional[bool] = None,
    ):
        self.weights_path = weights_path or _get_artifact_path("phishing_dl_weights.npz")
        self.vocab_path = vocab_path or _get_artifact_path("vocab.json")
        self.vocab: Dict[str, int] = {"<PAD>": 0, "<UNK>": 1}
        self.weights: Dict[str, np.ndarray] = {}
        self.loaded = False
        self.use_official_domain = True
        self.trained_with_html = True
        self._load()
        if use_official_domain is not None:
            self.use_official_domain = bool(use_official_domain)

    def _load(self) -> None:
        if not (os.path.exists(self.weights_path) and os.path.exists(self.vocab_path)):
            logger.debug("DL phishing artifacts not found (%s); using fallback.", self.weights_path)
            return
        try:
            with open(self.vocab_path, "r", encoding="utf-8") as fh:
                raw_vocab = json.load(fh)
            if isinstance(raw_vocab, dict) and "tokens" in raw_vocab:
                self.vocab = {str(k): int(v) for k, v in raw_vocab["tokens"].items()}
                meta = raw_vocab.get("meta") or {}
                self.use_official_domain = bool(meta.get("use_official_domain", True))
                self.trained_with_html = bool(meta.get("trained_with_html", False))
            else:
                self.vocab = {str(k): int(v) for k, v in raw_vocab.items()}
            data = np.load(self.weights_path)
            self.weights = {k: data[k].astype(np.float32) for k in data.files}
            self.loaded = True
        except Exception as exc:
            logger.warning("Failed loading DL phishing weights: %s", exc)
            self.loaded = False

    def _forward_numpy(
        self,
        url_ids: np.ndarray,
        tab_vec: np.ndarray,
    ) -> Tuple[float, float, float]:
        """Run exact Dual-Branch CNN + MLP forward pass using pure NumPy (< 5ms)."""
        w = self.weights
        # Branch 1: Embedding (160, 24) -> Conv1D (k=5, pad=2, out=32) -> ReLU -> GlobalMaxPool
        emb = w["emb_weight"][url_ids]  # (160, 24)
        # conv_weight shape in PyTorch: (out_ch=32, in_ch=24, k=5)
        cw = w["conv_weight"]
        cb = w["conv_bias"]
        k = cw.shape[2]
        pad = k // 2
        padded = np.pad(emb, ((pad, pad), (0, 0)), mode="constant")  # (164, 24)
        # Build sliding windows (160, 5, 24) via stride trick / slicing
        windows = np.stack([padded[i : i + k] for i in range(MAX_URL_LEN)], axis=0)  # (160, 5, 24)
        # Contract (160, k, in_ch) with (out_ch, in_ch, k) -> (160, out_ch)
        conv_out = np.einsum("lki,oik->lo", windows, cw) + cb
        conv_act = _relu(conv_out)
        b1 = conv_act.max(axis=0)  # (32,)

        # Branch 2: Tabular MLP (16 -> 32 -> 24)
        h2 = _relu(tab_vec @ w["mlp1_weight"].T + w["mlp1_bias"])
        b2 = _relu(h2 @ w["mlp2_weight"].T + w["mlp2_bias"])

        # Auxiliary branch heads + Fusion head
        url_logit = float((b1 @ w["url_head_weight"].T + w["url_head_bias"])[0])
        html_logit = float((b2 @ w["html_head_weight"].T + w["html_head_bias"])[0])

        fused = np.concatenate([b1, b2], axis=0)
        f1 = _relu(fused @ w["fuse1_weight"].T + w["fuse1_bias"])
        fuse_logit = float((f1 @ w["fuse2_weight"].T + w["fuse2_bias"])[0])

        return (
            float(_sigmoid(np.array([fuse_logit]))[0]),
            float(_sigmoid(np.array([url_logit]))[0]),
            float(_sigmoid(np.array([html_logit]))[0]),
        )

    def predict(
        self,
        url_or_domain: str,
        html_content: Optional[str] = None,
        fetch_html: bool = False,
        use_official_domain: Optional[bool] = None,
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        html_fetched = False
        actual_html = html_content
        if actual_html is None and fetch_html:
            actual_html = safe_fetch_html(url_or_domain)
            html_fetched = actual_html is not None

        eff_official = self.use_official_domain if use_official_domain is None else bool(use_official_domain)
        tab_vec, url_reasons, html_reasons = extract_tabular_features(
            url_or_domain,
            actual_html,
            use_official_domain=eff_official,
        )
        host = extract_host(url_or_domain)
        has_html = bool(actual_html and actual_html.strip())

        if self.loaded:
            url_ids = encode_url_chars(canonicalize_url_for_model(url_or_domain), self.vocab)
            nn_tab_vec = tab_vec.copy()
            if not self.trained_with_html:
                # Zero out HTML/DOM feature slots [8:15] (has_html..dl_link) before
                # neural-network forward pass because weights were trained on URL-only data.
                nn_tab_vec[8:15] = 0.0
            phishing_prob, url_prob, html_prob = self._forward_numpy(url_ids, nn_tab_vec)
        else:
            # Heuristic fallback if weights file not yet trained
            url_prob = float(min(1.0, 0.45 * tab_vec[6] + 0.35 * tab_vec[4] + 0.25 * tab_vec[5] + 0.2 * tab_vec[2]))
            html_prob = float(min(1.0, 0.4 * tab_vec[10] + 0.35 * tab_vec[11] + 0.3 * tab_vec[12] + 0.25 * tab_vec[13]))
            phishing_prob = max(url_prob, html_prob) * (0.1 if tab_vec[15] > 0.5 else 1.0)

        # When DL weights were trained on URL-only corpora (0 raw HTML samples),
        # evaluate fetched HTML DOM cues transparently via explicit DOM scoring.
        # A normal login page (only <input type="password"> + ordinary login words,
        # without external form action, hidden iframe/JS obfuscation, suspicious
        # download links, or high-risk OTP/CCCD/CVV lures) must NOT be flagged.
        if has_html and not self.trained_with_html:
            html_lower = (actual_html or "").lower()
            high_risk_hits = [kw for kw in HIGH_RISK_HTML_LURE_KEYWORDS if kw in html_lower]
            high_risk_ratio = min(len(high_risk_hits), 4) / 4.0
            has_pwd_flag = tab_vec[10] > 0.5
            has_ext_form = tab_vec[12] > 0.5
            has_hidden_js = tab_vec[13] > 0.5
            has_dl_link = tab_vec[14] > 0.5
            title_mismatch = tab_vec[9] == 0.0 and not is_official_host(host)

            corroborating_signals = (
                int(len(high_risk_hits) >= 1)
                + int(has_ext_form)
                + int(has_hidden_js)
                + int(has_dl_link)
            )
            if corroborating_signals == 0:
                # Normal login page (password input only, no phishing corroboration)
                dom_score = 0.15 if (has_pwd_flag and title_mismatch) else (0.10 if has_pwd_flag else 0.0)
                if dom_score < 0.4:
                    html_reasons = []
            else:
                dom_score = float(min(
                    1.0,
                    (0.30 if has_pwd_flag else 0.0)
                    + 0.40 * high_risk_ratio
                    + (0.40 if has_ext_form else 0.0)
                    + (0.25 if has_hidden_js else 0.0)
                    + (0.20 if has_dl_link else 0.0)
                    + (0.15 if title_mismatch else 0.0),
                ))
            html_prob = dom_score
            phishing_prob = max(phishing_prob, dom_score)

        # Official domain guard (only when use_official_domain is enabled)
        if eff_official and tab_vec[15] > 0.5 and tab_vec[12] == 0.0 and tab_vec[13] == 0.0:
            phishing_prob = min(phishing_prob, 0.08)
            url_prob = min(url_prob, 0.08)

        score_100 = round(max(0.0, min(100.0, phishing_prob * 100.0)), 1)
        is_phishing = phishing_prob >= 0.5
        scam_type = (
            "FAKE_WEBPAGE"
            if (has_html and html_prob >= 0.5 and (html_prob >= url_prob or len(html_reasons) >= 2))
            else "PHISHING_URL"
        )
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        return {
            "url": normalize_url_input(url_or_domain),
            "host": host,
            "phishing_prob": round(phishing_prob, 4),
            "url_prob": round(url_prob, 4),
            "html_prob": round(html_prob, 4),
            "score_100": score_100,
            "is_phishing": is_phishing,
            "scam_type": scam_type,
            "url_reasons": url_reasons,
            "html_reasons": html_reasons,
            "has_html": has_html,
            "html_fetched": html_fetched,
            "model_loaded": self.loaded,
            "latency_ms": latency_ms,
        }
