"""Read-only technical measurement & benchmark script for ANSV (An Ninh So Viet).

Measures:
1. Codebase LOC and file counts per module.
2. Exact parameter counts & artifact sizes of DualBranchPhishingNet (.npz + vocab.json).
3. Dataset distribution of phishvn_phiusiil_sample.csv.
4. In-memory training curve (20 epochs, without overwriting existing weights).
5. Inference latency (200 runs: mean, median, p95, min, max), sensor response times,
   process RSS RAM, and dist/ build sizes.
6. Multi-condition evaluation (15 clean scenarios + 15 scam/exfil scenarios).
7. Pytest suite breakdown by test file.
8. Installed library versions.

Outputs CSVs into report_pack/ and prints a JSON summary to stdout.
All temp DBs use D:\\pg_temp (or system temp) and never touch production DB or weights.
"""

from __future__ import annotations

import ast
import csv
import http.server
import importlib.metadata
import json
import os
import socketserver
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import psutil
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from collector.sysmon_collector import load_config  # noqa: E402
from core.dl_phishing_model import (  # noqa: E402
    DLPhishingClassifier,
    encode_url_chars,
    extract_tabular_features,
    normalize_url_input,
)
from core.guard_service import RealtimeGuardService  # noqa: E402
from core.realtime_sensors import RealtimeSensorManager  # noqa: E402
from core.scam_detector import ScamDetector  # noqa: E402
from core.store import EventStore  # noqa: E402
from scripts.train_phishing_dl import DualBranchPhishingNet, build_vocab  # noqa: E402
from ui.helpers import run_safe_data_exfil_demo  # noqa: E402
from ui.test_panel_app import FAKE_PHISHING_HTML  # noqa: E402

REPORT_DIR = PROJECT_ROOT / "report_pack"
REPORT_DIR.mkdir(parents=True, exist_ok=True)


def defang(text: str) -> str:
    """Defang URLs/domains so no live hyperlinks appear in report outputs."""
    s = str(text or "")
    s = s.replace("https://", "hxxps://").replace("http://", "hxxp://")
    # Replace dots in domain-like tokens while keeping version numbers/floats intact
    import re
    s = re.sub(r"([a-zA-Z0-9-])\.([a-zA-Z]{2,})", r"\1[.]\2", s)
    return s


def measure_loc() -> List[Dict[str, Any]]:
    modules = ["core", "collector", "ui", "scripts", "models", "simulator", "eval", "tests"]
    rows = []
    for mod in modules:
        mod_dir = PROJECT_ROOT / mod
        if not mod_dir.exists():
            continue
        py_files = sorted(mod_dir.rglob("*.py"))
        total_lines = 0
        non_empty = 0
        for f in py_files:
            lines = f.read_text(encoding="utf-8", errors="ignore").splitlines()
            total_lines += len(lines)
            non_empty += sum(1 for ln in lines if ln.strip() and not ln.strip().startswith("#"))
        rows.append({
            "module": mod,
            "py_files": len(py_files),
            "total_lines": total_lines,
            "code_lines_no_blank_comment": non_empty,
        })
    # Root python files
    root_py = [f for f in PROJECT_ROOT.glob("*.py") if f.is_file()]
    r_tot = sum(len(f.read_text(encoding="utf-8", errors="ignore").splitlines()) for f in root_py)
    r_code = sum(
        sum(1 for ln in f.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip() and not ln.strip().startswith("#"))
        for f in root_py
    )
    rows.append({
        "module": "(root)",
        "py_files": len(root_py),
        "total_lines": r_tot,
        "code_lines_no_blank_comment": r_code,
    })
    return rows


def measure_dl_artifacts_and_corpus() -> Dict[str, Any]:
    weights_path = PROJECT_ROOT / "models" / "artifacts" / "phishing_dl_weights.npz"
    vocab_path = PROJECT_ROOT / "models" / "artifacts" / "vocab.json"
    corpus_path = PROJECT_ROOT / "data" / "phishing_corpus" / "phishvn_phiusiil_sample.csv"

    data = np.load(weights_path)
    layer_shapes = {k: list(data[k].shape) for k in data.files}
    layer_params = {k: int(data[k].size) for k in data.files}
    total_params = sum(layer_params.values())

    with open(vocab_path, "r", encoding="utf-8") as fh:
        vocab = json.load(fh)

    source_counts: Dict[str, int] = {}
    label_counts = {"0": 0, "1": 0}
    with open(corpus_path, "r", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            lbl = str(row["label"])
            label_counts[lbl] = label_counts.get(lbl, 0) + 1
            src = str(row["source"])
            source_counts[src] = source_counts.get(src, 0) + 1

    return {
        "weights_size_bytes": weights_path.stat().st_size,
        "weights_size_kb": round(weights_path.stat().st_size / 1024.0, 2),
        "vocab_size_tokens": len(vocab),
        "vocab_file_bytes": vocab_path.stat().st_size,
        "total_params": total_params,
        "layer_shapes": layer_shapes,
        "layer_params": layer_params,
        "corpus_total": sum(label_counts.values()),
        "label_counts": label_counts,
        "source_counts": source_counts,
    }


def measure_training_curve_in_memory() -> Dict[str, Any]:
    """Replay exact training loop in memory to log per-epoch curve without overwriting weights."""
    torch.manual_seed(42)
    np.random.seed(42)
    corpus_path = PROJECT_ROOT / "data" / "phishing_corpus" / "phishvn_phiusiil_sample.csv"

    urls, htmls, labels = [], [], []
    with open(corpus_path, "r", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            urls.append(row["url"])
            htmls.append(row["html_snippet"])
            labels.append(float(row["label"]))

    vocab = build_vocab(urls)
    x_url = np.stack([encode_url_chars(normalize_url_input(u), vocab) for u in urls], axis=0)
    x_tab = np.stack([extract_tabular_features(u, h)[0] for u, h in zip(urls, htmls)], axis=0)
    y_arr = np.array(labels, dtype=np.float32)

    n = len(y_arr)
    idx = np.arange(n)
    np.random.shuffle(idx)
    split = int(0.8 * n)
    tr_idx, val_idx = idx[:split], idx[split:]

    tr_ds = TensorDataset(
        torch.from_numpy(x_url[tr_idx]),
        torch.from_numpy(x_tab[tr_idx]),
        torch.from_numpy(y_arr[tr_idx]),
    )
    tr_loader = DataLoader(tr_ds, batch_size=64, shuffle=True)

    model = DualBranchPhishingNet(vocab_size=len(vocab))
    opt = torch.optim.Adam(model.parameters(), lr=3e-3, weight_decay=1e-4)
    bce = nn.BCEWithLogitsLoss()

    curve_rows = []
    val_u = torch.from_numpy(x_url[val_idx])
    val_t = torch.from_numpy(x_tab[val_idx])
    y_val = y_arr[val_idx].astype(np.int32)

    for ep in range(1, 21):
        model.train()
        total_loss = 0.0
        for b_u, b_t, b_y in tr_loader:
            opt.zero_grad()
            f_log, u_log, h_log = model(b_u, b_t)
            loss = bce(f_log, b_y) + 0.3 * bce(u_log, b_y) + 0.3 * bce(h_log, b_y)
            loss.backward()
            opt.step()
            total_loss += float(loss.item()) * len(b_y)

        model.eval()
        with torch.no_grad():
            v_log, _, _ = model(val_u, val_t)
            v_loss = float(bce(v_log, torch.from_numpy(y_arr[val_idx])).item())
            probs = torch.sigmoid(v_log).numpy()
        preds = (probs >= 0.5).astype(np.int32)
        tp = int(np.sum((preds == 1) & (y_val == 1)))
        fp = int(np.sum((preds == 1) & (y_val == 0)))
        fn = int(np.sum((preds == 0) & (y_val == 1)))
        tn = int(np.sum((preds == 0) & (y_val == 0)))
        acc = (tp + tn) / len(y_val)
        prec = tp / max(1, tp + fp)
        rec = tp / max(1, tp + fn)
        f1 = 2 * prec * rec / max(1e-9, prec + rec)
        curve_rows.append({
            "epoch": ep,
            "train_loss": round(total_loss / len(tr_idx), 6),
            "val_bce_loss": round(v_loss, 6),
            "val_accuracy": round(acc, 4),
            "val_precision": round(prec, 4),
            "val_recall": round(rec, 4),
            "val_f1": round(f1, 4),
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
        })

    with open(REPORT_DIR / "training_curve.csv", "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(curve_rows[0].keys()))
        writer.writeheader()
        writer.writerows(curve_rows)

    return curve_rows[-1]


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


def measure_performance(temp_root: str) -> List[Dict[str, Any]]:
    clf = DLPhishingClassifier()
    sample_urls = [
        ("https://vietcombank.com.vn/vi-vn/ca-nhan", None),
        ("http://dichvucong-vneid.xyz/login/xac-thuc", None),
        ("http://portal-verify.top/otp", FAKE_PHISHING_HTML),
        ("https://p2p-sgp1.discovery.steamserver.net/health", None),
    ]
    # Warmup
    for u, h in sample_urls:
        clf.predict(u, html_content=h)

    latencies = []
    for i in range(200):
        u, h = sample_urls[i % len(sample_urls)]
        t0 = time.perf_counter()
        clf.predict(u, html_content=h)
        latencies.append((time.perf_counter() - t0) * 1000.0)

    arr = np.array(latencies, dtype=np.float64)

    # Sensor response benchmarks
    with tempfile.TemporaryDirectory(dir=temp_root, ignore_cleanup_errors=True) as td:
        db = os.path.join(td, "bench.db")
        dl_dir = os.path.join(td, "Downloads")
        os.makedirs(dl_dir, exist_ok=True)
        store = EventStore(db_path=db)
        det = ScamDetector(load_config(str(PROJECT_ROOT / "config.yaml")))
        mgr = RealtimeSensorManager(store=store, scam_detector=det)
        mgr.download_watcher.watch_dirs = [dl_dir]
        mgr.poll_fast()

        t0 = time.perf_counter()
        mgr.clipboard_sensor.poll = lambda: mgr.clipboard_sensor.analyze_text(
            "Cong an yeu cau gui ma OTP va chuyen khoan ngay tai http://dichvucong-vneid.xyz"
        )
        mgr.poll_fast()
        clip_ms = (time.perf_counter() - t0) * 1000.0

        fake_exe = os.path.join(dl_dir, "VNeID_CapNhat_2026.exe")
        with open(fake_exe, "w", encoding="ascii") as fh:
            fh.write("SAFE DUMMY")
        with open(f"{fake_exe}:Zone.Identifier", "w", encoding="ascii") as zf:
            zf.write("[ZoneTransfer]\nZoneId=3\nHostUrl=http://dichvucong-vneid.xyz/VNeID_CapNhat_2026.exe\n")
        t1 = time.perf_counter()
        mgr.poll_fast()
        dl_ms = (time.perf_counter() - t1) * 1000.0

        # Analyze URL only vs URL+HTML
        t2 = time.perf_counter()
        det.analyze_url("http://vietcombank-xacthuc.top/login", fetch_html=False)
        url_only_ms = (time.perf_counter() - t2) * 1000.0

        t3 = time.perf_counter()
        det.analyze_url("http://vietcombank-xacthuc.top/login", html_content=FAKE_PHISHING_HTML, fetch_html=False)
        url_html_ms = (time.perf_counter() - t3) * 1000.0

        proc_rss_mb = psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024)
        store.close()

    # Check dist/ sizes
    dist_info = {}
    for name in ("ANSV", "ANSV_TestLab", "privacyguard"):
        d = PROJECT_ROOT / "dist" / name
        if d.exists():
            tot_bytes = sum(f.stat().st_size for f in d.rglob("*") if f.is_file())
            exe_candidates = list(d.glob("*.exe"))
            exe_mb = round(exe_candidates[0].stat().st_size / (1024 * 1024), 2) if exe_candidates else 0.0
            dist_info[name] = {
                "folder_mb": round(tot_bytes / (1024 * 1024), 2),
                "exe_mb": exe_mb,
            }

    perf_rows = [
        {"metric": "dl_inference_mean_ms_200runs", "value": round(float(np.mean(arr)), 3), "unit": "ms"},
        {"metric": "dl_inference_median_ms_200runs", "value": round(float(np.median(arr)), 3), "unit": "ms"},
        {"metric": "dl_inference_p95_ms_200runs", "value": round(float(np.percentile(arr, 95)), 3), "unit": "ms"},
        {"metric": "dl_inference_min_ms_200runs", "value": round(float(np.min(arr)), 3), "unit": "ms"},
        {"metric": "dl_inference_max_ms_200runs", "value": round(float(np.max(arr)), 3), "unit": "ms"},
        {"metric": "sensor_clipboard_poll_fast_ms", "value": round(clip_ms, 3), "unit": "ms"},
        {"metric": "sensor_downloads_poll_fast_ms", "value": round(dl_ms, 3), "unit": "ms"},
        {"metric": "analyze_url_only_ms", "value": round(url_only_ms, 3), "unit": "ms"},
        {"metric": "analyze_url_plus_html_ms", "value": round(url_html_ms, 3), "unit": "ms"},
        {"metric": "runtime_process_rss_mb", "value": round(proc_rss_mb, 2), "unit": "MB"},
    ]
    for k, v in dist_info.items():
        perf_rows.append({"metric": f"dist_{k}_folder_mb", "value": v["folder_mb"], "unit": "MB"})
        perf_rows.append({"metric": f"dist_{k}_exe_mb", "value": v["exe_mb"], "unit": "MB"})

    with open(REPORT_DIR / "benchmark_performance.csv", "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=["metric", "value", "unit"])
        writer.writeheader()
        writer.writerows(perf_rows)
    return perf_rows


def measure_multi_condition_eval(temp_root: str) -> Dict[str, Any]:
    cfg = load_config(str(PROJECT_ROOT / "config.yaml"))
    det = ScamDetector(cfg)
    clf = det.dl_classifier
    rows: List[Dict[str, Any]] = []

    # Group A: 15 real-world clean scenarios
    clean_domains = [
        ("A01", "Infra/Game CDN", "p2p-sgp1.discovery.steamserver.net"),
        ("A02", "Cloud Storage CDN", "s3-ap-southeast-1.amazonaws.com"),
        ("A03", "VN Static CDN", "cdn-01.static.zdn.vn"),
        ("A04", "Social Media CDN", "edge-chat.messenger.com"),
        ("A05", "Social Image CDN", "scontent.fsgn5-2.fna.fbcdn.net"),
        ("A06", "Chat CDN", "update-cdn.discordapp.com"),
        ("A07", "Game Patch Server", "dl-1.riotgames.com"),
        ("A08", "Dev Assets CDN", "assets-v3.github.com"),
        ("A09", "Official Bank VN", "https://vietcombank.com.vn/vi-vn/ca-nhan"),
        ("A10", "Official News VN", "https://vnexpress.net/thoi-su"),
        ("A11", "Official Gov VN", "https://dichvucong.gov.vn/p/home/dvc-trang-chu.html"),
        ("A12", "Official E-Gov App", "https://vneid.gov.vn/"),
    ]
    for cid, kind, target in clean_domains:
        t0 = time.perf_counter()
        dl_r = clf.predict(target, fetch_html=False)
        det_r = det.analyze_url(target, fetch_html=False)
        ms = (time.perf_counter() - t0) * 1000.0
        rows.append({
            "case_id": cid,
            "group": "A_Clean",
            "scenario": kind,
            "input_defanged": defang(target),
            "sensor": "DL+ScamDetector",
            "dl_score_100": dl_r["score_100"],
            "final_score_100": det_r["score_100"],
            "predicted_alert": bool(det_r["is_phishing"]),
            "expected_alert": False,
            "correct": not bool(det_r["is_phishing"]),
            "scam_type": "BENIGN",
            "latency_ms": round(ms, 3),
        })

    with tempfile.TemporaryDirectory(dir=temp_root, ignore_cleanup_errors=True) as td:
        db = os.path.join(td, "eval.db")
        dl_dir = os.path.join(td, "Downloads")
        os.makedirs(dl_dir, exist_ok=True)
        store = EventStore(db_path=db)
        mgr = RealtimeSensorManager(store=store, scam_detector=det)
        mgr.download_watcher.watch_dirs = [dl_dir]
        mgr.poll_fast()

        # A13 & A14: Benign clipboard messages
        for cid, msg in [
            ("A13", "Chao ban, chieu nay 3h hop nhom tai phong 201 nhe!"),
            ("A14", "Gui ban tai lieu bao cao doanh thu quy 4 trong Google Drive."),
        ]:
            t0 = time.perf_counter()
            hits = mgr.clipboard_sensor.analyze_text(msg)
            ms = (time.perf_counter() - t0) * 1000.0
            rows.append({
                "case_id": cid,
                "group": "A_Clean",
                "scenario": "Benign Clipboard Message",
                "input_defanged": msg[:48],
                "sensor": "ClipboardScamSensor",
                "dl_score_100": 0.0,
                "final_score_100": 0.0 if not hits else hits[0]["score"],
                "predicted_alert": len(hits) > 0,
                "expected_alert": False,
                "correct": len(hits) == 0,
                "scam_type": "BENIGN",
                "latency_ms": round(ms, 3),
            })

        # A15: Benign downloaded document
        benign_doc = os.path.join(dl_dir, "bao_cao_hoc_tap.docx")
        with open(benign_doc, "w", encoding="ascii") as fh:
            fh.write("Benign docx")
        t0 = time.perf_counter()
        dl_hits = mgr.download_watcher.poll()
        ms = (time.perf_counter() - t0) * 1000.0
        rows.append({
            "case_id": "A15",
            "group": "A_Clean",
            "scenario": "Benign Downloaded Document",
            "input_defanged": "bao_cao_hoc_tap.docx",
            "sensor": "RealtimeDownloadWatcher",
            "dl_score_100": 0.0,
            "final_score_100": 0.0,
            "predicted_alert": len(dl_hits) > 0,
            "expected_alert": False,
            "correct": len(dl_hits) == 0,
            "scam_type": "BENIGN",
            "latency_ms": round(ms, 3),
        })

        # Group B: 15 Scam & Data Exfiltration scenarios
        scam_urls = [
            ("B01", "Fake Public Service (.xyz)", "http://dichvucong-vneid.xyz/login"),
            ("B02", "Fake Bank (.top)", "http://vietcombank-xacthuc.top/otp"),
            ("B03", "Fake Tax Portal (.click)", "http://thue-tncn-hoantien.click/verify"),
            ("B04", "Fake Bank (.vip)", "http://mbbank-baomat.vip/sinh-trac-hoc"),
            ("B05", "Punycode Spoof (xn--)", "https://xn--vneid-capnhat.xyz/app"),
            ("B06", "Fake E-Wallet (.online)", "http://momo-nhanqua.online/claim"),
            ("B07", "Fake Police Portal (.site)", "http://congan-xacminh.site/hoso"),
        ]
        for cid, kind, url in scam_urls:
            t0 = time.perf_counter()
            dl_r = clf.predict(url, fetch_html=False)
            det_r = det.analyze_url(url, fetch_html=False)
            ms = (time.perf_counter() - t0) * 1000.0
            rows.append({
                "case_id": cid,
                "group": "B_Threat",
                "scenario": kind,
                "input_defanged": defang(url),
                "sensor": "DL+ScamDetector",
                "dl_score_100": dl_r["score_100"],
                "final_score_100": det_r["score_100"],
                "predicted_alert": bool(det_r["is_phishing"]),
                "expected_alert": True,
                "correct": bool(det_r["is_phishing"]),
                "scam_type": det_r["scam_type"],
                "latency_ms": round(ms, 3),
            })

        # B08 & B09: Fake Webpage HTML (localhost HTTP + external phishing HTML)
        with socketserver.TCPServer(("127.0.0.1", 0), _TempFakeHandler) as httpd:
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                t0 = time.perf_counter()
                f_local = mgr.browser_sensor.analyze_visited_url(
                    f"http://127.0.0.1:{port}/vneid-xacthuc?run=eval1", fetch_html=True
                )
                ms = (time.perf_counter() - t0) * 1000.0
            finally:
                httpd.shutdown()
        rows.append({
            "case_id": "B08",
            "group": "B_Threat",
            "scenario": "Fake Webpage HTML (Local HTTP)",
            "input_defanged": f"hxxp://127.0.0.1:{port}/vneid-xacthuc",
            "sensor": "BrowserAndWindowSensor",
            "dl_score_100": f_local["score"] if f_local else 0.0,
            "final_score_100": f_local["score"] if f_local else 0.0,
            "predicted_alert": f_local is not None,
            "expected_alert": True,
            "correct": f_local is not None,
            "scam_type": f_local["scam_type"] if f_local else "NONE",
            "latency_ms": round(ms, 3),
        })

        t0 = time.perf_counter()
        res_html = det.analyze_url("http://portal-2026.cc/verify", html_content=FAKE_PHISHING_HTML, fetch_html=False)
        ms = (time.perf_counter() - t0) * 1000.0
        rows.append({
            "case_id": "B09",
            "group": "B_Threat",
            "scenario": "Fake Webpage HTML (Form+OTP+Iframe)",
            "input_defanged": defang("http://portal-2026.cc/verify"),
            "sensor": "DLPhishingClassifier(HTML)",
            "dl_score_100": res_html["score_100"],
            "final_score_100": res_html["score_100"],
            "predicted_alert": bool(res_html["is_phishing"]),
            "expected_alert": True,
            "correct": bool(res_html["is_phishing"]),
            "scam_type": res_html["scam_type"],
            "latency_ms": round(ms, 3),
        })

        # B10 & B11: Clipboard Scam Messages
        for cid, msg in [
            ("B10", "Cong an yeu cau cap nhat dinh danh VNeID va gui ma OTP ngay!"),
            ("B11", "Ngan hang Vietcombank thong bao tai khoan bi khoa, chuyen khoan ngay tai hxxp://vietcombank-xacthuc[.]top"),
        ]:
            t0 = time.perf_counter()
            hits = mgr.clipboard_sensor.analyze_text(msg.replace("hxxp://", "http://").replace("[.]", "."))
            ms = (time.perf_counter() - t0) * 1000.0
            rows.append({
                "case_id": cid,
                "group": "B_Threat",
                "scenario": "Clipboard Scam Message",
                "input_defanged": defang(msg[:65]),
                "sensor": "ClipboardScamSensor",
                "dl_score_100": hits[0]["score"] if hits else 0.0,
                "final_score_100": hits[0]["score"] if hits else 0.0,
                "predicted_alert": len(hits) > 0,
                "expected_alert": True,
                "correct": len(hits) > 0,
                "scam_type": hits[0]["scam_type"] if hits else "NONE",
                "latency_ms": round(ms, 3),
            })

        # B12: Fake Download in Downloads + Zone.Identifier
        fake_dl = os.path.join(dl_dir, "VNeID_CapNhat_2026.exe")
        with open(fake_dl, "w", encoding="ascii") as fh:
            fh.write("SAFE DUMMY")
        with open(f"{fake_dl}:Zone.Identifier", "w", encoding="ascii") as zf:
            zf.write("[ZoneTransfer]\nZoneId=3\nHostUrl=http://dichvucong-vneid.xyz/VNeID_CapNhat_2026.exe\n")
        t0 = time.perf_counter()
        dl_hits2 = mgr.download_watcher.poll()
        ms = (time.perf_counter() - t0) * 1000.0
        rows.append({
            "case_id": "B12",
            "group": "B_Threat",
            "scenario": "Fake Download + Zone.Identifier",
            "input_defanged": "VNeID_CapNhat_2026.exe (ZoneId=3)",
            "sensor": "RealtimeDownloadWatcher",
            "dl_score_100": 0.0,
            "final_score_100": dl_hits2[0]["score"] if dl_hits2 else 0.0,
            "predicted_alert": len(dl_hits2) > 0,
            "expected_alert": True,
            "correct": len(dl_hits2) > 0,
            "scam_type": dl_hits2[0]["scam_type"] if dl_hits2 else "NONE",
            "latency_ms": round(ms, 3),
        })

        # B13: Remote Takeover (UltraViewer after ZoneId=3 download)
        now = time.time()
        t0 = time.perf_counter()
        rt_alerts = det.detect(
            events=[{
                "ts": now - 5.0,
                "pid": 91001,
                "ppid": 1000,
                "proc_key": "{rt-ultraviewer}",
                "type": "proc_start",
                "path": "Downloads\\UltraViewer_Setup.exe",
                "dest_ip": None,
                "dest_port": None,
                "proto": None,
                "nbytes": 0,
                "source": "sysmon",
                "extra_json": {"image": "Downloads\\UltraViewer_Setup.exe"},
            }],
            processes=[{
                "proc_key": "{rt-ultraviewer}",
                "pid": 91001,
                "ppid": 1000,
                "name": "UltraViewer_Setup.exe",
                "exe_path": "Downloads\\UltraViewer_Setup.exe",
                "signed": 0,
                "start_ts": now - 5.0,
                "end_ts": None,
            }],
            file_zones=[{
                "path": "Downloads\\fake.exe",
                "host_domain": "dichvucong-vneid.xyz",
                "referrer_domain": "dichvucong-vneid.xyz",
                "zone_id": "3",
                "proc_key": "{browser}",
                "ts": now - 20.0,
            }],
            now=now,
        )
        ms = (time.perf_counter() - t0) * 1000.0
        rt_hit = next((a for a in rt_alerts if a["scam_type"] == "REMOTE_TAKEOVER"), None)
        rows.append({
            "case_id": "B13",
            "group": "B_Threat",
            "scenario": "Remote Takeover (UltraViewer)",
            "input_defanged": "UltraViewer_Setup.exe after ZoneId=3",
            "sensor": "ScamDetector(Event1+Zone)",
            "dl_score_100": 0.0,
            "final_score_100": rt_hit["score"] if rt_hit else 0.0,
            "predicted_alert": rt_hit is not None,
            "expected_alert": True,
            "correct": rt_hit is not None,
            "scam_type": "REMOTE_TAKEOVER" if rt_hit else "NONE",
            "latency_ms": round(ms, 3),
        })

        # B14: Suspicious Loader (chrome -> powershell -enc)
        t0 = time.perf_counter()
        ld_alerts = det.detect(
            events=[{
                "ts": now - 5.0,
                "pid": 91002,
                "ppid": 1000,
                "proc_key": "{rt-ps}",
                "type": "proc_start",
                "path": "powershell.exe",
                "dest_ip": None,
                "dest_port": None,
                "proto": None,
                "nbytes": 0,
                "source": "sysmon",
                "extra_json": {
                    "image": "powershell.exe",
                    "command_line": "powershell.exe -W Hidden -Enc SQBFAFgA",
                    "parent_image": "chrome.exe",
                },
            }],
            processes=[{
                "proc_key": "{rt-ps}",
                "pid": 91002,
                "ppid": 1000,
                "name": "powershell.exe",
                "exe_path": "powershell.exe",
                "signed": 1,
                "start_ts": now - 5.0,
                "end_ts": None,
            }],
            file_zones=[],
            now=now,
        )
        ms = (time.perf_counter() - t0) * 1000.0
        ld_hit = next((a for a in ld_alerts if a["scam_type"] == "SUSPICIOUS_LOADER"), None)
        rows.append({
            "case_id": "B14",
            "group": "B_Threat",
            "scenario": "Suspicious Loader (powershell -enc)",
            "input_defanged": "chrome.exe -> powershell.exe -Enc",
            "sensor": "ScamDetector(Event1)",
            "dl_score_100": 0.0,
            "final_score_100": ld_hit["score"] if ld_hit else 0.0,
            "predicted_alert": ld_hit is not None,
            "expected_alert": True,
            "correct": ld_hit is not None,
            "scam_type": "SUSPICIOUS_LOADER" if ld_hit else "NONE",
            "latency_ms": round(ms, 3),
        })
        store.close()

        # B15: Data Exfiltration (read sensitive file + send to 8765)
        exfil_db = os.path.join(td, "exfil_eval.db")
        t0 = time.perf_counter()
        exfil_cnt = run_safe_data_exfil_demo(db_path=exfil_db, enable_toast=False)
        ms = (time.perf_counter() - t0) * 1000.0
        rows.append({
            "case_id": "B15",
            "group": "B_Threat",
            "scenario": "Data Exfiltration (File -> Net 8765)",
            "input_defanged": "sao_ke_tai_khoan_demo.xlsx -> 127.0.0.1:8765 (8192B)",
            "sensor": "RealtimeGuardService(RuleBased)",
            "dl_score_100": 0.0,
            "final_score_100": 100.0 if exfil_cnt > 0 else 0.0,
            "predicted_alert": exfil_cnt > 0,
            "expected_alert": True,
            "correct": exfil_cnt > 0,
            "scam_type": "DATA_EXFIL" if exfil_cnt > 0 else "NONE",
            "latency_ms": round(ms, 3),
        })

    with open(REPORT_DIR / "multi_condition_eval.csv", "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    a_rows = [r for r in rows if r["group"] == "A_Clean"]
    b_rows = [r for r in rows if r["group"] == "B_Threat"]
    fp = sum(1 for r in a_rows if r["predicted_alert"])
    tp = sum(1 for r in b_rows if r["predicted_alert"])
    return {
        "group_a_total": len(a_rows),
        "group_a_fp": fp,
        "group_a_fpr": round(fp / len(a_rows), 4),
        "group_b_total": len(b_rows),
        "group_b_tp": tp,
        "group_b_tpr": round(tp / len(b_rows), 4),
    }


def measure_pytest_breakdown() -> List[Dict[str, Any]]:
    rows = []
    for f in sorted((PROJECT_ROOT / "tests").glob("test_*.py")):
        tree = ast.parse(f.read_text(encoding="utf-8"))
        count = 0
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
                count += 1
        doc = ast.get_docstring(tree) or ""
        first_line = doc.splitlines()[0].strip() if doc else ""
        rows.append({
            "test_file": f"tests/{f.name}",
            "test_count": count,
            "scope": defang(first_line),
        })
    with open(REPORT_DIR / "pytest_summary.csv", "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=["test_file", "test_count", "scope"])
        writer.writeheader()
        writer.writerows(rows)
    return rows


def measure_versions() -> Dict[str, str]:
    pkgs = [
        "torch", "numpy", "pandas", "scikit-learn", "psutil", "pyyaml",
        "pystray", "pillow", "winotify", "pyinstaller", "pywin32", "pytest",
        "networkx", "streamlit", "plotly",
    ]
    out = {"python": sys.version.split()[0]}
    for p in pkgs:
        try:
            out[p] = importlib.metadata.version(p)
        except Exception:
            out[p] = "not-installed"
    return out


def main() -> None:
    temp_root = "D:\\pg_temp" if os.path.isdir("D:\\") else tempfile.gettempdir()
    os.makedirs(temp_root, exist_ok=True)

    summary = {
        "loc": measure_loc(),
        "dl_artifacts": measure_dl_artifacts_and_corpus(),
        "training_final": measure_training_curve_in_memory(),
        "performance": measure_performance(temp_root),
        "multi_condition": measure_multi_condition_eval(temp_root),
        "pytest_files": measure_pytest_breakdown(),
        "versions": measure_versions(),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
