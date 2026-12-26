"""ONE-TIME evaluation on a brand-new unseen test set (never used for training or tuning).

Sources (downloaded 2026-12-26 into data/external_eval/, not pushed to git):
  - Clean (label=0): Tranco Top 1M (tranco-list.eu, even ranks only, disjoint from
    PhishVN + PhiUSIIL train/val/test AND disjoint from odd-rank clean baseline).
  - Phishing (label=1): OpenPhish public feed (openphish.com/feed.txt, live URLs
    newer than PhishVN v3.1.1, deduplicated & disjoint from PhishVN + PhiUSIIL train/val/test).

All URLs are processed strictly as strings (never opened or fetched).
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Set

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.dl_phishing_model import extract_root_domain
from core.scam_detector import ScamDetector
from scripts.train_phishing_dl import eval_binary, load_real_datasets

EXT_DIR = PROJECT_ROOT / "data" / "external_eval"
TRANCO_ZIP = EXT_DIR / "tranco_top1m.zip"
OPENPHISH_TXT = EXT_DIR / "openphish_feed.txt"
RESULTS_DIR = PROJECT_ROOT / "results"
SUMMARY_JSON = RESULTS_DIR / "eval_fresh_unseen_summary.json"
ERRORS_CSV = RESULTS_DIR / "eval_fresh_unseen_errors.csv"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def defang(url: str) -> str:
    return (url or "").replace(".", "[.]").replace("http://", "hxxp://").replace("https://", "hxxps://")


def main() -> None:
    if not TRANCO_ZIP.exists() or not OPENPHISH_TXT.exists():
        raise FileNotFoundError("Missing Tranco or OpenPhish files in data/external_eval/")

    # Collect all root domains from existing PhishVN + PhiUSIIL splits so unseen set is 100% disjoint
    splits, _ = load_real_datasets(seed=42)
    excluded_roots: Set[str] = set()
    for sp in ("train", "val", "test"):
        for r in splits[sp]:
            excluded_roots.add(r["root_domain"])

    # 1. Load unseen phishing URLs from OpenPhish (dedup by full URL, disjoint root domain from train/val/test)
    phish_records: List[Dict[str, Any]] = []
    seen_phish_urls: Set[str] = set()
    phish_roots: Set[str] = set()
    raw_openphish_lines = 0
    with open(OPENPHISH_TXT, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            url = line.strip()
            if not url or not url.lower().startswith(("http://", "https://")):
                continue
            raw_openphish_lines += 1
            root = extract_root_domain(url)
            if not root or root in excluded_roots or url in seen_phish_urls:
                continue
            seen_phish_urls.add(url)
            phish_roots.add(root)
            phish_records.append({"url": url, "root": root, "label": 1, "source": "openphish"})

    # 2. Load unseen clean domains from Tranco (EVEN ranks only, disjoint from excluded_roots & phish_roots)
    clean_records: List[Dict[str, Any]] = []
    seen_clean_roots: Set[str] = set()
    target_clean = 2000
    with zipfile.ZipFile(TRANCO_ZIP, "r") as zf:
        csv_name = zf.namelist()[0]
        with zf.open(csv_name) as raw:
            reader = csv.reader(io.TextIOWrapper(raw, encoding="utf-8", errors="replace"))
            for row in reader:
                if len(row) < 2:
                    continue
                rank = int(row[0])
                if rank % 2 != 0:
                    continue  # even ranks only (disjoint from odd-rank clean baseline)
                dom = row[1].strip().lower()
                root = extract_root_domain(dom)
                if not root or root in excluded_roots or root in phish_roots or root in seen_clean_roots:
                    continue
                seen_clean_roots.add(root)
                clean_records.append({"url": f"https://{dom}", "root": root, "label": 0, "source": "tranco_even"})
                if len(clean_records) >= target_clean:
                    break

    all_records = clean_records + phish_records
    y_true = np.array([r["label"] for r in all_records], dtype=np.float32)

    det = ScamDetector({})
    preds_rules = np.zeros((len(all_records),), dtype=np.float32)
    preds_ai_05 = np.zeros((len(all_records),), dtype=np.float32)
    preds_ai_65 = np.zeros((len(all_records),), dtype=np.float32)
    preds_comb = np.zeros((len(all_records),), dtype=np.float32)
    errors: List[Dict[str, Any]] = []

    for i, rec in enumerate(all_records):
        url = rec["url"]
        r_score, r_reasons = det._domain_risk(url)
        res = det.analyze_url(url, html_content=None, fetch_html=False)
        ai_p = float(res.get("phishing_prob", 0.0))

        preds_rules[i] = 1.0 if r_score >= det.alert_threshold else 0.0
        preds_ai_05[i] = 1.0 if ai_p >= 0.50 else 0.0
        preds_ai_65[i] = 1.0 if ai_p >= (det.ai_alert_threshold / 100.0) else 0.0
        preds_comb[i] = 1.0 if res["is_phishing"] else 0.0

        if int(preds_comb[i]) != int(rec["label"]):
            errors.append({
                "error_type": "FP" if rec["label"] == 0 else "FN",
                "source": rec["source"],
                "true_label": rec["label"],
                "pred_combined": int(preds_comb[i]),
                "ai_prob": round(ai_p, 4),
                "rule_score": round(float(r_score), 1),
                "combined_score": res["score_100"],
                "rule_reasons": "; ".join(r_reasons[:2]),
                "url_defanged": defang(url),
            })

    summary = {
        "eval_date": "2026-12-26",
        "sources": {
            "tranco_file": TRANCO_ZIP.name,
            "tranco_sha256": sha256_file(TRANCO_ZIP),
            "openphish_file": OPENPHISH_TXT.name,
            "openphish_sha256": sha256_file(OPENPHISH_TXT),
            "openphish_raw_lines": raw_openphish_lines,
        },
        "counts": {
            "total": len(all_records),
            "clean_tranco_even": len(clean_records),
            "phishing_openphish_disjoint": len(phish_records),
            "excluded_existing_roots": len(excluded_roots),
        },
        "thresholds": {
            "rule_alert_threshold": det.alert_threshold,
            "ai_alert_threshold": det.ai_alert_threshold,
        },
        "rules_only": eval_binary(preds_rules, y_true, threshold=0.5),
        "ai_only_050": eval_binary(preds_ai_05, y_true, threshold=0.5),
        "ai_only_065": eval_binary(preds_ai_65, y_true, threshold=0.5),
        "combined_frozen": eval_binary(preds_comb, y_true, threshold=0.5),
    }

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    with open(SUMMARY_JSON, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, ensure_ascii=False, indent=2)

    fp_rows = [e for e in errors if e["error_type"] == "FP"][:10]
    fn_rows = [e for e in errors if e["error_type"] == "FN"][:10]
    with open(ERRORS_CSV, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=[
                "error_type", "source", "true_label", "pred_combined",
                "ai_prob", "rule_score", "combined_score", "rule_reasons", "url_defanged",
            ],
        )
        writer.writeheader()
        writer.writerows(fp_rows + fn_rows)

    print("=" * 78)
    print(f"  ONE-TIME FRESH UNSEEN TEST SET (n={len(all_records)}: "
          f"Tranco_even={len(clean_records)}, OpenPhish={len(phish_records)})")
    print("=" * 78)
    for name in ("rules_only", "ai_only_050", "ai_only_065", "combined_frozen"):
        m = summary[name]
        print(
            f"  [{name:15s}] TP={m['tp']:4d} FP={m['fp']:4d} TN={m['tn']:4d} FN={m['fn']:4d} | "
            f"Prec={m['precision']*100:6.2f}% Rec={m['recall']*100:6.2f}% "
            f"F1={m['f1']*100:6.2f}% FPR={m['fpr']*100:5.2f}%"
        )
    print(f"Saved: {SUMMARY_JSON}, {ERRORS_CSV}")


if __name__ == "__main__":
    main()
