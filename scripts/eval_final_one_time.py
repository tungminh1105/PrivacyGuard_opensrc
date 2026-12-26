"""FINAL ONE-TIME evaluation on completely unseen data (commit 5b8fbe6 frozen).

Strict zero-overlap rules:
  - Excludes ALL root domains from PhishVN + PhiUSIIL (train/val/test).
  - Excludes ALL Tranco domains used in train (24,000), val (6,000), odd baseline (5,000),
    and even unseen test (2,000).
  - Excludes ALL URLs and root domains from the earlier OpenPhish feed (openphish_feed.txt).
  - Clean set (label=0): 2,000 Tranco domains from ranks >= 100,001 (never read before).
  - Phishing set (label=1): Brand-new arrivals in openphish_feed_final.txt (fetched 2026-12-26 21:15).
    Reports the exact real count without padding with old links.

All URLs are processed strictly as strings (never opened or fetched).
"""

from __future__ import annotations

import csv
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
from scripts.train_phishing_dl import eval_binary, load_real_datasets, sha256_file
from scripts.train_phishing_dl_tranco import (
    MAX_TRANCO_TRAINVAL_RANK,
    collect_previously_seen_external_roots,
    load_tranco_train_val,
)

EXT_DIR = PROJECT_ROOT / "data" / "external_eval"
TRANCO_ZIP = EXT_DIR / "tranco_top1m.zip"
OPENPHISH_FINAL_TXT = EXT_DIR / "openphish_feed_final.txt"
RESULTS_DIR = PROJECT_ROOT / "results"
SUMMARY_JSON = RESULTS_DIR / "eval_final_one_time_summary.json"
ERRORS_CSV = RESULTS_DIR / "eval_final_one_time_errors.csv"


def defang(url: str) -> str:
    return (url or "").replace(".", "[.]").replace("http://", "hxxp://").replace("https://", "hxxps://")


def main() -> None:
    splits, _ = load_real_datasets(seed=42)
    existing_roots: Set[str] = set()
    for sp in ("train", "val", "test"):
        for r in splits[sp]:
            existing_roots.add(r["root_domain"])

    seen_odd, seen_even, seen_openphish_old = collect_previously_seen_external_roots(existing_roots)
    excluded_before_v2 = existing_roots | seen_odd | seen_even | seen_openphish_old
    tr_tranco, va_tranco, _ = load_tranco_train_val(excluded_roots=excluded_before_v2, n_train=24000, n_val=6000, seed=42)
    tranco_tv_roots = {r["root_domain"] for r in tr_tranco} | {r["root_domain"] for r in va_tranco}

    all_excluded_roots = excluded_before_v2 | tranco_tv_roots

    # 1. Brand-new phishing URLs from openphish_feed_final.txt (strictly disjoint root domain)
    phish_records: List[Dict[str, Any]] = []
    seen_urls: Set[str] = set()
    phish_roots: Set[str] = set()
    raw_lines = 0
    with open(OPENPHISH_FINAL_TXT, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            u = line.strip()
            if not u.lower().startswith(("http://", "https://")):
                continue
            raw_lines += 1
            root = extract_root_domain(u)
            if not root or root in all_excluded_roots or u in seen_urls:
                continue
            seen_urls.add(u)
            phish_roots.add(root)
            phish_records.append({"url": u, "root": root, "label": 1, "source": "openphish_final_new"})

    # 2. Brand-new clean domains from Tranco ranks >= 100,001
    clean_records: List[Dict[str, Any]] = []
    seen_clean_roots: Set[str] = set()
    min_rank_used = 10**9
    max_rank_used = 0
    with zipfile.ZipFile(TRANCO_ZIP, "r") as zf:
        csv_name = zf.namelist()[0]
        with zf.open(csv_name) as raw:
            reader = csv.reader(io.TextIOWrapper(raw, encoding="utf-8", errors="replace"))
            for row in reader:
                if len(row) < 2:
                    continue
                rank = int(row[0])
                if rank <= MAX_TRANCO_TRAINVAL_RANK:
                    continue
                dom = row[1].strip().lower()
                root = extract_root_domain(dom)
                if not root or root in all_excluded_roots or root in phish_roots or root in seen_clean_roots:
                    continue
                seen_clean_roots.add(root)
                min_rank_used = min(min_rank_used, rank)
                max_rank_used = max(max_rank_used, rank)
                clean_records.append({"url": f"https://{dom}", "root": root, "label": 0, "source": "tranco_100k_plus"})
                if len(clean_records) >= 2000:
                    break

    all_records = clean_records + phish_records
    y_true = np.array([r["label"] for r in all_records], dtype=np.float32)

    det = ScamDetector({})
    preds_rules = np.zeros((len(all_records),), dtype=np.float32)
    preds_ai_80 = np.zeros((len(all_records),), dtype=np.float32)
    preds_comb = np.zeros((len(all_records),), dtype=np.float32)
    errors: List[Dict[str, Any]] = []

    for i, rec in enumerate(all_records):
        url = rec["url"]
        r_score, r_reasons = det._domain_risk(url)
        res = det.analyze_url(url, html_content=None, fetch_html=False)
        ai_p = float(res.get("phishing_prob", 0.0))

        preds_rules[i] = 1.0 if r_score >= det.alert_threshold else 0.0
        preds_ai_80[i] = 1.0 if ai_p >= (det.ai_alert_threshold / 100.0) else 0.0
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
        "frozen_model_commit": "5b8fbe6",
        "sources": {
            "tranco_file": TRANCO_ZIP.name,
            "tranco_sha256": sha256_file(TRANCO_ZIP),
            "tranco_rank_range": [int(min_rank_used), int(max_rank_used)],
            "openphish_final_file": OPENPHISH_FINAL_TXT.name,
            "openphish_final_sha256": sha256_file(OPENPHISH_FINAL_TXT),
            "openphish_final_raw_lines": raw_lines,
        },
        "counts": {
            "total": len(all_records),
            "clean_tranco_100k_plus": len(clean_records),
            "phishing_openphish_brand_new": len(phish_records),
            "excluded_all_earlier_roots": len(all_excluded_roots),
        },
        "thresholds": {
            "rule_alert_threshold": det.alert_threshold,
            "ai_alert_threshold": det.ai_alert_threshold,
        },
        "rules_only": eval_binary(preds_rules, y_true, threshold=0.5),
        "ai_only": eval_binary(preds_ai_80, y_true, threshold=0.5),
        "combined": eval_binary(preds_comb, y_true, threshold=0.5),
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
    print(f"  FINAL ONE-TIME TEST (n={len(all_records)}: "
          f"Tranco[{min_rank_used}..{max_rank_used}]={len(clean_records)}, "
          f"OpenPhish_NEW={len(phish_records)})")
    print("=" * 78)
    for name in ("rules_only", "ai_only", "combined"):
        m = summary[name]
        print(
            f"  [{name:10s}] TP={m['tp']:4d} FP={m['fp']:4d} TN={m['tn']:4d} FN={m['fn']:4d} | "
            f"Prec={m['precision']*100:6.2f}% Rec={m['recall']*100:6.2f}% "
            f"F1={m['f1']*100:6.2f}% FPR={m['fpr']*100:5.2f}%"
        )
    print(f"Saved: {SUMMARY_JSON}, {ERRORS_CSV}")


if __name__ == "__main__":
    main()
