"""Final-round DL retraining with diverse Tranco clean domains (strict zero-overlap).

NOTE ON TRANCO:
  Tranco (tranco-list.eu) is a domain POPULARITY ranking list, NOT a verified-safe
  allowlist. It is used strictly to provide diverse benign hostname patterns during
  training/validation and is NEVER added to trusted_domains / official_domains.

Zero-leakage guarantee:
  - Excludes ALL root domains from PhishVN + PhiUSIIL (train/val/test).
  - Excludes ALL previously seen Tranco odd-rank baseline (5,000) and even-rank
    unseen test (2,000) root domains, plus all previously seen OpenPhish roots.
  - Strictly uses Tranco ranks < 100,000; ranks >= 100,001 are reserved exclusively
    for the one-time final unseen test in Viec 2 (never read here).
  - Threshold selection is performed STRICTLY on validation (val_all + val_tranco),
    targeting FPR <= 3.0%.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.dl_phishing_model import (
    DLPhishingClassifier,
    canonicalize_url_for_model,
    extract_root_domain,
)
from core.scam_detector import ScamDetector, normalize_domain
from scripts.train_phishing_dl import (
    VOCAB_PATH,
    WEIGHTS_PATH,
    _predict_batched,
    build_vocab,
    eval_binary,
    export_weights,
    featurize_split,
    load_real_datasets,
    sha256_file,
    train_single_run,
)

EXT_DIR = PROJECT_ROOT / "data" / "external_eval"
TRANCO_ZIP = EXT_DIR / "tranco_top1m.zip"
OPENPHISH_OLD_TXT = EXT_DIR / "openphish_feed.txt"
SUMMARY_PATH = PROJECT_ROOT / "results" / "v2_tranco_training_summary.json"

MAX_TRANCO_TRAINVAL_RANK = 99999  # Ranks >= 100,001 reserved exclusively for Viec 2 final test


def collect_previously_seen_external_roots(existing_roots: Set[str]) -> Tuple[Set[str], Set[str], Set[str]]:
    """Reconstruct exact root sets previously viewed so zero of them enter train/val."""
    seen_openphish: Set[str] = set()
    if OPENPHISH_OLD_TXT.exists():
        with open(OPENPHISH_OLD_TXT, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                u = line.strip()
                if u.lower().startswith(("http://", "https://")):
                    r = extract_root_domain(u)
                    if r:
                        seen_openphish.add(r)

    seen_odd: Set[str] = set()
    seen_even: Set[str] = set()
    with zipfile.ZipFile(TRANCO_ZIP, "r") as zf:
        csv_name = zf.namelist()[0]
        with zf.open(csv_name) as raw:
            reader = csv.reader(io.TextIOWrapper(raw, encoding="utf-8", errors="replace"))
            for row in reader:
                if len(row) < 2:
                    continue
                rank = int(row[0])
                dom = row[1].strip().lower()
                root = extract_root_domain(dom)
                if not root or root in existing_roots:
                    continue
                if rank % 2 == 1 and len(seen_odd) < 5000:
                    seen_odd.add(root)
                elif rank % 2 == 0 and len(seen_even) < 2000 and root not in seen_openphish:
                    seen_even.add(root)
                if len(seen_odd) >= 5000 and len(seen_even) >= 2000:
                    break
    return seen_odd, seen_even, seen_openphish


def load_tranco_train_val(
    excluded_roots: Set[str],
    n_train: int = 24000,
    n_val: int = 6000,
    seed: int = 42,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    """Load root-disjoint Tranco clean domains from ranks 1..99,999 for train/val."""
    target_total = n_train + n_val
    candidates: List[Dict[str, Any]] = []
    seen_roots: Set[str] = set()
    min_rank = 10**9
    max_rank = 0

    with zipfile.ZipFile(TRANCO_ZIP, "r") as zf:
        csv_name = zf.namelist()[0]
        with zf.open(csv_name) as raw:
            reader = csv.reader(io.TextIOWrapper(raw, encoding="utf-8", errors="replace"))
            for row in reader:
                if len(row) < 2:
                    continue
                rank = int(row[0])
                if rank > MAX_TRANCO_TRAINVAL_RANK:
                    break
                dom = row[1].strip().lower()
                root = extract_root_domain(dom)
                canon = canonicalize_url_for_model(dom)
                if not root or not canon or root in excluded_roots or root in seen_roots:
                    continue
                seen_roots.add(root)
                min_rank = min(min_rank, rank)
                max_rank = max(max_rank, rank)
                candidates.append({
                    "raw_url": f"https://{dom}",
                    "canon_url": canon,
                    "root_domain": root,
                    "label": 0,
                    "dataset": "tranco",
                    "official_split": None,
                })
                if len(candidates) >= target_total:
                    break

    rng = np.random.RandomState(seed)
    order = rng.permutation(len(candidates))
    shuffled = [candidates[i] for i in order]
    tr_recs = shuffled[:n_train]
    va_recs = shuffled[n_train : n_train + n_val]

    tr_roots = {r["root_domain"] for r in tr_recs}
    va_roots = {r["root_domain"] for r in va_recs}
    assert len(tr_roots & va_roots) == 0, "Tranco train/val root overlap!"
    assert len(tr_roots & excluded_roots) == 0, "Tranco train leaked excluded root!"
    assert len(va_roots & excluded_roots) == 0, "Tranco val leaked excluded root!"
    assert max_rank <= MAX_TRANCO_TRAINVAL_RANK

    tranco_meta = {
        "source": "Tranco Top 1M (tranco-list.eu/top-1m.csv.zip)",
        "note": "Tranco is a domain popularity list, NOT a verified-safe allowlist; never added to trusted_domains.",
        "download_date": "2026-12-26",
        "file_name": TRANCO_ZIP.name,
        "sha256": sha256_file(TRANCO_ZIP),
        "rank_range_used": [int(min_rank), int(max_rank)],
        "reserved_final_test_min_rank": MAX_TRANCO_TRAINVAL_RANK + 1,
        "train_added": len(tr_recs),
        "val_added": len(va_recs),
        "total_added": len(tr_recs) + len(va_recs),
    }
    return tr_recs, va_recs, tranco_meta


def main() -> None:
    parser = argparse.ArgumentParser(description="Retrain DualBranchPhishingNet with Tranco clean domains")
    parser.add_argument("--epochs", type=int, default=8)
    parser.add_argument("--batch-size", type=int, default=512)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--tranco-train", type=int, default=24000)
    parser.add_argument("--tranco-val", type=int, default=6000)
    args = parser.parse_args()

    t_start = time.perf_counter()
    splits, base_meta = load_real_datasets(seed=args.seed)

    existing_roots: Set[str] = set()
    for sp in ("train", "val", "test"):
        for r in splits[sp]:
            existing_roots.add(r["root_domain"])

    seen_odd, seen_even, seen_openphish = collect_previously_seen_external_roots(existing_roots)
    excluded_all = existing_roots | seen_odd | seen_even | seen_openphish

    tr_tranco, va_tranco, tranco_meta = load_tranco_train_val(
        excluded_roots=excluded_all,
        n_train=args.tranco_train,
        n_val=args.tranco_val,
        seed=args.seed,
    )

    aug_splits = {
        "train": list(splits["train"]) + tr_tranco,
        "val": list(splits["val"]) + va_tranco,
        "test": list(splits["test"]),  # NOT used for threshold tuning
    }

    # Verify strict 0 root-domain overlap across train, val, and test
    r_tr = {r["root_domain"] for r in aug_splits["train"]}
    r_va = {r["root_domain"] for r in aug_splits["val"]}
    r_te = {r["root_domain"] for r in aug_splits["test"]}
    assert len(r_tr & r_va) == 0
    assert len(r_tr & r_te) == 0
    assert len(r_va & r_te) == 0

    vocab = build_vocab([r["canon_url"] for r in aug_splits["train"]])
    print("=" * 76)
    print("  V2 TRAINING WITH DIVERSE TRANCO CLEAN DOMAINS (ZERO OVERLAP)")
    print("=" * 76)
    print(f"  Tranco file   : {tranco_meta['file_name']} (sha256={tranco_meta['sha256']})")
    print(f"  Tranco ranks  : {tranco_meta['rank_range_used'][0]}..{tranco_meta['rank_range_used'][1]} "
          f"(train={len(tr_tranco)}, val={len(va_tranco)}, excluded_seen={len(excluded_all)})")
    print(f"  Augmented train={len(aug_splits['train'])} (benign={sum(1 for r in aug_splits['train'] if r['label']==0)}, "
          f"phishing={sum(1 for r in aug_splits['train'] if r['label']==1)})")
    print(f"  Augmented val  ={len(aug_splits['val'])} (benign={sum(1 for r in aug_splits['val'] if r['label']==0)}, "
          f"phishing={sum(1 for r in aug_splits['val'] if r['label']==1)})")
    print(f"  Vocab size     : {len(vocab)} tokens (built from train only)")

    model, _ = train_single_run(
        aug_splits,
        vocab,
        use_official_domain=False,
        epochs=args.epochs,
        batch_size=args.batch_size,
        seed=args.seed,
    )

    # Export new weights first so ScamDetector uses exact runtime weights
    export_weights(model, vocab, use_official_domain=False)

    # Strictly on VALIDATION (PhishVN + PhiUSIIL val + 6,000 Tranco val): sweep combined thresholds
    val_recs = aug_splits["val"]
    x_va_u, x_va_t, y_va = featurize_split(val_recs, vocab, use_official_domain=False)
    val_ai_probs = _predict_batched(model, x_va_u, x_va_t, batch_size=1024)
    val_ds = np.array([r["dataset"] for r in val_recs])
    mask_tranco = val_ds == "tranco"

    det = ScamDetector({})
    n_val = len(val_recs)
    rule_scores = np.zeros((n_val,), dtype=np.float32)
    is_trusted_non_sh = np.zeros((n_val,), dtype=bool)
    is_path_sh = np.zeros((n_val,), dtype=bool)

    for i, rec in enumerate(val_recs):
        raw = rec["raw_url"]
        host = normalize_domain(raw)
        sh_flag = bool(det._matched_shared_hosting(host))
        is_path_sh[i] = det._is_path_based_shared_hosting(host)
        is_trusted_non_sh[i] = bool(det._is_trusted_domain(host) and not sh_flag)
        r_score, _ = det._domain_risk(raw)
        rule_scores[i] = float(r_score)

    print("\nVALIDATION THRESHOLD SWEEP (PhishVN + PhiUSIIL val + 6,000 Tranco val, n=%d):" % n_val)
    print(f"{'tau_ai':>6s} | {'TP':>6s} | {'FP':>5s} | {'Prec':>7s} | {'Rec':>7s} | {'F1':>7s} | {'ValFPR':>6s} | {'TrancoFP':>8s} | {'TrancoFPR':>9s}")
    print("-" * 86)

    sweep_rows = []
    chosen_tau = None
    best_f1_under_3 = -1.0
    for tau in (0.40, 0.45, 0.50, 0.55, 0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90):
        comb_preds = (
            (~is_trusted_non_sh)
            & ((rule_scores >= 40.0) | ((~is_path_sh) & (val_ai_probs >= tau)))
        ).astype(np.float32)
        m_all = eval_binary(comb_preds, y_va, threshold=0.5)
        tr_fp = int(np.sum(comb_preds[mask_tranco] >= 0.5))
        tr_n = int(np.sum(mask_tranco))
        tr_fpr = tr_fp / max(1, tr_n)
        ok = (m_all["fpr"] <= 0.03) and (tr_fpr <= 0.03)
        if ok and m_all["f1"] > best_f1_under_3:
            best_f1_under_3 = m_all["f1"]
            chosen_tau = tau
        mark = " <-- OK<=3%" if ok else ""
        print(
            f"{tau:6.2f} | {m_all['tp']:6d} | {m_all['fp']:5d} | "
            f"{m_all['precision']*100:6.2f}% | {m_all['recall']*100:6.2f}% | {m_all['f1']*100:6.2f}% | "
            f"{m_all['fpr']*100:5.2f}% | {tr_fp:4d}/{tr_n:4d} | {tr_fpr*100:8.2f}%{mark}"
        )
        sweep_rows.append({
            "tau_ai": tau,
            "val_all": m_all,
            "val_tranco_fp": tr_fp,
            "val_tranco_n": tr_n,
            "val_tranco_fpr": round(tr_fpr, 4),
            "meets_both_fpr_le_3pct": ok,
        })

    # Benchmark pure-NumPy inference speed on val
    clf = DLPhishingClassifier(weights_path=str(WEIGHTS_PATH), vocab_path=str(VOCAB_PATH))
    t0 = time.perf_counter()
    for i in range(100):
        clf.predict(val_recs[i]["raw_url"])
    avg_ms = ((time.perf_counter() - t0) / 100.0) * 1000.0

    summary = {
        "seed": args.seed,
        "epochs": args.epochs,
        "vocab_size": len(vocab),
        "tranco_meta": tranco_meta,
        "excluded_counts": {
            "existing_phishvn_phiusiil_roots": len(existing_roots),
            "seen_tranco_odd_roots": len(seen_odd),
            "seen_tranco_even_roots": len(seen_even),
            "seen_openphish_roots": len(seen_openphish),
            "total_excluded_roots": len(excluded_all),
        },
        "augmented_counts": {
            "train_total": len(aug_splits["train"]),
            "train_benign": sum(1 for r in aug_splits["train"] if r["label"] == 0),
            "train_phishing": sum(1 for r in aug_splits["train"] if r["label"] == 1),
            "val_total": len(aug_splits["val"]),
            "val_benign": sum(1 for r in aug_splits["val"] if r["label"] == 0),
            "val_phishing": sum(1 for r in aug_splits["val"] if r["label"] == 1),
        },
        "val_threshold_sweep": sweep_rows,
        "chosen_tau_ai_on_val": chosen_tau,
        "exported_weights_sha256": sha256_file(WEIGHTS_PATH),
        "exported_vocab_sha256": sha256_file(VOCAB_PATH),
        "numpy_avg_ms_100runs": round(avg_ms, 3),
        "elapsed_sec": round(time.perf_counter() - t_start, 2),
    }
    SUMMARY_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(SUMMARY_PATH, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, ensure_ascii=False, indent=2)

    print(f"\n  => Chosen tau_ai strictly on validation (both val_all & val_tranco FPR <= 3%): {chosen_tau}")
    print(f"  => Exported weights SHA-256: {summary['exported_weights_sha256']}")
    print(f"  => Exported vocab   SHA-256: {summary['exported_vocab_sha256']}")
    print(f"  => NumPy latency: {avg_ms:.3f} ms / URL")
    print(f"  => Saved summary: {SUMMARY_PATH}")


if __name__ == "__main__":
    main()
