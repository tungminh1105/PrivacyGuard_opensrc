"""Reproducible 3-seed benchmark comparing Rules-only, AI-only, and Combined
on the frozen PhishVN v3.1.1 + PhiUSIIL UCI 967 test split (zero root-domain overlap).

Usage:
    python scripts/eval_phishing_benchmark.py --seeds 42 100 2026 --epochs 8
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.scam_detector import ScamDetector, normalize_domain
from scripts.train_phishing_dl import (
    _predict_batched,
    build_vocab,
    eval_binary,
    featurize_split,
    load_real_datasets,
    train_single_run,
)

RESULTS_DIR = PROJECT_ROOT / "results"
METRICS_CSV = RESULTS_DIR / "eval_3seed_metrics.csv"
ERRORS_CSV = RESULTS_DIR / "eval_20_errors.csv"
SUMMARY_JSON = RESULTS_DIR / "eval_3seed_summary.json"


def defang(url: str) -> str:
    return (url or "").replace(".", "[.]").replace("http://", "hxxp://").replace("https://", "hxxps://")


def eval_predictions(preds: np.ndarray, y_true: np.ndarray, ds_names: np.ndarray) -> Dict[str, Dict[str, Any]]:
    probs_f = preds.astype(np.float32)
    mask_pvn = ds_names == "phishvn"
    mask_phi = ds_names == "phiusiil"
    return {
        "all": eval_binary(probs_f, y_true, threshold=0.5),
        "phishvn": eval_binary(probs_f[mask_pvn], y_true[mask_pvn], threshold=0.5),
        "phiusiil": eval_binary(probs_f[mask_phi], y_true[mask_phi], threshold=0.5),
    }


def aggregate_runs(runs: List[Dict[str, Dict[str, Any]]]) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for subset in ("all", "phishvn", "phiusiil"):
        sub_out: Dict[str, Any] = {"n": runs[0][subset]["n"]}
        for key in ("tp", "fp", "tn", "fn", "accuracy", "precision", "recall", "f1", "fpr"):
            vals = np.array([r[subset][key] for r in runs], dtype=np.float64)
            sub_out[f"{key}_mean"] = round(float(np.mean(vals)), 4)
            sub_out[f"{key}_std"] = round(float(np.std(vals, ddof=0)), 4)
        out[subset] = sub_out
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="3-seed frozen test evaluation (Rules vs AI vs Combined)")
    parser.add_argument("--seeds", type=int, nargs="+", default=[42, 100, 2026])
    parser.add_argument("--epochs", type=int, default=8)
    parser.add_argument("--batch-size", type=int, default=512)
    args = parser.parse_args()

    t_start = time.perf_counter()
    # Fixed split seed=42 so all 3 model seeds are evaluated on the exact same test set
    splits, meta = load_real_datasets(seed=42)
    vocab = build_vocab([r["canon_url"] for r in splits["train"]])

    test_recs = splits["test"]
    y_te = np.array([r["label"] for r in test_recs], dtype=np.float32)
    ds_te = np.array([r["dataset"] for r in test_recs])
    x_te_u, x_te_t, _ = featurize_split(test_recs, vocab, use_official_domain=False)

    # Precompute deterministic rule scores and host flags once on test set
    det = ScamDetector({})
    rule_scores = np.zeros((len(test_recs),), dtype=np.float32)
    is_trusted_non_sh = np.zeros((len(test_recs),), dtype=bool)
    is_sh = np.zeros((len(test_recs),), dtype=bool)
    rule_reasons_list: List[str] = []

    for i, rec in enumerate(test_recs):
        raw = rec["raw_url"]
        host = normalize_domain(raw)
        sh_flag = bool(det._matched_shared_hosting(host))
        is_sh[i] = sh_flag
        is_trusted_non_sh[i] = bool(det._is_trusted_domain(host) and not sh_flag)
        r_score, r_reasons = det._domain_risk(raw)
        rule_scores[i] = float(r_score)
        rule_reasons_list.append("; ".join(r_reasons[:2]))

    rules_preds = (rule_scores >= det.alert_threshold).astype(np.int32)
    rules_eval = eval_predictions(rules_preds, y_te, ds_te)

    ai_runs: List[Dict[str, Dict[str, Any]]] = []
    comb_runs: List[Dict[str, Dict[str, Any]]] = []
    per_seed_records: List[Dict[str, Any]] = []
    error_rows: List[Dict[str, Any]] = []

    for idx_s, seed in enumerate(args.seeds):
        model, _ = train_single_run(
            splits,
            vocab,
            use_official_domain=False,
            epochs=args.epochs,
            batch_size=args.batch_size,
            seed=seed,
        )
        ai_probs = _predict_batched(model, x_te_u, x_te_t, batch_size=1024)
        ai_preds = (ai_probs >= 0.5).astype(np.int32)

        # Exact runtime combined logic from ScamDetector.analyze_url()
        ai_scores_100 = ai_probs * 100.0
        comb_scores = np.where(
            is_trusted_non_sh,
            0.0,
            np.where(is_sh, rule_scores, np.maximum(ai_scores_100, rule_scores)),
        )
        comb_preds = (
            (comb_scores >= det.alert_threshold)
            | ((~is_trusted_non_sh) & (~is_sh) & (ai_probs >= 0.5))
        ).astype(np.int32)

        ai_ev = eval_predictions(ai_preds, y_te, ds_te)
        comb_ev = eval_predictions(comb_preds, y_te, ds_te)
        ai_runs.append(ai_ev)
        comb_runs.append(comb_ev)
        per_seed_records.append({"seed": seed, "ai_only": ai_ev, "combined": comb_ev})

        # Collect 20 error examples (10 FP + 10 FN) from the first seed (Combined)
        if idx_s == 0:
            fp_idx = np.where((comb_preds == 1) & (y_te.astype(np.int32) == 0))[0]
            fn_idx = np.where((comb_preds == 0) & (y_te.astype(np.int32) == 1))[0]
            # Pick deterministic spread across both datasets
            fp_pick = fp_idx[:10]
            fn_pick = fn_idx[:10]
            for kind, indices in (("FP", fp_pick), ("FN", fn_pick)):
                for i in indices:
                    error_rows.append({
                        "error_type": kind,
                        "dataset": str(ds_te[i]),
                        "true_label": int(y_te[i]),
                        "pred_combined": int(comb_preds[i]),
                        "ai_prob": round(float(ai_probs[i]), 4),
                        "rule_score": round(float(rule_scores[i]), 1),
                        "combined_score": round(float(comb_scores[i]), 1),
                        "rule_reasons": rule_reasons_list[i],
                        "url_defanged": defang(test_recs[i]["raw_url"]),
                    })

    summary = {
        "seeds": args.seeds,
        "epochs": args.epochs,
        "test_counts": {
            "all": int(len(y_te)),
            "phishvn": int(np.sum(ds_te == "phishvn")),
            "phiusiil": int(np.sum(ds_te == "phiusiil")),
        },
        "rules_only": aggregate_runs([rules_eval]),
        "ai_only": aggregate_runs(ai_runs),
        "combined": aggregate_runs(comb_runs),
        "per_seed": per_seed_records,
        "elapsed_sec": round(time.perf_counter() - t_start, 2),
    }

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    with open(SUMMARY_JSON, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, ensure_ascii=False, indent=2)

    # Write flat CSV for easy Excel / chart verification
    with open(METRICS_CSV, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow([
            "method", "seed", "subset", "n",
            "tp", "fp", "tn", "fn",
            "accuracy", "precision", "recall", "f1", "fpr",
        ])
        for subset in ("all", "phishvn", "phiusiil"):
            m = rules_eval[subset]
            writer.writerow([
                "rules_only", "deterministic", subset, m["n"],
                m["tp"], m["fp"], m["tn"], m["fn"],
                m["accuracy"], m["precision"], m["recall"], m["f1"], m["fpr"],
            ])
        for rec in per_seed_records:
            for method in ("ai_only", "combined"):
                for subset in ("all", "phishvn", "phiusiil"):
                    m = rec[method][subset]
                    writer.writerow([
                        method, rec["seed"], subset, m["n"],
                        m["tp"], m["fp"], m["tn"], m["fn"],
                        m["accuracy"], m["precision"], m["recall"], m["f1"], m["fpr"],
                    ])
        for method in ("rules_only", "ai_only", "combined"):
            for subset in ("all", "phishvn", "phiusiil"):
                a = summary[method][subset]
                writer.writerow([
                    f"{method}_mean_std", "3seeds" if method != "rules_only" else "deterministic", subset, a["n"],
                    f"{a['tp_mean']:.1f}+-{a['tp_std']:.1f}",
                    f"{a['fp_mean']:.1f}+-{a['fp_std']:.1f}",
                    f"{a['tn_mean']:.1f}+-{a['tn_std']:.1f}",
                    f"{a['fn_mean']:.1f}+-{a['fn_std']:.1f}",
                    f"{a['accuracy_mean']*100:.2f}%+-{a['accuracy_std']*100:.2f}%",
                    f"{a['precision_mean']*100:.2f}%+-{a['precision_std']*100:.2f}%",
                    f"{a['recall_mean']*100:.2f}%+-{a['recall_std']*100:.2f}%",
                    f"{a['f1_mean']*100:.2f}%+-{a['f1_std']*100:.2f}%",
                    f"{a['fpr_mean']*100:.2f}%+-{a['fpr_std']*100:.2f}%",
                ])

    with open(ERRORS_CSV, "w", newline="", encoding="utf-8") as fh:
        fieldnames = [
            "error_type", "dataset", "true_label", "pred_combined",
            "ai_prob", "rule_score", "combined_score", "rule_reasons", "url_defanged",
        ]
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(error_rows)

    print("\n" + "=" * 78)
    print(f"  FROZEN TEST SET 3-SEED BENCHMARK (seeds={args.seeds}, n={len(y_te)})")
    print("=" * 78)
    for method in ("rules_only", "ai_only", "combined"):
        print(f"\n[{method.upper()}]")
        for subset in ("all", "phishvn", "phiusiil"):
            a = summary[method][subset]
            print(
                f"  {subset:8s} (n={a['n']:5d}): "
                f"TP={a['tp_mean']:.1f}±{a['tp_std']:.1f} FP={a['fp_mean']:.1f}±{a['fp_std']:.1f} "
                f"TN={a['tn_mean']:.1f}±{a['tn_std']:.1f} FN={a['fn_mean']:.1f}±{a['fn_std']:.1f} | "
                f"Prec={a['precision_mean']*100:.2f}±{a['precision_std']*100:.2f}% "
                f"Rec={a['recall_mean']*100:.2f}±{a['recall_std']*100:.2f}% "
                f"F1={a['f1_mean']*100:.2f}±{a['f1_std']*100:.2f}% "
                f"FPR={a['fpr_mean']*100:.2f}±{a['fpr_std']*100:.2f}%"
            )
    print(f"\nSaved: {METRICS_CSV}, {ERRORS_CSV}, {SUMMARY_JSON}")


if __name__ == "__main__":
    main()
