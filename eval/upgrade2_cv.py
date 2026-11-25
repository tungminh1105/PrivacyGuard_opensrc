"""Group-aware cross-validation for PrivacyGuard Upgrade 2.

This is intentionally separate from run_experiments.py so the legacy
single-split numbers remain reproducible.  It consumes the cached labelled
window set produced by scripts/export_upgrade2_dataset.py and evaluates all
three detectors with run/date-grouped folds.

Rules:
- A group is a simulator run_id, or system_<UTC-day> for real benign windows.
- A group never appears in more than one of train/val/test in a fold.
- Training contains benign windows only.
- The scaler and threshold are fitted/calibrated inside each fold.
"""

from __future__ import annotations

import argparse
import csv
import json
import pickle
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np
from sklearn.model_selection import GroupKFold, GroupShuffleSplit

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from eval.metrics import compute_binary_metrics
from models.autoencoder import AutoencoderDetector
from models.iforest import IsolationForestDetector
from models.rules import RuleBasedDetector

METRIC_KEYS = [
    "precision",
    "recall",
    "f1",
    "fpr",
    "pr_auc",
    "roc_auc",
    "tp",
    "fp",
    "tn",
    "fn",
]


def _load(path: Path) -> Dict[str, Any]:
    with path.open("rb") as f:
        return pickle.load(f)


def _subset_indices(groups: List[str], selected: set[str]) -> np.ndarray:
    return np.asarray([i for i, g in enumerate(groups) if g in selected], dtype=int)


def _split_train_val_groups(
    trainval_groups: List[str], seed: int
) -> Tuple[set[str], set[str]]:
    """Split groups into train/val while keeping at least one benign group in val."""
    if len(trainval_groups) < 2:
        return set(trainval_groups), set()
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=seed)
    dummy_X = np.zeros((len(trainval_groups), 1))
    _, val_idx = next(splitter.split(dummy_X, groups=trainval_groups))
    val = {trainval_groups[i] for i in val_idx}
    train = set(trainval_groups) - val
    if not train:
        train, val = val, train
    return train, val


def _build_models(seed: int) -> Dict[str, Any]:
    return {
        "RuleBased": RuleBasedDetector(threshold=0.5),
        "IsolationForest": IsolationForestDetector(n_estimators=200, random_state=seed),
        "Autoencoder": AutoencoderDetector(
            layer_dims=[17, 8, 4, 8, 17],
            epochs=60,
            batch_size=32,
            lr=1e-3,
            quantile_threshold=95.0,
        ),
    }


def _fit_and_score(
    models: Dict[str, Any],
    X_train: np.ndarray,
    X_val_benign: np.ndarray,
    X_test: np.ndarray,
    y_train: np.ndarray,
    y_test: np.ndarray,
) -> Dict[str, Dict[str, float]]:
    out: Dict[str, Dict[str, float]] = {}
    for name, model in models.items():
        if name == "Autoencoder":
            model.fit(X_train, y_train, X_val=X_val_benign if len(X_val_benign) else X_train)
            model.set_threshold(0.5)
        elif name == "RuleBased":
            model.fit(X_train, y_train)
            model.set_threshold(0.5)
        else:
            model.fit(X_train, y_train)
            if len(X_val_benign):
                val_scores = model.score(X_val_benign)
                model.set_threshold(float(np.percentile(val_scores, 95)))

        scores = model.score(X_test)
        preds = model.predict(X_test)
        metrics = compute_binary_metrics(y_test, preds, scores)
        metrics["threshold"] = float(model.threshold)
        out[name] = metrics
    return out


def run_cv(
    data_path: Path,
    out_dir: Path,
    folds: int = 5,
    seed: int = 42,
) -> Dict[str, Any]:
    data = _load(data_path)
    X = np.asarray(data["X"], dtype=float)
    y = np.asarray(data["y"], dtype=int)
    groups = [str(g) for g in data["groups"]]
    unique_groups = sorted(set(groups))

    if len(unique_groups) < folds:
        raise ValueError(f"Only {len(unique_groups)} groups for {folds} folds")

    out_dir.mkdir(parents=True, exist_ok=True)
    gkf = GroupKFold(n_splits=folds)
    per_fold: List[Dict[str, Any]] = []
    all_test_rows: Dict[str, List[Tuple[np.ndarray, np.ndarray, np.ndarray]]] = {
        k: [] for k in ("RuleBased", "IsolationForest", "Autoencoder")
    }

    dummy_X = np.zeros((len(groups), 1))
    for fold_idx, (trainval_idx, test_idx) in enumerate(gkf.split(dummy_X, y, groups=groups), start=1):
        trainval_groups = [groups[i] for i in trainval_idx]
        test_groups = {groups[i] for i in test_idx}
        train_groups, val_groups = _split_train_val_groups(
            trainval_groups, seed + fold_idx
        )

        train_idx = _subset_indices(groups, train_groups)
        val_idx = _subset_indices(groups, val_groups)
        test_idx = _subset_indices(groups, test_groups)

        # Training is benign-only, as required by the one-class evaluation.
        train_idx = np.asarray([i for i in train_idx if y[i] == 0], dtype=int)
        val_benign_idx = np.asarray([i for i in val_idx if y[i] == 0], dtype=int)
        if len(train_idx) == 0 or len(test_idx) == 0 or len(val_benign_idx) == 0:
            print(f"fold {fold_idx}: skipped (train={len(train_idx)}, val_benign={len(val_benign_idx)}, test={len(test_idx)})")
            continue

        X_train, y_train = X[train_idx], y[train_idx]
        X_val_benign = X[val_benign_idx]
        X_test, y_test = X[test_idx], y[test_idx]
        leak_test = int((y_test == 1).sum())

        models = _build_models(seed + fold_idx)
        metrics = _fit_and_score(
            models, X_train, X_val_benign, X_test, y_train, y_test
        )

        row: Dict[str, Any] = {
            "fold": fold_idx,
            "train_n": int(len(train_idx)),
            "train_groups": int(len(train_groups)),
            "val_groups": int(len(val_groups)),
            "test_n": int(len(test_idx)),
            "test_leak": leak_test,
            "test_benign": int((y_test == 0).sum()),
        }
        for name, m in metrics.items():
            for key in METRIC_KEYS:
                row[f"{name}_{key}"] = m[key]
            row[f"{name}_threshold"] = m["threshold"]
            all_test_rows[name].append(
                (y_test, models[name].predict(X_test), models[name].score(X_test))
            )
        per_fold.append(row)

    if not per_fold:
        raise RuntimeError("No fold produced a valid train/val/test split")

    summary: Dict[str, Any] = {"folds": len(per_fold), "seed": seed, "data": str(data_path)}
    for name in ("RuleBased", "IsolationForest", "Autoencoder"):
        summary[name] = {}
        for key in METRIC_KEYS:
            vals = [float(r[f"{name}_{key}"]) for r in per_fold]
            summary[name][key] = {"mean": float(np.mean(vals)), "std": float(np.std(vals, ddof=1)) if len(vals) > 1 else 0.0}

        # Pooled test predictions across folds (not a replacement for per-fold
        # reporting, but useful as a single judge-facing number).
        ys = np.concatenate([a for a, _, _ in all_test_rows[name]])
        ps = np.concatenate([b for _, b, _ in all_test_rows[name]])
        ss = np.concatenate([c for _, _, c in all_test_rows[name]])
        summary[name]["pooled"] = compute_binary_metrics(ys, ps, ss)

    with (out_dir / "cv_per_fold.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(per_fold[0].keys()))
        writer.writeheader()
        writer.writerows(per_fold)

    with (out_dir / "cv_summary.json").open("w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)

    with (out_dir / "cv_summary.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["detector", "metric", "mean", "std", "pooled"])
        for name in ("RuleBased", "IsolationForest", "Autoencoder"):
            for key in METRIC_KEYS:
                writer.writerow([
                    name,
                    key,
                    round(summary[name][key]["mean"], 4),
                    round(summary[name][key]["std"], 4),
                    round(float(summary[name]["pooled"][key]), 4),
                ])

    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Upgrade 2 grouped cross-validation")
    parser.add_argument("--data", default=r"D:\PrivacyGuard_Upgrade2_20261125\dataset_all.pkl")
    parser.add_argument("--out", default=r"D:\PrivacyGuard_Upgrade2_20261125\results\cv")
    parser.add_argument("--folds", type=int, default=5)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    run_cv(Path(args.data), Path(args.out), folds=args.folds, seed=args.seed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
