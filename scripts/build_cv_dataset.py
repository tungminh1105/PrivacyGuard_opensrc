"""Generate a fresh, fully populated labelled window set for grouped CV.

The frozen canonical database contains only 840 simulator events, so it cannot
reconstruct all 138 historical runs.  This script runs the safe local simulator
into an isolated directory and caches dataset['all'] for Upgrade 2 CV.  It is a
regenerated synthetic dataset, not a replacement for the frozen 285-window test
results.
"""

from __future__ import annotations

import json
import pickle
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from eval.dataset import DatasetGenerator


def main() -> int:
    root = Path(r"D:\PrivacyGuard_Upgrade2_20261125\cv_dataset")
    root.mkdir(parents=True, exist_ok=True)
    db = root / "sim.db"
    gt = root / "ground_truth.csv"
    docs = root / "FakeDocuments"
    cloud = root / "fake_cloud"

    t0 = time.time()
    print(f"[{datetime.now(timezone.utc).isoformat()}] running simulator...", flush=True)
    gen = DatasetGenerator(
        db_path=str(db),
        gt_path=str(gt),
        fake_docs_dir=str(docs),
        fake_cloud_dir=str(cloud),
        receiver_port=8765,
        scenario5_port=8443,
        seed=42,
    )
    runs = gen.run_simulations(runs_per_scenario=12)
    print(f"[{datetime.now(timezone.utc).isoformat()}] runs={len(runs)} in {time.time()-t0:.1f}s", flush=True)

    print(f"[{datetime.now(timezone.utc).isoformat()}] extracting windows...", flush=True)
    ds = gen.build_dataset(runs_per_scenario=12)
    all_data = ds["all"]
    groups = [str(m["run_id"]) for m in all_data["meta"]]
    payload = {
        "X": all_data["X"],
        "y": all_data["y"],
        "meta": all_data["meta"],
        "groups": groups,
        "legacy_counts": {
            k: {"n": len(ds[k]["y"]), "leak": int((ds[k]["y"] == 1).sum())}
            for k in ("train", "val", "test")
        },
    }
    out = root / "dataset_all.pkl"
    with out.open("wb") as f:
        pickle.dump(payload, f, protocol=pickle.HIGHEST_PROTOCOL)

    summary = {
        "n": int(len(all_data["y"])),
        "leak": int((all_data["y"] == 1).sum()),
        "benign": int((all_data["y"] == 0).sum()),
        "groups": len(set(groups)),
        "legacy_counts": payload["legacy_counts"],
        "path": str(out),
        "duration_sec": round(time.time() - t0, 1),
    }
    (root / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
