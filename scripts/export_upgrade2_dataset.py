"""Build and cache the labelled window set for Upgrade 2 cross-validation.

The legacy DatasetGenerator.build_dataset() is unchanged.  This script only
serialises dataset["all"] plus metadata so a long extraction is not repeated
for every CV fold.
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
    out_dir = Path(r"D:\PrivacyGuard_Upgrade2_20261125")
    out_dir.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    print(f"[{datetime.now(timezone.utc).isoformat()}] building dataset...", flush=True)
    gen = DatasetGenerator(
        db_path=str(PROJECT_ROOT / "data" / "privacyguard.db"),
        gt_path=str(PROJECT_ROOT / "data" / "ground_truth.csv"),
        seed=42,
    )
    ds = gen.build_dataset(runs_per_scenario=12)
    print(f"[{datetime.now(timezone.utc).isoformat()}] built in {time.time()-t0:.1f}s", flush=True)

    all_data = ds["all"]
    meta = all_data["meta"]
    groups = []
    for m in meta:
        if str(m.get("run_id")) == "system":
            day = datetime.fromtimestamp(float(m.get("t_start", 0.0)), timezone.utc).strftime("%Y-%m-%d")
            groups.append("system_" + day)
        else:
            groups.append(str(m.get("run_id")))
    payload = {
        "X": all_data["X"],
        "y": all_data["y"],
        "meta": meta,
        "groups": groups,
        "legacy_counts": {
            k: {"n": len(ds[k]["y"]), "leak": int((ds[k]["y"] == 1).sum())}
            for k in ("train", "val", "test")
        },
    }
    path = out_dir / "dataset_all.pkl"
    with path.open("wb") as f:
        pickle.dump(payload, f, protocol=pickle.HIGHEST_PROTOCOL)
    summary = {
        "n": int(len(all_data["y"])),
        "leak": int((all_data["y"] == 1).sum()),
        "benign": int((all_data["y"] == 0).sum()),
        "groups": len(set(groups)),
        "system_groups": len({g for g in groups if g.startswith("system_")}),
        "leak_runs": len({m["run_id"] for m in meta if int(m.get("label", 0)) == 1}),
        "legacy_counts": payload["legacy_counts"],
        "path": str(path),
    }
    (out_dir / "logs" / "dataset_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
