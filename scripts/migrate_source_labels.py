"""Relabel legacy simulator rows without touching event payloads.

Before Upgrade 2, DatasetGenerator wrote simulator events without a source and
EventStore defaulted them to ``sysmon``.  This script repairs only the
provenance column for rows whose proc_key is the simulator namespace.

Usage:
    python scripts/migrate_source_labels.py --db data/privacyguard.db --dry-run
    python scripts/migrate_source_labels.py --db data/privacyguard.db --apply
"""

from __future__ import annotations

import argparse
import sqlite3
import sys


SIM_PATTERN = "{sim-%"


def migrate(db_path: str, apply: bool) -> int:
    conn = sqlite3.connect(db_path)
    try:
        before = dict(
            conn.execute(
                "SELECT source, COUNT(*) FROM events WHERE proc_key LIKE ? GROUP BY source",
                (SIM_PATTERN,),
            ).fetchall()
        )
        total = conn.execute(
            "SELECT COUNT(*) FROM events WHERE proc_key LIKE ?", (SIM_PATTERN,)
        ).fetchone()[0]

        print(f"db={db_path}")
        print(f"simulator_namespace_rows={total}")
        print(f"source_before={before}")

        if not apply:
            print("dry-run: no rows changed")
            return 0

        with conn:
            changed = conn.execute(
                "UPDATE events SET source='simulator' "
                "WHERE proc_key LIKE ? AND COALESCE(source, '') <> 'simulator'",
                (SIM_PATTERN,),
            ).rowcount

        after = dict(
            conn.execute(
                "SELECT source, COUNT(*) FROM events WHERE proc_key LIKE ? GROUP BY source",
                (SIM_PATTERN,),
            ).fetchall()
        )
        print(f"rows_changed={changed}")
        print(f"source_after={after}")
        if after != {"simulator": total}:
            print("ERROR: simulator rows are not fully relabelled", file=sys.stderr)
            return 2
        return 0
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default="data/privacyguard.db")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--dry-run", action="store_true")
    group.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    return migrate(args.db, apply=args.apply)


if __name__ == "__main__":
    raise SystemExit(main())
