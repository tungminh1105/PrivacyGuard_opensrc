"""Regression tests for the Upgrade 2 evidence-integrity changes.

These tests deliberately do not execute the real network simulator.  They
exercise the producer path that writes synthetic rows and the store default
that previously mislabelled them as authentic Sysmon telemetry.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from core.store import EventStore
from eval.dataset import DatasetGenerator


def _event(source: str | None = None) -> dict:
    ev = {
        "ts": 100.0,
        "pid": 1234,
        "ppid": None,
        "proc_key": "{test-proc}",
        "type": "file_create",
        "path": "C:\\Users\\test\\Documents\\hop_dong.docx",
        "nbytes": 0,
    }
    if source is not None:
        ev["source"] = source
    return ev


def test_store_default_source_is_unknown(tmp_path: Path) -> None:
    db = tmp_path / "events.db"
    store = EventStore(db_path=str(db))
    store.insert_events_batch([_event()])
    store.close()

    conn = sqlite3.connect(db)
    source = conn.execute("SELECT source FROM events").fetchone()[0]
    conn.close()
    assert source == "unknown"


def test_store_preserves_explicit_source(tmp_path: Path) -> None:
    db = tmp_path / "events.db"
    store = EventStore(db_path=str(db))
    store.insert_events_batch([_event("simulator"), _event("sysmon")])
    store.close()

    conn = sqlite3.connect(db)
    sources = [r[0] for r in conn.execute("SELECT source FROM events ORDER BY source")]
    conn.close()
    assert sources == ["simulator", "sysmon"]


def test_simulator_producer_tags_every_row(tmp_path: Path, monkeypatch) -> None:
    """All rows produced by DatasetGenerator.run_simulations must be simulator rows."""

    class FakeReceiver:
        def __init__(self, **kwargs):
            pass

        def start(self) -> None:
            pass

        def stop(self) -> None:
            pass

    class FakeRunner:
        def __init__(self, **kwargs):
            pass

        def run_scenario(self, sc_id: int):
            return (1 if sc_id <= 6 else 0), 2048

    monkeypatch.setattr("eval.dataset.ReceiverServer", FakeReceiver)
    monkeypatch.setattr("eval.dataset.ScenarioRunner", FakeRunner)

    docs = tmp_path / "FakeDocuments"
    docs.mkdir()
    (docs / "hop_dong.docx").write_bytes(b"fake")
    cloud = tmp_path / "fake_cloud"
    cloud.mkdir()

    db = tmp_path / "sim.db"
    gt = tmp_path / "ground_truth.csv"
    gen = DatasetGenerator(
        db_path=str(db),
        gt_path=str(gt),
        fake_docs_dir=str(docs),
        fake_cloud_dir=str(cloud),
        seed=7,
    )
    monkeypatch.setattr(gen, "ensure_prerequisites", lambda: None)

    gen.run_simulations(runs_per_scenario=1)

    conn = sqlite3.connect(db)
    total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    by_source = dict(conn.execute("SELECT source, COUNT(*) FROM events GROUP BY source"))
    conn.close()

    assert total > 0
    assert by_source == {"simulator": total}
    assert "sysmon" not in by_source
