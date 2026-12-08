"""Centralized path resolution module for PrivacyGuard.

Guarantees a single source of truth for repository root and absolute paths across
both source execution and PyInstaller frozen standalone binaries.
"""

from __future__ import annotations

import logging
import os
import shutil
import sqlite3
import sys
from typing import Optional

logger = logging.getLogger(__name__)


def get_project_root() -> str:
    """Resolve the true project root directory containing config.yaml and ui/app.py.

    Handles both source development and PyInstaller frozen executable environments
    (including --onedir in dist/privacyguard/ and --onefile in dist/).
    """
    if getattr(sys, "frozen", False):
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
        candidate = exe_dir
        for _ in range(5):
            # Check for project markers
            has_app = os.path.exists(os.path.join(candidate, "ui", "app.py"))
            has_config = os.path.exists(os.path.join(candidate, "config.yaml"))
            has_venv = os.path.exists(os.path.join(candidate, ".venv"))
            if has_app and (has_config or has_venv):
                return os.path.abspath(candidate)
            parent = os.path.dirname(candidate)
            if parent == candidate:
                break
            candidate = parent

        # Fallback if inside dist/privacyguard or dist
        parent_dir = os.path.dirname(exe_dir)
        if os.path.basename(parent_dir).lower() == "dist":
            return os.path.abspath(os.path.dirname(parent_dir))
        if os.path.basename(exe_dir).lower() == "dist":
            return os.path.abspath(parent_dir)

        return os.path.abspath(exe_dir)

    # In source mode, this file is in <PROJECT_ROOT>/core/paths.py
    core_dir = os.path.dirname(os.path.abspath(__file__))
    return os.path.abspath(os.path.dirname(core_dir))


PROJECT_ROOT: str = get_project_root()


def _is_dir_writable(dir_path: str) -> bool:
    """Return True if we can create and delete a probe file inside dir_path."""
    try:
        os.makedirs(dir_path, exist_ok=True)
        probe = os.path.join(dir_path, f".pg_write_test_{os.getpid()}")
        with open(probe, "w", encoding="ascii") as fh:
            fh.write("ok")
        os.remove(probe)
        return True
    except OSError:
        return False


def get_writable_app_dir() -> str:
    """Return a writable base directory for runtime data/config in frozen mode."""
    if not getattr(sys, "frozen", False):
        return PROJECT_ROOT

    local_data_dir = os.path.join(PROJECT_ROOT, "data")
    if _is_dir_writable(local_data_dir):
        return PROJECT_ROOT

    local_app_data = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    fallback_dir = os.path.join(local_app_data, "PrivacyGuard")
    os.makedirs(os.path.join(fallback_dir, "data"), exist_ok=True)
    return os.path.abspath(fallback_dir)


def resolve_path(p: str) -> str:
    """Resolve any relative path against PROJECT_ROOT (or writable AppData in frozen mode)."""
    if not p:
        return PROJECT_ROOT
    if os.path.isabs(p):
        return os.path.abspath(p)

    norm = p.replace("/", os.sep).lstrip(".\\/")
    if getattr(sys, "frozen", False) and (
        norm == "data" or norm.startswith("data" + os.sep)
    ):
        base = get_writable_app_dir()
        return os.path.abspath(os.path.join(base, norm))

    return os.path.abspath(os.path.join(PROJECT_ROOT, p))


def get_default_db_path() -> str:
    """Return absolute path to the canonical SQLite database."""
    return resolve_path("data/privacyguard.db")


def get_default_config_path() -> str:
    """Return absolute path to config.yaml, copying to writable AppData if needed."""
    bundled = resolve_path("config.yaml")
    if not getattr(sys, "frozen", False):
        return bundled

    meipass = getattr(sys, "_MEIPASS", None)
    source_cfg = bundled if os.path.exists(bundled) else (
        os.path.join(meipass, "config.yaml") if meipass else bundled
    )
    writable_base = get_writable_app_dir()
    if writable_base == PROJECT_ROOT and os.path.exists(source_cfg):
        return os.path.abspath(source_cfg)

    target_cfg = os.path.join(writable_base, "config.yaml")
    if not os.path.exists(target_cfg) and os.path.exists(source_cfg):
        try:
            os.makedirs(writable_base, exist_ok=True)
            shutil.copy2(source_cfg, target_cfg)
        except OSError as exc:
            logger.warning("Could not copy config.yaml to %s: %s", target_cfg, exc)
            return os.path.abspath(source_cfg)
    return os.path.abspath(target_cfg) if os.path.exists(target_cfg) else os.path.abspath(source_cfg)


def cleanup_dist_stray_db() -> Optional[str]:
    """Inspect and safely remove empty stray database created in dist/ directory.

    Safety: ONLY deletes if alerts == 0 and events == 0, and path != canonical DB.
    """
    canonical_db = get_default_db_path()
    stray_candidates = [
        os.path.join(PROJECT_ROOT, "dist", "privacyguard", "data", "privacyguard.db"),
        os.path.join(PROJECT_ROOT, "dist", "data", "privacyguard.db"),
    ]

    for stray_path in stray_candidates:
        abs_stray = os.path.abspath(stray_path)
        if not os.path.exists(abs_stray):
            continue
        if abs_stray.lower() == canonical_db.lower():
            continue

        try:
            conn = sqlite3.connect(abs_stray)
            cur = conn.cursor()
            alerts_count = 0
            events_count = 0
            try:
                cur.execute("SELECT COUNT(*) FROM alerts")
                row = cur.fetchone()
                alerts_count = int(row[0]) if row else 0
            except sqlite3.OperationalError:
                pass

            try:
                cur.execute("SELECT COUNT(*) FROM events")
                row = cur.fetchone()
                events_count = int(row[0]) if row else 0
            except sqlite3.OperationalError:
                pass
            conn.close()

            if alerts_count == 0 and events_count == 0:
                logger.info("[CLEANUP] Removing empty stray DB at: %s", abs_stray)
                for ext in ["", "-wal", "-shm"]:
                    target = abs_stray + ext
                    if os.path.exists(target):
                        try:
                            os.remove(target)
                        except Exception as e:
                            logger.warning("Could not delete %s: %s", target, e)
                # Remove empty data directory if empty
                stray_dir = os.path.dirname(abs_stray)
                try:
                    if os.path.exists(stray_dir) and not os.listdir(stray_dir):
                        os.rmdir(stray_dir)
                except Exception:
                    pass
                return abs_stray
            else:
                logger.warning(
                    "[CLEANUP] Stray DB at %s contains data (alerts=%d, events=%d). Not removing.",
                    abs_stray,
                    alerts_count,
                    events_count,
                )
        except Exception as e:
            logger.warning("[CLEANUP] Error inspecting stray DB at %s: %s", abs_stray, e)

    return None
