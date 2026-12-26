"""Packaging script for PrivacyGuard (builds PrivacyGuard.exe & PrivacyGuard_TestLab.exe).

Usage:
    python build.py [--target all|main|testlab] [--no-clean]
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys


def _run_spec(spec_file: str, project_root: str, dist_dir: str = "dist") -> int:
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        spec_file,
        "--noconfirm",
        "--distpath",
        dist_dir,
    ]
    print(f"\n[*] Building {spec_file}: {' '.join(cmd)}")
    res = subprocess.run(cmd, cwd=project_root)
    return res.returncode


def run_build(target: str = "all", clean: bool = True, dist_dir: str = "dist") -> int:
    project_root = os.path.dirname(os.path.abspath(__file__))

    if clean:
        for folder in ["build", dist_dir]:
            p = os.path.join(project_root, folder)
            if os.path.exists(p):
                print(f"[*] Cleaning {p}...")
                shutil.rmtree(p, ignore_errors=True)

    rc = 0
    if target in ("all", "main"):
        rc = _run_spec("privacyguard.spec", project_root, dist_dir=dist_dir)
        if rc != 0:
            return rc

    if target in ("all", "testlab"):
        rc = _run_spec("test_panel.spec", project_root, dist_dir=dist_dir)
        if rc != 0:
            return rc

    print("\n" + "=" * 60)
    print(f"[+] Build completed into {dist_dir}/!")
    for exe_rel in [
        os.path.join(dist_dir, "ANSV", "ANSV.exe"),
        os.path.join(dist_dir, "ANSV_TestLab", "ANSV_TestLab.exe"),
    ]:
        full = os.path.join(project_root, exe_rel)
        if os.path.exists(full):
            print(f"    - {exe_rel} ({os.path.getsize(full) / (1024 * 1024):.2f} MB)")
    print("=" * 60 + "\n")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="PrivacyGuard Dual-EXE Packaging Script")
    parser.add_argument(
        "--target",
        choices=["all", "main", "testlab"],
        default="all",
        help="Which executable(s) to build (default: all)",
    )
    parser.add_argument(
        "--dist-dir",
        default="dist",
        help="Output distribution directory (default: dist; e.g. dist_caitien)",
    )
    parser.add_argument("--no-clean", action="store_true", help="Do not clean build/dist first")
    args = parser.parse_args()
    sys.exit(run_build(target=args.target, clean=not args.no_clean, dist_dir=args.dist_dir))


if __name__ == "__main__":
    main()
