"""Shared helpers for adapters (subprocess, HTTP, vendored-path resolution)."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path


def vendor_root() -> Path:
    """Racine des sous-modules moteurs, résolue dynamiquement (SYNDRAKON_VENDOR)."""
    return Path(os.environ.get("SYNDRAKON_VENDOR", "vendor")).resolve()


# rétro-compat : certains appels historiques importent VENDOR_ROOT
VENDOR_ROOT = vendor_root()


def vendored(name: str) -> Path:
    """Path to a vendored submodule, e.g. vendored('talon')."""
    return vendor_root() / name


def have(binary: str) -> bool:
    return shutil.which(binary) is not None


def run_cmd(cmd: list[str], *, cwd: Path | None = None, timeout: int = 3600) -> tuple[int, str]:
    """Run a command, return (exit_code, combined_output). Never raises on non-zero."""
    try:
        p = subprocess.run(
            cmd, cwd=str(cwd) if cwd else None, timeout=timeout,
            capture_output=True, text=True,
        )
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except FileNotFoundError:
        return 127, f"not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"timeout after {timeout}s: {' '.join(cmd)}"
