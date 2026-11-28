"""
Program-execution hunting — BTL2 "Windows Program Execution".

Frequency and masquerade analysis over process-creation events: rare binaries
(stacking / least-frequency), execution from suspicious locations (Temp,
AppData, ProgramData), and system-process masquerading (e.g. svchost.exe not
from System32). Complements defense.malware.procmon (behavioural rules).
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from ...adapters.base import Severity

_SYSTEM_PROCS = {"svchost.exe", "lsass.exe", "services.exe", "csrss.exe",
                 "wininit.exe", "smss.exe", "explorer.exe"}
_SUSPECT_DIRS = ("/temp/", "/appdata/", "/programdata/", "/tmp/", "/downloads/")


@dataclass
class ExecFinding:
    title: str
    severity: Severity
    technique: str
    image: str


def _base(path: str) -> str:
    return (path or "").replace("\\", "/").split("/")[-1].lower()


def hunt_execution(events: list[dict], *, rare_max: int = 1) -> list[ExecFinding]:
    """Each event: {image, (optional) parent_image}."""
    counts = Counter(_base(e.get("image", "")) for e in events)
    out: list[ExecFinding] = []
    seen_rare = set()

    for e in events:
        path = (e.get("image", "") or "")
        img = _base(path)
        low = path.lower().replace("\\", "/")

        # masquerade: a system process name running from the wrong directory
        if img in _SYSTEM_PROCS and "system32" not in low and "syswow64" not in low:
            out.append(ExecFinding(f"Masquerade probable : {img} hors System32",
                                   Severity.HIGH, "T1036.005", path))
        # execution from a suspicious directory
        if any(d in low for d in _SUSPECT_DIRS):
            out.append(ExecFinding(f"Exécution depuis un dossier suspect : {img}",
                                   Severity.MEDIUM, "T1204", path))
        # rare process (least-frequency stacking)
        if counts[img] <= rare_max and img and img not in seen_rare:
            seen_rare.add(img)
            out.append(ExecFinding(f"Processus rare : {img} ({counts[img]}x)",
                                   Severity.LOW, "T1057", path))
    return out
