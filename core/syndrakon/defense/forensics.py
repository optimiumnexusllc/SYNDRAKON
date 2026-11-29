"""
Digital forensics triage — BTL1 "Digital Forensics".

Pure-Python building blocks for host triage: a super-timeline from file records
(MAC times), known-good/known-bad hash-set matching, and suspicious-location /
double-extension flagging. Feed it file records collected from the host (or a
mounted image).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

_SUSPECT_DIRS = ("/temp/", "/tmp/", "/appdata/", "/programdata/", "/downloads/",
                 "/public/", "/perflogs/")
_EXEC_EXT = (".exe", ".dll", ".scr", ".ps1", ".bat", ".vbs", ".js", ".jar", ".lnk")


@dataclass
class HashSet:
    known_good: set = field(default_factory=set)
    known_bad: set = field(default_factory=set)

    def verdict(self, sha256: str) -> str:
        h = sha256.lower()
        if h in self.known_bad:
            return "malicious"
        if h in self.known_good:
            return "known-good"
        return "unknown"


@dataclass
class TimelineEntry:
    ts: datetime
    action: str          # "modified" | "accessed" | "changed" | "created"
    path: str
    extra: dict = field(default_factory=dict)


def build_timeline(records: list[dict]) -> list[TimelineEntry]:
    """
    records: [{path, mtime, atime, ctime, crtime}] (datetimes). Produces one
    entry per timestamp, sorted — the classic forensic super-timeline.
    """
    out: list[TimelineEntry] = []
    for r in records:
        for key, action in (("mtime", "modified"), ("atime", "accessed"),
                            ("ctime", "changed"), ("crtime", "created")):
            ts = r.get(key)
            if ts is not None:
                out.append(TimelineEntry(ts=ts, action=action, path=r["path"]))
    out.sort(key=lambda e: e.ts)
    return out


@dataclass
class ArtifactFlag:
    path: str
    reasons: list[str]
    hash_verdict: str = "unknown"


def triage_files(records: list[dict], hashset: HashSet | None = None) -> list[ArtifactFlag]:
    """records: [{path, sha256?}]. Flags suspicious files for analyst review."""
    flags: list[ArtifactFlag] = []
    for r in records:
        path = r.get("path", "")
        low = path.lower().replace("\\", "/")
        reasons = []
        if any(d in low for d in _SUSPECT_DIRS) and low.endswith(_EXEC_EXT):
            reasons.append("exécutable dans un dossier suspect")
        # double extension (invoice.pdf.exe)
        parts = low.rsplit("/", 1)[-1].split(".")
        if len(parts) >= 3 and f".{parts[-1]}" in _EXEC_EXT and f".{parts[-2]}" not in _EXEC_EXT:
            reasons.append("double extension")
        verdict = hashset.verdict(r["sha256"]) if hashset and r.get("sha256") else "unknown"
        if verdict == "malicious":
            reasons.append("hash connu malveillant")
        if reasons:
            flags.append(ArtifactFlag(path=path, reasons=reasons, hash_verdict=verdict))
    return flags
