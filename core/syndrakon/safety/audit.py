"""
syndrakon.safety.audit
======================

Tamper-evident, append-only audit log. Every scope decision, approval verdict
and engine dispatch is one JSON line, **hash-chained** to the previous entry:

    hash = sha256(prev_hash + canonical_json(entry_without_hash))

Any edit, reorder or deletion breaks the chain, which :meth:`verify` detects.
For an authorized engagement this is the evidence trail of what was attempted.
"""
from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, datetime
from pathlib import Path

GENESIS = "0" * 64


def _digest(prev: str, entry: dict) -> str:
    payload = prev + json.dumps(entry, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(payload.encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self._prev = self._last_hash()

    def _last_hash(self) -> str:
        if not self.path or not self.path.exists():
            return GENESIS
        last = GENESIS
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    last = json.loads(line)["hash"]
                except (json.JSONDecodeError, KeyError):
                    continue
        return last

    def record(self, event: str, **fields) -> dict:
        entry = {"ts": datetime.now(UTC).isoformat(), "event": event, **fields}
        with self._lock:
            entry["prev"] = self._prev
            entry["hash"] = _digest(self._prev, entry)
            self._prev = entry["hash"]
            if self.path is not None:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return entry

    def verify(self) -> bool:
        """Re-walk the file and confirm the hash chain is intact."""
        if not self.path or not self.path.exists():
            return True
        prev = GENESIS
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            entry = json.loads(line)
            stored = entry.pop("hash", None)
            if entry.get("prev") != prev or _digest(prev, entry) != stored:
                return False
            prev = stored
        return True
