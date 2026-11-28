"""
syndrakon.safety.audit
======================

Append-only audit log — every scope decision, approval verdict and engine
dispatch is recorded as one JSON line. For an authorized engagement this is the
evidence trail: what was attempted, against what, and who approved it.
"""
from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from pathlib import Path


class AuditLog:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, event: str, **fields) -> None:
        entry = {"ts": datetime.now(UTC).isoformat(), "event": event, **fields}
        line = json.dumps(entry, ensure_ascii=False)
        if self.path is None:
            return
        with self._lock:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
