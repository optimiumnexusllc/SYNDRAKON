"""
syndrakon.defense.threatintel
==============================

Local threat-intelligence store: hold IOCs, look them up, and enrich entities
seen in events/alerts. Feeds load from a local JSON file so nothing leaves the
perimeter.
"""
from __future__ import annotations

import json
from pathlib import Path

from .models import IOC, IOCType


class ThreatIntel:
    def __init__(self) -> None:
        self._by_value: dict[str, IOC] = {}

    def add(self, ioc: IOC) -> None:
        self._by_value[ioc.value.lower()] = ioc

    def lookup(self, value: str) -> IOC | None:
        return self._by_value.get(value.lower())

    def enrich(self, entities: dict) -> list[IOC]:
        """Return known IOCs among an alert's entities."""
        hits: list[IOC] = []
        for v in entities.values():
            if v is None:
                continue
            ioc = self.lookup(str(v))
            if ioc:
                hits.append(ioc)
        return hits

    def load_feed(self, path: str | Path) -> int:
        """Load a JSON feed: [{"type": "ip", "value": "1.2.3.4", "tags": [...]}]."""
        data = json.loads(Path(path).read_text())
        n = 0
        for row in data:
            try:
                self.add(IOC(type=IOCType(row["type"]), value=row["value"],
                             source=row.get("source", "feed"),
                             tags=list(row.get("tags", []))))
                n += 1
            except (KeyError, ValueError):
                continue
        return n

    def __len__(self) -> int:
        return len(self._by_value)
