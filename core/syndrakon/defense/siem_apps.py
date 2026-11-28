"""
Advanced SIEM apps — BTL2 "Analysis and Hunting (Search & Reporting)" and
"(ThreatHunting App)".

* **SearchApp** — a small Splunk-like query over the event store: field filters,
  stats/top aggregations, and a compact report.
* **HuntingApp** — runs a library of hunts across one or many hosts' stores and
  summarizes the hits (the ThreatHunting-app workflow).
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from .hunt import HUNT_LIBRARY, Hunt, run_hunt
from .models import Event
from .siem import EventStore


def _parse_query(query: str) -> tuple[str | None, dict]:
    """'source=web url=admin' → ('web', {'url': 'admin'}). Substring match."""
    source = None
    filters: dict = {}
    for tok in query.split():
        if "=" not in tok:
            continue
        k, v = tok.split("=", 1)
        if k in ("source", "sourcetype"):
            source = v
        else:
            filters[k] = v
    return source, filters


@dataclass
class SearchApp:
    store: EventStore

    def search(self, query: str) -> list[Event]:
        source, filters = _parse_query(query)
        return self.store.query(source=source, **filters)

    def stats(self, by_field: str, query: str = "") -> Counter:
        events = self.search(query) if query else self.store.query()
        return Counter(str(e.fields.get(by_field, "∅")) for e in events)

    def top(self, by_field: str, n: int = 5, query: str = "") -> list[tuple[str, int]]:
        return self.stats(by_field, query).most_common(n)

    def report(self, by_field: str, query: str = "") -> str:
        lines = [f"# Recherche SIEM — `{query or '*'}` par {by_field}\n"]
        for value, count in self.top(by_field, 10, query):
            lines.append(f"- {value} : {count}")
        return "\n".join(lines)


@dataclass
class HuntingApp:
    hunts: list[Hunt] = field(default_factory=lambda: list(HUNT_LIBRARY))

    def run_all(self, store: EventStore) -> dict[str, int]:
        """{hunt hypothesis: number of matches} for every hunt in the library."""
        out = {}
        for h in self.hunts:
            res = run_hunt(store, h)
            if res.found:
                out[h.hypothesis] = len(res.matches)
        return out

    def run_fleet(self, stores: dict[str, EventStore]) -> dict[str, dict]:
        """{host: {hypothesis: matches}} across many hosts."""
        return {host: self.run_all(store) for host, store in stores.items()
                if self.run_all(store)}
