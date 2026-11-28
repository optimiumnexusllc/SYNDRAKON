"""
syndrakon.defense.hunt
======================

Threat hunting — hypothesis-driven searches over the SIEM event store, each tied
to a MITRE ATT&CK technique. A hunt is a query; running it returns the matching
events and a verdict (found / not found).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .models import Event
from .siem import EventStore


@dataclass
class Hunt:
    hypothesis: str
    technique: str
    source: str | None = None
    filters: dict = field(default_factory=dict)   # field -> substring to match


@dataclass
class HuntResult:
    hunt: Hunt
    matches: list[Event]

    @property
    def found(self) -> bool:
        return len(self.matches) > 0


def run_hunt(store: EventStore, hunt: Hunt) -> HuntResult:
    return HuntResult(hunt=hunt, matches=store.query(source=hunt.source, **hunt.filters))


# A starter hunt library mapped to ATT&CK.
HUNT_LIBRARY: list[Hunt] = [
    Hunt("Accès au service de métadonnées cloud depuis une app web",
         "T1552.005", source="proxy", filters={"url": "169.254.169.254"}),
    Hunt("Tunnel/pivot sortant inhabituel", "T1572", source="edr",
         filters={"process": "chisel"}),
    Hunt("Reconnaissance par scanner automatisé", "T1595", source="web",
         filters={"user_agent": "nuclei"}),
]
