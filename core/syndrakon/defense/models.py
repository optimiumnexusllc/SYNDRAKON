"""
syndrakon.defense.models
=========================

Shared data model for the defensive (blue-team) side of SYNDRAKON. Kept
deliberately small: an event, a detection, the alert a detection raises, an
IOC, and an incident case. Severity is reused from the offensive side so a
single scale spans the whole platform.
"""
from __future__ import annotations

import enum
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime

from ..adapters.base import Severity  # shared 5-level scale


def _id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


def _now() -> datetime:
    return datetime.now(UTC)


@dataclass
class Event:
    """One telemetry record ingested into the SIEM (a log line, normalized)."""
    source: str                      # e.g. "web", "edr", "proxy", "auth"
    fields: dict = field(default_factory=dict)
    ts: datetime = field(default_factory=_now)
    id: str = field(default_factory=lambda: _id("evt"))


@dataclass
class Detection:
    """
    A detection rule. ``match`` is a field spec: each key must be present in the
    event's fields; a string value matches by case-insensitive substring, any
    other value by equality. Minimal on purpose — Sigma import comes in tier 2.
    """
    name: str
    match: dict
    severity: Severity = Severity.MEDIUM
    technique: str = ""              # ATT&CK id, e.g. "T1190"
    source: str = ""                # log source this applies to ("" = any)
    description: str = ""
    enabled: bool = True
    id: str = field(default_factory=lambda: _id("det"))

    def matches(self, event: Event) -> bool:
        if not self.enabled:
            return False
        if self.source and event.source != self.source:
            return False
        for key, expected in self.match.items():
            if key not in event.fields:
                return False
            actual = event.fields[key]
            if isinstance(expected, str):
                if expected.lower() not in str(actual).lower():
                    return False
            elif actual != expected:
                return False
        return True


@dataclass
class Alert:
    title: str
    severity: Severity
    detection_id: str
    technique: str = ""
    event_id: str = ""
    entities: dict = field(default_factory=dict)
    ts: datetime = field(default_factory=_now)
    id: str = field(default_factory=lambda: _id("alr"))


class IOCType(enum.Enum):
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    HASH = "hash"
    EMAIL = "email"


@dataclass
class IOC:
    type: IOCType
    value: str
    source: str = ""
    tags: list[str] = field(default_factory=list)


class Phase(enum.IntEnum):
    """PICERL incident-response lifecycle."""
    PREPARATION = 0
    IDENTIFICATION = 1
    CONTAINMENT = 2
    ERADICATION = 3
    RECOVERY = 4
    LESSONS = 5


@dataclass
class IncidentCase:
    title: str
    severity: Severity
    phase: Phase = Phase.IDENTIFICATION
    alerts: list[str] = field(default_factory=list)   # alert ids
    timeline: list[dict] = field(default_factory=list)
    id: str = field(default_factory=lambda: _id("inc"))
    opened_at: datetime = field(default_factory=_now)
    closed: bool = False
