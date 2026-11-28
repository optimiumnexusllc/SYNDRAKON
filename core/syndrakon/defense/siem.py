"""
syndrakon.defense.siem
======================

A minimal SIEM: an in-memory event store and a detection engine that runs
registered rules over ingested events and raises alerts. Dependency-free; a
real deployment points the store at an external SIEM behind the same interface.

Ships a small library of built-in detections mapped to MITRE ATT&CK — tuned to
catch the very techniques SYNDRAKON's offensive engines perform, which seeds the
tier-3 purple-team loop (attack → detect → validate).
"""
from __future__ import annotations

from ..adapters.base import Severity
from .models import Alert, Detection, Event


class EventStore:
    def __init__(self) -> None:
        self._events: list[Event] = []

    def ingest(self, event: Event) -> str:
        self._events.append(event)
        return event.id

    def ingest_many(self, events: list[Event]) -> int:
        self._events.extend(events)
        return len(events)

    def query(self, source: str | None = None, **field_filters) -> list[Event]:
        out = []
        for e in self._events:
            if source and e.source != source:
                continue
            if all(str(e.fields.get(k, "")).lower().find(str(v).lower()) >= 0
                   for k, v in field_filters.items()):
                out.append(e)
        return out

    def __len__(self) -> int:
        return len(self._events)


class DetectionEngine:
    def __init__(self, detections: list[Detection] | None = None) -> None:
        self.detections: list[Detection] = list(detections or BUILTIN_DETECTIONS)

    def add(self, detection: Detection) -> None:
        self.detections.append(detection)

    def run(self, events: list[Event]) -> list[Alert]:
        alerts: list[Alert] = []
        for e in events:
            for d in self.detections:
                if d.matches(e):
                    alerts.append(Alert(
                        title=d.name, severity=d.severity, detection_id=d.id,
                        technique=d.technique, event_id=e.id,
                        entities={k: e.fields.get(k) for k in ("src_ip", "host", "user", "url")
                                  if k in e.fields},
                    ))
        return alerts

    def coverage(self) -> set[str]:
        """ATT&CK techniques this engine can currently detect."""
        return {d.technique for d in self.detections if d.technique and d.enabled}


# --- built-in detections (ATT&CK-mapped) -----------------------------------
BUILTIN_DETECTIONS: list[Detection] = [
    Detection("Possible SQL injection in request", {"url": "' or "},
              Severity.HIGH, "T1190", "web",
              "Exploitation of a public-facing application (SQLi pattern)."),
    Detection("High-rate vulnerability scanning", {"user_agent": "nuclei"},
              Severity.MEDIUM, "T1595", "web",
              "Active scanning / template-based probing."),
    Detection("sqlmap tool fingerprint", {"user_agent": "sqlmap"},
              Severity.HIGH, "T1190", "web",
              "Automated SQL injection tooling."),
    Detection("Reverse tunnel / pivot binary", {"process": "chisel"},
              Severity.CRITICAL, "T1572", "edr",
              "Protocol tunneling consistent with lateral movement."),
    Detection("Credential access to cloud metadata", {"url": "169.254.169.254"},
              Severity.HIGH, "T1552.005", "proxy",
              "Access to the cloud instance metadata service (SSRF/cred theft)."),
    Detection("Suspicious secret scan on repo host", {"path": ".git/"},
              Severity.MEDIUM, "T1552.001", "web",
              "Enumeration of exposed VCS metadata / secrets."),
]
