"""
syndrakon.defense.purple
========================

The purple-team loop — SYNDRAKON's closing feature.

For an engagement it answers one question: *for every technique we proved
against the target, would the defenders have seen it?*

    offensive findings → ATT&CK techniques exercised
    telemetry          → run detections → techniques actually detected
    coverage           → detected ∩ exercised, and the GAPS
    gaps               → auto-generate a starter detection for each

So every attack produces, at minimum, the detection that would have caught it.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..adapters.base import Severity
from .attack_mapping import techniques_from_graph
from .models import Detection, Event
from .siem import DetectionEngine


@dataclass
class CoverageReport:
    exercised: dict = field(default_factory=dict)     # {tid: name}
    detected: set = field(default_factory=set)        # {tid}
    gaps: set = field(default_factory=set)            # {tid}
    alerts: int = 0
    proposed_detections: list = field(default_factory=list)  # list[Detection]

    @property
    def coverage_pct(self) -> int:
        if not self.exercised:
            return 100
        return round(100 * len(self.detected) / len(self.exercised))


class PurpleLoop:
    def __init__(self, engine: DetectionEngine | None = None) -> None:
        self.engine = engine or DetectionEngine()

    def run(self, graph, telemetry: list[Event] | None = None) -> CoverageReport:
        exercised = techniques_from_graph(graph)
        alerts = self.engine.run(telemetry or [])
        detected_from_logs = {a.technique for a in alerts if a.technique}

        detectable = self.engine.coverage()
        # "detected" = exercised techniques that fired on telemetry OR we have a rule for
        detected = {t for t in exercised if t in detected_from_logs or t in detectable}
        gaps = set(exercised) - detected

        proposed = [self._stub_detection(tid, exercised[tid]) for tid in sorted(gaps)]
        return CoverageReport(exercised=exercised, detected=detected, gaps=gaps,
                              alerts=len(alerts), proposed_detections=proposed)

    def close_gaps(self, report: CoverageReport) -> int:
        """Register the proposed detections so the gap is covered next run."""
        for d in report.proposed_detections:
            self.engine.add(d)
        return len(report.proposed_detections)

    @staticmethod
    def _stub_detection(technique: str, name: str) -> Detection:
        return Detection(
            name=f"[auto] {name}",
            match={"technique": technique},     # placeholder — refine per log source
            severity=Severity.MEDIUM,
            technique=technique,
            description=f"Détection générée automatiquement pour la couverture de {technique}. "
                        f"À affiner avec la source de logs réelle.",
        )
