"""
syndrakon.defense.incident
===========================

Incident response following the PICERL lifecycle (Preparation, Identification,
Containment, Eradication, Recovery, Lessons learned). Turns an alert into a
tracked case and offers a phase-appropriate playbook.
"""
from __future__ import annotations

from ..adapters.base import Severity
from .models import Alert, IncidentCase, Phase

# Static playbook: suggested steps per phase (deliberately generic & safe).
PLAYBOOK: dict[Phase, list[str]] = {
    Phase.IDENTIFICATION: [
        "Confirmer l'alerte (vrai/faux positif) et sa portée",
        "Identifier les actifs et comptes concernés",
        "Mapper la technique observée sur ATT&CK",
    ],
    Phase.CONTAINMENT: [
        "Isoler l'hôte / révoquer les sessions concernées",
        "Bloquer les IOC (IP/domaine/hash) au périmètre",
        "Préserver les preuves avant toute action destructrice",
    ],
    Phase.ERADICATION: [
        "Supprimer l'accès de l'attaquant et les persistances",
        "Corriger la vulnérabilité exploitée",
    ],
    Phase.RECOVERY: [
        "Restaurer les services à partir d'un état sain",
        "Surveiller une éventuelle réapparition",
    ],
    Phase.LESSONS: [
        "Rédiger le post-mortem",
        "Créer/renforcer une détection pour cette technique",
    ],
}


class IncidentResponse:
    def __init__(self) -> None:
        self.cases: dict[str, IncidentCase] = {}

    def open_case(self, title: str, severity: Severity,
                  alert: Alert | None = None) -> IncidentCase:
        case = IncidentCase(title=title, severity=severity)
        if alert:
            case.alerts.append(alert.id)
            case.timeline.append({"phase": case.phase.name,
                                  "note": f"ouvert depuis l'alerte {alert.title}"})
        self.cases[case.id] = case
        return case

    def advance(self, case_id: str, phase: Phase, note: str = "") -> IncidentCase:
        case = self.cases[case_id]
        case.phase = phase
        case.timeline.append({"phase": phase.name, "note": note})
        if phase is Phase.LESSONS:
            case.closed = True
        return case

    @staticmethod
    def playbook(phase: Phase) -> list[str]:
        return PLAYBOOK.get(phase, [])
