"""
syndrakon.defense.detections
=============================

Detection-as-code — interoperate with the **Sigma** rule format so detections
live as version-controlled YAML and can be shared with any Sigma-aware SIEM.

Scope (kept minimal, per our guidelines): the common single-selection rule
(``condition: selection``) is supported; the selection's field/value pairs map
directly onto :class:`~syndrakon.defense.models.Event` fields. ATT&CK technique
is read from a ``tags`` entry like ``attack.t1190``.
"""
from __future__ import annotations

import yaml

from ..adapters.base import Severity
from .models import Detection

_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH,
        "medium": Severity.MEDIUM, "low": Severity.LOW, "informational": Severity.INFO}
_SEV_OUT = {v: k for k, v in _SEV.items()}


def _technique_from_tags(tags: list[str]) -> str:
    for t in tags or []:
        if t.lower().startswith("attack.t"):
            return t.split(".", 1)[1].upper()
    return ""


def sigma_to_detection(rule: dict) -> Detection:
    det = rule.get("detection", {})
    # take the first selection-like block (not the 'condition' key)
    sel = next((v for k, v in det.items() if k != "condition" and isinstance(v, dict)), {})
    logsource = rule.get("logsource", {})
    return Detection(
        name=rule.get("title", "sigma rule"),
        match={k: (v[0] if isinstance(v, list) else v) for k, v in sel.items()},
        severity=_SEV.get(str(rule.get("level", "medium")).lower(), Severity.MEDIUM),
        technique=_technique_from_tags(rule.get("tags", [])),
        source=logsource.get("service") or logsource.get("category") or "",
        description=rule.get("description", ""),
    )


def detection_to_sigma(d: Detection) -> dict:
    rule = {
        "title": d.name,
        "id": d.id,
        "description": d.description,
        "logsource": {"service": d.source} if d.source else {},
        "detection": {"selection": dict(d.match), "condition": "selection"},
        "level": _SEV_OUT.get(d.severity, "medium"),
    }
    if d.technique:
        rule["tags"] = [f"attack.t{d.technique.lower().lstrip('t')}"]
    return rule


def load_sigma_yaml(text: str) -> list[Detection]:
    """Load one or more Sigma rules (YAML, multi-doc supported)."""
    return [sigma_to_detection(doc) for doc in yaml.safe_load_all(text) if doc]


def dump_sigma_yaml(detections: list[Detection]) -> str:
    docs = [detection_to_sigma(d) for d in detections]
    return "\n---\n".join(yaml.safe_dump(d, sort_keys=False, allow_unicode=True) for d in docs)
