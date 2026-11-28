"""
syndrakon.reporting
====================

Engagement reporting — turn the unified attack-surface graph into a structured
deliverable (Markdown or JSON). Findings are ordered by severity, validated ones
first, each with evidence and remediation.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

from .adapters.base import FindingStatus, Severity
from .graph.attack_surface import AttackSurfaceGraph
from .safety.scope import Scope

_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
_BADGE = {Severity.CRITICAL: "🔴 CRITIQUE", Severity.HIGH: "🟠 ÉLEVÉ",
          Severity.MEDIUM: "🟡 MOYEN", Severity.LOW: "🟢 FAIBLE", Severity.INFO: "🔵 INFO"}


def _sorted_findings(graph: AttackSurfaceGraph):
    def rank(f):
        validated = 0 if f.status in (FindingStatus.VALIDATED,
                                      FindingStatus.REMEDIATION_READY) else 1
        return (-int(f.severity), validated, f.title)
    return sorted(graph.findings.values(), key=rank)


def to_json(graph: AttackSurfaceGraph, scope: Scope, meta: dict | None = None) -> str:
    counts = graph.counts()
    doc = {
        "engagement": scope.engagement_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scope": {"allow": scope.allow, "deny": scope.deny,
                  "violations": len(scope.violations)},
        "summary": counts,
        "meta": meta or {},
        "findings": [
            {"id": f.id, "title": f.title, "severity": f.severity.label,
             "status": f.status.value, "target": f.target, "source": f.source,
             "cvss": f.cvss, "cwe": f.cwe, "evidence": f.evidence,
             "remediation": f.remediation}
            for f in _sorted_findings(graph)
        ],
        "assets": [{"id": a.id, "kind": a.kind, "value": a.value} for a in graph.assets.values()],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)


def to_markdown(graph: AttackSurfaceGraph, scope: Scope, meta: dict | None = None) -> str:
    counts = graph.counts()
    sev = counts["severity"]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out: list[str] = []
    out.append(f"# Rapport d'engagement — {scope.engagement_id}\n")
    out.append(f"> Généré par **SYNDRAKON** · {now}\n")
    out.append("> Usage autorisé uniquement. Ce rapport est confidentiel.\n")

    out.append("\n## Synthèse\n")
    out.append(f"- Actifs cartographiés : **{counts['assets']}**")
    out.append(f"- Findings : **{counts['findings']}** "
               f"(🔴 {sev['critical']} · 🟠 {sev['high']} · 🟡 {sev['medium']} · "
               f"🟢 {sev['low']} · 🔵 {sev['info']})")
    out.append(f"- Périmètre autorisé : `{', '.join(scope.allow) or '—'}`")
    if scope.deny:
        out.append(f"- Exclusions : `{', '.join(scope.deny)}`")
    out.append(f"- Violations de périmètre bloquées : **{len(scope.violations)}**")

    out.append("\n## Findings\n")
    findings = _sorted_findings(graph)
    if not findings:
        out.append("_Aucun finding._")
    for i, f in enumerate(findings, 1):
        cvss = f" · CVSS **{f.cvss}**" if f.cvss else ""
        cwe = f" · {f.cwe}" if f.cwe else ""
        out.append(f"\n### {i}. {_BADGE[f.severity]} — {f.title}{cvss}{cwe}")
        out.append(f"- **Cible :** `{f.target}`")
        out.append(f"- **Statut :** {f.status.value} · **Moteur :** {f.source}")
        if f.evidence:
            ev = f.evidence.strip()
            ev = ev[:1200] + ("…" if len(ev) > 1200 else "")
            out.append(f"- **Preuve :**\n\n```\n{ev}\n```")
        if f.remediation:
            out.append(f"- **Remédiation :** {f.remediation}")

    out.append("\n---\n")
    out.append("_SYNDRAKON — Unified Autonomous Offensive Intelligence · © OPTIMIUM NEXUS LLC_")
    return "\n".join(out)


def render(graph: AttackSurfaceGraph, scope: Scope, fmt: str = "md",
           meta: dict | None = None) -> str:
    return to_json(graph, scope, meta) if fmt == "json" else to_markdown(graph, scope, meta)
