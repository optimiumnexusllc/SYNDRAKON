"""
syndrakon.reporting
====================

Engagement reporting — turn the unified attack-surface graph into a structured
deliverable (Markdown or JSON). Findings are ordered by severity, validated ones
first, each with evidence and remediation.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime

from . import __version__
from .adapters.base import FindingStatus, Severity
from .defense.attack_mapping import technique_for_finding
from .graph.attack_surface import AttackSurfaceGraph
from .safety.scope import Scope

# Severity → SARIF result level.
_SARIF_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error",
                Severity.MEDIUM: "warning", Severity.LOW: "note", Severity.INFO: "note"}
# Severity → GitHub code-scanning numeric security-severity (0–10).
_SEC_SEVERITY = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0",
                 Severity.MEDIUM: "5.5", Severity.LOW: "3.0", Severity.INFO: "0.0"}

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
        "generated_at": datetime.now(UTC).isoformat(),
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
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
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

    cov = attack_coverage(graph)
    if cov:
        out.append("\n## Couverture MITRE ATT&CK\n")
        for tid in sorted(cov):
            out.append(f"- **{tid}** — {cov[tid]['name']} ({cov[tid]['count']})")

    out.append("\n## Findings\n")
    findings = _sorted_findings(graph)
    if not findings:
        out.append("_Aucun finding._")
    for i, f in enumerate(findings, 1):
        cvss = f" · CVSS **{f.cvss}**" if f.cvss else ""
        cwe = f" · {f.cwe}" if f.cwe else ""
        out.append(f"\n### {i}. {_BADGE[f.severity]} — {f.title}{cvss}{cwe}")
        out.append(f"- **Cible :** `{f.target}`")
        tech = technique_for_finding(f)
        attck = f" · ATT&CK **{tech[0]}** ({tech[1]})" if tech else ""
        out.append(f"- **Statut :** {f.status.value} · **Moteur :** {f.source}{attck}")
        if f.evidence:
            ev = f.evidence.strip()
            ev = ev[:1200] + ("…" if len(ev) > 1200 else "")
            out.append(f"- **Preuve :**\n\n```\n{ev}\n```")
        if f.remediation:
            out.append(f"- **Remédiation :** {f.remediation}")

    out.append("\n---\n")
    out.append("_SYNDRAKON — Unified Autonomous Offensive Intelligence · © OPTIMIUM NEXUS LLC_")
    return "\n".join(out)


def attack_coverage(graph: AttackSurfaceGraph) -> dict:
    """{technique_id: {"name":..., "count":n}} exercised by the findings."""
    cov: dict[str, dict] = {}
    for f in graph.findings.values():
        tech = technique_for_finding(f)
        if tech:
            tid, name = tech
            cov.setdefault(tid, {"name": name, "count": 0})["count"] += 1
    return cov


def to_sarif(graph: AttackSurfaceGraph, scope: Scope) -> str:
    """SARIF 2.1.0 — ingestible by GitHub code scanning and SARIF-aware tools."""
    rules: dict[str, dict] = {}
    results = []
    for f in graph.findings.values():
        tech = technique_for_finding(f)
        rule_id = f.cwe or (tech[0] if tech else "SDK-FINDING")
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": f.title[:120],
                "shortDescription": {"text": f.title[:120]},
                "properties": ({"security-severity": _SEC_SEVERITY[f.severity]}
                               | ({"attack-technique": tech[0]} if tech else {})),
            }
        results.append({
            "ruleId": rule_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.title} — {f.status.value} (moteur {f.source})"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.target or "unknown"}}}],
            "properties": ({"security-severity": _SEC_SEVERITY[f.severity],
                            "cvss": f.cvss, "confidence": f.confidence}
                           | ({"attack-technique": tech[0]} if tech else {})),
        })
    doc = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "SYNDRAKON", "version": __version__,
                "informationUri": "https://github.com/optimiumnexusllc/SYNDRAKON",
                "rules": list(rules.values()),
            }},
            "automationDetails": {"id": scope.engagement_id},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)


_SEV_COLOR = {Severity.CRITICAL: "critical", Severity.HIGH: "high",
              Severity.MEDIUM: "medium", Severity.LOW: "low", Severity.INFO: "info"}


def to_html(graph: AttackSurfaceGraph, scope: Scope, brand=None) -> str:
    """Self-contained, white-label-themed HTML report (shared polished theme)."""
    from .reporting_docs import engagement_report
    return engagement_report(graph, scope, brand=brand)


def _to_html_legacy(graph: AttackSurfaceGraph, scope: Scope, brand=None) -> str:
    from .branding import load_brand
    b = brand or load_brand()
    counts = graph.counts()
    sev = counts["severity"]
    cov = attack_coverage(graph)
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    rows = []
    for f in _sorted_findings(graph):
        tech = technique_for_finding(f)
        attck = f"{tech[0]}" if tech else "—"
        rows.append(
            f'<tr><td><span class="sev {_SEV_COLOR[f.severity]}">{f.severity.name}</span></td>'
            f"<td>{_esc(f.title)}</td><td class=mono>{_esc(f.target)}</td>"
            f"<td class=mono>{_esc(f.source)}</td><td>{attck}</td>"
            f"<td>{f.cvss or '—'}</td><td>{_esc(f.status.value)}</td></tr>")
    cov_html = "".join(f"<span class=chip>{t} · {cov[t]['name']}</span>" for t in sorted(cov))
    return f"""<!DOCTYPE html><html lang=fr><head><meta charset=UTF-8>
<title>{_esc(b.product_name)} — Rapport {_esc(scope.engagement_id)}</title>
<style>
{b.to_css()}
*{{box-sizing:border-box;margin:0}}body{{background:var(--sdk-obsidian);color:var(--sdk-pearl);
font-family:Inter,Segoe UI,system-ui,sans-serif;padding:40px;max-width:1100px;margin:auto}}
h1{{font-size:26px;letter-spacing:.5px}}.tag{{background:var(--sdk-plasma);-webkit-background-clip:text;
background-clip:text;color:transparent;font-weight:600}}
.muted{{color:var(--sdk-fog)}}.mono{{font-family:ui-monospace,monospace;font-size:12px}}
.cards{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:24px 0}}
.card{{background:var(--sdk-carbon);border:1px solid var(--sdk-steel);border-radius:12px;padding:14px}}
.card .v{{font-size:28px;font-weight:700}}.card .l{{font-size:11px;color:var(--sdk-fog);text-transform:uppercase;letter-spacing:1px}}
table{{width:100%;border-collapse:collapse;margin-top:10px;font-size:13px}}
th{{text-align:left;color:var(--sdk-fog);font-size:11px;text-transform:uppercase;padding:8px;border-bottom:1px solid var(--sdk-steel)}}
td{{padding:9px 8px;border-bottom:1px solid rgba(42,52,70,.5)}}
.sev{{padding:2px 8px;border-radius:6px;font-size:11px;font-weight:700;color:#0b0b12}}
.critical{{background:var(--sdk-critical)}}.high{{background:var(--sdk-high)}}
.medium{{background:var(--sdk-medium)}}.low{{background:var(--sdk-low)}}.info{{background:var(--sdk-info)}}
.chip{{display:inline-block;margin:3px;padding:4px 9px;border:1px solid var(--sdk-steel);border-radius:999px;font-size:11px;color:var(--sdk-mist)}}
.hdr{{height:4px;background:var(--sdk-plasma);border-radius:4px;margin-bottom:22px}}
footer{{margin-top:30px;color:var(--sdk-fog);font-size:11px;border-top:1px solid var(--sdk-steel);padding-top:14px}}
</style></head><body>
<div class=hdr></div>
<h1><span class=tag>{_esc(b.product_name)}</span> — Rapport d'engagement</h1>
<p class=muted>{_esc(scope.engagement_id)} · {now} · usage autorisé · confidentiel</p>
<div class=cards>
  <div class=card><div class=l>Actifs</div><div class=v>{counts['assets']}</div></div>
  <div class=card><div class=l>Critiques</div><div class=v style=color:var(--sdk-critical)>{sev['critical']}</div></div>
  <div class=card><div class=l>Élevés</div><div class=v style=color:var(--sdk-high)>{sev['high']}</div></div>
  <div class=card><div class=l>Moyens</div><div class=v style=color:var(--sdk-medium)>{sev['medium']}</div></div>
  <div class=card><div class=l>Findings</div><div class=v>{counts['findings']}</div></div>
</div>
<h2 style=font-size:15px>Couverture MITRE ATT&CK</h2><div style=margin:10px_0>{cov_html or '<span class=muted>—</span>'}</div>
<h2 style=font-size:15px;margin-top:20px>Findings</h2>
<table><thead><tr><th>Sév.</th><th>Vulnérabilité</th><th>Cible</th><th>Moteur</th><th>ATT&CK</th><th>CVSS</th><th>Statut</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan=7 class=muted>Aucun finding.</td></tr>'}</tbody></table>
<footer>{_esc(b.product_name)} — {_esc(b.tagline)} · © {_esc(b.org)}</footer>
</body></html>"""


def _esc(s) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def render(graph: AttackSurfaceGraph, scope: Scope, fmt: str = "md",
           meta: dict | None = None) -> str:
    if fmt == "json":
        return to_json(graph, scope, meta)
    if fmt == "sarif":
        return to_sarif(graph, scope)
    if fmt == "html":
        return to_html(graph, scope)
    return to_markdown(graph, scope, meta)
