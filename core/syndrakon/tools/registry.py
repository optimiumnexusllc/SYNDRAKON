"""
syndrakon.tools.registry
=========================

Unified tool registry — one catalog of the offensive capabilities the platform
can call, independent of which engine ultimately runs them. The planner reasons
over capabilities and tool categories; the registry resolves each to the engine
best placed to execute it.

This gives SYNDRAKON a single, homogeneous tool surface (also what the MCP
server exposes) instead of five disjoint toolboxes.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..adapters.base import Capability


@dataclass(frozen=True)
class ToolSpec:
    key: str                      # stable id, e.g. "net.port_scan"
    name: str                     # human label
    category: str                 # recon | scan | web | exploit | post | secrets | remediate | traffic
    capability: Capability
    engines: tuple[str, ...]      # engine codenames that can run it (preference order)
    description: str = ""
    requires_approval: bool = False


# Canonical catalog. Keys are stable; engine codenames are SYNDRAKON-internal.
CATALOG: tuple[ToolSpec, ...] = (
    # --- reconnaissance ---
    ToolSpec("recon.subdomains", "Énumération de sous-domaines", "recon",
             Capability.RECON, ("augur", "wraith", "oracle"),
             "Découverte passive/active de sous-domaines et d'actifs."),
    ToolSpec("recon.port_scan", "Scan de ports & services", "recon",
             Capability.RECON, ("augur", "drake"),
             "Cartographie des ports ouverts et des services."),
    ToolSpec("recon.http_probe", "Sondage HTTP / tech-detect", "recon",
             Capability.RECON, ("augur", "wraith"),
             "Détection d'hôtes web vivants et de technologies."),
    # --- vulnerability scanning ---
    ToolSpec("scan.templates", "Scan par templates de vulnérabilités", "scan",
             Capability.SCAN, ("augur", "drake"),
             "Correspondance de signatures de vulnérabilités à grande échelle."),
    ToolSpec("scan.network_vuln", "Scan de vulnérabilités réseau", "scan",
             Capability.SCAN, ("augur",),
             "Évaluation réseau approfondie.", requires_approval=True),
    # --- web / API ---
    ToolSpec("web.assess", "Évaluation web / API", "web",
             Capability.WEBAPP, ("talon", "oracle"),
             "Tests applicatifs web/API avec PoC validés."),
    # --- exploitation ---
    ToolSpec("exploit.validate", "Validation d'exploitation (PoC)", "exploit",
             Capability.EXPLOIT, ("talon", "wraith", "oracle", "drake"),
             "Confirmation d'une vulnérabilité par preuve de concept.",
             requires_approval=True),
    # --- post-exploitation ---
    ToolSpec("post.pivot", "Pivot / mouvement latéral", "post",
             Capability.POST_EXPLOIT, ("drake", "augur"),
             "Mouvement latéral via un hôte compromis.", requires_approval=True),
    # --- secrets ---
    ToolSpec("secrets.hunt", "Chasse aux secrets", "secrets",
             Capability.SECRETS, ("augur",),
             "Recherche d'identifiants/clés exposés (dépôts, historiques)."),
    # --- remediation ---
    ToolSpec("remediate.autofix", "Auto-remédiation → PR", "remediate",
             Capability.REMEDIATE, ("augur",),
             "Génère un correctif et ouvre une pull request.", requires_approval=True),
    # --- traffic ---
    ToolSpec("traffic.capture", "Capture intégrale du trafic", "traffic",
             Capability.TRAFFIC, ("wraith",),
             "Enregistrement de toutes les requêtes/réponses pour l'audit."),
)


class ToolRegistry:
    def __init__(self, enabled_engines: set[str] | None = None) -> None:
        self.enabled = enabled_engines

    def _ok(self, spec: ToolSpec) -> bool:
        return self.enabled is None or any(e in self.enabled for e in spec.engines)

    def all(self) -> list[ToolSpec]:
        return [t for t in CATALOG if self._ok(t)]

    def by_category(self, category: str) -> list[ToolSpec]:
        return [t for t in self.all() if t.category == category]

    def by_capability(self, cap: Capability) -> list[ToolSpec]:
        return [t for t in self.all() if t.capability & cap]

    def get(self, key: str) -> ToolSpec | None:
        return next((t for t in CATALOG if t.key == key), None)

    def resolve_engine(self, key: str, available: set[str]) -> str | None:
        """Pick the preferred available engine for a tool."""
        spec = self.get(key)
        if not spec:
            return None
        return next((e for e in spec.engines if e in available), None)

    def categories(self) -> list[str]:
        seen: list[str] = []
        for t in self.all():
            if t.category not in seen:
                seen.append(t.category)
        return seen
