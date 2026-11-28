"""
syndrakon.graph.attack_surface
===============================

The unified attack-surface graph — the single source of truth every agent reads
before it acts. It merges what each engine discovers into one deduplicated
graph: a knowledge graph combined with a dual-graph model (per-task exploration
anchored to a shared asset graph).

This reference implementation is an in-memory graph with a stable JSON shape the
dashboard consumes directly. A Neo4j-backed store can be dropped in behind the
same interface for large engagements (set ``graph.backend: neo4j`` in config).
"""
from __future__ import annotations

from dataclasses import dataclass

from ..adapters.base import Asset, Finding, Severity


@dataclass
class Edge:
    src: str
    dst: str
    rel: str  # e.g. "runs", "exposes", "affects", "grants"


@dataclass
class AccessEdge:
    """A reachability/privilege step an attacker can take between two assets."""
    src: str
    dst: str
    severity: Severity = Severity.MEDIUM   # difficulty/impact of taking the step
    via_finding: str | None = None         # the finding that enables it
    rel: str = "reaches"


class AttackSurfaceGraph:
    def __init__(self) -> None:
        self.assets: dict[str, Asset] = {}
        self.findings: dict[str, Finding] = {}
        self.edges: list[Edge] = []
        self.access_edges: list[AccessEdge] = []
        self._by_value: dict[tuple[str, str], str] = {}  # (kind, value) → id
        self._finding_keys: dict[tuple[str, str], str] = {}  # correlation key → finding id

    # --- attack-path modelling --------------------------------------------
    def mark(self, asset_id: str, **attrs) -> None:
        """Tag an asset, e.g. mark(id, crown_jewel=True) or mark(id, entry=True)."""
        self.assets[asset_id].attrs.update(attrs)

    def add_access(self, src_id: str, dst_id: str, *, severity: Severity = Severity.MEDIUM,
                   via: str | None = None, rel: str = "reaches") -> None:
        self.access_edges.append(AccessEdge(src_id, dst_id, severity, via, rel))

    def entries(self) -> list[str]:
        """Entry points: assets tagged entry=True, else internet-facing hosts."""
        tagged = [i for i, a in self.assets.items() if a.attrs.get("entry")]
        if tagged:
            return tagged
        return [i for i, a in self.assets.items()
                if a.kind == "host" and a.attrs.get("exposed", True)]

    def crown_jewels(self) -> list[str]:
        return [i for i, a in self.assets.items() if a.attrs.get("crown_jewel")]

    # --- ingestion (with dedup) -------------------------------------------
    def add_asset(self, asset: Asset) -> str:
        key = (asset.kind, asset.value.lower())
        if key in self._by_value:
            existing = self.assets[self._by_value[key]]
            existing.attrs.update(asset.attrs)        # merge, keep first id
            return existing.id
        self.assets[asset.id] = asset
        self._by_value[key] = asset.id
        return asset.id

    @staticmethod
    def _finding_key(f: Finding) -> tuple[str, str]:
        """Correlation key: same vulnerability class on the same target."""
        title = "".join(c for c in f.title.lower() if c.isalnum() or c == " ").strip()
        return (title, f.target.lower().strip())

    def add_finding(self, finding: Finding) -> str:
        key = self._finding_key(finding)
        existing_id = self._finding_keys.get(key)
        if existing_id is not None:
            self._correlate(self.findings[existing_id], finding)
            return existing_id

        self.findings[finding.id] = finding
        self._finding_keys[key] = finding.id
        # link finding to the asset it affects, if present
        for aid, a in self.assets.items():
            if a.value and a.value in finding.target:
                self.edges.append(Edge(aid, finding.id, "affects"))
                break
        return finding.id

    @staticmethod
    def _correlate(keep: Finding, other: Finding) -> None:
        """Merge a duplicate finding from another engine into the kept one."""
        from ..adapters.base import FindingStatus
        _RANK = {FindingStatus.VALIDATED: 4, FindingStatus.REMEDIATION_READY: 3,
                 FindingStatus.VALIDATING: 2, FindingStatus.OPEN: 1,
                 FindingStatus.FALSE_POSITIVE: 0}
        # track corroborating engines (confidence)
        for src in [other.source, *other.corroborated_by]:
            if src and src != keep.source and src not in keep.corroborated_by:
                keep.corroborated_by.append(src)
        # keep the strongest severity / status / cvss, fill missing evidence
        if int(other.severity) > int(keep.severity):
            keep.severity = other.severity
        if _RANK.get(other.status, 0) > _RANK.get(keep.status, 0):
            keep.status = other.status
        if other.cvss and (keep.cvss is None or other.cvss > keep.cvss):
            keep.cvss = other.cvss
        keep.cwe = keep.cwe or other.cwe
        keep.evidence = keep.evidence or other.evidence
        keep.remediation = keep.remediation or other.remediation

    def link(self, src_id: str, dst_id: str, rel: str) -> None:
        self.edges.append(Edge(src_id, dst_id, rel))

    def merge_result(self, result) -> None:
        for a in result.assets:
            self.add_asset(a)
        for f in result.findings:
            self.add_finding(f)

    # --- queries -----------------------------------------------------------
    def counts(self) -> dict:
        from ..adapters.base import Severity
        sev = {s.label: 0 for s in Severity}
        for f in self.findings.values():
            sev[f.severity.label] += 1
        return {"assets": len(self.assets), "findings": len(self.findings), "severity": sev}

    def to_json(self) -> dict:
        return {
            "nodes": (
                [{"id": a.id, "kind": a.kind, "label": a.value, "group": "asset"}
                 for a in self.assets.values()]
                + [{"id": f.id, "kind": "vuln", "label": f.title,
                    "severity": f.severity.label, "group": "finding"}
                   for f in self.findings.values()]
            ),
            "edges": [{"src": e.src, "dst": e.dst, "rel": e.rel} for e in self.edges],
            "counts": self.counts(),
        }
