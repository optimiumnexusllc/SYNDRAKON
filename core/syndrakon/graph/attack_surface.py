"""
syndrakon.graph.attack_surface
===============================

The unified attack-surface graph — the single source of truth every agent reads
before it acts. It merges what each engine discovers into one deduplicated
graph, inspired by RedAmon's Neo4j knowledge graph and ARTEX's dual-graph model
(per-task exploration anchored to a shared asset graph).

This reference implementation is an in-memory graph with a stable JSON shape the
dashboard consumes directly. A Neo4j-backed store can be dropped in behind the
same interface for large engagements (set ``graph.backend: neo4j`` in config).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..adapters.base import Asset, Finding


@dataclass
class Edge:
    src: str
    dst: str
    rel: str  # e.g. "runs", "exposes", "affects", "grants"


class AttackSurfaceGraph:
    def __init__(self) -> None:
        self.assets: dict[str, Asset] = {}
        self.findings: dict[str, Finding] = {}
        self.edges: list[Edge] = []
        self._by_value: dict[tuple[str, str], str] = {}  # (kind, value) → id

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

    def add_finding(self, finding: Finding) -> str:
        self.findings[finding.id] = finding
        # link finding to the asset it affects, if present
        for aid, a in self.assets.items():
            if a.value and a.value in finding.target:
                self.edges.append(Edge(aid, finding.id, "affects"))
                break
        return finding.id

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
