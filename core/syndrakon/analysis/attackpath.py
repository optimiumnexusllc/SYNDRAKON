"""
syndrakon.analysis.attackpath
=============================

Attack-path analysis over the unified attack-surface graph: enumerate the routes
an attacker can take from an entry point to a high-value asset (crown jewel),
following the access edges the engagement established, and rank them by risk.

Graphs are small (one engagement), so simple-path enumeration with a depth cap
is enough — no need for a weighted-shortest-path engine.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..adapters.base import Severity
from ..graph.attack_surface import AttackSurfaceGraph

MAX_DEPTH = 8


@dataclass
class AttackPath:
    nodes: list[str]                       # asset ids, entry → ... → crown jewel
    edges: list                            # list[AccessEdge] taken
    risk: int = 0                          # higher = more dangerous (sum of step severities)
    techniques: list[str] = field(default_factory=list)

    @property
    def hops(self) -> int:
        return len(self.edges)

    @property
    def weakest_link(self) -> Severity | None:
        """The hardest step (lowest severity) — where a defender should break the chain."""
        return min((e.severity for e in self.edges), default=None)


class AttackPathAnalyzer:
    def __init__(self, graph: AttackSurfaceGraph) -> None:
        self.graph = graph
        self._adj: dict[str, list] = {}
        for e in graph.access_edges:
            self._adj.setdefault(e.src, []).append(e)

    def _label(self, aid: str) -> str:
        a = self.graph.assets.get(aid)
        return a.value if a else aid

    def paths(self, *, entries: list[str] | None = None,
              targets: list[str] | None = None) -> list[AttackPath]:
        entries = entries or self.graph.entries()
        targets = set(targets or self.graph.crown_jewels())
        if not targets:
            return []
        found: list[AttackPath] = []
        for start in entries:
            self._dfs(start, targets, [start], [], set([start]), found)
        # rank: most dangerous first (risk desc), then shortest
        found.sort(key=lambda p: (-p.risk, p.hops))
        return found

    def _dfs(self, node, targets, nodes, edges, seen, out):
        if node in targets and edges:
            risk = sum(int(e.severity) + 1 for e in edges)
            techs = [self.graph.findings[e.via_finding].title
                     for e in edges
                     if e.via_finding and e.via_finding in self.graph.findings]
            out.append(AttackPath(nodes=list(nodes), edges=list(edges),
                                  risk=risk, techniques=techs))
            # keep exploring past a jewel only if it chains further; usually stop
            return
        if len(edges) >= MAX_DEPTH:
            return
        for e in self._adj.get(node, []):
            if e.dst in seen:
                continue
            seen.add(e.dst)
            self._dfs(e.dst, targets, nodes + [e.dst], edges + [e], seen, out)
            seen.discard(e.dst)

    def summary(self) -> dict:
        paths = self.paths()
        return {
            "paths": len(paths),
            "reachable_jewels": sorted({p.nodes[-1] for p in paths}),
            "top": [
                {"route": [self._label(n) for n in p.nodes],
                 "hops": p.hops, "risk": p.risk,
                 "weakest_link": p.weakest_link.label if p.weakest_link else None}
                for p in paths[:5]
            ],
        }
