"""
syndrakon.pipeline
=================

Integration glue: route results from any producer (engine adapters, vulnerability
scanners) into the one place they belong — the unified attack-surface graph, the
persistent store, and the vulnerability manager. This is what makes a scan or an
engine run actually *feed the product* rather than return a loose result.
"""
from __future__ import annotations

from .defense.scanners import get_scanner
from .defense.vulnmgmt import VulnerabilityManager
from .graph.attack_surface import AttackSurfaceGraph


def ingest(graph: AttackSurfaceGraph, engagement: str, findings, assets=(),
           store=None) -> None:
    """Merge assets/findings into the graph and (optionally) persist them."""
    for a in assets:
        graph.add_asset(a)
        if store:
            store.save_asset(engagement, a)
    for f in findings:
        graph.add_finding(f)
        if store:
            store.save_finding(engagement, f)


def ingest_scan(graph: AttackSurfaceGraph, engagement: str, scan_result, store=None):
    """Persist a scanner's run and feed its findings into the graph/store."""
    if store:
        store.save_scan(engagement, scan_result)
    ingest(graph, engagement, scan_result.findings, store=store)
    return scan_result


def run_scan(scanner: str, target: str, *, engagement: str = "ad-hoc",
             graph: AttackSurfaceGraph | None = None, store=None, **opts):
    """Run a vulnerability scanner and route its findings through the pipeline."""
    graph = graph if graph is not None else AttackSurfaceGraph()
    result = get_scanner(scanner).scan(target, **opts)
    ingest_scan(graph, engagement, result, store=store)
    return result, graph


def backlog(store, engagement: str) -> VulnerabilityManager:
    """Rebuild the vulnerability manager (priority + SLA) from persisted findings."""
    vm = VulnerabilityManager()
    for f in store.findings(engagement):
        vm.ingest(f)
    return vm
