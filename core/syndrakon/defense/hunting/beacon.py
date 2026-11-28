"""
Beacon detection — BTL2 "Beacon Detection With RITA And Wireshark".

A RITA-style analysis: group connection records by (source, destination) and
score how *regular* the timing is. Human traffic is bursty and irregular; C2
beacons call home on a near-fixed interval (often with jitter), so low timing
dispersion + consistent payload sizes = likely beacon. Pure Python; feed it
records parsed from Zeek/Wireshark/proxy logs.
"""
from __future__ import annotations

import statistics
from dataclasses import dataclass


@dataclass
class BeaconResult:
    src: str
    dst: str
    connections: int
    interval_s: float            # median interval
    jitter: float                # dispersion of intervals (0 = perfectly regular)
    size_consistency: float      # 0..1, 1 = identical payload sizes
    score: float = 0.0           # 0..1, higher = more beacon-like

    @property
    def is_beacon(self) -> bool:
        return self.score >= 0.7


def _dispersion(values: list[float]) -> float:
    """Coefficient of variation (stdev/mean), clamped 0..1."""
    if len(values) < 2:
        return 1.0
    mean = statistics.fmean(values)
    if mean == 0:
        return 1.0
    return min(1.0, statistics.pstdev(values) / mean)


def analyze_beacons(connections: list[dict], *, min_conn: int = 4) -> list[BeaconResult]:
    """Each connection: {src, dst, ts (epoch seconds), bytes (optional)}."""
    groups: dict[tuple[str, str], list[dict]] = {}
    for c in connections:
        groups.setdefault((c["src"], c["dst"]), []).append(c)

    out: list[BeaconResult] = []
    for (src, dst), conns in groups.items():
        if len(conns) < min_conn:
            continue
        conns.sort(key=lambda c: c["ts"])
        deltas = [conns[i]["ts"] - conns[i - 1]["ts"] for i in range(1, len(conns))]
        sizes = [c.get("bytes", 0) for c in conns]

        jitter = _dispersion(deltas)                 # low = regular = beacon-like
        size_consistency = 1.0 - _dispersion([s for s in sizes if s]) if any(sizes) else 0.5
        # score: timing regularity dominates, payload consistency boosts it
        score = round((1.0 - jitter) * 0.75 + size_consistency * 0.25, 3)
        out.append(BeaconResult(
            src=src, dst=dst, connections=len(conns),
            interval_s=round(statistics.median(deltas), 2),
            jitter=round(jitter, 3), size_consistency=round(size_consistency, 3),
            score=score))
    out.sort(key=lambda b: b.score, reverse=True)
    return out
