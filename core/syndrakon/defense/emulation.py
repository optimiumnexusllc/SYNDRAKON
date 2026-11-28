"""
Adversary emulation & C2 detection — BTL2 "Adversary Emulation With CALDERA"
and "Command-and-Control Detection".

* **Emulation** — define an emulation plan (ATT&CK abilities, each emitting the
  telemetry it would produce), "execute" it against the detection engine, and
  measure which techniques were caught. This is the detection-validation half of
  CALDERA, wired straight into SYNDRAKON's purple loop. A runner for a real
  CALDERA server is provided.
* **C2 detection** — aggregate beacon timing analysis and Empire HTTP signatures
  into one verdict.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .hunting.beacon import analyze_beacons
from .hunting.c2 import hunt_empire
from .models import Event
from .siem import DetectionEngine


@dataclass
class AbilityStep:
    technique: str
    name: str
    telemetry: list[Event] = field(default_factory=list)


@dataclass
class EmulationPlan:
    name: str
    steps: list[AbilityStep] = field(default_factory=list)


@dataclass
class EmulationResult:
    executed: list[str]
    detected: list[str]
    gaps: list[str]
    alerts: int


def builtin_plan() -> EmulationPlan:
    return EmulationPlan("SYNDRAKON baseline", [
        AbilityStep("T1190", "Exploit web app",
                    [Event("web", {"url": "/orders?id=1' OR 1=1--"})]),
        AbilityStep("T1552.005", "Cloud metadata theft",
                    [Event("proxy", {"url": "http://169.254.169.254/latest/meta-data/"})]),
        AbilityStep("T1572", "Protocol tunneling",
                    [Event("edr", {"process": "chisel"})]),
        AbilityStep("T1595", "Active scanning",
                    [Event("web", {"user_agent": "nuclei/3.0"})]),
    ])


class CalderaEmulator:
    def __init__(self, engine: DetectionEngine | None = None) -> None:
        self.engine = engine or DetectionEngine()

    def run(self, plan: EmulationPlan) -> EmulationResult:
        executed, detected, alerts = [], set(), 0
        for step in plan.steps:
            executed.append(step.technique)
            hits = self.engine.run(step.telemetry)
            alerts += len(hits)
            if any(a.technique == step.technique for a in hits):
                detected.add(step.technique)
        gaps = [t for t in executed if t not in detected]
        return EmulationResult(executed=executed, detected=sorted(detected),
                               gaps=sorted(set(gaps)), alerts=alerts)


def run_caldera(server_url: str, api_key: str, operation: str) -> dict:
    """Honest runner against a real CALDERA server API when reachable."""
    import httpx
    try:
        with httpx.Client(timeout=15.0) as c:
            r = c.post(f"{server_url.rstrip('/')}/api/v2/operations",
                       headers={"KEY": api_key}, json={"name": operation})
            r.raise_for_status()
            return {"available": True, "operation": r.json()}
    except Exception as e:
        return {"available": False, "note": f"CALDERA injoignable : {e}"}


def detect_c2(connections: list[dict], http_events: list[dict]) -> dict:
    """Command-and-control detection: beacon timing + Empire HTTP signatures."""
    beacons = [b for b in analyze_beacons(connections) if b.is_beacon]
    empire = hunt_empire(http_events)
    return {
        "beacons": [{"src": b.src, "dst": b.dst, "interval_s": b.interval_s,
                     "score": b.score} for b in beacons],
        "empire": [{"host": f.host, "detail": f.detail} for f in empire],
        "verdict": "c2_suspected" if (beacons or empire) else "clean",
    }
