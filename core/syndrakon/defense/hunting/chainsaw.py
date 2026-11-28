"""
Hunting with Chainsaw — BTL2 "Hunting With Chainsaw".

Chainsaw hunts Windows event logs with Sigma rules. Here, the same idea runs
in-process: apply Sigma rules to a stream of normalized events via the detection
engine. A runner for the real ``chainsaw`` binary is provided for EVTX files when
the tool is installed on the host.
"""
from __future__ import annotations

from ..detections import load_sigma_yaml
from ..models import Alert, Event
from ..siem import DetectionEngine


def hunt_sigma(events: list[Event], sigma_rules: str) -> list[Alert]:
    """Run Sigma rules (YAML, multi-doc) over events and return the hits."""
    return DetectionEngine(load_sigma_yaml(sigma_rules)).run(events)


def run_chainsaw(evtx_path: str, rules_dir: str, *, chainsaw_bin: str = "chainsaw") -> dict:
    """Invoke the real chainsaw binary if installed; honest tool-runner."""
    import json

    from ...adapters._util import have, run_cmd
    if not have(chainsaw_bin):
        return {"available": False,
                "note": f"{chainsaw_bin} non installé — https://github.com/WithSecureLabs/chainsaw"}
    code, out = run_cmd([chainsaw_bin, "hunt", evtx_path, "-s", rules_dir,
                         "--json"], timeout=1800)
    try:
        detections = json.loads(out)
    except json.JSONDecodeError:
        detections = []
    return {"available": True, "exit_code": code, "detections": detections}
