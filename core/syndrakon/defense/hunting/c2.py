"""
C2 hunting — BTL2 "Hunting Empire C2" and "Hunting at Scale With Velociraptor".

* Empire/generic C2 detection over HTTP(S) telemetry: default URI patterns,
  staging paths and tell-tale user-agents.
* Hunt-at-scale: run one hunt across many hosts' event stores (the Velociraptor
  pattern), aggregating hits per host. A runner for the real velociraptor binary
  is provided when installed.
"""
from __future__ import annotations

from dataclasses import dataclass

from ...adapters.base import Severity
from ..siem import EventStore

# Historic Empire default profile URIs / staging paths and UA fragments.
_EMPIRE_URIS = ("/admin/get.php", "/news.php", "/login/process.php",
                "/news.asp", "/admin/get.aspx")
_C2_UA = ("python-requests", "powershell", "empire", "mozilla/4.0 (compatible; msie 6.0")


@dataclass
class C2Finding:
    title: str
    severity: Severity
    technique: str
    host: str
    detail: str


def hunt_empire(events: list[dict]) -> list[C2Finding]:
    """Each event: {host, url, user_agent}."""
    out: list[C2Finding] = []
    for e in events:
        url = (e.get("url", "") or "").lower()
        ua = (e.get("user_agent", "") or "").lower()
        if any(u in url for u in _EMPIRE_URIS):
            out.append(C2Finding("URI de profil Empire par défaut", Severity.HIGH,
                                 "T1071.001", e.get("host", ""), e.get("url", "")))
        if any(sig in ua for sig in _C2_UA):
            out.append(C2Finding(f"User-Agent suspect ({ua[:40]})", Severity.MEDIUM,
                                 "T1071.001", e.get("host", ""), ua))
    return out


def hunt_at_scale(stores: dict[str, EventStore], hunt) -> dict[str, list]:
    """Run a Hunt across many hosts (Velociraptor-style). Returns {host: matches}."""
    from .. import run_hunt
    results: dict[str, list] = {}
    for host, store in stores.items():
        res = run_hunt(store, hunt)
        if res.found:
            results[host] = res.matches
    return results


def run_velociraptor(query: str, *, binary: str = "velociraptor") -> dict:
    """Honest runner for a real Velociraptor VQL query when the binary is present."""
    from ...adapters._util import have, run_cmd
    if not have(binary):
        return {"available": False,
                "note": f"{binary} non installé — https://docs.velociraptor.app"}
    code, out = run_cmd([binary, "query", query, "--format", "json"], timeout=1800)
    return {"available": True, "exit_code": code, "output": out[:100_000]}
