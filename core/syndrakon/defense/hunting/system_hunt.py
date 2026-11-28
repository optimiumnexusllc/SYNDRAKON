"""
System hunts — BTL2 "Windows System Hunt" / "Linux System Hunt".

Rule-based hunts over normalized system events for persistence and privilege
anomalies, split by platform. Events are dicts (from EDR/EVTX/auditd), each with
at least a ``type`` and relevant fields.
"""
from __future__ import annotations

from dataclasses import dataclass

from ...adapters.base import Severity


@dataclass
class HuntFinding:
    title: str
    severity: Severity
    technique: str
    platform: str
    detail: str


def hunt_windows(events: list[dict]) -> list[HuntFinding]:
    out: list[HuntFinding] = []
    for e in events:
        t = e.get("type", "")
        if t == "registry" and "\\run" in e.get("key", "").lower():
            out.append(HuntFinding("Persistance Run key", Severity.HIGH,
                                   "T1547.001", "windows", e.get("key", "")))
        elif t == "scheduled_task":
            out.append(HuntFinding("Tâche planifiée créée", Severity.MEDIUM,
                                   "T1053.005", "windows", e.get("name", "")))
        elif t == "service" and e.get("state") == "created":
            out.append(HuntFinding("Nouveau service", Severity.MEDIUM,
                                   "T1543.003", "windows", e.get("name", "")))
        elif t == "wmi_subscription":
            out.append(HuntFinding("Abonnement WMI (persistance)", Severity.HIGH,
                                   "T1546.003", "windows", e.get("name", "")))
    return out


def hunt_linux(events: list[dict]) -> list[HuntFinding]:
    out: list[HuntFinding] = []
    for e in events:
        t = e.get("type", "")
        if t == "cron":
            out.append(HuntFinding("Entrée cron", Severity.MEDIUM, "T1053.003",
                                   "linux", e.get("line", "")))
        elif t == "systemd" and e.get("state") == "created":
            out.append(HuntFinding("Unité systemd créée", Severity.MEDIUM,
                                   "T1543.002", "linux", e.get("name", "")))
        elif t == "file" and e.get("path", "").endswith("authorized_keys"):
            out.append(HuntFinding("Modification authorized_keys", Severity.HIGH,
                                   "T1098.004", "linux", e.get("path", "")))
        elif t == "file" and e.get("suid"):
            out.append(HuntFinding("Binaire SUID créé/modifié", Severity.HIGH,
                                   "T1548.001", "linux", e.get("path", "")))
    return out
