"""
syndrakon.defense.vulnmgmt
==========================

Vulnerability management — the defensive lifecycle on top of what the offensive
engines find. Ingests findings, assigns an SLA by severity, computes a
remediation priority (severity × confidence, validated first), and tracks each
item from open to verified-fixed.
"""
from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from ..adapters.base import Finding, FindingStatus, Severity


class VulnState(enum.Enum):
    OPEN = "open"
    TRIAGED = "triaged"
    IN_PROGRESS = "in_progress"
    FIXED = "fixed"
    VERIFIED = "verified"        # retested, confirmed fixed
    ACCEPTED = "accepted"        # risk accepted

# Remediation SLA (days) per severity.
SLA_DAYS = {Severity.CRITICAL: 7, Severity.HIGH: 30, Severity.MEDIUM: 90,
            Severity.LOW: 180, Severity.INFO: 365}


@dataclass
class VulnItem:
    finding: Finding
    state: VulnState = VulnState.OPEN
    opened_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def sla_due(self) -> datetime:
        return self.opened_at + timedelta(days=SLA_DAYS[self.finding.severity])

    @property
    def overdue(self) -> bool:
        active = self.state not in (VulnState.VERIFIED, VulnState.ACCEPTED)
        return active and datetime.now(UTC) > self.sla_due

    @property
    def priority(self) -> int:
        """Higher = fix sooner. Severity weighted, boosted by confidence & validation."""
        base = int(self.finding.severity) * 20
        base += (self.finding.confidence - 1) * 10          # corroborated by more engines
        if self.finding.status in (FindingStatus.VALIDATED,
                                   FindingStatus.REMEDIATION_READY):
            base += 15                                       # proven exploitable
        return base


class VulnerabilityManager:
    def __init__(self) -> None:
        self.items: dict[str, VulnItem] = {}

    def ingest(self, finding: Finding) -> VulnItem:
        item = VulnItem(finding=finding)
        self.items[finding.id] = item
        return item

    def ingest_graph(self, graph) -> int:
        for f in graph.findings.values():
            self.items.setdefault(f.id, VulnItem(finding=f))
        return len(self.items)

    def transition(self, finding_id: str, state: VulnState) -> VulnItem:
        self.items[finding_id].state = state
        return self.items[finding_id]

    def backlog(self) -> list[VulnItem]:
        """Open items, highest priority first."""
        active = [v for v in self.items.values()
                  if v.state not in (VulnState.VERIFIED, VulnState.ACCEPTED)]
        return sorted(active, key=lambda v: v.priority, reverse=True)

    def overdue(self) -> list[VulnItem]:
        return [v for v in self.items.values() if v.overdue]
