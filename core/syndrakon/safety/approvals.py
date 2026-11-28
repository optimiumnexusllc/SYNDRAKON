"""
syndrakon.safety.approvals
===========================

Human-in-the-loop approval gates.

High-impact actions — exploitation that can write to a target, lateral
movement / pivoting, destructive or noisy operations, opening a PR on a client
repo — are never executed autonomously. The planner enqueues them here; a human
operator approves, suspends or denies each one from the console's approval
queue. Everything is recorded for the engagement audit trail.

Risk tiers decide what *must* gate, independent of what an agent requests:

    SAFE      recon, passive scanning              → auto
    LOW       authenticated enumeration, PRs       → gate (configurable)
    MEDIUM    active exploitation (writes possible) → gate (always)
    HIGH      lateral movement, privilege change    → gate (always)
    CRITICAL  destructive / data exfiltration       → gate + second approver
"""
from __future__ import annotations

import enum
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable


class Risk(enum.IntEnum):
    SAFE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Verdict(enum.Enum):
    PENDING = "pending"
    APPROVED = "approved"
    SUSPENDED = "suspended"
    DENIED = "denied"


# Below this tier, actions run without a gate. Operators can raise it, never
# silently lower it past MEDIUM in config validation (see config.py).
AUTO_BELOW = Risk.MEDIUM


@dataclass
class ApprovalRequest:
    agent: str
    action: str                 # short human title
    command: str                # the concrete command/payload to be run
    risk: Risk
    target: str = ""
    rationale: str = ""
    id: str = field(default_factory=lambda: f"apr-{uuid.uuid4().hex[:8]}")
    verdict: Verdict = Verdict.PENDING
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    decided_at: datetime | None = None
    decided_by: str | None = None


class ApprovalQueue:
    """Thread-safe queue backing the console's approval panel."""

    def __init__(self, auto_below: Risk = AUTO_BELOW,
                 on_change: Callable[[ApprovalRequest], None] | None = None) -> None:
        self._items: dict[str, ApprovalRequest] = {}
        self._lock = threading.Lock()
        self._events: dict[str, threading.Event] = {}
        self.auto_below = auto_below
        self.on_change = on_change

    def requires_gate(self, risk: Risk) -> bool:
        return risk >= self.auto_below

    def submit(self, req: ApprovalRequest) -> ApprovalRequest:
        if not self.requires_gate(req.risk):
            req.verdict = Verdict.APPROVED
            req.decided_by = "auto"
            req.decided_at = datetime.now(timezone.utc)
            self._notify(req)
            return req
        with self._lock:
            self._items[req.id] = req
            self._events[req.id] = threading.Event()
        self._notify(req)
        return req

    def decide(self, req_id: str, verdict: Verdict, by: str = "operator") -> None:
        with self._lock:
            req = self._items.get(req_id)
            if not req or req.verdict is not Verdict.PENDING:
                return
            req.verdict = verdict
            req.decided_by = by
            req.decided_at = datetime.now(timezone.utc)
            self._events[req_id].set()
        self._notify(req)

    def wait(self, req_id: str, timeout: float | None = None) -> Verdict:
        """Block a worker until the operator decides (or timeout → SUSPENDED)."""
        ev = self._events.get(req_id)
        if ev is None:
            return self._items[req_id].verdict
        if not ev.wait(timeout):
            self.decide(req_id, Verdict.SUSPENDED, by="timeout")
        return self._items[req_id].verdict

    def pending(self) -> list[ApprovalRequest]:
        with self._lock:
            return [r for r in self._items.values() if r.verdict is Verdict.PENDING]

    def all(self) -> list[ApprovalRequest]:
        with self._lock:
            return list(self._items.values())

    def _notify(self, req: ApprovalRequest) -> None:
        if self.on_change:
            try:
                self.on_change(req)
            except Exception:
                pass
