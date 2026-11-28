"""
syndrakon.adapters.base
=======================

The adapter contract. SYNDRAKON does **not** fork or re-implement the five
upstream engines — it drives each one, as a vendored submodule, behind a single
normalized interface so the orchestrator can treat them as interchangeable
capabilities and merge their output into one shared attack-surface graph.

Each upstream keeps its own licence (see ``NOTICE``). Adapters shell out to the
vendored tool, call its local API, or speak MCP to it — whatever that tool
exposes — and normalize results into the dataclasses below.
"""
from __future__ import annotations

import abc
import enum
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime


class Capability(enum.Flag):
    """What a given engine can contribute to an engagement."""
    RECON        = enum.auto()   # asset discovery, subdomains, ports, services
    SCAN         = enum.auto()   # vulnerability scanning / template matching
    WEBAPP       = enum.auto()   # web app & API testing
    EXPLOIT      = enum.auto()   # validated exploitation (PoC)
    POST_EXPLOIT = enum.auto()   # lateral movement, pivoting, privesc
    SECRETS      = enum.auto()   # credential / secret hunting
    REMEDIATE    = enum.auto()   # code-fix, PRs, remediation guidance
    TRAFFIC      = enum.auto()   # full request/response recording


class Severity(enum.IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()


class FindingStatus(enum.Enum):
    OPEN = "open"
    VALIDATING = "validating"
    VALIDATED = "validated"        # confirmed by working PoC
    REMEDIATION_READY = "remediation_ready"
    FALSE_POSITIVE = "false_positive"


def _id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


@dataclass
class Asset:
    """A node in the unified attack-surface graph."""
    kind: str                       # host | service | endpoint | credential | access
    value: str                      # e.g. "api.acme.example", "203.0.113.17:443"
    source: str = ""                # adapter that discovered it
    attrs: dict = field(default_factory=dict)
    id: str = field(default_factory=lambda: _id("ast"))
    seen_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class Finding:
    title: str
    severity: Severity
    target: str
    source: str                     # adapter / engine that produced it
    status: FindingStatus = FindingStatus.OPEN
    cvss: float | None = None
    cwe: str | None = None
    evidence: str = ""              # PoC output, request/response, excerpt
    remediation: str = ""
    corroborated_by: list[str] = field(default_factory=list)  # engines that confirmed it
    id: str = field(default_factory=lambda: _id("fnd"))
    found_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def confidence(self) -> int:
        """1 for a single source, +1 per corroborating engine."""
        return 1 + len(self.corroborated_by)


@dataclass
class Task:
    """A unit of work the planner hands to a worker/adapter."""
    capability: Capability
    target: str
    intent: str                     # natural-language objective for the agent
    params: dict = field(default_factory=dict)
    requires_approval: bool = False
    id: str = field(default_factory=lambda: _id("tsk"))


@dataclass
class AdapterResult:
    assets: list[Asset] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    log: list[str] = field(default_factory=list)
    raw: dict = field(default_factory=dict)


class ToolAdapter(abc.ABC):
    """One adapter per vendored engine."""

    #: machine name, e.g. "talon"
    name: str = "base"
    #: human label, e.g. "TALON"
    label: str = "Base"
    #: capabilities this engine contributes
    capabilities: Capability = Capability(0)

    def __init__(self, config: dict | None = None) -> None:
        self.config = config or {}

    def supports(self, cap: Capability) -> bool:
        return bool(self.capabilities & cap)

    @abc.abstractmethod
    def available(self) -> bool:
        """Is the vendored engine installed / reachable right now?"""

    @abc.abstractmethod
    def run(self, task: Task) -> AdapterResult:
        """Execute a task and return normalized assets/findings."""

    def stream(self, task: Task) -> Iterator[str]:
        """Optional live log stream; default wraps :meth:`run`."""
        yield from self.run(task).log

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self.label!r} caps={self.capabilities!r}>"
