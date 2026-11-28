"""
SYNDRAKON — Unified Autonomous Offensive Intelligence.

A self-hosted, local-model-first orchestration layer that unifies five
open-source agentic pentesting engines (PentAGI, Strix, RedAmon, ARTEX,
ARTEMIS) behind one planner/worker core, one attack-surface graph, one console,
and one set of authorization guardrails.

Built for AUTHORIZED engagements only. See SECURITY.md and AUTHORIZATION.md.
"""
__version__ = "0.1.0"

from .orchestrator import Orchestrator  # noqa: E402,F401
from .config import Settings  # noqa: E402,F401

__all__ = ["Orchestrator", "Settings", "__version__"]
