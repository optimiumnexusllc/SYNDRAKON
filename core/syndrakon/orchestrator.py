"""
syndrakon.orchestrator
=======================

The planner/worker core — the drákon's single mind over many bodies.

SYNDRAKON uses a **dual-graph** model with generalist planning:
a *planner* turns an engagement objective into a plan of capability-typed tasks,
then dispatches each task to the best-fit adapter (worker). Results flow back
into one shared attack-surface graph, which the planner re-reads to decide the
next wave — recon → scan → web/exploit → post-exploit → remediate.

Two guardrails wrap every dispatch:
  1. :class:`~syndrakon.safety.scope.Scope` — target must be in the authorized
     perimeter, or the task is refused.
  2. :class:`~syndrakon.safety.approvals.ApprovalQueue` — high-impact tasks wait
     for a human verdict before the adapter runs.

The planner uses the **local** LLM (Ollama/vLLM) for task decomposition and
triage — no engagement data leaves the perimeter.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass

from .adapters.base import AdapterResult, Capability, Task, ToolAdapter
from .graph.attack_surface import AttackSurfaceGraph
from .models.provider import LLMProvider, Message
from .safety.approvals import ApprovalQueue, ApprovalRequest, Risk, Verdict
from .safety.audit import AuditLog
from .safety.ownership import OwnershipVerifier
from .safety.scope import Scope, ScopeViolation
from .tools.registry import ToolRegistry

log = logging.getLogger("syndrakon.orchestrator")

# Which capabilities demand a human gate, regardless of what the plan says.
_RISK = {
    Capability.RECON: Risk.SAFE,
    Capability.SCAN: Risk.LOW,
    Capability.SECRETS: Risk.LOW,
    Capability.WEBAPP: Risk.MEDIUM,
    Capability.EXPLOIT: Risk.HIGH,
    Capability.POST_EXPLOIT: Risk.HIGH,
    Capability.REMEDIATE: Risk.LOW,
    Capability.TRAFFIC: Risk.SAFE,
}

_PLANNER_SYSTEM = """You are the SYNDRAKON planner for an AUTHORIZED penetration \
test. You only plan actions against targets inside the provided scope. Given an \
objective and the current attack-surface summary, output a JSON list of tasks. \
Each task: {"capability": one of [RECON,SCAN,WEBAPP,EXPLOIT,POST_EXPLOIT,SECRETS,\
REMEDIATE,TRAFFIC], "target": str (must be in scope), "intent": str}. Prefer \
breadth (recon, scan) before depth (exploit). Never target anything not in scope."""


@dataclass
class Worker:
    adapter: ToolAdapter


class Orchestrator:
    #: capabilities that send payloads / act on the target (need ownership proof)
    INTRUSIVE = (Capability.SCAN | Capability.WEBAPP | Capability.EXPLOIT |
                 Capability.POST_EXPLOIT)

    def __init__(self, adapters: list[ToolAdapter], llm: LLMProvider,
                 scope: Scope, approvals: ApprovalQueue,
                 audit: AuditLog | None = None,
                 ownership: "OwnershipVerifier | None" = None,
                 require_ownership_proof: bool = False,
                 store=None) -> None:
        self.adapters = adapters
        self.llm = llm
        self.scope = scope
        self.approvals = approvals
        self.audit = audit or AuditLog()
        self.ownership = ownership
        self.require_ownership_proof = require_ownership_proof
        self.store = store
        self.graph = AttackSurfaceGraph()
        self.config_model: dict = {}
        self.tools = ToolRegistry({a.name for a in adapters})

    # --- adapter selection -------------------------------------------------
    def _pick(self, cap: Capability) -> ToolAdapter | None:
        candidates = [a for a in self.adapters if a.supports(cap) and a.available()]
        # deterministic preference order per capability (plays to each strength)
        pref = {
            Capability.RECON: ["augur", "wraith", "drake", "oracle"],
            Capability.SCAN: ["augur", "drake"],
            Capability.WEBAPP: ["talon", "oracle"],
            Capability.EXPLOIT: ["talon", "wraith", "oracle", "drake"],
            Capability.POST_EXPLOIT: ["drake", "augur"],
            Capability.SECRETS: ["augur"],
            Capability.REMEDIATE: ["augur"],
            Capability.TRAFFIC: ["wraith"],
        }.get(cap, [])
        candidates.sort(key=lambda a: pref.index(a.name) if a.name in pref else 99)
        return candidates[0] if candidates else None

    # --- planning ----------------------------------------------------------
    def plan(self, objective: str) -> list[Task]:
        summary = json.dumps(self.graph.counts())
        msg = [
            Message("system", _PLANNER_SYSTEM),
            Message("user", f"Scope allow={self.scope.allow} deny={self.scope.deny}\n"
                            f"Attack surface so far: {summary}\nObjective: {objective}"),
        ]
        out = self.llm.chat(msg)
        tasks: list[Task] = []
        try:
            raw = json.loads(_extract_json(out.text))
            for t in raw:
                cap = Capability[t["capability"]]
                tasks.append(Task(capability=cap, target=t["target"],
                                  intent=t.get("intent", ""),
                                  requires_approval=_RISK[cap] >= self.approvals.auto_below))
        except Exception as e:
            log.warning("planner parse failed (%s); falling back to recon", e)
            for tgt in self.scope.allow:
                tasks.append(Task(Capability.RECON, tgt, "baseline reconnaissance"))
        return tasks

    # --- dispatch ----------------------------------------------------------
    def dispatch(self, task: Task) -> AdapterResult:
        cap = task.capability.name
        # 1) scope gate
        try:
            self.scope.enforce(task.target)
        except ScopeViolation as e:
            log.warning("scope-guard refused task: %s", e)
            self.audit.record("scope.refused", target=task.target, capability=cap, reason=str(e))
            r = AdapterResult()
            r.log.append(f"[scope-guard] refused: {e}")
            return r
        self.audit.record("scope.allowed", target=task.target, capability=cap)

        # 1b) proof-of-ownership gate for intrusive capabilities
        if (self.require_ownership_proof and (task.capability & self.INTRUSIVE)
                and not (self.ownership and self.ownership.is_verified(task.target))):
            self.audit.record("ownership.unverified", target=task.target, capability=cap)
            log.warning("ownership not proven for intrusive task on %s", task.target)
            r = AdapterResult()
            r.log.append(f"[ownership] refused {cap}: target not proven owned "
                         f"(syndrakon challenge {task.target})")
            return r

        adapter = self._pick(task.capability)
        if adapter is None:
            self.audit.record("dispatch.no_engine", target=task.target, capability=cap)
            r = AdapterResult()
            r.log.append(f"[orchestrator] no available engine for {cap}")
            return r

        # 2) approval gate
        risk = _RISK[task.capability]
        if self.approvals.requires_gate(risk):
            req = self.approvals.submit(ApprovalRequest(
                agent=f"{adapter.label}", action=f"{cap} · {task.target}",
                command=task.intent or cap, risk=risk,
                target=task.target, rationale=task.intent))
            verdict = self.approvals.wait(req.id, timeout=task.params.get("approval_timeout"))
            self.audit.record("approval.verdict", target=task.target, capability=cap,
                              engine=adapter.name, risk=risk.name, verdict=verdict.value,
                              by=req.decided_by)
            if verdict is not Verdict.APPROVED:
                r = AdapterResult()
                r.log.append(f"[approval] {cap} on {task.target}: {verdict.value}")
                return r

        # 3) run and merge
        adapter.config.setdefault("model", self.config_model)
        self.audit.record("dispatch.run", target=task.target, capability=cap, engine=adapter.name)
        result = adapter.run(task)
        self.graph.merge_result(result)
        self.audit.record("dispatch.done", target=task.target, capability=cap, engine=adapter.name,
                          assets=len(result.assets), findings=len(result.findings))
        return result

    # --- engagement loop ---------------------------------------------------
    def run_engagement(self, objective: str, waves: int = 3) -> AttackSurfaceGraph:
        if self.store:
            self.store.save_engagement(self.scope)
        for w in range(waves):
            log.info("planning wave %d/%d", w + 1, waves)
            for task in self.plan(objective):
                self.dispatch(task)
        if self.store:
            self.store.save_graph(self.scope.engagement_id, self.graph)
        return self.graph


def _extract_json(text: str) -> str:
    """Pull the first JSON array/object out of an LLM reply (handles code fences)."""
    text = text.strip()
    if "```" in text:
        import re
        m = re.search(r"```(?:json)?\s*(.+?)```", text, re.DOTALL)
        if m:
            text = m.group(1).strip()
    start = min((i for i in (text.find("["), text.find("{")) if i != -1), default=0)
    return text[start:]
