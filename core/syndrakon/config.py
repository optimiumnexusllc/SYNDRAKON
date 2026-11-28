"""
syndrakon.config
================

Loads the engagement + platform configuration (YAML) and wires everything:
local model provider, scope, approval policy and the five adapters.
"""
from __future__ import annotations

import os
from pathlib import Path

import yaml

from .adapters.augur import AugurEngine
from .adapters.base import ToolAdapter
from .adapters.drake import DrakeEngine
from .adapters.oracle import OracleEngine
from .adapters.talon import TalonEngine
from .adapters.wraith import WraithEngine
from .models.provider import LLMProvider, build_provider
from .safety.approvals import ApprovalQueue, Risk
from .safety.scope import Scope

# SYNDRAKON engines (white-label codenames). Order = default load order.
ADAPTERS: dict[str, type[ToolAdapter]] = {
    "drake": DrakeEngine,
    "talon": TalonEngine,
    "augur": AugurEngine,
    "wraith": WraithEngine,
    "oracle": OracleEngine,
}

# Engines whose upstream is copyleft (AGPL). Excluded by the "no-agpl" profile.
AGPL_ENGINES: set[str] = {"wraith"}


class Settings:
    def __init__(self, data: dict, profile: str | None = None) -> None:
        self.raw = data
        # Profile: "full" (default) or "no-agpl" (drops copyleft engines).
        self.profile = (profile or os.environ.get("SYNDRAKON_PROFILE")
                        or data.get("profile") or "full")
        self.model_cfg: dict = data.get("model", {})
        self.provider: LLMProvider = build_provider(self.model_cfg)
        self.scope: Scope = Scope.from_config(data.get("scope", {}))
        # Approval floor: config may raise the gate but never drop it below MEDIUM.
        floor = str(data.get("approvals", {}).get("auto_below", "MEDIUM")).upper()
        auto_below = Risk[floor] if floor in Risk.__members__ else Risk.MEDIUM
        auto_below = max(Risk.SAFE, min(auto_below, Risk.MEDIUM))
        self.approvals = ApprovalQueue(auto_below=auto_below)
        safety = data.get("safety", {})
        self.require_ownership_proof = bool(safety.get("require_ownership_proof", False))
        self.adapters: list[ToolAdapter] = self._build_adapters(data.get("adapters", {}))

    def _build_adapters(self, cfg: dict) -> list[ToolAdapter]:
        out: list[ToolAdapter] = []
        enabled = cfg.get("enabled", list(ADAPTERS))
        if self.profile == "no-agpl":
            enabled = [n for n in enabled if n not in AGPL_ENGINES]
        for name in enabled:
            klass = ADAPTERS.get(name)
            if not klass:
                continue
            acfg = dict(cfg.get(name, {}))
            acfg["model"] = {
                "base_url": self.model_cfg.get("base_url", "http://127.0.0.1:8000/v1"),
                "name": self.model_cfg.get("model", "local"),
                "api_key": self.model_cfg.get("api_key", "EMPTY"),
            }
            out.append(klass(acfg))
        return out

    @classmethod
    def load(cls, path: str | os.PathLike | None = None,
             profile: str | None = None) -> Settings:
        p = Path(path or os.environ.get("SYNDRAKON_CONFIG", "config/syndrakon.yaml"))
        data = yaml.safe_load(p.read_text()) if p.exists() else {}
        return cls(data or {}, profile=profile)
