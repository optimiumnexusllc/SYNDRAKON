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

from .adapters.artemis import ArtemisAdapter
from .adapters.artex import ArtexAdapter
from .adapters.base import ToolAdapter
from .adapters.pentagi import PentAGIAdapter
from .adapters.redamon import RedAmonAdapter
from .adapters.strix import StrixAdapter
from .models.provider import LLMProvider, build_provider
from .safety.approvals import ApprovalQueue, Risk
from .safety.scope import Scope

ADAPTERS: dict[str, type[ToolAdapter]] = {
    "pentagi": PentAGIAdapter,
    "strix": StrixAdapter,
    "redamon": RedAmonAdapter,
    "artex": ArtexAdapter,
    "artemis": ArtemisAdapter,
}


class Settings:
    def __init__(self, data: dict) -> None:
        self.raw = data
        self.model_cfg: dict = data.get("model", {})
        self.provider: LLMProvider = build_provider(self.model_cfg)
        self.scope: Scope = Scope.from_config(data.get("scope", {}))
        # Approval floor: config may raise the gate but never drop it below MEDIUM.
        floor = str(data.get("approvals", {}).get("auto_below", "MEDIUM")).upper()
        auto_below = Risk[floor] if floor in Risk.__members__ else Risk.MEDIUM
        auto_below = max(Risk.SAFE, min(auto_below, Risk.MEDIUM))
        self.approvals = ApprovalQueue(auto_below=auto_below)
        self.adapters: list[ToolAdapter] = self._build_adapters(data.get("adapters", {}))

    def _build_adapters(self, cfg: dict) -> list[ToolAdapter]:
        out: list[ToolAdapter] = []
        enabled = cfg.get("enabled", list(ADAPTERS))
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
    def load(cls, path: str | os.PathLike | None = None) -> "Settings":
        p = Path(path or os.environ.get("SYNDRAKON_CONFIG", "config/syndrakon.yaml"))
        data = yaml.safe_load(p.read_text()) if p.exists() else {}
        return cls(data or {})
