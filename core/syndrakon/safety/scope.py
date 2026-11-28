"""
syndrakon.safety.scope
=======================

Scope enforcement — the non-negotiable guardrail.

SYNDRAKON only acts against assets the operator **owns or is explicitly
authorized to test**. Every task is checked against the engagement's allow-list
and deny-list *before* any adapter is invoked. A target that is out of scope, or
that matches an exclusion, is refused and logged as a scope-guard event — it is
never silently widened.

Matching covers hostnames (with wildcard subdomains), IPv4/IPv6 addresses and
CIDR ranges, and URLs (host extracted).
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse


class ScopeViolation(Exception):
    """Raised when a task targets something outside the authorized perimeter."""


def _host_of(target: str) -> str:
    if "://" in target:
        return urlparse(target).hostname or target
    # strip :port
    return target.rsplit(":", 1)[0] if re.search(r":\d+$", target) else target


def _as_network(value: str):
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def _host_matches(host: str, pattern: str) -> bool:
    host, pattern = host.lower().strip("."), pattern.lower().strip(".")
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return host == suffix or host.endswith("." + suffix)
    return host == pattern


@dataclass
class Scope:
    """Authorized perimeter for one engagement."""
    engagement_id: str
    allow: list[str] = field(default_factory=list)   # hosts, wildcards, CIDRs
    deny: list[str] = field(default_factory=list)     # exclusions win over allow
    violations: list[str] = field(default_factory=list)

    # --- matching ----------------------------------------------------------
    def _matches_any(self, target: str, patterns: list[str]) -> bool:
        host = _host_of(target)
        ip = None
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            pass
        for p in patterns:
            net = _as_network(p)
            if net is not None and ip is not None and ip in net:
                return True
            if net is None and _host_matches(host, p):
                return True
        return False

    def contains(self, target: str) -> bool:
        if self._matches_any(target, self.deny):
            return False
        return self._matches_any(target, self.allow)

    # --- enforcement -------------------------------------------------------
    def enforce(self, target: str) -> None:
        if self._matches_any(target, self.deny):
            self.violations.append(f"DENY-LIST hit: {target}")
            raise ScopeViolation(f"{target!r} is on the exclusion list")
        if not self._matches_any(target, self.allow):
            self.violations.append(f"OUT-OF-SCOPE: {target}")
            raise ScopeViolation(f"{target!r} is outside the authorized scope")

    def guard(self, target: str) -> bool:
        """Non-raising check used by the UI; records violations."""
        try:
            self.enforce(target)
            return True
        except ScopeViolation:
            return False

    @classmethod
    def from_config(cls, cfg: dict) -> "Scope":
        return cls(
            engagement_id=cfg.get("engagement_id", "ENG-UNSET"),
            allow=list(cfg.get("allow", [])),
            deny=list(cfg.get("deny", [])),
        )
