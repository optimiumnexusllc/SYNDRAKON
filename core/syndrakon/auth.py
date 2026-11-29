"""
syndrakon.auth
=============

Token-based authentication and role-based access control for the console API.

Designed for a self-hosted appliance: **auth is off until you configure users**
(``config/users.yaml``). With no users, the localhost console stays open — no
imposed complexity. Add users and every ``/api/*`` call (except branding, needed
pre-login) requires a bearer token whose role carries the right permission.

Roles → permissions:
    viewer    read
    operator  read, run
    approver  read, approve
    admin     read, run, approve, manage
"""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

import yaml

PERMS: dict[str, set[str]] = {
    "viewer": {"read"},
    "operator": {"read", "run"},
    "approver": {"read", "approve"},
    "admin": {"read", "run", "approve", "manage"},
}


def new_token() -> str:
    return "sdk_" + secrets.token_urlsafe(32)


@dataclass
class User:
    name: str
    token: str
    role: str = "viewer"


@dataclass
class AuthConfig:
    users: list[User] = field(default_factory=list)

    @property
    def enabled(self) -> bool:
        return bool(self.users)

    def principal(self, token: str | None) -> User | None:
        if not token:
            return None
        return next((u for u in self.users
                     if secrets.compare_digest(u.token, token)), None)

    def allows(self, token: str | None, perm: str) -> bool:
        if not self.enabled:
            return True
        u = self.principal(token)
        return bool(u and perm in PERMS.get(u.role, set()))

    @classmethod
    def load(cls, path: str | os.PathLike | None = None) -> "AuthConfig":
        p = Path(path or os.environ.get("SYNDRAKON_USERS", "config/users.yaml"))
        if not p.exists():
            return cls()
        data = yaml.safe_load(p.read_text()) or {}
        users = [User(name=u["name"], token=u["token"], role=u.get("role", "viewer"))
                 for u in data.get("users", []) if u.get("token")]
        return cls(users=users)
