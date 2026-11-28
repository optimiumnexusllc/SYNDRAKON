"""
syndrakon.safety.ownership
===========================

Proof-of-ownership pre-flight. Being *in scope* says the operator declared a
target authorized; proof-of-ownership makes them demonstrate control of it
before any intrusive action runs. Two challenge methods, both operator-placed:

  * **DNS TXT**  — a ``syndrakon-verify=<token>`` TXT record on the domain.
  * **HTTP file** — ``http(s)://<host>/.well-known/syndrakon-verify.txt`` whose
    body contains the token.

The resolver and HTTP fetcher are injectable so this is testable offline and so
a deployment can plug in its own. When ``require_ownership_proof`` is set, the
orchestrator refuses intrusive capabilities against unverified targets.
"""
from __future__ import annotations

import secrets
from collections.abc import Callable
from urllib.parse import urlparse

TOKEN_PREFIX = "syndrakon-verify="
WELL_KNOWN = "/.well-known/syndrakon-verify.txt"


class OwnershipError(Exception):
    pass


def _host_of(target: str) -> str:
    if "://" in target:
        return urlparse(target).hostname or target
    return target.rsplit(":", 1)[0] if target.count(":") == 1 else target


def _default_dns_txt(domain: str) -> list[str]:
    try:
        import dns.resolver  # type: ignore
    except Exception as e:  # dnspython not installed
        raise OwnershipError("DNS resolver unavailable (install dnspython)") from e
    return [b"".join(r.strings).decode() for r in dns.resolver.resolve(domain, "TXT")]


def _default_http_get(url: str) -> str:
    import httpx
    with httpx.Client(timeout=10.0, follow_redirects=True) as c:
        r = c.get(url)
        r.raise_for_status()
        return r.text


class OwnershipVerifier:
    def __init__(self, *, dns_txt: Callable[[str], list[str]] | None = None,
                 http_get: Callable[[str], str] | None = None,
                 store_path: str | None = None) -> None:
        self._dns_txt = dns_txt or _default_dns_txt
        self._http_get = http_get or _default_http_get
        self._store_path = store_path
        self._tokens: dict[str, str] = self._load()   # host -> token (persisted)
        self._verified: set[str] = set()               # proven this session only

    def _load(self) -> dict[str, str]:
        if not self._store_path:
            return {}
        import json
        from pathlib import Path
        p = Path(self._store_path)
        return json.loads(p.read_text()) if p.exists() else {}

    def _save(self) -> None:
        if not self._store_path:
            return
        import json
        from pathlib import Path
        p = Path(self._store_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self._tokens, indent=2))

    def challenge(self, target: str) -> str:
        """Mint (or reuse) a token the operator must publish for this host."""
        host = _host_of(target)
        if host not in self._tokens:
            self._tokens[host] = secrets.token_hex(16)
            self._save()
        return self._tokens[host]

    def token_for(self, target: str) -> str | None:
        return self._tokens.get(_host_of(target))

    def verify_dns(self, target: str) -> bool:
        host = _host_of(target)
        token = self._tokens.get(host)
        if not token:
            raise OwnershipError(f"no challenge issued for {host}")
        records = self._dns_txt(host)
        if any(rec.strip() == f"{TOKEN_PREFIX}{token}" for rec in records):
            self._verified.add(host)
            return True
        return False

    def verify_http(self, target: str) -> bool:
        host = _host_of(target)
        token = self._tokens.get(host)
        if not token:
            raise OwnershipError(f"no challenge issued for {host}")
        scheme = "https" if not target.startswith("http://") else "http"
        body = self._http_get(f"{scheme}://{host}{WELL_KNOWN}")
        if token in body:
            self._verified.add(host)
            return True
        return False

    def is_verified(self, target: str) -> bool:
        return _host_of(target) in self._verified

    def mark_verified(self, target: str) -> None:
        """Record an out-of-band verification (e.g. signed RoE on file)."""
        self._verified.add(_host_of(target))
