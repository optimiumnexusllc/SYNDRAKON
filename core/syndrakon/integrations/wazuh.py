"""
Connecteur Wazuh — SIEM (Module 3) & gestion des vulnérabilités (Module 4).

Deux surfaces d'API Wazuh sont utilisées (conforme Wazuh 4.8+) :

* API du *manager* (port 55000) — authentification JWT via
  ``POST /security/user/authenticate`` (basic auth), puis ``Bearer`` ; sert au
  contrôle de santé et aux informations système.
* API du *indexer* (OpenSearch, port 9200) — depuis la 4.8 les vulnérabilités
  et les alertes sont INDEXÉES : on interroge directement
  ``wazuh-states-vulnerabilities-*`` (inventaire des vulnérabilités) et
  ``wazuh-alerts-*`` (alertes + MITRE ATT&CK via ``rule.mitre.id``).

Les identifiants et l'URL restent stockés LOCALEMENT (runs/integrations.json) ;
aucune donnée d'engagement ne quitte l'hôte vers une API tierce — Wazuh est
l'infrastructure de l'utilisateur.

Les fonctions réseau sont des « honest runners » : en cas d'injoignabilité elles
renvoient ``{"available": False, "note": ...}`` plutôt que de lever. Les fonctions
d'analyse (parse_*, *_to_findings) sont pures et testées hors réseau.
"""
from __future__ import annotations

import base64
import json
import os
import ssl
import urllib.request
from pathlib import Path

from ..adapters.base import Finding, FindingStatus, Severity

_CONFIG_PATH = os.environ.get("SYNDRAKON_INTEGRATIONS", "runs/integrations.json")

_SEV_MAP = {"critical": Severity.CRITICAL, "high": Severity.HIGH,
            "medium": Severity.MEDIUM, "low": Severity.LOW,
            "none": Severity.INFO, "": Severity.INFO}


# --- configuration locale -------------------------------------------------- #
def load_config() -> dict:
    p = Path(_CONFIG_PATH)
    if not p.exists():
        return {}
    try:
        return json.loads(p.read_text()).get("wazuh", {})
    except Exception:
        return {}


def save_config(cfg: dict) -> None:
    p = Path(_CONFIG_PATH)
    p.parent.mkdir(parents=True, exist_ok=True)
    data = {}
    if p.exists():
        try:
            data = json.loads(p.read_text())
        except Exception:
            data = {}
    data["wazuh"] = cfg
    p.write_text(json.dumps(data, indent=2))


def public_config() -> dict:
    """Configuration sans le mot de passe (pour l'UI)."""
    c = load_config()
    return {"api_url": c.get("api_url", ""), "indexer_url": c.get("indexer_url", ""),
            "user": c.get("user", ""), "indexer_user": c.get("indexer_user", ""),
            "auto_sync": bool(c.get("auto_sync", False)),
            "interval_min": int(c.get("interval_min", 15)),
            "push_rules": bool(c.get("push_rules", False)),
            "configured": bool(c.get("api_url"))}


# --- client réseau (honest runner) ----------------------------------------- #
def _http(url, method="GET", headers=None, body=None, timeout=15):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE                 # certificats auto-signés Wazuh
    data = body.encode() if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:  # noqa: S310
        return r.status, r.read().decode("utf-8", "replace")


class WazuhClient:
    def __init__(self, api_url, user, password, indexer_url="",
                 indexer_user="", indexer_password="", timeout=15):
        self.api_url = (api_url or "").rstrip("/")
        self.user = user
        self.password = password
        self.indexer_url = (indexer_url or "").rstrip("/")
        # L'indexer a souvent des identifiants distincts (admin) ; repli sur l'API.
        self.indexer_user = indexer_user or user
        self.indexer_password = indexer_password or password
        self.timeout = timeout
        self._token = None

    @classmethod
    def from_config(cls) -> WazuhClient | None:
        c = load_config()
        if not c.get("api_url"):
            return None
        return cls(c["api_url"], c.get("user", ""), c.get("password", ""),
                   c.get("indexer_url", ""), c.get("indexer_user", ""),
                   c.get("indexer_password", ""), int(c.get("timeout", 15)))

    def _basic(self) -> str:
        return base64.b64encode(f"{self.user}:{self.password}".encode()).decode()

    def _basic_indexer(self) -> str:
        return base64.b64encode(
            f"{self.indexer_user}:{self.indexer_password}".encode()).decode()

    def authenticate(self) -> str:
        st, body = _http(f"{self.api_url}/security/user/authenticate?raw=true",
                         "POST", {"Authorization": f"Basic {self._basic()}"}, timeout=self.timeout)
        if st != 200:
            raise RuntimeError(f"authentification refusée (HTTP {st})")
        self._token = body.strip()
        return self._token

    def health(self) -> dict:
        try:
            self.authenticate()
            st, body = _http(f"{self.api_url}/",
                             headers={"Authorization": f"Bearer {self._token}"},
                             timeout=self.timeout)
            title = json.loads(body).get("data", {}).get("title", "Wazuh API")
            return {"available": st == 200, "api": title}
        except Exception as e:
            return {"available": False, "note": str(e)[:180]}

    def _indexer_search(self, index: str, query: dict, size: int = 500) -> dict:
        body = json.dumps({"size": size, "query": query})
        st, resp = _http(f"{self.indexer_url}/{index}/_search",
                         "POST", {"Authorization": f"Basic {self._basic_indexer()}",
                                  "Content-Type": "application/json"}, body, self.timeout)
        if st != 200:
            raise RuntimeError(f"indexer HTTP {st}")
        return json.loads(resp)

    def push_rules_file(self, filename: str, content: str) -> dict:
        """Téléverse un fichier de règles custom sur le manager (PUT /rules/files)."""
        try:
            self.authenticate()
            st, body = _http(
                f"{self.api_url}/rules/files/{filename}?overwrite=true", "PUT",
                {"Authorization": f"Bearer {self._token}",
                 "Content-Type": "application/octet-stream"}, content, self.timeout)
            return {"available": st in (200, 204), "status": st, "body": body[:200]}
        except Exception as e:
            return {"available": False, "note": str(e)[:180]}

    def restart_manager(self) -> bool:
        try:
            if not self._token:
                self.authenticate()
            st, _ = _http(f"{self.api_url}/manager/restart", "PUT",
                          {"Authorization": f"Bearer {self._token}"}, timeout=self.timeout)
            return st in (200, 204)
        except Exception:
            return False

    def fetch_vulnerabilities(self, size: int = 500) -> dict:
        return self._indexer_search("wazuh-states-vulnerabilities-*", {"match_all": {}}, size)

    def fetch_alerts(self, size: int = 500) -> dict:
        # alertes récentes porteuses d'une technique MITRE (threat intelligence)
        q = {"bool": {"filter": [{"exists": {"field": "rule.mitre.id"}}]}}
        return self._indexer_search("wazuh-alerts-*", q, size)


# --- analyse (pur, testable) ----------------------------------------------- #
def _get(d: dict, *path, default=""):
    for k in path:
        if not isinstance(d, dict):
            return default
        d = d.get(k, {})
    return d if d not in ({}, None) else default


def parse_vulnerabilities(resp: dict) -> list[dict]:
    """Normalise les hits de wazuh-states-vulnerabilities-* (schéma ECS 4.8+)."""
    out = []
    for hit in _get(resp, "hits", "hits", default=[]) or []:
        s = hit.get("_source", {})
        out.append({
            "cve": _get(s, "vulnerability", "id"),
            "severity": str(_get(s, "vulnerability", "severity", default="")).lower(),
            "cvss": _get(s, "vulnerability", "score", "base", default=None),
            "package": _get(s, "package", "name"),
            "version": _get(s, "package", "version"),
            "agent": _get(s, "agent", "name") or _get(s, "agent", "id"),
        })
    return out


def parse_alerts(resp: dict) -> list[dict]:
    """Normalise les hits de wazuh-alerts-* (alerte + MITRE ATT&CK)."""
    out = []
    for hit in _get(resp, "hits", "hits", default=[]) or []:
        s = hit.get("_source", {})
        mitre = _get(s, "rule", "mitre", "id", default=[])
        if isinstance(mitre, str):
            mitre = [mitre]
        out.append({
            "rule": _get(s, "rule", "description"),
            "level": int(_get(s, "rule", "level", default=0) or 0),
            "mitre": list(mitre),
            "agent": _get(s, "agent", "name") or _get(s, "agent", "id"),
            "ts": _get(s, "timestamp") or _get(s, "@timestamp"),
        })
    return out


def mitre_coverage(alerts: list[dict]) -> list[dict]:
    """Agrège les techniques ATT&CK observées (threat intelligence)."""
    counts: dict[str, int] = {}
    for a in alerts:
        for t in a.get("mitre", []):
            counts[t] = counts.get(t, 0) + 1
    return [{"technique": t, "count": n}
            for t, n in sorted(counts.items(), key=lambda x: x[1], reverse=True)]


def vulns_to_findings(vulns: list[dict]) -> list[Finding]:
    """Convertit les vulnérabilités Wazuh en findings SYNDRAKON (Module 4)."""
    findings = []
    for v in vulns:
        if not v.get("cve"):
            continue
        sev = _SEV_MAP.get((v.get("severity") or "").lower(), Severity.INFO)
        pkg = f"{v.get('package', '')} {v.get('version', '')}".strip()
        try:
            cvss = float(v["cvss"]) if v.get("cvss") not in (None, "") else None
        except (TypeError, ValueError):
            cvss = None
        findings.append(Finding(
            title=f"{v['cve']} — {pkg}" if pkg else v["cve"],
            severity=sev, target=v.get("agent", "") or "endpoint",
            source="SENTINEL", status=FindingStatus.OPEN, cvss=cvss, cwe=v["cve"],
            evidence=f"Paquet affecté : {pkg}" if pkg else ""))
    return findings
