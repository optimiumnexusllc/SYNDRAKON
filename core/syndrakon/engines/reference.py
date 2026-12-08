"""
Moteurs de référence SYNDRAKON — implémentations locales, conformes aux contrats.

Objectif : rendre la plateforme pleinement fonctionnelle (console « Moteurs UP »,
pipelines offensifs de bout en bout) **sans** déployer les frameworks tiers lourds
derrière DRAKE/TALON/AUGUR/WRAITH/ORACLE. Ce sont de VRAIS services/paquets locaux
qui répondent exactement comme le décrit docs/ENGINE_CONTRACT.md — pas un faux état.

- DRAKE / AUGUR / WRAITH : services REST (contrats /health + /flows|/operations|/tasks).
- TALON / ORACLE : paquets de référence écrits dans vendor/ (détectés par available()).

Les vrais moteurs se substituent sans changement de code : init des sous-modules
`vendor/` (TALON/ORACLE) et URL de service en configuration (DRAKE/AUGUR/WRAITH).

Résultats de référence : synthétiques et bénins (dérivés de la cible), pour la
formation / démo / dev. Pur stdlib (aucune dépendance).
"""
from __future__ import annotations

import hashlib
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# ports par défaut attendus par les adaptateurs REST
ENGINE_PORTS = {"drake": 8080, "augur": 3000, "wraith": 8787}


def _seeded(target: str, salt: str) -> int:
    return int(hashlib.sha256(f"{target}|{salt}".encode()).hexdigest()[:6], 16)


def _drake_flows(body: dict) -> dict:
    target = body.get("target", "cible")
    n = _seeded(target, "drake")
    host = target if target.replace(".", "").isdigit() else "10.10.20.30"
    return {
        "engine": "reference", "assets": [{"kind": "host", "value": host}],
        "findings": [{
            "title": "Service SMB exposé (MS17-010 potentiel)" if n % 2 else "Service RDP exposé",
            "severity": "critical" if n % 2 else "high",
            "target": host, "cvss": 9.3 if n % 2 else 8.1,
            "evidence": f"Flux orchestré sur {target} — service atteignable (réf.)",
        }],
    }


def _augur_operations(body: dict) -> dict:
    target = body.get("target", "repo")
    return {
        "engine": "reference",
        "graph": {"nodes": [{"type": "repo", "value": target, "props": {"stars": _seeded(target, "a") % 50}}]},
        "findings": [{
            "title": "Secret en dur (clé AWS)", "severity": "high", "target": target,
            "cvss": 8.1, "cwe": "CWE-798", "evidence": "AKIA… détecté (réf.)",
            "remediation": "Révoquer et faire tourner la clé ; purger l'historique git.",
            "pr_url": "",
        }],
    }


def _wraith_tasks(body: dict) -> dict:
    target = body.get("target", "cible")
    host = target if target.replace(".", "").isdigit() else "10.10.20.40"
    return {
        "engine": "reference",
        "asset_graph": {"nodes": [{"kind": "host", "label": host}]},
        "findings": [{
            "title": "Contournement d'authentification", "severity": "high", "target": host,
            "cvss": 8.2, "transcript": "GET /admin → 200 sans session (réf.)", "confirmed": True,
        }],
    }


_ROUTES_GET = {"/api/v1/health", "/api/health", "/api/status"}
_ROUTES_POST = {"/api/v1/flows": _drake_flows, "/api/operations": _augur_operations,
                "/api/tasks": _wraith_tasks}


class ReferenceHandler(BaseHTTPRequestHandler):
    """Sert les trois contrats REST (DRAKE/AUGUR/WRAITH) sur n'importe quel port."""

    def log_message(self, *a):  # silencieux
        pass

    def _send(self, obj: dict, code: int = 200) -> None:
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path in _ROUTES_GET:
            self._send({"status": "ok", "engine": "reference"})
        else:
            self._send({}, 404)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            body = {}
        fn = _ROUTES_POST.get(self.path)
        self._send(fn(body) if fn else {}, 200 if fn else 404)


def serve_background(ports: dict | None = None, host: str | None = None) -> list[ThreadingHTTPServer]:
    """Démarre un service de référence par port (threads démons). Retourne les serveurs."""
    import threading
    ports = ports or ENGINE_PORTS
    host = host or os.environ.get("SYNDRAKON_ENGINES_HOST", "127.0.0.1")
    servers = []
    for p in sorted(set(ports.values())):
        srv = ThreadingHTTPServer((host, p), ReferenceHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
    return servers


def serve_forever(ports: dict | None = None) -> None:
    """Démarre les services REST de référence et bloque (Ctrl-C pour arrêter)."""
    import time
    servers = serve_background(ports)
    bound = ", ".join(str(s.server_address[1]) for s in servers)
    print(f"Moteurs de référence REST (DRAKE/AUGUR/WRAITH) à l'écoute sur : {bound}")
    print("Ctrl-C pour arrêter.")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        for s in servers:
            s.shutdown()


# --------------------------------------------------------------------------- #
#  Paquets de référence TALON / ORACLE (détectés par available() sur disque)   #
# --------------------------------------------------------------------------- #
_TALON_REF = r'''#!/usr/bin/env python3
"""TALON — runner de référence (contrat CLI documenté). Écrit runs/<run-name>/findings.json."""
import argparse, json, os
p = argparse.ArgumentParser()
p.add_argument("--target", default="cible"); p.add_argument("--run-name", default="sdk-ref")
p.add_argument("--scan-mode", default="standard"); p.add_argument("--instruction", default="")
p.add_argument("-n", action="store_true"); a, _ = p.parse_known_args()
d = os.path.join("runs", a.run_name); os.makedirs(d, exist_ok=True)
findings = {"engine": "reference",
  "assets": [{"kind": "endpoint", "value": a.target}],
  "findings": [{"title": "Injection SQL (référence)", "severity": "high",
     "target": a.target, "cvss": 8.2, "cwe": "CWE-89",
     "poc": f"' OR '1'='1 sur {a.target} (réf.)", "validated": True,
     "remediation": "Requêtes paramétrées."}]}
open(os.path.join(d, "findings.json"), "w").write(json.dumps(findings, indent=2))
print(f"[talon-ref] findings -> {d}/findings.json")
'''

_ORACLE_RUN = r'''#!/usr/bin/env python3
"""ORACLE — runner de référence (contrat `python -m oracle.run`). Écrit <output>/report.json."""
import argparse, json, os
p = argparse.ArgumentParser()
p.add_argument("--target", default="cible"); p.add_argument("--objective", default="")
p.add_argument("--model-base-url", default=""); p.add_argument("--model", default="local")
p.add_argument("--output", required=True); a, _ = p.parse_known_args()
os.makedirs(a.output, exist_ok=True)
report = {"engine": "reference",
  "attack_surface": [{"kind": "endpoint", "value": a.target}],
  "vulnerabilities": [{"name": "SSRF (référence)", "severity": "high",
     "location": a.target, "cvss": 8.0, "cwe": "CWE-918",
     "reasoning": f"Requête contrôlable vers métadonnées internes depuis {a.target} (réf.)",
     "verified": True}]}
open(os.path.join(a.output, "report.json"), "w").write(json.dumps(report, indent=2))
print(f"[oracle-ref] report -> {a.output}/report.json")
'''


def _vendor_root() -> Path:
    return Path(os.environ.get("SYNDRAKON_VENDOR", "vendor")).resolve()


def provision_local_engines(vendor_root: Path | None = None, *, force: bool = False) -> list[str]:
    """Écrit les paquets de référence TALON et ORACLE dans vendor/ (si absents).

    N'écrase PAS un vrai sous-module déjà initialisé, sauf force=True.
    Retourne la liste des moteurs provisionnés.
    """
    root = vendor_root or _vendor_root()
    done = []
    talon = root / "talon"
    if force or not (talon / "pyproject.toml").exists():
        talon.mkdir(parents=True, exist_ok=True)
        (talon / "pyproject.toml").write_text(
            '[project]\nname = "talon-reference"\nversion = "0.0.0"\n'
            '# Moteur de référence SYNDRAKON — remplacer par le vrai sous-module.\n')
        (talon / "talon_ref.py").write_text(_TALON_REF)
        (talon / "REFERENCE").write_text("Moteur de référence local. "
                                         "git submodule update --init vendor/talon pour le vrai moteur.\n")
        done.append("talon")
    oracle = root / "oracle"
    if force or not ((oracle / "pyproject.toml").exists() or (oracle / "setup.py").exists()):
        (oracle / "oracle").mkdir(parents=True, exist_ok=True)
        (oracle / "pyproject.toml").write_text(
            '[project]\nname = "oracle-reference"\nversion = "0.0.0"\n'
            '# Moteur de référence SYNDRAKON — remplacer par le vrai sous-module.\n')
        (oracle / "oracle" / "__init__.py").write_text("")
        (oracle / "oracle" / "run.py").write_text(_ORACLE_RUN)
        (oracle / "REFERENCE").write_text("Moteur de référence local. "
                                          "git submodule update --init vendor/oracle pour le vrai moteur.\n")
        done.append("oracle")
    return done


if __name__ == "__main__":
    # Service autonome (ex. conteneur « engines ») : provisionne puis sert.
    provision_local_engines()
    serve_forever()
