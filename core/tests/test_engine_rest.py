"""
Real-engine integration (DRAKE, AUGUR — REST) proven end-to-end against a live
local HTTP server implementing the documented contract (docs/ENGINE_CONTRACT.md):

  DRAKE   GET  /api/v1/health            → 200
          POST /api/v1/flows {input,target}
                → {assets:[{kind,value}], findings:[{title,severity,target,cvss,evidence}]}

  AUGUR   GET  /api/health               → 200
          POST /api/operations {target,operation,intent}
                → {graph:{nodes:[{type,value,props}]},
                   findings:[{title,severity,target,cvss,cwe,evidence,remediation,pr_url?}]}

  WRAITH  GET  /api/status               → 200
          POST /api/tasks {objective,target,workers,capture_traffic}
                → {asset_graph:{nodes:[{kind,label}]},
                   findings:[{title,severity,target,cvss,transcript,confirmed?}]}

Proves run()+available()+_ingest() normalization. Validating against the REAL
engine needs the real service at the endpoint — the contract above is what to match.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from syndrakon.adapters.augur import AugurEngine
from syndrakon.adapters.base import Capability, FindingStatus, Severity, Task
from syndrakon.adapters.drake import DrakeEngine
from syndrakon.adapters.wraith import WraithEngine


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # silence
        pass

    def _send(self, obj, code=200):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path in ("/api/v1/health", "/api/health", "/api/status"):
            self._send({"status": "ok"})
        else:
            self._send({}, 404)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        self.rfile.read(n)
        if self.path == "/api/v1/flows":  # DRAKE
            self._send({
                "assets": [{"kind": "host", "value": "10.0.0.5"}],
                "findings": [{"title": "MS17-010", "severity": "critical",
                              "target": "10.0.0.5", "cvss": 9.3,
                              "evidence": "EternalBlue reachable"}],
            })
        elif self.path == "/api/operations":  # AUGUR
            self._send({
                "graph": {"nodes": [{"type": "repo", "value": "git@x/app",
                                     "props": {"stars": 3}}]},
                "findings": [{"title": "Hardcoded AWS key", "severity": "high",
                              "target": "git@x/app", "cvss": 8.1, "cwe": "CWE-798",
                              "evidence": "AKIA...", "remediation": "Rotate key",
                              "pr_url": "https://github.com/x/app/pull/7"}],
            })
        elif self.path == "/api/tasks":  # WRAITH
            self._send({
                "asset_graph": {"nodes": [{"kind": "host", "label": "10.0.0.9"}]},
                "findings": [{"title": "Auth bypass", "severity": "high",
                              "target": "10.0.0.9", "cvss": 8.2,
                              "transcript": "GET /admin → 200 without session",
                              "confirmed": True}],
            })
        else:
            self._send({}, 404)


@pytest.fixture
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_drake_rest_end_to_end(server):
    eng = DrakeEngine({"drake_url": server})
    assert eng.available() is True
    res = eng.run(Task(Capability.EXPLOIT, "10.0.0.5", "own the box"))
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.severity is Severity.CRITICAL
    assert f.cvss == 9.3 and f.source == "DRAKE"
    assert res.assets and res.assets[0].value == "10.0.0.5"


def test_augur_rest_end_to_end(server):
    eng = AugurEngine({"augur_url": server})
    assert eng.available() is True
    res = eng.run(Task(Capability.REMEDIATE, "git@x/app", "fix secrets"))
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.severity is Severity.HIGH and f.cwe == "CWE-798"
    assert f.status is FindingStatus.REMEDIATION_READY  # pr_url → auto-fix opened
    assert res.assets and res.assets[0].kind == "repo"
    assert res.assets[0].attrs.get("stars") == 3


def test_wraith_rest_end_to_end(server):
    eng = WraithEngine({"wraith_url": server})
    assert eng.available() is True
    res = eng.run(Task(Capability.EXPLOIT, "10.0.0.9", "stealth assess"))
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.severity is Severity.HIGH and f.cvss == 8.2 and f.source == "WRAITH"
    assert f.status is FindingStatus.VALIDATED  # confirmed → PoC-validated
    assert res.assets and res.assets[0].value == "10.0.0.9"  # node.label → value
