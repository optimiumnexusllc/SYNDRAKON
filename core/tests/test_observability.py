"""Observability: /healthz liveness and /metrics Prometheus exposition."""
import os

os.environ.setdefault("SYNDRAKON_DB", ":memory:")

from fastapi.testclient import TestClient  # noqa: E402

from syndrakon.adapters.base import Finding, Severity  # noqa: E402
from syndrakon.api import app, store  # noqa: E402
from syndrakon.safety.scope import Scope  # noqa: E402

client = TestClient(app)


def test_healthz():
    r = client.get("/healthz").json()
    assert r["status"] == "ok" and "version" in r and "auth_enabled" in r


def test_metrics_prometheus_format():
    store.save_engagement(Scope("ENG-M", allow=["x"]))
    store.save_finding("ENG-M", Finding("RCE", Severity.CRITICAL, "api.x", "TALON"))
    body = client.get("/metrics").text
    assert "syndrakon_build_info{version=" in body
    assert "syndrakon_engagements " in body
    assert 'syndrakon_findings_total{severity="critical"}' in body
    assert "syndrakon_requests_total{path=" in body       # the counter middleware ran
    assert client.get("/metrics").headers["content-type"].startswith("text/plain")
