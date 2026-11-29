"""Auth & RBAC: off by default; when enabled, 401 without token, 403 by role."""
import os

os.environ.setdefault("SYNDRAKON_DB", ":memory:")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import syndrakon.api as api  # noqa: E402
from syndrakon.auth import AuthConfig, User  # noqa: E402


def test_auth_off_when_unconfigured():
    cfg = AuthConfig()                       # no users
    assert cfg.enabled is False
    assert cfg.allows(None, "approve") is True   # open appliance default


def test_roles_and_permissions():
    cfg = AuthConfig(users=[User("v", "tv", "viewer"), User("a", "ta", "approver")])
    assert cfg.allows("tv", "read") and not cfg.allows("tv", "approve")
    assert cfg.allows("ta", "approve") and not cfg.allows("ta", "run")
    assert cfg.principal("nope") is None


@pytest.fixture
def client_auth():
    prev = api.auth_cfg
    api.auth_cfg = AuthConfig(users=[
        User("v", "tok-viewer", "viewer"),
        User("o", "tok-operator", "operator"),
        User("a", "tok-approver", "approver")])
    yield TestClient(api.app)
    api.auth_cfg = prev


def _h(tok):
    return {"Authorization": f"Bearer {tok}"}


def test_api_requires_token(client_auth):
    assert client_auth.get("/api/status").status_code == 401       # no token
    assert client_auth.get("/api/branding").status_code == 200     # branding open
    assert client_auth.get("/api/whoami").json()["auth_enabled"] is True


def test_read_allowed_for_viewer(client_auth):
    r = client_auth.get("/api/status", headers=_h("tok-viewer"))
    assert r.status_code == 200
    who = client_auth.get("/api/whoami", headers=_h("tok-viewer")).json()
    assert who["role"] == "viewer"


def test_run_forbidden_for_viewer_allowed_for_operator(client_auth):
    body = {"events": [], "query": ""}
    r_v = client_auth.post("/api/siem/search", json=body, headers=_h("tok-viewer"))
    r_o = client_auth.post("/api/siem/search", json=body, headers=_h("tok-operator"))
    assert r_v.status_code == 403 and r_o.status_code == 200


def test_approve_needs_approver(client_auth):
    assert client_auth.post("/api/approvals/x", json={"verdict": "approved"},
                            headers=_h("tok-operator")).status_code == 403
    assert client_auth.post("/api/approvals/x", json={"verdict": "approved"},
                            headers=_h("tok-approver")).status_code == 200
