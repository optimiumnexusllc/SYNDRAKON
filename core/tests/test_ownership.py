"""Proof-of-ownership tests (DNS + HTTP) with injected resolvers, and the gate."""
from syndrakon.safety.ownership import TOKEN_PREFIX, OwnershipVerifier


def test_dns_verification_roundtrip():
    published = {}

    def fake_dns(domain):
        return published.get(domain, [])

    v = OwnershipVerifier(dns_txt=fake_dns)
    token = v.challenge("api.acme.example")
    assert not v.is_verified("api.acme.example")           # not yet published
    assert v.verify_dns("api.acme.example") is False
    published["api.acme.example"] = [f"{TOKEN_PREFIX}{token}"]
    assert v.verify_dns("api.acme.example") is True
    assert v.is_verified("https://api.acme.example/x")      # host-level


def test_http_verification_with_url_target():
    files = {}

    def fake_http(url):
        return files.get(url, "")

    v = OwnershipVerifier(http_get=fake_http)
    token = v.challenge("https://portal.acme.example")
    assert v.verify_http("https://portal.acme.example") is False
    files["https://portal.acme.example/.well-known/syndrakon-verify.txt"] = f"{token}\n"
    assert v.verify_http("https://portal.acme.example") is True


def test_ownership_gate_blocks_intrusive(tmp_path):
    from syndrakon.adapters.base import Capability, Task
    from syndrakon.config import Settings
    from syndrakon.orchestrator import Orchestrator

    s = Settings({"scope": {"engagement_id": "E", "allow": ["acme.test"]},
                  "adapters": {"enabled": ["drake"]}})
    ver = OwnershipVerifier()
    orch = Orchestrator(s.adapters, s.provider, s.scope, s.approvals,
                        ownership=ver, require_ownership_proof=True)
    # intrusive task, unverified -> refused before any engine runs
    r = orch.dispatch(Task(Capability.EXPLOIT, "acme.test", "x"))
    assert any("ownership" in line for line in r.log)
    # once proven, the ownership gate no longer blocks it
    ver.mark_verified("acme.test")
    r2 = orch.dispatch(Task(Capability.EXPLOIT, "acme.test", "x"))
    assert not any("ownership" in line for line in r2.log)
