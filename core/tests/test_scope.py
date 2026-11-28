from syndrakon.safety.scope import Scope


def test_scope_allow_deny():
    s = Scope("E", allow=["*.acme.example", "203.0.113.0/24"], deny=["pay.acme.example"])
    assert s.contains("api.acme.example")
    assert s.contains("203.0.113.9")
    assert not s.contains("pay.acme.example")   # deny wins
    assert not s.contains("evil.example")
    assert not s.contains("203.0.114.1")
