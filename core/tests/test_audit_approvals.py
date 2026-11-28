"""Lot 4: hash-chained audit integrity + four-eyes approval for CRITICAL."""
from syndrakon.safety.approvals import ApprovalQueue, ApprovalRequest, Risk, Verdict
from syndrakon.safety.audit import AuditLog


def test_audit_chain_detects_tampering(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p)
    log.record("scope.allowed", target="a.test")
    log.record("dispatch.run", target="a.test", engine="drake")
    log.record("dispatch.done", target="a.test", findings=3)
    assert log.verify() is True

    # tamper: alter a field in the middle line
    lines = p.read_text().splitlines()
    lines[1] = lines[1].replace('"drake"', '"evil"')
    p.write_text("\n".join(lines) + "\n")
    assert AuditLog(p).verify() is False


def test_audit_chain_survives_reopen(tmp_path):
    p = tmp_path / "audit.jsonl"
    AuditLog(p).record("a")
    AuditLog(p).record("b")             # reopen continues the chain
    assert AuditLog(p).verify() is True


def test_critical_needs_two_distinct_approvers():
    q = ApprovalQueue(auto_below=Risk.MEDIUM)
    req = q.submit(ApprovalRequest("DRAKE", "exfil", "cmd", Risk.CRITICAL))
    assert req.required == 2
    q.decide(req.id, Verdict.APPROVED, by="alice")
    assert req.verdict is Verdict.PENDING               # one is not enough
    q.decide(req.id, Verdict.APPROVED, by="alice")      # same person: still one
    assert req.verdict is Verdict.PENDING
    q.decide(req.id, Verdict.APPROVED, by="bob")        # second distinct approver
    assert req.verdict is Verdict.APPROVED


def test_high_needs_one_and_deny_is_final():
    q = ApprovalQueue(auto_below=Risk.MEDIUM)
    hi = q.submit(ApprovalRequest("TALON", "sqli", "cmd", Risk.HIGH))
    assert hi.required == 1
    q.decide(hi.id, Verdict.APPROVED, by="alice")
    assert hi.verdict is Verdict.APPROVED

    crit = q.submit(ApprovalRequest("DRAKE", "destroy", "cmd", Risk.CRITICAL))
    q.decide(crit.id, Verdict.DENIED, by="alice")       # one deny ends it
    assert crit.verdict is Verdict.DENIED
