"""Core behaviour tests — guardrails, registry, correlation, reporting, config, MCP."""
from syndrakon.adapters.base import Finding, FindingStatus, Severity
from syndrakon.config import Settings
from syndrakon.graph.attack_surface import AttackSurfaceGraph
from syndrakon.safety.approvals import ApprovalQueue, ApprovalRequest, Risk, Verdict
from syndrakon.tools.registry import ToolRegistry


# --- approvals -------------------------------------------------------------
def test_approvals_auto_vs_gate():
    q = ApprovalQueue(auto_below=Risk.MEDIUM)
    safe = q.submit(ApprovalRequest("Recon", "recon", "nmap", Risk.SAFE))
    assert safe.verdict is Verdict.APPROVED
    hi = q.submit(ApprovalRequest("Exploit", "sqli", "sqlmap", Risk.HIGH))
    assert hi.verdict is Verdict.PENDING
    q.decide(hi.id, Verdict.APPROVED)
    assert hi.verdict is Verdict.APPROVED


# --- tool registry ---------------------------------------------------------
def test_registry_filters_by_enabled_engines():
    full = ToolRegistry(None)
    assert full.get("exploit.validate").requires_approval is True
    # no-agpl: wraith disabled -> traffic.capture (wraith-only) disappears
    no_agpl = ToolRegistry({"drake", "talon", "augur", "oracle"})
    keys = {t.key for t in no_agpl.all()}
    assert "traffic.capture" not in keys
    assert "web.assess" in keys


def test_registry_resolve_prefers_available():
    reg = ToolRegistry(None)
    assert reg.resolve_engine("web.assess", {"oracle"}) == "oracle"
    assert reg.resolve_engine("web.assess", {"talon", "oracle"}) == "talon"


# --- finding correlation ---------------------------------------------------
def test_findings_correlate_across_engines():
    g = AttackSurfaceGraph()
    g.add_finding(Finding("SQL Injection", Severity.HIGH, "api.x/v2", "TALON",
                          status=FindingStatus.VALIDATING, cvss=7.5))
    g.add_finding(Finding("sql injection", Severity.CRITICAL, "api.x/v2", "WRAITH",
                          status=FindingStatus.VALIDATED, cvss=9.8))
    assert len(g.findings) == 1                       # deduplicated
    f = next(iter(g.findings.values()))
    assert f.severity is Severity.CRITICAL            # escalated
    assert f.status is FindingStatus.VALIDATED        # strongest status
    assert f.cvss == 9.8
    assert "WRAITH" in f.corroborated_by and f.confidence == 2


# --- reporting -------------------------------------------------------------
def test_report_markdown_and_json():
    import json

    from syndrakon import reporting
    from syndrakon.safety.scope import Scope
    g = AttackSurfaceGraph()
    g.add_finding(Finding("RCE", Severity.CRITICAL, "api.x", "DRAKE",
                          status=FindingStatus.VALIDATED, cvss=9.9))
    scope = Scope("ENG-T", allow=["x"])
    md = reporting.to_markdown(g, scope)
    assert "CRITIQUE" in md and "RCE" in md
    doc = json.loads(reporting.to_json(g, scope))
    assert doc["summary"]["findings"] == 1
    assert doc["findings"][0]["severity"] == "critical"


# --- config profiles -------------------------------------------------------
def test_profile_excludes_agpl_engine():
    data = {"adapters": {"enabled": ["drake", "talon", "augur", "wraith", "oracle"]}}
    assert {a.name for a in Settings(data).adapters} == \
        {"drake", "talon", "augur", "wraith", "oracle"}
    no_agpl = {a.name for a in Settings(data, profile="no-agpl").adapters}
    assert "wraith" not in no_agpl and len(no_agpl) == 4


# --- MCP server ------------------------------------------------------------
def test_mcp_lists_tools_and_enforces_scope():
    from syndrakon.mcp_server import MCPServer
    data = {"scope": {"engagement_id": "E", "allow": ["acme.test"]},
            "adapters": {"enabled": ["drake", "talon", "augur", "oracle"]}}
    srv = MCPServer(Settings(data))
    tl = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert len(tl["result"]["tools"]) >= 1
    call = srv.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                       "params": {"name": "recon.subdomains",
                                  "arguments": {"target": "evil.example"}}})
    assert call["result"]["isError"] is True          # out of scope refused
