"""
Real-engine integration (ORACLE — local Python harness) proven end-to-end against
a MOCK `oracle` package that follows the documented contract (docs/ENGINE_CONTRACT.md):

  invoked as:  python -m oracle.run --target T --objective O
                                    --model-base-url U --model M --output D
  writes:      D/report.json  with
               {"vulnerabilities":[{name,severity,location,cvss,cwe,reasoning,verified}],
                "attack_surface":[{kind,value}]}

Also guards the fix where --output must be ABSOLUTE: the subprocess runs with
cwd=vendored('oracle'), so a relative output path would write under the vendor dir
instead of where the adapter reads it back.
"""
import sys
import textwrap

from syndrakon.adapters import oracle as oracle_mod
from syndrakon.adapters.base import Capability, FindingStatus, Severity, Task
from syndrakon.adapters.oracle import OracleEngine

MOCK_RUN = textwrap.dedent('''\
    import argparse, json, os
    p = argparse.ArgumentParser()
    for a in ("--target", "--objective", "--model-base-url", "--model", "--output"):
        p.add_argument(a)
    ns = p.parse_args()
    os.makedirs(ns.output, exist_ok=True)
    with open(os.path.join(ns.output, "report.json"), "w") as fh:
        json.dump({
            "vulnerabilities": [{
                "name": "IDOR on /orders", "severity": "high",
                "location": "app/orders/{id}", "cvss": 7.5, "cwe": "CWE-639",
                "reasoning": "Sequential IDs, no authz check", "verified": True}],
            "attack_surface": [{"kind": "endpoint", "value": "app/orders/{id}"}],
        }, fh)
''')


def test_oracle_adapter_end_to_end(tmp_path, monkeypatch):
    # mock vendored oracle package: pyproject.toml (for available()) + oracle/run.py
    pkg = tmp_path / "vendor_oracle"
    (pkg / "oracle").mkdir(parents=True)
    (pkg / "pyproject.toml").write_text("[project]\nname='oracle'\n")
    (pkg / "oracle" / "__init__.py").write_text("")
    (pkg / "oracle" / "run.py").write_text(MOCK_RUN)

    monkeypatch.setattr(oracle_mod, "vendored", lambda name: pkg)
    monkeypatch.setattr(oracle_mod, "run_cmd",
                        _real_run_cmd_with(sys.executable))
    monkeypatch.chdir(tmp_path)

    eng = OracleEngine({})
    assert eng.available() is True                 # pyproject.toml present

    res = eng.run(Task(Capability.WEBAPP, "shop.local", "find authz flaws"))
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.severity is Severity.HIGH and f.cwe == "CWE-639"
    assert f.status is FindingStatus.VALIDATED      # verified=true
    assert f.cvss == 7.5 and f.source == "ORACLE"
    assert res.assets and res.assets[0].value == "app/orders/{id}"


def _real_run_cmd_with(py):
    """run_cmd but forcing a known interpreter instead of bare 'python'."""
    from syndrakon.adapters._util import run_cmd as _rc

    def runner(cmd, *, cwd=None, timeout=3600):
        if cmd and cmd[0] == "python":
            cmd = [py, *cmd[1:]]
        return _rc(cmd, cwd=cwd, timeout=timeout)
    return runner
