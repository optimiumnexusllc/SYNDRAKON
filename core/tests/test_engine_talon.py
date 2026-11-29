"""
Real-engine integration (TALON) proven end-to-end against a MOCK binary that
follows the documented contract:

  * invoked as:  talon --target <t> --scan-mode <m> -n --run-name <run> [--instruction ..]
  * writes:      runs/<run>/findings.json  with
                 {"findings":[{title,severity,target,validated,cvss,cwe,poc,remediation}],
                  "assets":[{kind,value}]}

This proves the adapter's run()+parse logic. Verifying against the *real* engine
requires the real binary installed — the contract above is what to match.
"""
import os

from syndrakon.adapters.base import Capability, FindingStatus, Severity, Task
from syndrakon.adapters.talon import TalonEngine

FAKE = r"""#!/usr/bin/env bash
run=""
while [ $# -gt 0 ]; do [ "$1" = "--run-name" ] && run="$2"; shift; done
mkdir -p "runs/$run"
cat > "runs/$run/findings.json" <<'JSON'
{"findings":[{"title":"SQL injection","severity":"critical","target":"api.x/v2",
"validated":true,"cvss":9.8,"cwe":"CWE-89","poc":"' OR 1=1--","remediation":"Parameterize"}],
"assets":[{"kind":"endpoint","value":"api.x/v2"}]}
JSON
"""


def test_talon_adapter_end_to_end(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake = bindir / "talon"
    fake.write_text(FAKE)
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", str(bindir) + os.pathsep + os.environ["PATH"])
    monkeypatch.chdir(tmp_path)

    eng = TalonEngine({})
    assert eng.available() is True                 # mock on PATH

    res = eng.run(Task(Capability.WEBAPP, "api.x", "assess"))
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.severity is Severity.CRITICAL
    assert f.status is FindingStatus.VALIDATED      # validated=true → PoC-confirmed
    assert f.cvss == 9.8 and f.cwe == "CWE-89" and f.source == "TALON"
    assert res.assets and res.assets[0].value == "api.x/v2"
