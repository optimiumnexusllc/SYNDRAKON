"""Catalogue des 36 labs BTL2 intégrés."""
from syndrakon.labs import CATALOG, by_domain, get


def test_36_labs_with_required_fields():
    assert len(CATALOG) == 36
    for lab in CATALOG:
        assert lab["n"] and lab["title"] and lab["command"]
        assert lab["domain"] and lab["attack"] and lab["objective"] and lab["learn"]


def test_grouped_by_four_domains():
    g = by_domain()
    assert set(g) == {"Malware Analysis", "Threat Hunting", "Advanced SIEM", "Vulnerability Mgmt"}
    assert sum(len(v) for v in g.values()) == 36


def test_get_matches_guide_command():
    assert get(8)["title"] == "Office Document Analysis"
    assert "sample.docm" in get(8)["command"]
    assert get(99) is None


def test_run_lab_malware_and_beacons(tmp_path, monkeypatch):
    import json as _j

    from syndrakon.labs import run_lab
    (tmp_path / "proc01").mkdir()
    (tmp_path / "proc01" / "btl2_trainer.exe").write_bytes(
        b"MZ" + b"\x00" * 60 + b"CreateRemoteThread\x00")
    (tmp_path / "proc25").mkdir()
    (tmp_path / "proc25" / "connexions.json").write_text(_j.dumps(
        {"connections": [{"src": "a", "dst": "c2", "ts": i*60, "bytes": 512} for i in range(6)]}))
    m = run_lab(1, root=str(tmp_path))
    assert m["kind"] == "malware" and "severity" in m and m["scoring"]
    b = run_lab(25, root=str(tmp_path))
    assert b["kind"] == "beacons" and b["rows"]


def test_run_lab_missing_sample_and_scan():
    from syndrakon.labs import run_lab
    assert "introuvable" in run_lab(5, root="/nonexistent")["error"]
    assert run_lab(32)["kind"] == "scan" and "note" in run_lab(32)


def test_lab_steps_per_kind():
    from syndrakon.labs import get, lab_steps
    assert len(lab_steps(get(1))) >= 5          # malware
    assert len(lab_steps(get(32))) >= 4         # scan
    assert all(isinstance(s, str) for s in lab_steps(get(1)))


def test_lab_command_integrates_params():
    from syndrakon.labs import get, lab_command
    assert lab_command(get(1), {}).startswith("syndrakon malware ~/samples/proc01/")
    assert "--module pe" in lab_command(get(1), {"module": "pe"})
    assert "--dynamic rep.json" in lab_command(get(1), {"sandbox_name": "rep.json"})
    assert "scanner=nikto" in lab_command(get(34), {"target": "http://x", "scanner": "nikto"})
    assert "min_conn=10" in lab_command(get(25), {"min_conn": 10})


def test_run_lab_returns_command_and_steps():
    from syndrakon.labs import run_lab
    r = run_lab(32, {"target": "10.0.0.0/24", "scanner": "nmap"})
    assert r["steps"] and r["command"]


def test_run_lab_p24_sigma_detects(tmp_path):
    """Procédure 24 : Sigma/Chainsaw détecte le PowerShell encodé lancé par Word."""
    import base64 as _b64

    from syndrakon.labs import run_lab
    events = (
        '{"EventID":1,"Image":"C:\\\\Windows\\\\System32\\\\WindowsPowerShell'
        '\\\\v1.0\\\\powershell.exe","CommandLine":"powershell -nop -w hidden '
        '-enc SQBFAFgA","ParentImage":"winword.exe"}\n'
        '{"EventID":1,"Image":"C:\\\\Windows\\\\System32\\\\cmd.exe",'
        '"CommandLine":"cmd /c whoami","ParentImage":"explorer.exe"}\n'
    )
    r = run_lab(24, params={"upload_b64": _b64.b64encode(events.encode()).decode()})
    f = r["findings"]
    assert f, "P24 ne doit pas renvoyer 0 détection"
    titles = " ".join(x["title"] for x in f)
    assert "PowerShell" in titles
    assert any(x["technique"] == "T1059.001" for x in f)
