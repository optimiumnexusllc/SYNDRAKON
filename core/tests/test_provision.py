"""Manifeste d'outillage externe + vérification de présence (doctor --tools)."""
from syndrakon.provision import TOOLS, missing, tool_status


def test_status_covers_all_tools_and_sorted():
    rows = tool_status(which=lambda n: None)
    assert len(rows) == len(TOOLS)
    assert rows == sorted(rows, key=lambda r: (r[0], r[1]))
    assert all(ok is False for _, _, ok, _ in rows)  # rien trouvé


def test_domains_are_known():
    doms = {dom for dom, _, _, _ in tool_status(which=lambda n: None)}
    assert doms <= {"malware", "hunting", "vulnmgmt"}


def test_missing_reflects_which():
    present = {"nmap", "yara"}

    def which(n):
        return ("/usr/bin/" + n) if n in present else None

    miss = missing(which=which)
    assert "nmap" not in miss and "yara" not in miss
    assert "nikto" in miss and "radare2" in miss


def test_all_present_means_no_missing():
    assert missing(which=lambda n: "/usr/bin/" + n) == []


def test_scanner_binaries_declared():
    # les adaptateurs de scanners shell-out : leurs binaires doivent être au manifeste
    for b in ("nmap", "nikto", "wpscan", "gvm-cli"):
        assert b in TOOLS and TOOLS[b][0] == "vulnmgmt"
