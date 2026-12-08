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
