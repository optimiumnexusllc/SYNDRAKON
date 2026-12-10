"""Export/déploiement des règles SYNDRAKON vers SENTINEL-AGENTIC-SOC."""
import xml.etree.ElementTree as ET

from syndrakon.defense.ruleset import all_yara
from syndrakon.deploy_rules import deploy_bundle, rules_xml


def test_wazuh_rules_xml_well_formed_and_mitre():
    root = ET.fromstring(rules_xml())
    assert root.tag == "group"
    rules = root.findall("rule")
    assert len(rules) >= 4
    techs = {m.find("id").text for r in rules for m in r.findall("mitre")}
    assert "T1059.001" in techs and "T1036.005" in techs and "T1110.001" in techs


def test_all_yara_is_consolidated():
    y = all_yara()
    assert "SYNDRAKON_PowerShell_Encoded_Stager" in y
    assert y.count("rule ") >= 3


def test_bundle_has_four_deliverables():
    b = deploy_bundle()
    assert set(b) == {"0999-syndrakon_rules.xml", "syndrakon.yar",
                      "syndrakon_sigma.yml", "DEPLOY_SENTINEL.md"}
    assert "/rules/files" in b["DEPLOY_SENTINEL.md"]
    assert "active-response" in b["DEPLOY_SENTINEL.md"]
