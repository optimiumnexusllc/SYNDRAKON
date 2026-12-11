"""Export/déploiement des règles SYNDRAKON vers SENTINEL-AGENTIC-SOC."""
import re
import xml.etree.ElementTree as ET

from syndrakon.defense.ruleset import all_yara
from syndrakon.deploy_rules import (
    agent_yar,
    deploy_bundle,
    full_kit,
    rules_xml,
    yara_integration_kit,
)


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
    # dédupliqué : chaque identifiant de règle apparaît une seule fois
    names = re.findall(r"rule\s+(\w+)", y)
    assert len(names) >= 2 and len(names) == len(set(names))


def test_bundle_has_four_deliverables():
    b = deploy_bundle()
    assert set(b) == {"0999-syndrakon_rules.xml", "syndrakon.yar",
                      "syndrakon_sigma.yml", "DEPLOY_SENTINEL.md"}
    assert "/rules/files" in b["DEPLOY_SENTINEL.md"]
    assert "active-response" in b["DEPLOY_SENTINEL.md"]


def test_yara_has_no_duplicate_identifiers():
    # YARA refuse les identifiants dupliqués : le .yar doit être déployable.
    names = re.findall(r"rule\s+(\w+)", all_yara())
    assert names and len(names) == len(set(names))


def test_agent_yar_includes_eicar_test_rule():
    y = agent_yar()
    assert "SYNDRAKON_EICAR_Test" in y
    assert "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in y
    # pas de doublon introduit par l'ajout de la règle de test
    names = re.findall(r"rule\s+(\w+)", y)
    assert len(names) == len(set(names))


def test_yara_integration_kit_wellformed_and_templated():
    kit = yara_integration_kit(mon_dir="/srv/scan")
    assert {"yara.sh", "syndrakon.yar", "0910-syndrakon_yara_decoders.xml",
            "0999-syndrakon_yara_rules.xml", "manager-ossec-snippet.xml",
            "agent-fim-snippet.xml"} <= set(kit)
    # règles d'alerte YARA bien formées + groupe yara (visible Malware Detection)
    root = ET.fromstring(kit["0999-syndrakon_yara_rules.xml"])
    assert root.tag == "group" and "yara" in root.get("name", "")
    ids = {r.get("id") for r in root.findall("rule")}
    assert {"108000", "108001"} <= ids
    # le dossier FIM est bien substitué
    assert "/srv/scan" in kit["agent-fim-snippet.xml"]
    # le script agent lit l'entrée active-response
    assert "active-responses.log" in kit["yara.sh"]


def test_full_kit_merges_logs_and_yara():
    k = full_kit()
    assert "0999-syndrakon_rules.xml" in k and "yara.sh" in k
    assert "manager-ar-inner.xml" in k
    # L'inner ne doit PAS contenir d'enveloppe <ossec_config> (anti-imbrication).
    assert "<ossec_config>" not in k["manager-ar-inner.xml"]
    assert "<ossec_config>" in k["manager-ossec-snippet.xml"]
    assert len(k) == 10
