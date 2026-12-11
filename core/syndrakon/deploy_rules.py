"""
Export et déploiement des règles de détection SYNDRAKON vers SENTINEL-AGENTIC-SOC
(moteur Wazuh).

Deux canaux, car SENTINEL distribue les deux types différemment :

* Sigma → **règles Wazuh XML** (analyse des journaux), poussées via l'API du
  manager (``PUT /rules/files/{name}``) puis rechargées. Les règles ci-dessous
  sont écrites à la main pour le jeu SYNDRAKON (précises, pas une conversion
  automatique approximative) ; adaptez les noms de champs à vos décodeurs.
* YARA → fichier ``.yar`` déployé **sur les agents** (intégration FIM +
  active-response). SYNDRAKON fournit le fichier et la procédure ; la diffusion
  aux agents relève de votre gestion de configuration (Ansible, config partagée).

``deploy_bundle()`` produit l'ensemble prêt à livrer.
"""
from __future__ import annotations

from xml.sax.saxutils import escape

from .defense.ruleset import all_sigma, all_yara

# Règles Wazuh XML — générées par SYNDRAKON, à adapter aux décodeurs locaux.
WAZUH_RULES_XML = """<!--
  SYNDRAKON — règles de détection pour SENTINEL-AGENTIC-SOC (moteur Wazuh)
  Déposez ce fichier comme règle custom (/var/ossec/etc/rules/) ou via
  l'API : PUT /rules/files/0999-syndrakon_rules.xml, puis rechargez le manager.
  Ajustez les if_group / SID et les noms de champs à votre environnement.
-->
<group name="syndrakon,detection_as_code,">

  <rule id="100910" level="12">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.parentImage" type="pcre2">(?i)\\\\(winword|excel|outlook)\\.exe$</field>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)(-enc|-encodedcommand|-w hidden)</field>
    <description>SYNDRAKON: PowerShell encode lance par une application Office</description>
    <mitre><id>T1059.001</id></mitre>
  </rule>

  <rule id="100911" level="12">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)\\\\(svchost|services|lsass)\\.exe$</field>
    <field name="win.eventdata.image" negate="yes" type="pcre2">(?i)^C:\\\\Windows\\\\System32\\\\</field>
    <description>SYNDRAKON: Processus systeme execute hors de System32 (masquerading)</description>
    <mitre><id>T1036.005</id></mitre>
  </rule>

  <rule id="100912" level="10">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)\\\\(Downloads|Temp|AppData\\\\Local\\\\Temp|ProgramData)\\\\</field>
    <description>SYNDRAKON: Execution depuis un repertoire utilisateur/temporaire</description>
    <mitre><id>T1204.002</id></mitre>
  </rule>

  <rule id="100913" level="12" frequency="8" timeframe="120">
    <if_matched_sid>5760</if_matched_sid>
    <same_source_ip />
    <description>SYNDRAKON: Force brute SSH (rafale d'echecs depuis une meme source)</description>
    <mitre><id>T1110.001</id></mitre>
  </rule>

  <rule id="100914" level="12">
    <if_sid>5716</if_sid>
    <match>Accepted password</match>
    <description>SYNDRAKON: Connexion SSH reussie apres force brute (a correler avec 100913)</description>
    <mitre><id>T1110.001</id></mitre>
  </rule>

</group>
"""

# --------------------------------------------------------------------------- #
#  Intégration YARA côté agents (active-response déclenché par le FIM)          #
#  Source unique : ces artefacts sont déployés tels quels par le playbook       #
#  Ansible (deploy/sentinel-yara) et par `syndrakon deploy-kit`.                #
# --------------------------------------------------------------------------- #

# Script active-response exécuté SUR L'AGENT (basé sur l'intégration YARA Wazuh).
YARA_AR_SCRIPT = """#!/bin/bash
# SYNDRAKON / SENTINEL-AGENTIC-SOC — active-response YARA (agent)
# Déclenché par le FIM à l'ajout/modification d'un fichier : scanne le fichier
# et écrit chaque correspondance dans active-responses.log (lue par le manager).

read INPUT_JSON
FILENAME=$(echo "$INPUT_JSON" | jq -r .parameters.alert.syscheck.path)
YARA_PATH=$(echo "$INPUT_JSON" | jq -r .parameters.extra_args[1])
YARA_RULES=$(echo "$INPUT_JSON" | jq -r .parameters.extra_args[3])
LOG_FILE="/var/ossec/logs/active-responses.log"

# Attendre la fin d'écriture du fichier.
size=0
actual_size=$(stat -c %s "${FILENAME}" 2>/dev/null)
while [ "${size}" != "${actual_size}" ]; do
    sleep 1
    size=${actual_size}
    actual_size=$(stat -c %s "${FILENAME}" 2>/dev/null)
done

if [[ "$FILENAME" == "null" ]] || [[ "$YARA_PATH" == "null" ]] || [[ "$YARA_RULES" == "null" ]]; then
    echo "wazuh-yara: ERROR - Argument manquant (active-response)." >> "${LOG_FILE}"
    exit 1
fi

yara_output="$("${YARA_PATH}"/yara -w -r "$YARA_RULES" "$FILENAME")"
if [[ "$yara_output" != "" ]]; then
    while read -r line; do
        echo "wazuh-yara: INFO - Scan result: $line" >> "${LOG_FILE}"
    done <<< "$yara_output"
fi
exit 0
"""

# Décodeur SUR LE MANAGER — interprète la sortie de l'active-response.
YARA_DECODERS_XML = """<!-- SYNDRAKON — décodeur YARA pour SENTINEL-AGENTIC-SOC -->
<decoder name="syndrakon_yara">
  <prematch>wazuh-yara:</prematch>
</decoder>

<decoder name="syndrakon_yara_result">
  <parent>syndrakon_yara</parent>
  <regex>wazuh-yara: (\\S+) - Scan result: (\\S+) (\\S+)</regex>
  <order>log_type, yara_rule, yara_scanned_file</order>
</decoder>
"""

# Règles d'alerte SUR LE MANAGER — groupe `yara` (visible dans Malware Detection).
YARA_ALERT_RULES_XML = """<!-- SYNDRAKON — règles d'alerte YARA pour SENTINEL-AGENTIC-SOC -->
<group name="syndrakon,yara,">

  <rule id="108000" level="0">
    <decoded_as>syndrakon_yara</decoded_as>
    <description>SYNDRAKON: regroupement des événements YARA</description>
  </rule>

  <rule id="108001" level="12">
    <if_sid>108000</if_sid>
    <match>wazuh-yara: INFO - Scan result: </match>
    <description>SYNDRAKON: fichier malveillant détecté par YARA — règle $(yara_rule) sur $(yara_scanned_file)</description>
    <group>yara,</group>
  </rule>

  <rule id="108002" level="5">
    <if_sid>108000</if_sid>
    <match>wazuh-yara: ERROR - </match>
    <description>SYNDRAKON: erreur de l'active-response YARA</description>
    <group>yara,</group>
  </rule>

</group>
"""

# Bloc à ajouter à l'ossec.conf DU MANAGER : commande + active-response.
# Déclenché par les règles FIM 550 (modif) et 554 (ajout).
# Éléments command + active-response SEULS (sans enveloppe <ossec_config>).
# C'est cette forme que le playbook insère DANS le <ossec_config> existant
# (avant </ossec_config>), pour ne pas créer de bloc <ossec_config> imbriqué.
MANAGER_AR_INNER = """<command>
  <name>syndrakon_yara</name>
  <executable>yara.sh</executable>
  <extra_args>-yara_path /usr/bin -yara_rules /var/ossec/active-response/bin/yara/rules/syndrakon.yar</extra_args>
  <timeout_allowed>no</timeout_allowed>
</command>
<active-response>
  <command>syndrakon_yara</command>
  <location>local</location>
  <rules_id>550,554</rules_id>
</active-response>
"""

# Version enveloppée, pour un AJOUT MANUEL à la FIN de l'ossec.conf (nouveau
# bloc <ossec_config> de premier niveau — Wazuh en accepte plusieurs).
MANAGER_OSSEC_SNIPPET = (
    "<!-- SYNDRAKON — active-response YARA : AJOUTER CE BLOC À LA FIN de "
    "l'ossec.conf du manager (nouveau <ossec_config>, jamais imbriqué) -->\n"
    "<ossec_config>\n"
    + "".join("  " + line + "\n" for line in MANAGER_AR_INNER.rstrip("\n").splitlines())
    + "</ossec_config>\n"
)

# Bloc FIM pour la config partagée des agents (agent.conf du groupe).
# {MON_DIR} est remplacé par le dossier surveillé (Ansible : fim_directory).
AGENT_FIM_SNIPPET = """<!-- SYNDRAKON — FIM temps réel pour déclencher YARA (agent.conf du groupe) -->
<agent_config>
  <syscheck>
    <disabled>no</disabled>
    <directories realtime="yes" check_all="yes" report_changes="yes">{MON_DIR}</directories>
  </syscheck>
</agent_config>
"""

# Règle de test EICAR (fichier standard inoffensif) — pour prouver la chaîne
# de bout en bout. Ajoutée au .yar déployé, pas au jeu de production.
_YARA_EICAR_RULE = r'''
rule SYNDRAKON_EICAR_Test
{
    meta:
        author = "SYNDRAKON — OPTIMIUM NEXUS"
        description = "Fichier de test EICAR — validation inoffensive de la chaine de detection"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
        severity = "info"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
'''


def agent_yar() -> str:
    """Le .yar déployé sur les agents : règles de production + test EICAR."""
    return all_yara().rstrip() + "\n" + _YARA_EICAR_RULE


def yara_integration_kit(mon_dir: str = "/var/malware-test") -> dict[str, str]:
    """Artefacts d'intégration YARA (agents + manager), prêts à déployer."""
    return {
        "yara.sh": YARA_AR_SCRIPT,
        "syndrakon.yar": agent_yar(),
        "0910-syndrakon_yara_decoders.xml": YARA_DECODERS_XML,
        "0999-syndrakon_yara_rules.xml": YARA_ALERT_RULES_XML,
        "manager-ossec-snippet.xml": MANAGER_OSSEC_SNIPPET,
        "manager-ar-inner.xml": MANAGER_AR_INNER,
        "agent-fim-snippet.xml": AGENT_FIM_SNIPPET.replace("{MON_DIR}", mon_dir),
    }


def full_kit(mon_dir: str = "/var/malware-test") -> dict[str, str]:
    """Kit complet : règles de logs (Sigma→XML) + intégration YARA + doc."""
    kit = dict(deploy_bundle())
    kit.update(yara_integration_kit(mon_dir))
    return kit


_README = """# Déploiement des règles SYNDRAKON vers SENTINEL-AGENTIC-SOC

Trois fichiers :
- `0999-syndrakon_rules.xml` : règles d'analyse de journaux (issues des règles Sigma).
- `syndrakon.yar` : signatures YARA (analyse de fichiers).
- `syndrakon_sigma.yml` : les règles Sigma d'origine (pour pySigma / conversion).

## 1. Règles de journaux (Sigma → Wazuh) — sur le MANAGER
Automatique depuis SYNDRAKON : connecteur SENTINEL → « Pousser les règles ».
Manuel / API :
```bash
TOKEN=$(curl -u <user>:<pass> -k -X POST \\
  "https://<sentinel>:55000/security/user/authenticate?raw=true")
curl -k -X PUT "https://<sentinel>:55000/rules/files/0999-syndrakon_rules.xml?overwrite=true" \\
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/octet-stream" \\
  --data-binary @0999-syndrakon_rules.xml
curl -k -X PUT "https://<sentinel>:55000/manager/restart" -H "Authorization: Bearer $TOKEN"
```
(ou posez le fichier dans /var/ossec/etc/rules/ — approche « Ruleset as Code ».)

## 2. Signatures YARA — sur les AGENTS (automatisé)
YARA s'exécute en active-response déclenché par le FIM. Tout est automatisé :

**Playbook Ansible (flotte ANSSI)** — `deploy/sentinel-yara/` :
```bash
syndrakon deploy-kit --out deploy/sentinel-yara/kit     # (re)génère le kit
cd deploy/sentinel-yara/ansible
ansible-playbook -i inventory.ini site.yml
```
Il installe YARA + jq, dépose `syndrakon.yar` et `yara.sh` sur chaque agent,
pose les décodeurs/règles YARA + la commande active-response sur le manager,
et active le FIM temps réel via la config partagée du groupe.

**Manuel (un agent)** :
```bash
cp syndrakon.yar /var/ossec/active-response/bin/yara/rules/syndrakon.yar
cp yara.sh       /var/ossec/active-response/bin/yara.sh && chmod 750 /var/ossec/active-response/bin/yara.sh
# Manager : poser les décodeurs/règles YARA + MANAGER_OSSEC_SNIPPET dans ossec.conf.
```

## Vérifier (automatisé)
- `deploy/sentinel-yara/verify_sentinel.sh` — dit, en une passe, ce qui est
  chargé et ce qui manque (manager **et** agent, auto-détecté).
- `deploy/sentinel-yara/eicar_test.sh` — dépose un fichier EICAR inoffensif dans
  le dossier surveillé, attend l'active-response et confirme l'alerte YARA.
- Manuel : `/var/ossec/bin/wazuh-logtest` pour une règle de logs.
"""


def deploy_bundle() -> dict[str, str]:
    """Retourne l'ensemble des fichiers de déploiement (nom → contenu)."""
    return {
        "0999-syndrakon_rules.xml": WAZUH_RULES_XML,
        "syndrakon.yar": all_yara(),
        "syndrakon_sigma.yml": all_sigma(),
        "DEPLOY_SENTINEL.md": _README,
    }


def rules_xml() -> str:
    """Le fichier de règles Wazuh (pour le push API)."""
    return WAZUH_RULES_XML


def _well_formed(xml: str) -> bool:
    """Garde-fou : le XML de règles doit être analysable."""
    import xml.etree.ElementTree as ET
    try:
        ET.fromstring(xml if xml.lstrip().startswith("<group") else f"<r>{xml}</r>")
        return True
    except ET.ParseError:
        return False


_ = escape  # réservé pour un futur échappement de contenu dynamique
