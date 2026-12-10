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

## 2. Signatures YARA — sur les AGENTS
YARA s'exécute en active-response déclenché par le FIM. Sur chaque agent :
```bash
# Linux
cp syndrakon.yar /var/ossec/active-response/bin/yara/rules/syndrakon.yar
# Windows : ...\\ossec-agent\\active-response\\bin\\yara\\rules\\
```
Configurez FIM + la commande/active-response `yara` (voir doc SENTINEL « FIM & YARA »).
Pour une flotte : diffusez le `.yar` via votre gestion de configuration (Ansible,
config partagée des groupes d'agents).

## Vérifier
Après rechargement : `/var/ossec/bin/wazuh-logtest` pour tester une règle,
et un fichier de test dans un dossier surveillé pour déclencher YARA.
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
