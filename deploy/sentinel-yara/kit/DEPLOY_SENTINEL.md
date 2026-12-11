# Déploiement des règles SYNDRAKON vers SENTINEL-AGENTIC-SOC

Trois fichiers :
- `0999-syndrakon_rules.xml` : règles d'analyse de journaux (issues des règles Sigma).
- `syndrakon.yar` : signatures YARA (analyse de fichiers).
- `syndrakon_sigma.yml` : les règles Sigma d'origine (pour pySigma / conversion).

## 1. Règles de journaux (Sigma → Wazuh) — sur le MANAGER
Automatique depuis SYNDRAKON : connecteur SENTINEL → « Pousser les règles ».
Manuel / API :
```bash
TOKEN=$(curl -u <user>:<pass> -k -X POST \
  "https://<sentinel>:55000/security/user/authenticate?raw=true")
curl -k -X PUT "https://<sentinel>:55000/rules/files/0999-syndrakon_rules.xml?overwrite=true" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/octet-stream" \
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
