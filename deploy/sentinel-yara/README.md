# Déploiement YARA/Sigma → SENTINEL-AGENTIC-SOC

Automatise l'intégration complète des règles de détection SYNDRAKON dans le SOC
(moteur Wazuh), avec vérification et preuve de bout en bout.

Deux canaux, car SENTINEL les distribue différemment :

| Détection | Où elle tourne | Comment elle arrive |
|-----------|----------------|---------------------|
| **Sigma → règles de logs (XML)** | **Manager** (analyse centralisée) | fichier de règles sur le manager — **jamais répliqué aux agents** |
| **YARA (signatures de fichiers)** | **Agents** (active-response sur FIM) | binaire + `.yar` + `yara.sh` par agent ; FIM poussé par la **config partagée du groupe** |

> La page **Malware Detection** n'affiche que les alertes *déclenchées*, pas l'état
> du déploiement. Pour l'état, utilisez `verify_sentinel.sh` (ci-dessous), et pour
> la preuve, `eicar_test.sh`.

## 1. Générer le kit (source unique : SYNDRAKON)

```bash
syndrakon deploy-kit --out deploy/sentinel-yara/kit --fim-dir /var/malware-test
```

Produit : règles Sigma→XML, règles/décodeurs YARA (manager), `syndrakon.yar` +
`yara.sh` (agents), blocs active-response et FIM, plus `DEPLOY_SENTINEL.md`.
Le playbook consomme ces artefacts (déjà copiés dans les rôles).

## 2. Déployer sur toute la flotte (Ansible)

```bash
cd deploy/sentinel-yara/ansible
cp inventory.ini.example inventory.ini   # renseignez vos hôtes
ansible-playbook -i inventory.ini site.yml
```

- **Manager** : décodeurs + règles YARA (groupe `yara`, IDs 108000-108002) +
  règles de logs Sigma→XML + commande/active-response `syndrakon_yara`
  (déclenchée par les règles FIM 550/554) + bloc FIM dans la config partagée.
- **Agents** : installe `yara` + `jq`, dépose `syndrakon.yar` et `yara.sh`,
  crée le dossier surveillé.

## 3. Vérifier ce qui est chargé

```bash
sudo ./verify_sentinel.sh --fim-dir /var/malware-test
```
Auto-détecte manager/agent et liste, en une passe, ce qui est `OK` et ce qui
`MANQUE` (règles, décodeurs, active-response, FIM, binaire yara, jq, .yar…).

## 4. Prouver la détection de bout en bout

```bash
sudo ./eicar_test.sh --fim-dir /var/malware-test     # sur un agent
```
Dépose un fichier **EICAR** (standard, inoffensif), attend l'active-response et
confirme l'alerte YARA. L'alerte apparaît ensuite dans **Malware Detection**
(groupe `yara`, règle 108001).

## Windows

Le rôle `yara_agent` cible Linux. Pour un agent Windows : installer YARA, placer
`syndrakon.yar` dans `...\ossec-agent\active-response\bin\yara\rules\` et le
wrapper `yara.bat`, puis déclarer la même commande/active-response côté manager
(le manager est commun). Le FIM arrive par la même config partagée de groupe.

## Mettre à jour les règles

Régénérez le kit (`syndrakon deploy-kit …`), recopiez les artefacts dans les
`roles/*/files/` et relancez le playbook. Les tâches sont idempotentes :
seuls les fichiers modifiés déclenchent un redémarrage du manager/agent.
