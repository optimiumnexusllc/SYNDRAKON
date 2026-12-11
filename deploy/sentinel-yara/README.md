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

> Si vous avez lancé `update.sh` en `sudo`, le dossier appartient à root.
> Rendez-le éditable d'abord : `sudo chown -R "$USER":"$USER" deploy/sentinel-yara`.

```bash
cd deploy/sentinel-yara/ansible
cp inventory.ini.example inventory.ini   # renseignez vos hôtes + user SSH

# Accès SSH (une fois) : installez votre clé sur chaque hôte, avec VOTRE compte —
ssh-copy-id messie@sentinel-agentic-soc.local      # messie = exemple, mettez le vôtre
# inventory.ini : ansible_user=<votre_compte> + ansible_become=true (déjà par défaut)
# L'élévation passe par sudo → ajoutez --ask-become-pass à l'exécution
# (sauf sudo NOPASSWD). Accès par mot de passe SSH : ajoutez aussi --ask-pass + sshpass.

ansible sentinel_fleet -m ping           # doit répondre « pong »
ansible-playbook site.yml                 # inventory.ini pris par défaut (ansible.cfg)
# Manager seul (si pas encore d'agents) :
ansible-playbook site.yml --limit sentinel_manager
```

Le playbook installe aussi `syndrakon-verify` et `syndrakon-eicar` dans
`/usr/local/bin` sur chaque hôte, et affiche le rapport de vérification à la fin.

- **Manager** : décodeurs + règles YARA (groupe `yara`, IDs 108000-108002) +
  règles de logs Sigma→XML + commande/active-response `syndrakon_yara`
  (déclenchée par les règles FIM 550/554) + bloc FIM dans la config partagée.
- **Agents** : installe `yara` + `jq`, dépose `syndrakon.yar` et `yara.sh`,
  crée le dossier surveillé.

## Si l'IP du manager change

L'inventaire désigne le manager par son **nom mDNS** `sentinel-agentic-soc.local`,
qui suit l'hôte même quand son IP change (le playbook installe `avahi` sur le
manager). Avantages : plus de ré-acceptation de clé SSH à chaque IP, et aucun
fichier à éditer.

- Installez votre clé sur le **nom**, pas l'IP : `ssh-copy-id root@sentinel-agentic-soc.local`.
- Si le nom ne résout pas encore (avahi pas présent au tout premier contact),
  trouvez l'IP courante puis déployez en la passant en override :
  ```bash
  ./find-sentinel.sh                                   # affiche l'IP actuelle
  ansible-playbook ansible/site.yml --limit sentinel_manager \
      -e ansible_host="$(./find-sentinel.sh)"
  ```
  Après ce premier déploiement, `avahi` est actif et le nom `.local` résout seul.
- `find-sentinel.sh` détecte seul les sous-réseaux de la machine et cherche la
  signature Wazuh (ports 1514/1515/55000). Forcer un réseau :
  `SENTINEL_CIDR=192.168.1.0/24 ./find-sentinel.sh`.
- Vous connaissez déjà l'IP (celle du dashboard) ? donnez-la directement :
  `SENTINEL_HOST=<ip> ./find-sentinel.sh`, ou `MGR=<ip>` dans le runbook.
  Après ce premier déploiement, `avahi` prend le relais et le nom `.local`
  résout seul, quelle que soit l'IP suivante.

## 3. Vérifier ce qui est chargé

Le playbook lance déjà la vérification à la fin. Pour la relancer à la demande,
**sur le manager ou un agent** (pas sur la machine de contrôle) :

```bash
sudo syndrakon-verify            # installé par le playbook dans /usr/local/bin
```
Auto-détecte manager/agent et liste, en une passe, ce qui est `OK` et ce qui
`MANQUE` (règles, décodeurs, active-response, FIM, binaire yara, jq, .yar…).

## 4. Prouver la détection de bout en bout

**Sur un agent** :
```bash
sudo syndrakon-eicar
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
