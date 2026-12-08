# Déploiement & industrialisation

SYNDRAKON s'installe et se déploie de façon automatisée, et peut transformer
l'hôte en **appliance brandée** (shell, splash de démarrage, GRUB).

## Installation en une commande

```bash
git clone --recurse-submodules https://github.com/optimiumnexusllc/SYNDRAKON.git
cd SYNDRAKON
./install.sh                 # cœur + config (sans root)
./install.sh --with-docker   # + pile docker (console :8900)
sudo ./install.sh --service  # + service systemd
sudo ./install.sh --all      # tout-en-un (extras + outillage labs + docker + service + branding)
```

`install.sh` est **idempotent** : il crée `.env`, `config/syndrakon.yaml` et
`config/branding.yaml` depuis les exemples s'ils manquent, installe `syndrakon-core`,
et (en option) démarre la pile et le service. Éditez ensuite le **scope** et le
**modèle local** dans `config/syndrakon.yaml`.

## Service systemd

```bash
sudo ./install.sh --service
systemctl status syndrakon      # console sur 127.0.0.1:8900
```

## Mise à jour d'une installation existante

```bash
./scripts/update.sh                  # pull + sous-modules + réinstall (extras)
                                     #  + rafraîchit ~/samples + rebuild/restart + doctor
sudo ./scripts/update.sh --with-tools   # + re-provisionne l'outillage des labs
```
Les fichiers de config locaux (`config/*.yaml`, `.env`) sont préservés (gitignored).

## Nouveau déploiement

```bash
git clone --recurse-submodules https://github.com/optimiumnexusllc/SYNDRAKON.git
cd SYNDRAKON
sudo ./install.sh --all              # cœur+extras, outillage, échantillons ~/samples,
                                     #  secrets forts, docker, service, branding
syndrakon doctor && syndrakon serve  # préflight puis console :8900
```

## Multi-hôtes (Ansible)

```bash
cp deploy/ansible/inventory.example.ini deploy/ansible/inventory.ini   # éditez
ansible-playbook -i deploy/ansible/inventory.ini deploy/ansible/playbook.yml
```
Mettez `apply_system_branding=true` uniquement sur les hôtes à transformer en appliance.

## Branding système (shell / splash / GRUB)

Piloté par `config/branding.yaml` — le même white-label que la console et les rapports.

```bash
syndrakon appliance                 # génère build/appliance/ depuis le branding
syndrakon appliance --preview       # aperçu du MOTD

sudo deploy/appliance/apply-branding.sh            # DRY-RUN (montre les actions)
sudo deploy/appliance/apply-branding.sh --apply    # applique
sudo deploy/appliance/apply-branding.sh --revert   # restaure la dernière sauvegarde
sudo deploy/appliance/apply-branding.sh --apply --components shell   # shell seul
```

Ce qui est modifié :
- **Shell** — `/etc/motd` (bannière colorée), `/etc/issue`, `/etc/profile.d/syndrakon.sh` (prompt).
- **Splash** — thème **Plymouth** généré (logo + nom + couleurs), initramfs reconstruit.
- **GRUB** — `/etc/default/grub` (distributeur, couleurs, thème) + `theme.txt`, `grub.cfg` régénéré.

> ⚠️ **GRUB et l'initramfs touchent le démarrage.** Le script est **dry-run par
> défaut**, **sauvegarde** chaque fichier dans `/var/backups/syndrakon/<horodatage>/`,
> et sait **revenir en arrière** (`--revert`). Relisez toujours le dry-run avant `--apply`,
> et testez sur une machine jetable avant une flotte.

## Outillage externe des labs (BTL2)

SYNDRAKON réimplémente nativement la logique de la plupart des analyses, mais les
adaptateurs de scanners (Nmap/Nikto/WPScan/OpenVAS) et certains labs s'appuient sur
des binaires externes. Pour une station « tout installé » :

```bash
sudo ./deploy/provision/tools.sh      # apt + pipx + outils (Kali/Debian)
# ou, inclus dans l'installation complète :
sudo ./install.sh --all               # cœur + extras + OUTILLAGE + service + branding
syndrakon doctor --tools              # inventaire présent/absent par domaine
```

Non couverts par conception : les outils **Windows** (Sysinternals, FLARE-VM, Splunk
UF, client Velociraptor, agent CALDERA) s'installent sur les VM Windows ; RITA, Splunk,
CALDERA et Empire s'installent dans leur lab respectif (25/28/30/26). FLOSS/capa
(binaires Mandiant) sont indiqués par le script mais téléchargés manuellement.

## Préflight, secrets & modèle local

- **Secrets forts** : `./install.sh` génère automatiquement des secrets aléatoires
  (Neo4j/Postgres) dans `.env` — plus aucun `change-me`. Rotation : `./install.sh --rotate-secrets`.
- **Préflight** : `syndrakon doctor` vérifie python, config, périmètre, modèle local,
  moteurs, docker, secrets et RBAC ; il sort en erreur si un point bloquant (périmètre
  vide, python < 3.11) n'est pas résolu — à lancer avant `run`/`serve`.
- **Santé des dépendances** : le `docker compose` attend que Neo4j et Postgres soient
  *healthy* (healthchecks) avant de démarrer le cœur.
- **Modèle local en conteneur** (optionnel) :
  ```bash
  docker compose --profile local-model up -d   # Ollama + pull auto du modèle (OLLAMA_MODEL)
  ```

## Image ISO / appliance auto-installable

Pour un déploiement clé en main sur matériel neuf, construisez une ISO brandée
qui s'installe sans surveillance et applique le branding système au premier boot :

```bash
./deploy/iso/build-iso.sh --iso ubuntu-24.04-live-server-amd64.iso \
                          --out syndrakon-appliance.iso
```
Détails et avertissements : [`deploy/iso/README.md`](../deploy/iso/README.md).

## Désinstallation

```bash
./deploy/uninstall.sh                                   # service + pile
sudo deploy/appliance/apply-branding.sh --revert        # restaurer le branding système
```
La config, les données d'engagement et les sauvegardes sont conservées.
