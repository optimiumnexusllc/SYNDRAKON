# Image ISO / appliance auto-installable

Construit une ISO **brandée et auto-installante** : au boot, elle déploie
SYNDRAKON sans surveillance (autoinstall / cloud-init) et applique le branding
système (shell, splash, GRUB).

## Prérequis (hôte Linux)
- `xorriso` (`apt install xorriso`)
- `7z` ou `bsdtar` pour extraire l'ISO source
- une **ISO Ubuntu Server** (ex. `ubuntu-24.04-live-server-amd64.iso`)

## Avant de construire
Éditez [`autoinstall/user-data`](autoinstall/user-data) :
- **mot de passe** : `mkpasswd -m sha-512`, puis remplacez le hash,
- éventuellement la disposition disque, le hostname, les paquets.

Éditez aussi `config/branding.yaml` (nom/couleurs/logo) : il pilote le branding appliqué à l'installation.

## Construire
```bash
./deploy/iso/build-iso.sh --iso ubuntu-24.04-live-server-amd64.iso \
                          --out syndrakon-appliance.iso
```
Puis écrivez l'image sur une clé : `dd if=syndrakon-appliance.iso of=/dev/sdX bs=4M`.

> ⚠️ L'ISO produite est un **installeur sans surveillance qui EFFACE le disque cible**
> au démarrage. Testez sur une machine jetable / VM avant tout déploiement réel.
>
> ⚠️ Ce builder est fourni pour un hôte Linux réel ; il n'est **pas booté/validé**
> dans le bac à sable de développement — considérez-le comme un point de départ à
> éprouver sur votre matériel.
