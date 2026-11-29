<p align="center">
  <img src="brand/syndrakon-logo.svg" alt="SYNDRAKON" width="560">
</p>

<p align="center"><b>Unified Autonomous Offensive Intelligence</b><br>
<i>Plateforme agentique unifiée de pentest autonome — auto-hébergée, modèle local d'abord.</i></p>

<p align="center">
  <img alt="status" src="https://img.shields.io/badge/status-v0.23.0%20·%20alpha-8B5CF6">
  <img alt="license" src="https://img.shields.io/badge/core-Apache--2.0-22D3EE">
  <img alt="models" src="https://img.shields.io/badge/models-Ollama%20·%20vLLM-EC4899">
  <img alt="self-hosted" src="https://img.shields.io/badge/self--hosted-100%25-35D8A6">
</p>

---

## ⬡ Qu'est-ce que SYNDRAKON ?

*syn-* (« convergence ») + *drákon* (« dragon vigilant »). **SYNDRAKON** est **une seule
plateforme** de pentest agentique autonome : un cœur planificateur/workers, **un** graphe de
surface d'attaque, **une** console, **un** jeu de garde-fous d'autorisation — piloté par un
**modèle open-weight local** (Ollama/vLLM), sans qu'aucune donnée d'engagement ne quitte votre
périmètre.

La plateforme s'articule autour de **cinq moteurs** spécialisés, chacun jouant une force :

| Moteur | Rôle | Capacités |
|---|---|---|
| **DRAKE** | engagement réseau généraliste & pivot | recon · scan · exploit · post-exploit |
| **TALON** | applications web & API | web/API · exploit · PoC validés |
| **AUGUR** | cartographie & remédiation | recon · scan · secrets · PR de correctifs |
| **WRAITH** | exploration furtive dual-graph | recon · exploit · capture de trafic |
| **ORACLE** | testeur approfondi « niveau humain » | recon · web · exploit |

Chaque moteur est piloté derrière une **interface normalisée** (`ToolAdapter`) ; ses résultats
sont fusionnés dans le graphe de surface d'attaque unifié.

---

## ⚡ Fonctionnalités

- **Cœur planner/workers** (modèle local) avec sélection automatique du meilleur moteur par capacité.
- **Graphe de surface d'attaque unifié** (dédupliqué, export JSON ; backend Neo4j optionnel).
- **Registre d'outils unifié** — catalogue commun (scan réseau, templates, injection, bruteforce,
  OSINT, exploitation, capture de trafic) exposé de façon homogène aux moteurs.
- **Reporting d'engagement** — génération d'un rapport structuré (Markdown/JSON) à partir des findings.
- **Remédiation automatique** — flux correctif → pull request.
- **Serveur MCP** — pilotez SYNDRAKON depuis n'importe quel client MCP (outils à périmètre contrôlé).
- **Corrélation des findings** — déduplication inter-moteurs ; un finding confirmé par plusieurs moteurs gagne en sévérité/statut et en **confiance**.
- **Preuve de propriété** — avant toute action intrusive, la cible doit être prouvée possédée (jeton **DNS TXT** ou fichier **HTTP**). `syndrakon challenge` / `verify`.
- **Analyse des chemins d'attaque** — routes entrée → actif critique (crown jewel) sur le graphe, classées par risque, avec « maillon faible » à casser.
- **Reporting** — Markdown, JSON, **SARIF 2.1.0** (code-scanning) et **HTML brandé**, avec mapping **MITRE ATT&CK**.
- **White-label** — un seul fichier `config/branding.yaml` rebrande tout le produit (nom, tagline, couleurs, logo) ; sert la console (`/api/branding`, `/branding.css`), les rapports HTML, **et le système hôte** (shell, splash Plymouth, GRUB). `syndrakon brand` / `syndrakon appliance`.
- **Déploiement industrialisé** — `./install.sh` (idempotent), service systemd, `scripts/update.sh`, playbook Ansible multi-hôtes. Voir [`docs/DEPLOY.md`](docs/DEPLOY.md).
- **Persistance & API** — store **SQLite** (engagements, findings, scans) + **API REST** complète ; console branchée en direct.
- **Observabilité** — `/healthz` (liveness) et `/metrics` (exposition **Prometheus** : engagements, findings par sévérité, requêtes).
- **Journal d'audit inviolable** — chaque décision de périmètre, verdict d'approbation et dispatch est **chaîné par hash** (toute altération est détectée) dans `runs/<eng>/audit.jsonl`.
- **Double approbation (four-eyes)** — les actions CRITICAL exigent deux approbateurs distincts.
- **Auth & RBAC** (console/API) — jetons + rôles (viewer / operator / approver / admin), appliqués par middleware. **Désactivé tant que `config/users.yaml` n'existe pas** (appliance localhost ouverte par défaut). `syndrakon token`.
- **Profils** — `full` (5 moteurs) ou **`no-agpl`** (exclut le moteur copyleft pour un produit 100 % propriétaire).
- **Versions épinglées** — `vendor/ENGINES.lock` fige chaque moteur amont à un commit précis (builds reproductibles).
- **Garde-fous** — `scope-guard` (hôte/wildcard/CIDR) + file d'approbation humaine.
- **Console** temps réel (thème « obsidienne + plasma »).

### 🛡️ Volet défensif (purple team)

SYNDRAKON intègre un sous-système **blue team** pour fermer la boucle attaque → défense :

- **Tier 1 — fondations (BTL1)** — SIEM + moteur de détection (règles **MITRE ATT&CK**), réponse à incident **PICERL**, threat intelligence (**pyramid of pain**, extraction IOC, STIX-lite), **analyse d'authentification email** (SPF/DKIM/DMARC + headers), **forensic** (timeline MAC, hashset, double-extension), analyse de phishing. `syndrakon defense`.
- **Tier 2 — avancé** — gestion de vulnérabilités (priorisation + SLA), **détection-as-code Sigma** (import/export + exécution), threat hunting ATT&CK, et une **suite d'analyse de malware statique** : hashing/strings, YARA + **YarGen-lite**, **PE** (+.NET, constructs), **PDF**, **Office** (OLE/OOXML macros), **shellcode**, **PowerShell** (déobfuscation), monitoring de processus (Sysmon/Sysinternals). `syndrakon malware <fichier>`. Sans exécution ; parsers lourds en extra `[malware]`.
- **Tier 3 — bouclage purple** — chaque technique offensive est mappée ATT&CK, **génère et valide sa détection**, avec rapport de couverture et génération automatique pour les angles morts (`PurpleLoop`).

Et couvrant le cursus défensif complet (BTL2) :
- **Threat hunting** — détection de **beacon C2 (RITA)**, analyse de logs Linux, hunting de processus/système (Win/Linux), **Sigma/Chainsaw** sur événements, **Empire C2** + hunt-at-scale (Velociraptor).
- **SIEM avancé** — app de recherche & reporting (DSL de requête + stats), app de threat hunting (fleet), **émulation d'adversaire (CALDERA)** branchée sur le bouclage purple, détection C2.
- **Gestion de vulnérabilités** — adaptateurs de scanners : **Nmap**, **OpenVAS**, **Nikto**, **WPScan**, **NSE** (runners honnêtes + parsing vers findings). Un **pipeline** route automatiquement les résultats → graphe unifié + store + backlog priorisé (priorité × confiance, SLA). `syndrakon scan <scanner> <cible>` · API `POST /api/engagements/{id}/scan`, `GET .../vulnmgmt`.

---

## ⚠️ Usage autorisé uniquement

SYNDRAKON est un outil offensif autonome puissant. Il ne s'exécute **que** contre des cibles que
vous **possédez ou êtes explicitement autorisé à tester**. Chaque action est filtrée par
`scope-guard` ; les actions à fort impact passent par une **validation humaine**. Un périmètre
vide ⇒ la plateforme **refuse** de démarrer. Lisez [`SECURITY.md`](SECURITY.md) et
[`AUTHORIZATION.md`](AUTHORIZATION.md) avant tout usage.

---

## ◉ Modèle local d'abord (Ollama / vLLM)

Aucune IP, aucun nom d'hôte, aucun identifiant ne part vers une API cloud.

```yaml
# config/syndrakon.yaml
model:
  provider: vllm
  model:    Qwen2.5-72B-Instruct
  base_url: http://127.0.0.1:8000
  fallback:
    provider: ollama
    model:    llama3.1:70b
    base_url: http://127.0.0.1:11434
```

Voir [`docs/MODELS.md`](docs/MODELS.md).

---

## ⌬ Démarrage rapide

```bash
git clone --recurse-submodules https://github.com/optimiumnexusllc/SYNDRAKON.git
cd SYNDRAKON
cp .env.example .env
cp config/syndrakon.example.yaml config/syndrakon.yaml   # éditer scope + modèle
docker compose up -d
open http://127.0.0.1:8900
```

Sans Docker :

```bash
pip install -e ./core
syndrakon check                          # santé des moteurs + modèle
syndrakon run --objective "Évaluer *.acme-corp.example"
syndrakon report --format md             # rapport d'engagement
syndrakon serve                          # console sur :8900
syndrakon mcp                            # serveur MCP (stdio)
```

---

## ⬢ Architecture

```
                         ┌────────────────────────────┐
      objectif  ───────▶ │   PLANNER  (modèle local)   │
                         └──────────────┬─────────────┘
         scope-guard ◀────── tâches ────┤
         approbations ◀───── (par capacité)
                                        ▼
    ┌──────────┬──────────┬──────────┬──────────┬──────────┐
    │  DRAKE   │  TALON   │  AUGUR   │  WRAITH  │  ORACLE  │   ← moteurs
    └────┬─────┴────┬─────┴────┬─────┴────┬─────┴────┬─────┘
         └──────────┴─────┬────┴──────────┴──────────┘
                          ▼         registre d'outils unifié
         Graphe de surface d'attaque unifié ──▶ Console · Findings · Reporting · PR de fix
```

Détails : [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · intégration des moteurs : [`docs/INTEGRATION.md`](docs/INTEGRATION.md).

---

## 📁 Structure

```
SYNDRAKON/
├── brand/         charte, logo, favicon, tokens (voir BRAND.md)
├── dashboard/     console unifiée (index.html)
├── core/          syndrakon-core : orchestrateur, moteurs, modèles, outils, reporting, API, MCP
│   └── syndrakon/{orchestrator,config,api,cli,reporting,mcp_server}.py
│       ├── models/     providers Ollama / vLLM
│       ├── adapters/   DRAKE · TALON · AUGUR · WRAITH · ORACLE
│       ├── tools/      registre d'outils unifié
│       ├── graph/      graphe de surface d'attaque
│       └── safety/     scope-guard + approbations
├── config/        exemples de configuration d'engagement
├── docs/          ARCHITECTURE · MODELS · INTEGRATION
├── scripts/       déploiement
├── vendor/        moteurs (sous-modules privés)
└── docker-compose.yml
```

---

## 📜 Licences

Cœur SYNDRAKON : **Apache-2.0** (voir [`LICENSE`](LICENSE)). Les composants tiers vendés
conservent leur propre licence ; voir [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md) et
[`NOTICE`](NOTICE) (incluant une obligation **AGPL-3.0** pour l'un des composants).

© OPTIMIUM NEXUS LLC.
