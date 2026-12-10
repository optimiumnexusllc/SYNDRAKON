<p align="center">
  <img src="brand/syndrakon-logo.svg" alt="SYNDRAKON" width="560">
</p>

<p align="center"><b>Unified Autonomous Offensive Intelligence</b><br>
<i>Plateforme agentique unifiée de pentest autonome — auto-hébergée, modèle local d'abord.</i></p>

<p align="center">
  <img alt="status" src="https://img.shields.io/badge/status-v0.54.0%20·%20alpha-8B5CF6">
  <img alt="license" src="https://img.shields.io/badge/core-Apache--2.0-22D3EE">
  <img alt="models" src="https://img.shields.io/badge/models-Ollama%20·%20vLLM-EC4899">
  <img alt="self-hosted" src="https://img.shields.io/badge/self--hosted-100%25-35D8A6">
  <img alt="engines" src="https://img.shields.io/badge/moteurs-5%2F5%20prouvés-35D8A6">
  <img alt="tests" src="https://img.shields.io/badge/tests-129%20✓-22D3EE">
</p>

---

## Sommaire

[Qu'est-ce que SYNDRAKON ?](#-quest-ce-que-syndrakon-) · [Captures d'écran](#-captures-décran) ·
[Fonctionnalités](#-fonctionnalités) · [Volet défensif](#️-volet-défensif-purple-team) ·
[Démarrage rapide](#-démarrage-rapide) · [Rapports PDF](#-rapports-pdf) · [CLI](#-référence-cli) · [API REST](#-api-rest) ·
[Vérification](#-vérification) · [Usage autorisé](#️-usage-autorisé-uniquement) ·
[Modèle local](#-modèle-local-dabord-ollama--vllm) · [Architecture](#-architecture) ·
[Structure](#-structure) · [Licences](#-licences)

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
sont fusionnés dans le graphe de surface d'attaque unifié. Le **contrat d'E/S** de chaque moteur
est documenté et **prouvé de bout en bout par des tests** — voir [Vérification](#-vérification)
et [`docs/ENGINE_CONTRACT.md`](docs/ENGINE_CONTRACT.md).

---

## 🖥 Captures d'écran

<p align="center">
  <img src="docs/screenshots/00-login.png" alt="Écran de connexion" width="49%">
  <img src="docs/screenshots/01-vue-ensemble.png" alt="Vue d'ensemble" width="49%">
</p>
<p align="center"><i>Page initiale (auth par jeton RBAC) · Vue d'ensemble : KPI, graphe de surface d'attaque, essaim d'agents, flux d'opérations.</i></p>

<p align="center">
  <img src="docs/screenshots/09-rapport-genere.png" alt="Rapport d'engagement HTML" width="70%">
</p>
<p align="center"><i>Rapport d'engagement HTML brandé : KPI, couverture MITRE ATT&CK, findings fusionnés des 5 moteurs.</i></p>

<details>
<summary><b>Toutes les pages de la console</b> (offensif + défensif BTL + système)</summary>

| | |
|---|---|
| ![Purple](docs/screenshots/02-purple-couverture.png) | ![Vulnérabilités](docs/screenshots/03-vulnerabilites.png) |
| **Purple · couverture** | **Vulnérabilités** (backlog priorisé × SLA) |
| ![Rapports](docs/screenshots/04-rapports.png) | ![Malware](docs/screenshots/05-analyse-malware.png) |
| **Rapports** (HTML · Markdown · JSON · SARIF 2.1.0) | **Analyse malware** (BTL2) |
| ![Hunting](docs/screenshots/06-threat-hunting.png) | ![SIEM](docs/screenshots/07-siem.png) |
| **Threat hunting** (beacons C2, logs) | **SIEM** (recherche + détection-as-code) |
| ![White-label](docs/screenshots/08-white-label.png) | |
| **White-label** (marque, couleurs, appliance) | |

</details>

---

## ⚡ Fonctionnalités

- **Cœur planner/workers** (modèle local) avec sélection automatique du meilleur moteur par capacité.
- **Graphe de surface d'attaque unifié** (dédupliqué, export JSON ; backend Neo4j optionnel).
- **Registre d'outils unifié** — catalogue commun (scan réseau, templates, injection, bruteforce,
  OSINT, exploitation, capture de trafic) exposé de façon homogène aux moteurs.
- **Corrélation des findings** — déduplication inter-moteurs ; un finding confirmé par plusieurs moteurs gagne en sévérité/statut et en **confiance**.
- **Preuve de propriété** — avant toute action intrusive, la cible doit être prouvée possédée (jeton **DNS TXT** ou fichier **HTTP**). `syndrakon challenge` / `verify`.
- **Analyse des chemins d'attaque** — routes entrée → actif critique (crown jewel) sur le graphe, classées par risque, avec « maillon faible » à casser.
- **Reporting multi-format** — Markdown, JSON, **SARIF 2.1.0** (code-scanning) et **HTML brandé**, avec mapping **MITRE ATT&CK**.
- **Remédiation automatique** — flux correctif → pull request (AUGUR).
- **Serveur MCP** — pilotez SYNDRAKON depuis n'importe quel client MCP (outils à périmètre contrôlé).
- **White-label** — un seul fichier `config/branding.yaml` rebrande tout le produit (nom, tagline, couleurs, logo) ; sert la console (`/api/branding`, `/branding.css`), les rapports HTML, **et le système hôte** (shell, splash Plymouth, GRUB). `syndrakon brand` / `syndrakon appliance`.
- **Déploiement industrialisé** — `./install.sh --all` (idempotent : cœur + extras, secrets forts, **outillage des procédures**, service systemd, branding), `scripts/update.sh`, playbook Ansible multi-hôtes, **image ISO auto-installable** brandée ([`deploy/iso/`](deploy/iso/README.md)). Voir [`docs/DEPLOY.md`](docs/DEPLOY.md).
- **Catalogue opérationnel (36 procédures BTL2)** — chaque procédure intégrée à la plateforme : objectif, commande prête à lancer, technique MITRE ATT&CK et compétence visée. Page console « Procédures », API `/api/labs`, CLI `syndrakon procedures`.
- **Workflow SOC enterprise (analyse de malware)** — pipeline complet en 9 phases selon les standards (SANS/Zeltser, MITRE ATT&CK, pyramide de la douleur, STIX 2.1, détection-as-code, PICERL) : chaîne de possession, triage, analyse statique, classification/famille, IOC priorisés + bundle STIX, génération de règles **YARA + Sigma**, playbook de réponse, et **dossier SOC** exportable. `syndrakon analyze <f>`, API `/api/malware/workflow`, bouton console « Workflow SOC complet ».
- **Analyse de malware explicable** — verdict de sévérité calculé par un moteur de scoring transparent : chaque facteur est pondéré et justifié (capacités/API, entropie/packing, macros, JS, shellcode, obfuscation PowerShell, réputation threat-intel), avec cartographie MITRE ATT&CK (technique/tactique) et niveau de confiance. Les modules PE/PDF/Office/shellcode/PowerShell pondèrent la sévérité.
- **Provisionnement de l'outillage** — `deploy/provision/tools.sh` (ou `install.sh --with-tools`) pose la chaîne d'outils externes des 36 procédures (YARA, ssdeep, radare2, FLOSS/capa, oletools, chainsaw, Nmap/Nikto/WPScan/OpenVAS…) ; `syndrakon doctor --tools` fait l'inventaire présent/absent. Les analyzers *natifs* de SYNDRAKON fonctionnent sans ces binaires (dégradation gracieuse) ; ils les complètent pour les procédures.
- **Persistance & API** — store **SQLite** (engagements, findings, scans) + **API REST** complète ; console branchée en direct.
- **Console actionnable** — chaque test/analyse se lance depuis l'interface web : analyse de fichier (malware, glisser-déposer), lancement de scan (Nmap/OpenVAS/Nikto/WPScan/NSE → backlog), détection de beacons, recherche SIEM, génération et prévisualisation de rapport. Servie en même origine que l'API (`syndrakon serve`).
- **Export PDF des rapports** — chaque rapport (procédure, analyse BTL2, dossier SOC) se télécharge en **PDF** d'un clic (`?format=pdf`), avec un thème d'impression dédié. Rendu par **WeasyPrint** (embarqué dans l'image Docker) ou, à défaut, chromium / wkhtmltopdf ; sinon repli sur l'impression navigateur. Le dossier ZIP d'une procédure embarque aussi `report.pdf`. Voir [Rapports PDF](#-rapports-pdf).
- **Observabilité** — `/healthz` (liveness) et `/metrics` (exposition **Prometheus** : engagements, findings par sévérité, requêtes).
- **Journal d'audit inviolable** — chaque décision de périmètre, verdict d'approbation et dispatch est **chaîné par hash** (toute altération est détectée) dans `runs/<eng>/audit.jsonl`.
- **Double approbation (four-eyes)** — les actions CRITICAL exigent deux approbateurs distincts.
- **Auth & RBAC** (console/API) — jetons + rôles (viewer / operator / approver / admin), appliqués par middleware, avec **écran de connexion brandé**. **Désactivé tant que `config/users.yaml` n'existe pas** (appliance localhost ouverte par défaut). `syndrakon token`.
- **Profils** — `full` (5 moteurs) ou **`no-agpl`** (exclut le moteur copyleft pour un produit 100 % propriétaire).
- **Versions épinglées** — `vendor/ENGINES.lock` fige chaque moteur amont à un commit précis (builds reproductibles).

### 🛡️ Volet défensif (purple team)

SYNDRAKON intègre un sous-système **blue team** pour fermer la boucle attaque → défense :

- **Tier 1 — fondations (BTL1)** — SIEM + moteur de détection (règles **MITRE ATT&CK**), réponse à incident **PICERL**, threat intelligence (**pyramid of pain**, extraction IOC, STIX-lite), **analyse d'authentification email** (SPF/DKIM/DMARC + headers), **forensic** (timeline MAC, hashset, double-extension), analyse de phishing. `syndrakon defense`.
- **Tier 2 — avancé (BTL2)** — gestion de vulnérabilités (priorisation + SLA), **détection-as-code Sigma** (import/export + exécution), **règles YARA production-grade** (YarGen-lite : `meta` auteur/hash/date/TLP, garde de type `uint16(0)==0x5A4D`, `ascii wide`) + **scan avec vos propres `.yar`** (console / `POST /api/malware/yara-scan`, moteur `yara-python` si installé, sinon matcher intégré), threat hunting ATT&CK, et une **suite d'analyse de malware statique** : hashing/strings, YARA + **YarGen-lite**, **PE** (+.NET, constructs), **PDF**, **Office** (OLE/OOXML macros), **shellcode**, **PowerShell** (déobfuscation), monitoring de processus (Sysmon/Sysinternals). `syndrakon malware <fichier>`. Sans exécution ; parsers lourds en extra `[malware]`.
- **Tier 3 — bouclage purple** — chaque technique offensive est mappée ATT&CK, **génère et valide sa détection**, avec rapport de couverture et génération automatique pour les angles morts (`PurpleLoop`).

Couverture additionnelle :
- **Threat hunting** — détection de **beacon C2 (RITA)**, analyse de logs Linux, hunting de processus/système (Win/Linux), **Sigma/Chainsaw** sur événements, **Empire C2** + hunt-at-scale (Velociraptor).
- **SIEM avancé** — app de recherche & reporting (DSL de requête + stats), app de threat hunting (fleet), **émulation d'adversaire (CALDERA)** branchée sur le bouclage purple, détection C2.
- **Gestion de vulnérabilités** — adaptateurs de scanners : **Nmap**, **OpenVAS**, **Nikto**, **WPScan**, **NSE** (runners honnêtes + parsing vers findings). Un **pipeline** route automatiquement les résultats → graphe unifié + store + backlog priorisé (priorité × confiance, SLA). `syndrakon scan <scanner> <cible>` · API `POST /api/engagements/{id}/scan`, `GET .../vulnmgmt`.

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

## 🖨 Rapports PDF

Tous les rapports (procédure, analyse BTL2, dossier SOC) sont exportables en **PDF**
depuis la console — boutons **« Rapport PDF ⤓ »** / **« Dossier PDF ⤓ »** — ou en API
via `?format=pdf`. Le dossier ZIP d'une procédure contient aussi `report.pdf`.

Le rendu essaie, dans l'ordre : **WeasyPrint** → **chromium/Chrome** (`--headless`) →
**wkhtmltopdf**. Sans aucun moteur, la console bascule sur l'impression du navigateur
(« Rapport ↗ » → *Imprimer → Enregistrer en PDF*, même thème d'impression).

**Docker (recommandé)** — l'image embarque déjà WeasyPrint : rien à installer.
```bash
cd ~/SYNDRAKON && ./scripts/update.sh   # reconstruit l'image → PDF prêt dans le conteneur
```

**Sans Docker (bare-metal)** — un moteur doit être présent sur l'hôte :
```bash
pip install -e ./core[pdf]              # WeasyPrint (recommandé), OU :
sudo apt install -y chromium            # moteur headless (Kali/Debian)
cd ~/SYNDRAKON && ./scripts/update.sh   # affiche « ✓ moteur PDF prêt » si détecté
```
> `wkhtmltopdf` a été retiré de Debian/Kali récents — préférez WeasyPrint ou chromium.
> `install.sh`/`update.sh` provisionnent automatiquement un moteur quand c'est possible.

---

## ⌨ Référence CLI

| Commande | Rôle |
|---|---|
| `syndrakon check` | santé : profil, périmètre, modèle, état **UP/..** de chaque moteur |
| `syndrakon doctor` | **préflight** : python, config, périmètre, modèle, moteurs, docker, secrets, RBAC (sort non-zéro si bloquant) |
| `syndrakon doctor --tools` | inventaire de l'**outillage externe** des procédures (présent/absent par domaine) |
| `syndrakon procedures` / `procedure <n>` | catalogue des 36 procédures BTL2 intégrées (objectif, commande, ATT&CK, compétence) |
| page console « Procédures » | **exécute chaque test** d'un clic et affiche le résultat réel, groupé par domaine |
| `syndrakon run --objective "<but>"` | lance un engagement autonome (planner → moteurs) |
| `syndrakon report --format <..> --kind <engagement\|compliance\|executive>` | rapport d'engagement, de conformité (NIST CSF) ou synthèse exécutive |
| `syndrakon malware <f> --report html` | rapport d'analyse BTL2 (HTML/MD) |
| `syndrakon serve` | console web + API REST (`:8900`) |
| `syndrakon mcp` | serveur MCP (stdio) |
| `syndrakon tools` | liste le registre d'outils unifié |
| `syndrakon scan <scanner> <cible>` | lance un scanner (nmap/openvas/nikto/wpscan/nse) → graphe + backlog |
| `syndrakon defense` | état du sous-système défensif + couverture ATT&CK |
| `syndrakon malware <fichier>` | triage/analyse malware statique (BTL2) |
| `syndrakon challenge <cible>` / `verify <cible>` | preuve de propriété (DNS TXT / HTTP) |
| `syndrakon brand` | applique le white-label (console/rapports) |
| `syndrakon appliance` | génère le branding système (shell/splash Plymouth/GRUB) |
| `syndrakon token` | crée un jeton d'accès RBAC |

---

## 🌐 API REST

Base : `http://127.0.0.1:8900`. RBAC appliqué quand `config/users.yaml` existe (sinon ouverte en localhost).

| Méthode · Route | Rôle |
|---|---|
| `GET /api/status` · `/api/whoami` | état plateforme · identité/role courant |
| `GET /api/branding` · `/branding.css` | white-label (exempt d'auth) |
| `GET /api/engagements` · `/{id}/findings` · `/{id}/graph` | engagements & résultats |
| `GET /api/engagements/{id}/report?format=…` | rapport (md/json/sarif/html) |
| `POST /api/labs/{n}/report?format=pdf` · `/case` | rapport de procédure (html/**pdf**) · dossier ZIP (avec `report.pdf`) |
| `POST /api/malware/report?format=pdf` · `/workflow/report?format=pdf` | rapport BTL2 · dossier SOC (html/**pdf**) |
| `POST /api/malware/yara-scan` | scan d'un fichier avec vos règles **YARA** (fichier + règles → correspondances) |
| `POST /api/engagements/{id}/scan` · `GET /{id}/vulnmgmt` | scan → backlog priorisé |
| `GET /api/graph` · `/api/tools` · `/api/scanners` · `/api/defense` | graphe · outils · scanners · défense |
| `POST /api/hunting/beacons` · `/api/siem/search` · `/api/malware/analyze` | BTL : hunting · SIEM · malware |
| `GET /api/approvals` · `POST /api/approvals/decide` | file d'approbation (four-eyes) |
| `GET /healthz` · `/metrics` | liveness · métriques Prometheus |

---

## ✅ Vérification

- **Qualité** : `ruff check core/syndrakon` (lint) + **93 tests** `pytest -q core/tests` (couverture ≈ 75 %). Appliqués en CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)).
- **Moteurs réels prouvés de bout en bout — 5/5** : chaque adaptateur est testé contre un moteur **factice respectant exactement le contrat** documenté, prouvant `available()` + `run()` + normalisation des findings/assets :
  - `test_engine_talon.py` — TALON (CLI → `runs/<run>/findings.json`),
  - `test_engine_rest.py` — DRAKE, AUGUR & WRAITH (vrai serveur HTTP local),
  - `test_engine_oracle.py` — ORACLE (`python -m oracle.run` → `report.json`).
- **Pour brancher les vrais binaires/services** : voir le contrat d'E/S de chaque moteur dans [`docs/ENGINE_CONTRACT.md`](docs/ENGINE_CONTRACT.md) ; `syndrakon check` affiche alors chaque moteur `UP`.

> Les tests valident l'intégration (invocation, parsing, normalisation, statuts). La validation
> contre les vrais moteurs et le boot réel de l'ISO nécessitent un hôte Linux avec ces services
> installés ; le dépôt fournit tout le nécessaire et documente honnêtement ces limites.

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

Détails : [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · intégration des moteurs : [`docs/INTEGRATION.md`](docs/INTEGRATION.md) · contrat d'E/S : [`docs/ENGINE_CONTRACT.md`](docs/ENGINE_CONTRACT.md).

---

## 📁 Structure

```
SYNDRAKON/
├── brand/         charte, logo, favicon, tokens (voir BRAND.md)
├── dashboard/     console unifiée (index.html) — login + 8 pages
├── core/          syndrakon-core : orchestrateur, moteurs, modèles, outils, reporting, API, MCP
│   └── syndrakon/{orchestrator,config,api,cli,reporting,branding,appliance,store,auth,pipeline}.py
│       ├── models/     providers Ollama / vLLM
│       ├── adapters/   DRAKE · TALON · AUGUR · WRAITH · ORACLE
│       ├── tools/      registre d'outils unifié
│       ├── graph/      graphe de surface d'attaque
│       ├── analysis/   chemins d'attaque
│       ├── defense/    BTL : tier1/2/3, malware/, hunting/, scanners/
│       └── safety/     scope-guard · approbations · propriété · audit
├── config/        exemples de configuration (engagement, branding, users)
├── deploy/        systemd · appliance · ansible · iso
├── docs/          ARCHITECTURE · MODELS · INTEGRATION · ENGINE_CONTRACT · DEPLOY · screenshots
├── scripts/       déploiement
├── vendor/        moteurs (sous-modules privés) + ENGINES.lock
└── docker-compose.yml
```

---

## 📜 Licences

Cœur SYNDRAKON : **Apache-2.0** (voir [`LICENSE`](LICENSE)). Les composants tiers vendés
conservent leur propre licence ; voir [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md) et
[`NOTICE`](NOTICE) (incluant une obligation **AGPL-3.0** pour l'un des composants ; profil
`no-agpl` pour l'exclure).

© OPTIMIUM NEXUS LLC.
