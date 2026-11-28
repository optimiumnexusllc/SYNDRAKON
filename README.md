<p align="center">
  <img src="brand/syndrakon-logo.svg" alt="SYNDRAKON" width="560">
</p>

<p align="center"><b>Unified Autonomous Offensive Intelligence</b><br>
<i>Une plateforme agentique unifiée de pentest autonome — auto-hébergée, modèle local d'abord.</i></p>

<p align="center">
  <img alt="status" src="https://img.shields.io/badge/status-v0.1.0%20·%20alpha-8B5CF6">
  <img alt="license" src="https://img.shields.io/badge/core-Apache--2.0-22D3EE">
  <img alt="models" src="https://img.shields.io/badge/models-Ollama%20·%20vLLM-EC4899">
  <img alt="self-hosted" src="https://img.shields.io/badge/self--hosted-100%25-35D8A6">
</p>

---

## ⬡ Qu'est-ce que SYNDRAKON ?

*syn-* (« convergence ») + *drákon* (« dragon vigilant »). **SYNDRAKON** fusionne les forces
de cinq frameworks offensifs agentiques open-source en **une seule plateforme** : un cœur
planificateur/workers, **un** graphe de surface d'attaque, **une** console, **un** jeu de
garde-fous d'autorisation — le tout piloté par un **modèle open-weight local** (Ollama/vLLM),
sans qu'aucune donnée d'engagement ne quitte votre périmètre.

> SYNDRAKON ne reforge pas les cinq moteurs : il les **orchestre** comme sous-modules derrière
> une interface normalisée, en jouant la force de chacun.

| Moteur (amont) | Force intégrée | Rôle dans SYNDRAKON |
|---|---|---|
| **PentAGI** · `vxcontrol/pentagi` | harnais généraliste complet, air-gap | engagement réseau & post-exploitation / pivot |
| **Strix** · `usestrix/strix` (Apache-2.0) | apps web / API, PoC validés | tests web & exploitation applicative |
| **RedAmon** · `samugit83/redamon` (MIT) | recon→remédiation, 100+ outils, CypherFix | graphe Neo4j, recon/scan, secrets, PR de fix |
| **ARTEX** · `jiwoochris/artex-global` (AGPL-3.0) | dual-graph planner/workers, capture trafic | exploration & enregistrement intégral |
| **ARTEMIS** · `Stanford-Trinity/ARTEMIS` | profondeur « niveau humain » | testeur approfondi, raisonnement contextuel |

---

## ⚠️ Usage autorisé uniquement

SYNDRAKON est un outil offensif autonome puissant. Il ne s'exécute **que** contre des cibles
que vous **possédez ou êtes explicitement autorisé à tester**. Chaque action est filtrée par le
contrôle de périmètre (`scope-guard`) et les actions à fort impact passent par une **validation
humaine**. Lisez [`SECURITY.md`](SECURITY.md) et [`AUTHORIZATION.md`](AUTHORIZATION.md) avant tout usage.
Un périmètre vide ⇒ la plateforme **refuse** de s'exécuter.

---

## ◉ Modèle local d'abord (Ollama / vLLM)

Aucune IP, aucun nom d'hôte, aucun identifiant ne part vers une API cloud. Deux backends :

```yaml
# config/syndrakon.yaml
model:
  provider: vllm
  model:    Qwen2.5-72B-Instruct
  base_url: http://127.0.0.1:8000     # serveur OpenAI de vLLM
  fallback:                            # repli chaud automatique
    provider: ollama
    model:    llama3.1:70b
    base_url: http://127.0.0.1:11434
```

Voir [`docs/MODELS.md`](docs/MODELS.md) pour lancer vLLM / Ollama et choisir un modèle.

---

## ⌬ Démarrage rapide

```bash
# 1. Déployer les dépôts dans votre org (crée 6 dépôts privés + miroirs)
./scripts/bootstrap_optimiumnexus.sh

# 2. Récupérer la plateforme avec ses sous-modules
git clone --recurse-submodules https://github.com/optimiumnexusllc/SYNDRAKON.git
cd SYNDRAKON

# 3. Configurer
cp .env.example .env
cp config/syndrakon.example.yaml config/syndrakon.yaml   # éditer scope + modèle

# 4. Lancer le cœur + la console
docker compose up -d
open http://127.0.0.1:8900
```

Sans Docker, en local :

```bash
pip install -e ./core
syndrakon check                          # santé des adaptateurs + modèle
syndrakon run --objective "Évaluer *.acme-corp.example"
syndrakon serve                          # console sur :8900
```

---

## ⬢ Architecture

```
                         ┌────────────────────────────┐
      objectif  ───────▶ │   PLANNER  (modèle local)   │
                         └──────────────┬─────────────┘
         scope-guard ◀────── tâches ────┤ dual-graph
         approbations ◀───── (par capacité)
                                        ▼
    ┌──────────┬──────────┬──────────┬──────────┬──────────┐
    │ PentAGI  │  Strix   │ RedAmon  │  ARTEX   │ ARTEMIS  │   ← adaptateurs
    └────┬─────┴────┬─────┴────┬─────┴────┬─────┴────┬─────┘
         └──────────┴──────────┴──────────┴──────────┘
                                ▼
                 Graphe de surface d'attaque unifié  ──▶  Console / Findings / PR de fix
```

Détails : [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · intégration des moteurs : [`docs/INTEGRATION.md`](docs/INTEGRATION.md).

---

## 🖥 Console

Console unifiée (thème « obsidienne + plasma ») : périmètre & garde-fous toujours visibles,
essaim d'agents en direct, graphe de surface d'attaque, findings priorisés par PoC validé,
**file d'approbation humaine**, trafic enregistré, et statut du **modèle local**.
Source dans [`dashboard/`](dashboard/). Charte graphique : [`brand/BRAND.md`](brand/BRAND.md).

---

## 📁 Structure

```
SYNDRAKON/
├── brand/         charte, logo, favicon, tokens (voir BRAND.md)
├── dashboard/     console unifiée (index.html)
├── core/          syndrakon-core : orchestrateur, adaptateurs, modèles, garde-fous, API
│   └── syndrakon/{orchestrator,config,api,cli}.py · models/ · adapters/ · graph/ · safety/
├── config/        exemples de configuration d'engagement
├── docs/          ARCHITECTURE · MODELS · INTEGRATION
├── scripts/       bootstrap_optimiumnexus.sh
├── vendor/        sous-modules → miroirs privés des 5 moteurs
└── docker-compose.yml
```

---

## 📜 Licences

Cœur SYNDRAKON : **Apache-2.0**. Les moteurs vendés gardent leur licence
(Strix Apache-2.0, RedAmon MIT, **ARTEX AGPL-3.0**, PentAGI/ARTEMIS : voir amont).
Conséquences de la copyleft AGPL d'ARTEX décrites dans [`NOTICE`](NOTICE).

© OPTIMIUM NEXUS LLC.
