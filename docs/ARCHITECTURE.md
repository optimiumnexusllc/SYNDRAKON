# Architecture

SYNDRAKON est une **couche d'orchestration** au-dessus de cinq moteurs offensifs. Il n'en
reforge pas le code : il les pilote derrière une interface commune et fusionne leurs résultats
dans un graphe unique.

## Flux d'un engagement

1. **Objectif** → le *planner* (modèle local) le décompose en **tâches typées par capacité**
   (RECON, SCAN, WEBAPP, EXPLOIT, POST_EXPLOIT, SECRETS, REMEDIATE, TRAFFIC).
2. **scope-guard** vérifie chaque cible contre `allow`/`deny` avant tout appel. Hors périmètre ⇒ refus.
3. **Sélection d'adaptateur** : pour chaque capacité, SYNDRAKON choisit le moteur le plus fort
   et disponible (ordre de préférence par capacité — voir `orchestrator._pick`).
4. **Approbation** : les tâches à fort impact (EXPLOIT, POST_EXPLOIT…) attendent un verdict humain.
5. **Exécution** → l'adaptateur pilote le moteur vendé et **normalise** assets + findings.
6. **Fusion** → tout entre dans le **graphe de surface d'attaque** dédupliqué.
7. **Vague suivante** → le planner relit le graphe et affine (breadth avant depth).

## Modèle dual-graph

Le moteur **WRAITH** apporte le modèle dual-graph : un graphe d'**exploration par tâche** ancré
à un graphe d'**assets partagé** (persistable sur Neo4j). Les workers peuvent consulter les
transcripts des autres branches pour éviter le travail en double.

## Composants (`core/syndrakon/`)

| Module | Rôle |
|---|---|
| `orchestrator.py` | planner/worker, sélection d'adaptateur, boucle d'engagement |
| `models/` | `provider` (abstraction + fallback), `ollama`, `vllm` |
| `adapters/` | `base` (contrat + Asset/Finding/Task) + 5 adaptateurs |
| `graph/attack_surface.py` | graphe unifié, déduplication, export JSON pour la console |
| `safety/scope.py` | contrôle de périmètre (hôte/wildcard/CIDR) |
| `safety/approvals.py` | file d'approbation humaine, tiers de risque |
| `api.py` | FastAPI : sert la console + REST (status, graph, approvals) |
| `config.py` / `cli.py` | chargement YAML + commandes `check/run/serve` |

## Correspondance forces → rôles

| Capacité | Préférence d'adaptateur |
|---|---|
| RECON | AUGUR → WRAITH → DRAKE → ORACLE |
| SCAN | AUGUR → DRAKE |
| WEBAPP | TALON → ORACLE |
| EXPLOIT | TALON → WRAITH → ORACLE → DRAKE |
| POST_EXPLOIT | DRAKE → AUGUR |
| SECRETS | AUGUR |
| REMEDIATE | AUGUR (auto-remédiation → PR) |
| TRAFFIC | WRAITH |

## Extensibilité

Ajouter un moteur = écrire un `ToolAdapter` (déclarer `capabilities`, implémenter `available()`
et `run()`), l'enregistrer dans `config.ADAPTERS`, l'ajouter comme sous-module sous `vendor/`.
Le graphe Neo4j peut remplacer le graphe en mémoire derrière la même interface.
