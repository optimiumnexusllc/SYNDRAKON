# Intégration des moteurs

Chaque moteur SYNDRAKON tourne depuis son sous-module (`vendor/<engine>`) et expose une
API/CLI que l'adaptateur correspondant pilote. SYNDRAKON ne recode pas les moteurs : il les
orchestre derrière le contrat `ToolAdapter` et normalise leurs résultats (assets/findings) dans
le graphe unifié.

> Après `git clone --recurse-submodules`, initialisez chaque moteur selon le README de son
> sous-module. Les composants tiers et leurs licences sont listés dans
> [`../THIRD_PARTY_LICENSES.md`](../THIRD_PARTY_LICENSES.md).

## Contrat d'adaptateur

Un moteur est intégré via une classe `ToolAdapter` (`core/syndrakon/adapters/<engine>.py`) qui
déclare ses `capabilities`, implémente `available()` (santé) et `run(task)` (exécution +
normalisation). L'orchestrateur choisit automatiquement le moteur le plus fort et disponible
par capacité.

## Moteurs

| Moteur | Transport | Port défaut | Capacités | Clé(s) de config |
|---|---|---|---|---|
| **DRAKE**  | REST        | `8080` | recon · scan · exploit · post-exploit | `drake.drake_url` |
| **TALON**  | CLI + sandbox | —    | web/API · exploit · recon             | `talon.scan_mode` |
| **AUGUR**  | REST / MCP  | `3000` | recon · scan · secrets · post-exploit · remédiation | `augur.augur_url` |
| **WRAITH** | REST        | `8787` | recon · exploit · capture de trafic   | `wraith.wraith_url`, `wraith.workers` |
| **ORACLE** | module Python | —    | recon · web · exploit                 | `oracle` |

Chaque moteur reçoit automatiquement l'endpoint du **modèle local** (OpenAI-compatible) via sa
configuration — aucune donnée d'engagement ne sort du périmètre.

## Activer / désactiver un moteur

Dans `config/syndrakon.yaml` :

```yaml
adapters:
  enabled: [drake, talon, augur, wraith, oracle]   # retirez-en pour les désactiver
  wraith:
    workers: 3
```

> **Note licence :** le moteur **WRAITH** repose sur un composant **AGPL-3.0**. Pour un produit
> 100 % propriétaire sans obligation AGPL, retirez `wraith` de `enabled` et de `vendor/` — ses
> capacités dual-graph / capture de trafic sont approchées par DRAKE + AUGUR. Voir
> `THIRD_PARTY_LICENSES.md`.

## Ajouter un moteur

Écrivez un `ToolAdapter` (déclarez `capabilities`, implémentez `available()` et `run()`),
enregistrez-le dans `config.ADAPTERS`, ajoutez son sous-module sous `vendor/<engine>`.
