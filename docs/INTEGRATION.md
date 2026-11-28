# Intégration des moteurs

Chaque moteur tourne depuis son sous-module (`vendor/<name>`) et expose une API/CLI que
l'adaptateur SYNDRAKON pilote. Voici comment chacun se branche.

> Après `git clone --recurse-submodules`, initialisez les moteurs qui ont leur propre stack.

## PentAGI (`vendor/pentagi`) — REST/GraphQL :8080
Stack Docker propre. Lancez sa compose, puis renseignez `adapters.pentagi.pentagi_url`.
Rôle : engagement réseau généraliste, post-exploitation, pivot. Supporte les LLM locaux.

## Strix (`vendor/strix`) — CLI `strix-agent`, sandbox Docker
```bash
pipx install strix-agent    # ou: pip install -e vendor/strix
export STRIX_LLM="openai/local"; export OPENAI_BASE_URL="http://127.0.0.1:8000/v1"; export LLM_API_KEY="EMPTY"
```
L'adaptateur appelle `strix --target … --scan-mode …` et lit `agent_runs/<run>/findings.json`.
Rôle : apps web/API, PoC validés.

## RedAmon (`vendor/redamon`) — REST/MCP :3000
```bash
cd vendor/redamon && ./redamon.sh install        # (+ --gvm pour OpenVAS)
```
Configurez les fournisseurs de modèles dans son UI (`:3000/settings`) vers l'endpoint local.
L'adaptateur poste sur `/api/operations` (recon, scan, secret-hunt, post-exploit, cypherfix).
Rôle : recon→remédiation, graphe Neo4j, secrets, PR de correctifs. **MCP** dans les deux sens.

## ARTEX (`vendor/artex`, AGPL-3.0) — console :8787
```bash
cd vendor/artex && ./install.sh    # ou docker compose (Postgres + image artex)
# .env : POSTGRES_PASSWORD, provider OpenAI-compatible -> http://127.0.0.1:8000/v1
```
L'adaptateur poste sur `/api/tasks` (objective, target, workers, capture_traffic).
Rôle : dual-graph planner/workers, capture intégrale du trafic. **Attention licence AGPL (NOTICE).**
Fork par défaut : `jiwoochris/artex-global`. Fork alternatif maintenu : `RuoJi6/ARTEX`
(changez la ligne `artex` dans `scripts/bootstrap_optimiumnexus.sh` pour l'utiliser).

## ARTEMIS (`vendor/artemis`) — harnais Python
```bash
pip install -e vendor/artemis
```
L'adaptateur lance `python -m artemis.run --target … --model-base-url http://127.0.0.1:8000/v1`.
Rôle : testeur approfondi, raisonnement contextuel « niveau humain ».

---

## Note d'implémentation

Les chemins d'API/CLI ci-dessus sont les **points d'intégration** : SYNDRAKON v0.1.0 fournit
le contrat d'adaptateur, la normalisation assets/findings, le graphe unifié, les garde-fous et
la console. L'amorçage concret de chaque moteur (endpoints exacts, formats de sortie) peut varier
selon la version amont — chaque adaptateur isole ces détails dans son module, à ajuster une fois
les sous-modules clonés et les versions figées.
