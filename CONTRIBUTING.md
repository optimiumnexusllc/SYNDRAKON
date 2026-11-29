# Contribuer à SYNDRAKON

Merci de contribuer. Ce dépôt suit les **Karpathy Guidelines** — lisez
[`AGENTS.md`](AGENTS.md) avant toute modification (humain ou agent).

## Boucle de développement

```bash
pip install -e "./core[dev]"
ruff check core/syndrakon core/tests      # lint (doit passer)
pytest -q --cov=syndrakon core/tests      # tests + couverture (doivent passer)
```

La CI exécute exactement ces deux commandes sur chaque PR.

## Règles essentielles

- **Simplicité d'abord** : le minimum de code qui résout le problème, rien de spéculatif.
- **Changements chirurgicaux** : ne touchez que le nécessaire ; chaque ligne modifiée se rattache à la demande.
- **Objectifs vérifiables** : tout comportement nouveau ou corrigé vient avec un test.
- **Garde-fous intouchables** : périmètre, approbations (gate exploitation), modèle local, white-label — voir `AGENTS.md`.
- **Pas de nom de moteur d'origine** sur la surface produit ; l'attribution reste dans `THIRD_PARTY_LICENSES.md`.
- **Usage autorisé uniquement** : voir `SECURITY.md`.

## Versions & release

Bump de version dans `core/syndrakon/__init__.py`, `core/pyproject.toml`,
`docker-compose.yml`, `core/syndrakon/mcp_server.py` et le pied de la console.
Un tag `vX.Y.Z` déclenche le workflow `release` (wheel + release GitHub + image GHCR).
