# AGENTS.md — règles de contribution (humains & agents)

Ce dépôt adopte les **Karpathy Guidelines** pour réduire les erreurs courantes de
codage par LLM. Tout contributeur (humain ou agent) les applique.

> Adapté de *andrej-karpathy-skills* (multica-ai, licence MIT), d'après les
> observations d'Andrej Karpathy sur les pièges du code généré par LLM.

## 1. Réfléchir avant de coder
Énoncer les hypothèses. Si plusieurs interprétations existent, les présenter — ne pas
choisir en silence. Si une approche plus simple existe, le dire. Si quelque chose n'est
pas clair, s'arrêter et demander.

## 2. Simplicité d'abord
Le minimum de code qui résout le problème. Rien de spéculatif : pas de fonctionnalité
non demandée, pas d'abstraction à usage unique, pas de « flexibilité » non requise, pas
de gestion d'erreurs pour des cas impossibles. Si 200 lignes pourraient en faire 50, réécrire.

## 3. Changements chirurgicaux
Ne toucher que le nécessaire. Ne pas « améliorer » le code adjacent, ne pas reformater,
ne pas refactoriser ce qui n'est pas cassé. Respecter le style existant. Retirer les
imports/variables rendus inutiles **par vos changements** ; ne pas supprimer du code mort
préexistant sans le signaler. Chaque ligne modifiée doit se rattacher à la demande.

## 4. Exécution pilotée par le but
Transformer chaque tâche en objectif vérifiable (« ajouter une validation » → « écrire des
tests pour les entrées invalides, puis les faire passer »). Pour une tâche multi-étapes,
énoncer un plan bref avec, pour chaque étape, sa vérification.

---

## Spécifique à SYNDRAKON

- **Les garde-fous ne se désactivent pas.** Toute modification du périmètre (`scope.py`) ou
  des approbations (`approvals.py`) doit préserver : refus hors périmètre, exclusions
  prioritaires, et gate obligatoire sur l'exploitation (plancher `MEDIUM`).
- **Modèle local uniquement.** Aucune donnée d'engagement ne doit partir vers une API externe.
- **Marque blanche.** Aucun nom de moteur d'origine sur la surface produit ; l'attribution
  reste dans `THIRD_PARTY_LICENSES.md`.
- **Qualité :** `ruff check core/syndrakon` et `pytest -q core/tests` doivent passer (CI).
