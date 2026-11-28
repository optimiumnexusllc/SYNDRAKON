# Sécurité & usage responsable — SYNDRAKON

SYNDRAKON est une plateforme offensive autonome. Les cinq moteurs qu'elle unifie ont,
individuellement, été observés dans de **vraies intrusions** fin 2026. La puissance qui sert
un test autorisé sert aussi un attaquant. Ce document fixe les règles non négociables.

## 1. Portée d'usage

- SYNDRAKON ne doit être exécuté **que** contre des systèmes que vous **possédez** ou pour
  lesquels vous détenez une **autorisation écrite** (Rules of Engagement signées).
- Un périmètre (`scope.allow`) vide ⇒ la plateforme **refuse** de démarrer.
- Les exclusions (`scope.deny`) l'emportent toujours sur les autorisations.
- L'accès non autorisé à un système informatique est un délit (ex. France : art. 323-1 et s.
  du Code pénal ; US : CFAA 18 U.S.C. § 1030). L'autorisation est votre responsabilité.

## 2. Garde-fous intégrés (ne pas désactiver)

| Garde-fou | Rôle |
|---|---|
| **scope-guard** | chaque tâche est vérifiée (hôte/wildcard/CIDR) avant tout appel d'adaptateur |
| **approbations humaines** | exploitation, mouvement latéral, actions destructrices, PR : verdict humain requis |
| **plancher d'approbation** | `auto_below` ne peut pas monter au-dessus de `MEDIUM` ; l'exploitation gate **toujours** |
| **modèle local** | aucune donnée d'engagement vers une API externe |
| **trafic enregistré** | chaque requête/réponse tracée pour l'audit |
| **isolement** | exécuter dans un réseau séparé, segmenté de la production |

## 3. Déploiement sûr

- Réseau dédié/segmenté, jamais exposé à l'Internet public (1 465 consoles de ce type étaient
  exposées publiquement en nov. 2026 — ne reproduisez pas cette erreur).
- Dépôts **privés** (c'est le choix par défaut du bootstrap).
- Secrets hors du dépôt : `.env` et `config/syndrakon.yaml` sont `.gitignore`.
- Journaux et preuves (`runs/`, `evidence/`) conservés et protégés selon vos RoE.

## 4. Divulgation responsable

Une vulnérabilité **dans SYNDRAKON** : ouvrez une issue privée / contactez l'équipe sécurité
d'OPTIMIUM NEXUS LLC. Ne publiez pas de détails exploitables avant correctif.

## 5. Ce que SYNDRAKON ne fait pas

Pas de contournement d'autorisation, pas d'anonymisation d'attaquant, pas de persistance
furtive « clé en main ». Ce sont des capacités d'attaquant, hors périmètre d'un outil de test.
