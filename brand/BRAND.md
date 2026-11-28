# SYNDRAKON — Charte graphique

> **Unified Autonomous Offensive Intelligence**
> La plateforme agentique unifiée de pentest autonome d'OPTIMIUM NEXUS LLC.

---

## 1. Le nom

**SYNDRAKON** — du grec *syn-* (« ensemble, convergence ») + *drákon* (« dragon / serpent vigilant »).

- **syn-** : la fusion de cinq frameworks offensifs (PentAGI, Strix, RedAmon, ARTEX, ARTEMIS) en une seule plateforme.
- **drákon** : l'essaim d'agents autonomes — multi-têtes, adaptatif, vigilant, qui garde le périmètre autorisé.

Prononciation : *sin-DRA-kon*. Toujours en capitales dans le wordmark (`SYNDRAKON`), casse normale dans le texte courant.
Baseline : **Unified Autonomous Offensive Intelligence**.

---

## 2. Le logo

Trois déclinaisons, dans `brand/` :

| Fichier | Usage |
|---|---|
| `syndrakon-mark.svg` | Icône seule (app, avatar, favicon source, watermark) |
| `syndrakon-logo.svg` | Lockup horizontal (mark + wordmark + baseline) — en-têtes, README, rapports |
| `favicon.svg` | Favicon simplifié (onglet, PWA) + `favicon-32.png`, `favicon-180.png` |

**Symbolique du mark :**
- **L'hexagone** = le laboratoire isolé / la frontière de périmètre (*scope*). Rien n'agit hors de l'hexagone.
- **Le « S » serpentin** = le drákon, l'essaim d'agents perçu comme un seul corps continu.
- **La tête en losange cyan** = l'agent planificateur (*planner*).
- **Le cœur central** = le graphe de surface d'attaque partagé.
- **Les trois nœuds** (cyan/violet/magenta) = les workers — recon, orchestration, exploitation.

**Zone de protection :** réserver autour du logo une marge ≥ la moitié de la hauteur de l'hexagone.
**Taille minimale :** mark 24 px ; lockup 140 px de large.
**À ne pas faire :** ne pas déformer, ne pas recolorer hors palette, ne pas poser le lockup sur un fond clair sans passer le wordmark en `--sdk-obsidian`.

---

## 3. Palette

Toutes les valeurs sont dans `brand/tokens.css` (variables `--sdk-*`).

### Neutres — échelle « Obsidian »
| Jeton | Hex | Rôle |
|---|---|---|
| `--sdk-obsidian` | `#080A0F` | Fond d'application |
| `--sdk-abyss` | `#0E121B` | Fond secondaire |
| `--sdk-carbon` | `#141A26` | Surfaces / cartes |
| `--sdk-slate` | `#1C2433` | Surfaces 2 / champs |
| `--sdk-steel` | `#2A3446` | Bordures / séparateurs |
| `--sdk-fog` | `#8A97AD` | Texte tertiaire |
| `--sdk-mist` | `#B9C3D6` | Texte secondaire |
| `--sdk-pearl` | `#EAF0FA` | Texte primaire |

### Plasma — triade d'accent signature
| Jeton | Hex | Rôle |
|---|---|---|
| `--sdk-cyan` | `#22D3EE` | Reconnaissance / info / action primaire |
| `--sdk-violet` | `#8B5CF6` | Orchestration / cœur de marque |
| `--sdk-magenta` | `#EC4899` | Exploitation / emphase |

**Dégradé « Dragonfire » :** `linear-gradient(135deg, #22D3EE, #8B5CF6, #EC4899)`.
À réserver à l'identité (logo, barre de marque, états actifs). Jamais sous de longs textes.

### Sévérité des findings
`critical #FF3B5C` · `high #FF8A3D` · `medium #F5C542` · `low #35D8A6` · `info #22D3EE`

### Couleurs de rôle d'agent (visualisation de l'essaim)
`planner #8B5CF6` · `recon #22D3EE` · `exploit #EC4899` · `post-exploit #FF8A3D` · `remediate #35D8A6`

---

## 4. Typographie

| Usage | Police | Fallback |
|---|---|---|
| Affichage / titres / wordmark | **Space Grotesk** (700/600) | Segoe UI, system-ui |
| Interface / texte | **Inter** (400/500/600) | Segoe UI, system-ui |
| Code / terminal / findings | **JetBrains Mono** (400/500) | ui-monospace |

Règles : titres en Space Grotesk avec interlettrage léger (+0.5 à +1 px) ; chiffres de métriques en Space Grotesk 600 ; tout ce qui est payload, commande, hash, IP, CVE en JetBrains Mono.

---

## 5. Principes d'UI

- **Sombre par défaut.** L'obsidienne est le fond ; les accents plasma sont rares et intentionnels.
- **Le plasma signale l'action, pas la décoration.** Un élément en dégradé = quelque chose d'actif ou de sélectionné.
- **La sévérité prime sur la marque.** Dans une liste de findings, les couleurs de sévérité l'emportent toujours sur les accents plasma.
- **La preuve avant l'alarme.** Un finding ne devient « rouge » qu'une fois validé par PoC.
- **Le périmètre est visible en permanence.** La barre de scope et l'état des garde-fous restent affichés partout.
- **Coins arrondis** (`--sdk-radius` 14 px), ombres douces et profondes, halos plasma pour le focus.

---

## 6. Ton éditorial

Précis, sobre, opérationnel. On parle d'**engagements autorisés**, de **périmètre**, de **preuve**, de **remédiation**.
Jamais de glorification de l'intrusion. Chaque surface rappelle que SYNDRAKON ne s'exécute **que sur des cibles possédées ou explicitement autorisées**.
