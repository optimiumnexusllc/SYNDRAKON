# Contrat d'intégration des moteurs

Chaque adaptateur (`core/syndrakon/adapters/<engine>.py`) attend du moteur réel
un **contrat d'E/S précis**. Pour brancher la vraie version épinglée d'un moteur,
il suffit que le moteur respecte ce contrat (ou d'ajuster l'adaptateur en
conséquence). Les **5 moteurs** sont prouvés de bout en bout par des tests contre un moteur
factice respectant exactement le contrat :
- `test_engine_talon.py` — TALON (CLI → `runs/<run>/findings.json`),
- `test_engine_rest.py` — DRAKE, AUGUR & WRAITH (vrai serveur HTTP local),
- `test_engine_oracle.py` — ORACLE (faux paquet `oracle`, `python -m oracle.run`
  → `report.json`).

| Moteur | Transport | Appel | Entrée/Sortie attendue |
|---|---|---|---|
| **TALON** | CLI + sandbox | `talon --target T --scan-mode M -n --run-name R [--instruction …]` | écrit `runs/R/findings.json` : `{findings:[{title,severity,target,validated,cvss,cwe,poc,remediation}], assets:[{kind,value}]}` |
| **DRAKE** | REST `:8080` | `POST /api/v1/flows {input,target}` ; `GET /api/v1/health` | JSON `{assets:[{kind,value}], findings:[{title,severity,target,cvss,evidence}]}` |
| **AUGUR** | REST/MCP `:3000` | `POST /api/operations {target,operation,intent}` ; `GET /api/health` | `{graph:{nodes:[{type,value,props}]}, findings:[{title,severity,target,cvss,cwe,evidence,remediation,pr_url?}]}` |
| **WRAITH** | REST `:8787` | `POST /api/tasks {objective,target,workers,capture_traffic}` ; `GET /api/status` | `{asset_graph:{nodes:[{kind,label}]}, findings:[{title,severity,target,cvss,transcript,confirmed?}]}` |
| **ORACLE** | module Python | `python -m oracle.run --target T --objective O --model-base-url U --model M --output D` (D **absolu** : le sous-process tourne dans `vendor/oracle/`) | écrit `D/report.json` : `{vulnerabilities:[{name,severity,location,cvss,cwe,reasoning,verified}], attack_surface:[{kind,value}]}` |

## Normalisation

Quelle que soit la source, l'adaptateur produit des objets `Asset` et `Finding`
(`adapters/base.py`) : `severity` ∈ {info,low,medium,high,critical}, `status` ∈
{open, validating, validated, remediation_ready, false_positive}. L'orchestrateur
les fusionne dans le graphe unifié (dédup + corrélation inter-moteurs).

## Brancher un vrai moteur

1. Démarrez le moteur (voir `docs/INTEGRATION.md`) à l'endpoint attendu.
2. Vérifiez : `syndrakon check` doit montrer le moteur `UP`.
3. Lancez un engagement de validation en labo ; comparez les findings normalisés.
4. Si le format diffère, ajustez le `_ingest()`/`parse()` de l'adaptateur — c'est
   le seul point à changer, isolé par moteur.
