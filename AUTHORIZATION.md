# Rules of Engagement (modèle) — à compléter avant chaque engagement

> Conservez la version signée hors du dépôt. Ce fichier n'est qu'un gabarit.

## Parties
- **Client / propriétaire des systèmes :** ___________________________
- **Prestataire (opérateur SYNDRAKON) :** OPTIMIUM NEXUS LLC
- **Contacts d'urgence (24/7) :** ___________________________

## Autorisation
Le client déclare être propriétaire ou mandataire habilité des cibles ci-dessous et autorise
les tests d'intrusion décrits, sur la fenêtre indiquée.

- **Engagement ID :** `ENG-____-____`
- **Fenêtre autorisée :** du __________ au __________ (fuseau : ______)

## Périmètre (reporter dans `config/syndrakon.yaml`)
**Autorisé (`allow`)**
- [ ] ___________________________
- [ ] ___________________________

**Exclu (`deny`) — prioritaire**
- [ ] ___________________________ (ex. systèmes de paiement, prod critique)

## Limites d'intensité
- Exploitation : [ ] interdite  [ ] autorisée avec approbation (défaut)
- Mouvement latéral / pivot : [ ] interdit  [ ] autorisé avec approbation
- Exfiltration de données : [ ] interdite  [ ] preuve limitée seulement
- Déni de service / tests destructifs : [ ] interdits (défaut)
- Ingénierie sociale / phishing : [ ] hors périmètre (défaut)

## Modèle & données
- Modèle : **local uniquement** (Ollama/vLLM). Aucune donnée vers une API externe.
- Conservation des preuves : __________ ; destruction à : __________

## Signatures
Client : __________________  Date : ________
Prestataire : __________________  Date : ________
