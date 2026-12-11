# Labo d'analyse dynamique Windows (BTL2 — Module 5)

`Setup-DynamicAnalysisLab.ps1` transforme une **VM Windows neuve, isolée et
jetable** en laboratoire d'analyse dynamique de malware, en une passe.

## ⚠ Avant de lancer
- VM **jetable**, réseau **host-only** (aucune route vers la prod/Internet).
- Le script **désactive la protection temps réel de Defender** (pour ne pas
  supprimer les échantillons) — jamais sur un poste réel.
- Désactivez d'abord la **Protection contre les falsifications** (Tamper
  Protection) : Sécurité Windows → Protection contre les virus → Gérer les
  paramètres.

## Lancer (PowerShell admin)
```powershell
powershell -ExecutionPolicy Bypass -File .\Setup-DynamicAnalysisLab.ps1
# automatisé, sans question :  -Force
# garder Defender actif :       -KeepDefender
# sans téléchargements GitHub : -SkipDownloads
```

## Ce qu'il installe / prépare
- **Outils** : Sysinternals (ProcMon, Autoruns, Process Explorer, TCPView),
  Process Hacker, Regshot, Wireshark, YARA, FakeNet-NG, Noriben, Python, 7-Zip.
- **Arborescence** : `C:\malware-lab\{samples,reports,tools}`.
- **Échantillons** : `HARMATTAN-demo.ps1` (démonstration **inerte**, aucun
  malware réel ; option `-Cleanup`) + `eicar.com` (test antivirus standard).
- **Aide-mémoire** sur le Bureau (procédure détoner/observer/restaurer).

## Ensuite
1. **Prenez un snapshot** de la VM (depuis l'hyperviseur) **avant** toute détonation.
2. FakeNet-NG + ProcMon/Process Hacker/Wireshark, puis détonez `HARMATTAN-demo.ps1`.
3. Observez les 4 piliers (processus/fichiers/registre/réseau), puis **restaurez le snapshot**.

Correspond à l'exercice 1 du TP BTL2 — Module 5 (Analyse dynamique).
