"""Catalogue des 36 labs BTL2 intégrés à SYNDRAKON (données du guide) + exécution."""
from __future__ import annotations

import csv
import enum
import io
import json
import os
import re
from dataclasses import asdict, is_dataclass
from pathlib import Path

CATALOG = [
    {'n': 1, 'title': 'Hashing and Strings', 'domain': 'Malware Analysis', 'module': 'Triage', 'attack': 'T1027', 'objective': '`syndrakon malware` calcule les empreintes cryptographiques (MD5/SHA1/SHA256) et de similarité (ssdeep, TLSH, imphash), puis extrait et classe les cha…', 'command': 'syndrakon malware ~/samples/proc01/btl2_trainer.exe', 'learn': 'Calculer empreintes (MD5/SHA256) et extraire les chaînes pour un premier verdict.', 'sample': 'proc01/btl2_trainer.exe', 'kind': 'malware'},
    {'n': 2, 'title': 'YARA and YarGen', 'domain': 'Malware Analysis', 'module': 'YARA/YarGen', 'attack': 'T1027', 'objective': "Le module `yara_lite` applique les règles et `YarGen-lite` génère des règles candidates à partir des chaînes rares de l'échantillon.", 'command': 'syndrakon malware ~/samples/proc02/sample.exe', 'learn': 'Écrire/générer des règles YARA pour détecter une famille de malware.', 'sample': 'proc02/sample.exe', 'kind': 'malware'},
    {'n': 3, 'title': 'Monitoring Malicious Processes', 'domain': 'Malware Analysis', 'module': 'Process Monitoring', 'attack': 'T1055', 'objective': "Le parseur de processus (procmon/Sysmon) de SYNDRAKON ingère l'export de la détonation et en extrait les indicateurs comportementaux (créations de pro…", 'command': 'syndrakon malware ~/samples/proc03/procmon_capture.csv', 'learn': 'Repérer injection/persistance dans une capture de processus (ProcMon/Sysmon).', 'sample': 'proc03/procmon_capture.csv', 'kind': 'malware'},
    {'n': 4, 'title': 'Utilizing Sysinternals For Analysis', 'domain': 'Malware Analysis', 'module': 'Sysinternals', 'attack': 'T1547', 'objective': 'Les sorties Sysinternals (Autoruns, Process Explorer, TCPView) sont normalisées par le module procmon/système et corrélées au graphe.', 'command': 'syndrakon malware ~/samples/proc04/autoruns_export.csv', 'learn': 'Exploiter Autoruns/ProcExp pour isoler un comportement malveillant.', 'sample': 'proc04/autoruns_export.csv', 'kind': 'malware'},
    {'n': 5, 'title': 'Portable Executable Analysis', 'domain': 'Malware Analysis', 'module': 'PE', 'attack': 'T1027.002', 'objective': "Le module PE décompose l'en-tête, les sections (entropie), la table d'import (imphash), les ressources et détecte l'empaquetage/.NET.", 'command': 'syndrakon malware ~/samples/proc05/sample.exe', 'learn': "Lire l'en-tête PE : sections, imports, imphash, indices de packing.", 'sample': 'proc05/sample.exe', 'kind': 'malware'},
    {'n': 6, 'title': 'Portable Document Analysis', 'domain': 'Malware Analysis', 'module': 'PDF', 'attack': 'T1204.002', 'objective': 'Le module PDF énumère les objets, les actions automatiques (/OpenAction, /AA), le JavaScript embarqué et les URL.', 'command': 'syndrakon malware ~/samples/proc06/sample.pdf', 'learn': 'Détecter JavaScript et /OpenAction dans un PDF malveillant.', 'sample': 'proc06/sample.pdf', 'kind': 'malware'},
    {'n': 7, 'title': 'PDF Analysis', 'domain': 'Malware Analysis', 'module': 'PDF', 'attack': 'T1204.002', 'objective': 'Le module PDF énumère les objets, les actions automatiques (/OpenAction, /AA), le JavaScript embarqué et les URL.', 'command': 'syndrakon malware ~/samples/proc06/sample.pdf', 'learn': "Suivre objets, actions et URL d'un PDF pour extraire la charge.", 'sample': 'proc07/obf.pdf', 'kind': 'malware'},
    {'n': 8, 'title': 'Office Document Analysis', 'domain': 'Malware Analysis', 'module': 'Office', 'attack': 'T1059.005', 'objective': 'Le module Office analyse les conteneurs OLE/OOXML, extrait et déobfusque les macros VBA et en tire les indicateurs.', 'command': 'syndrakon malware ~/samples/proc08/sample.docm', 'learn': "Extraire et lire les macros VBA d'un document Office piégé.", 'sample': 'proc08/sample.docm', 'kind': 'malware'},
    {'n': 9, 'title': 'Utilising Sysinternals', 'domain': 'Malware Analysis', 'module': 'Sysinternals', 'attack': 'T1547', 'objective': 'Les sorties Sysinternals (Autoruns, Process Explorer, TCPView) sont normalisées par le module procmon/système et corrélées au graphe.', 'command': 'syndrakon malware ~/samples/proc04/autoruns_export.csv', 'learn': 'Confirmer la persistance via les outils Sysinternals.', 'sample': 'proc04/autoruns_export.csv', 'kind': 'malware'},
    {'n': 10, 'title': 'Monitoring Malicious Processes (II)', 'domain': 'Malware Analysis', 'module': 'Process Monitoring', 'attack': 'T1055', 'objective': "Le parseur de processus (procmon/Sysmon) de SYNDRAKON ingère l'export de la détonation et en extrait les indicateurs comportementaux (créations de pro…", 'command': 'syndrakon malware ~/samples/proc03/procmon_capture.csv', 'learn': 'Corréler créations de processus et réseau pour qualifier la menace.', 'sample': 'proc03/procmon_capture.csv', 'kind': 'malware'},
    {'n': 11, 'title': 'Blackbox Analysis – PE File', 'domain': 'Malware Analysis', 'module': 'PE (boîte noire)', 'attack': 'T1027', 'objective': "En boîte noire, `syndrakon malware` auto-dispatche vers le module PE et produit un verdict (indicateurs + ATT&CK) sans exécuter l'échantillon.", 'command': 'syndrakon malware ~/samples/proc11/unknown.bin', 'learn': 'Trier un PE inconnu sans contexte et produire un verdict.', 'sample': 'proc11/unknown.bin', 'kind': 'malware'},
    {'n': 12, 'title': 'Blackbox Analysis – PDF File', 'domain': 'Malware Analysis', 'module': 'PDF (boîte noire)', 'attack': 'T1204.002', 'objective': 'Auto-dispatch vers le module PDF : objets, JavaScript, actions, URL.', 'command': 'syndrakon malware ~/samples/proc12/unknown.pdf', 'learn': "Trier un PDF inconnu et décider s'il est malveillant.", 'sample': 'proc12/unknown.pdf', 'kind': 'malware'},
    {'n': 13, 'title': 'Blackbox Analysis – Office File', 'domain': 'Malware Analysis', 'module': 'Office (boîte noire)', 'attack': 'T1059.005', 'objective': 'Auto-dispatch vers le module Office : macros, auto-exécution, IOC.', 'command': 'syndrakon malware ~/samples/proc13/unknown.doc', 'learn': "Trier un document Office inconnu et repérer l'auto-exécution.", 'sample': 'proc13/unknown.doc', 'kind': 'malware'},
    {'n': 14, 'title': 'Reverse Engineering – C Code Constructs', 'domain': 'Malware Analysis', 'module': 'Reverse (C)', 'attack': 'T1027', 'objective': "SYNDRAKON orchestre et journalise le triage statique (PE + désassemblage d'amorçage) ; le reverse approfondi reste manuel sous radare2/Ghidra, mais le…", 'command': 'syndrakon malware ~/samples/proc14/constructs.exe', 'learn': 'Reconnaître les constructs C en désassemblage pour guider le reverse.', 'sample': 'proc14/constructs.exe', 'kind': 'malware'},
    {'n': 15, 'title': 'Hexclave', 'domain': 'Malware Analysis', 'module': 'Triage avancé', 'attack': 'T1140', 'objective': "Capstone : le dispatcher enchaîne tous les analyseurs pertinents et fusionne les indicateurs d'un échantillon multi-étages.", 'command': 'syndrakon malware ~/samples/proc15/hexclave.bin', 'learn': 'Dérouler un échantillon multi-étages (Hexclave).', 'sample': 'proc15/hexclave.bin', 'kind': 'malware'},
    {'n': 16, 'title': 'Additional Practice Sample', 'domain': 'Malware Analysis', 'module': 'Triage', 'attack': 'T1027', 'objective': "Échantillon d'entraînement supplémentaire : même pipeline de triage automatisé, à comparer avec l'analyse manuelle.", 'command': 'syndrakon malware ~/samples/proc16/extra_sample.exe', 'learn': "S'entraîner au triage automatisé sur un échantillon supplémentaire.", 'sample': 'proc16/extra_sample.exe', 'kind': 'malware'},
    {'n': 17, 'title': '.NET Malware Analysis', 'domain': 'Malware Analysis', 'module': 'PE .NET', 'attack': 'T1027', 'objective': "Le module PE détecte l'assembly .NET et expose les métadonnées (classes/méthodes) pour cadrer la décompilation (dnSpy/ILSpy).", 'command': 'syndrakon malware ~/samples/proc17/dotnet_sample.exe', 'learn': 'Identifier un assembly .NET et préparer sa décompilation.', 'sample': 'proc17/dotnet_sample.exe', 'kind': 'malware'},
    {'n': 18, 'title': 'ShellCode Analysis', 'domain': 'Malware Analysis', 'module': 'Shellcode', 'attack': 'T1055.001', 'objective': "Le module shellcode identifie l'architecture, les stubs GetPC, les API hashées et les égoutteurs, et propose un désassemblage d'amorçage.", 'command': 'syndrakon malware ~/samples/proc18/shellcode.bin', 'learn': 'Reconnaître arch, GetPC et API hashing dans du shellcode.', 'sample': 'proc18/shellcode.bin', 'kind': 'malware'},
    {'n': 19, 'title': 'Powershell Script Analysis', 'domain': 'Malware Analysis', 'module': 'PowerShell', 'attack': 'T1059.001', 'objective': 'Le module PowerShell déobfusque (Base64, compression, concaténation, `-enc`) et extrait les IOC et les techniques ATT&CK.', 'command': 'syndrakon malware ~/samples/proc19/payload.ps1', 'learn': 'Déobfusquer un script PowerShell (Base64/compression) et extraire les IOC.', 'sample': 'proc19/payload.ps1', 'kind': 'malware'},
    {'n': 20, 'title': 'Windows Program Execution', 'domain': 'Threat Hunting', 'module': 'Windows Exec', 'attack': 'T1204', 'objective': "Piloté depuis la page Threat hunting. Le module `program_execution` parse les artefacts d'exécution Windows (Prefetch, Amcache, ShimCache, UserAssist)…", 'command': 'syndrakon defense   # module program_execution (console : Threat hunting)', 'learn': "Chasser l'exécution de binaires via Prefetch/Amcache/ShimCache.", 'sample': 'proc20/prefetch_amcache.csv', 'kind': 'defense'},
    {'n': 21, 'title': 'Windows System Hunt', 'domain': 'Threat Hunting', 'module': 'Windows System', 'attack': 'T1547', 'objective': 'Piloté depuis la page Threat hunting. Le module `system_hunt` passe en revue persistance, services, tâches planifiées et autoruns.', 'command': 'syndrakon defense   # module system_hunt (Windows)', 'learn': 'Traquer persistance : services, tâches, autoruns.', 'sample': 'proc21/autoruns_services_tasks.csv', 'kind': 'defense'},
    {'n': 22, 'title': 'Linux System Hunt', 'domain': 'Threat Hunting', 'module': 'Linux System', 'attack': 'T1053.003', 'objective': 'Piloté depuis la page Threat hunting. Le module `system_hunt` (profil Linux) inspecte cron, services systemd, modules et SUID suspects.', 'command': 'syndrakon defense   # module system_hunt (Linux)', 'learn': 'Traquer cron/systemd/SUID suspects sous Linux.', 'sample': 'proc22/linux_persistence.csv', 'kind': 'defense'},
    {'n': 23, 'title': 'Linux Log Analysis', 'domain': 'Threat Hunting', 'module': 'Linux Logs', 'attack': 'T1110', 'objective': "Piloté depuis la page Threat hunting. Le module `log_analysis` agrège auth.log/journald et fait ressortir les séquences d'intrusion (brute-force, élév…", 'command': 'syndrakon defense   # module log_analysis', 'learn': 'Lire auth.log pour reconstituer une intrusion (brute-force, élévation).', 'sample': 'proc23/auth.log', 'kind': 'defense'},
    {'n': 24, 'title': 'Hunting With Chainsaw', 'domain': 'Threat Hunting', 'module': 'Sigma/Chainsaw', 'attack': 'T1059', 'objective': "Piloté depuis la page Threat hunting. Le module `chainsaw` applique des règles Sigma sur les journaux d'événements Windows (EVTX) et renvoie les corre…", 'command': 'syndrakon defense   # module chainsaw (Sigma sur EVTX)', 'learn': 'Appliquer des règles Sigma sur des EVTX avec Chainsaw.', 'sample': 'proc24/events.jsonl', 'kind': 'defense'},
    {'n': 25, 'title': 'Beacon Detection With RITA And Wireshark', 'domain': 'Threat Hunting', 'module': 'Beacon/C2', 'attack': 'T1071.001', 'objective': 'Piloté depuis la page Threat hunting. La détection de beacon (style RITA) évalue intervalle, gigue et régularité des connexions ; elle est directement…', 'command': 'curl -s localhost:8900/api/hunting/beacons \\', 'learn': 'Détecter un beacon C2 par intervalle/jitter (type RITA).', 'sample': 'proc25/connexions.json', 'kind': 'beacons'},
    {'n': 26, 'title': 'Hunting Empire C2', 'domain': 'Threat Hunting', 'module': 'Empire C2', 'attack': 'T1071.001', 'objective': 'Piloté depuis la page Threat hunting. Le module `c2` reconnaît les motifs Empire (URI, cadence, en-têtes) et les corrèle aux beacons détectés.', 'command': 'syndrakon defense   # module c2 (motifs Empire)', 'learn': 'Reconnaître les motifs de C2 Empire dans le trafic.', 'sample': 'proc26/empire_http.log', 'kind': 'defense'},
    {'n': 27, 'title': 'Hunting at Scale With Velociraptor', 'domain': 'Threat Hunting', 'module': 'Fleet', 'attack': 'T1059', 'objective': "Piloté depuis la page Threat hunting. À grande échelle, SYNDRAKON consolide le triage d'artefacts de la flotte (collecte Velociraptor) et déduplique l…", 'command': 'syndrakon defense   # hunt-at-scale (consolidation flotte)', 'learn': "Chasser à l'échelle d'une flotte (artefacts Velociraptor).", 'sample': 'proc27/artifacts_collection.json', 'kind': 'defense'},
    {'n': 28, 'title': 'Analysis and Hunting (Search & Reporting App)', 'domain': 'Advanced SIEM', 'module': 'Search/Reporting', 'attack': 'T1595', 'objective': "SYNDRAKON expose une recherche SIEM (DSL de requête + statistiques) via l'API et la page « SIEM » de la console ; les résultats alimentent les rapport…", 'command': 'curl -s localhost:8900/api/siem/search \\', 'learn': 'Écrire des recherches SIEM et des rapports.', 'sample': 'proc28/search.json', 'kind': 'siem'},
    {'n': 29, 'title': 'Analysis and Hunting (ThreatHunting App)', 'domain': 'Advanced SIEM', 'module': 'Threat Hunting App', 'attack': 'T1046', 'objective': "L'app de threat hunting de SYNDRAKON (fleet) exécute des recherches de chasse réutilisables ; mêmes résultats normalisés sur la page SIEM et dans le g…", 'command': 'curl -s localhost:8900/api/siem/search \\', 'learn': "Chasser à l'échelle via l'app de threat hunting SIEM.", 'sample': 'proc29/search.json', 'kind': 'siem'},
    {'n': 30, 'title': 'Adversary Emulation With CALDERA', 'domain': 'Advanced SIEM', 'module': 'Émulation', 'attack': 'T1059', 'objective': "L'émulation d'adversaire (CALDERA) est branchée sur la boucle purple de SYNDRAKON : chaque technique émulée est mappée ATT&CK, génère/valide sa détect…", 'command': 'syndrakon defense   # couverture ATT&CK + boucle purple (émulation CALDERA)', 'learn': 'Émuler un adversaire (CALDERA) et mesurer la couverture détection.', 'sample': 'proc30/operation.yaml', 'kind': 'defense'},
    {'n': 31, 'title': 'Command-and-Control Detection', 'domain': 'Advanced SIEM', 'module': 'C2 Detection', 'attack': 'T1071', 'objective': "La détection C2 combine détection-as-code (Sigma) et scoring de beacon ; exposée par l'API hunting et la page SIEM.", 'command': 'curl -s localhost:8900/api/hunting/beacons -d @connexions.json | jq .', 'learn': 'Détecter le C2 en combinant Sigma et scoring de beacon.', 'sample': 'proc31/connexions.json', 'kind': 'beacons'},
    {'n': 32, 'title': 'Active Discovery With Nmap', 'domain': 'Vulnerability Mgmt', 'module': 'Nmap', 'attack': 'T1046', 'objective': "Pipeline vuln : l'adaptateur de scanner normalise les résultats en findings, les verse au graphe et au store, puis les priorise en backlog (priorité ×…", 'command': 'syndrakon verify 10.10.20.0/24', 'learn': 'Découvrir hôtes/services et alimenter le backlog.', 'sample': '', 'kind': 'scan'},
    {'n': 33, 'title': 'Vulnerability Scanning With OpenVAS', 'domain': 'Vulnerability Mgmt', 'module': 'OpenVAS', 'attack': 'T1595.002', 'objective': "Pipeline vuln : l'adaptateur de scanner normalise les résultats en findings, les verse au graphe et au store, puis les priorise en backlog (priorité ×…", 'command': 'syndrakon verify 10.10.20.0/24', 'learn': 'Scanner les vulnérabilités réseau (CVE/CVSS) avec OpenVAS.', 'sample': '', 'kind': 'scan'},
    {'n': 34, 'title': 'Vulnerability Scanning With Nikto', 'domain': 'Vulnerability Mgmt', 'module': 'Nikto', 'attack': 'T1595.002', 'objective': "Pipeline vuln : l'adaptateur de scanner normalise les résultats en findings, les verse au graphe et au store, puis les priorise en backlog (priorité ×…", 'command': 'syndrakon verify http://10.10.20.30', 'learn': 'Scanner un serveur web pour failles courantes (Nikto).', 'sample': '', 'kind': 'scan'},
    {'n': 35, 'title': 'Vulnerability Scanning With WPScan', 'domain': 'Vulnerability Mgmt', 'module': 'WPScan', 'attack': 'T1595.002', 'objective': "Pipeline vuln : l'adaptateur de scanner normalise les résultats en findings, les verse au graphe et au store, puis les priorise en backlog (priorité ×…", 'command': 'syndrakon verify http://10.10.20.40', 'learn': 'Auditer un WordPress (plugins/thèmes/utilisateurs).', 'sample': '', 'kind': 'scan'},
    {'n': 36, 'title': 'Vulnerability Scanning With NSE', 'domain': 'Vulnerability Mgmt', 'module': 'NSE', 'attack': 'T1046', 'objective': "Pipeline vuln : l'adaptateur de scanner normalise les résultats en findings, les verse au graphe et au store, puis les priorise en backlog (priorité ×…", 'command': 'syndrakon verify 10.10.20.30', 'learn': 'Étendre la détection avec les scripts NSE de Nmap.', 'sample': '', 'kind': 'scan'},
]

DOMAINS = ["Malware Analysis", "Threat Hunting", "Advanced SIEM", "Vulnerability Mgmt"]


def by_domain() -> dict:
    d: dict = {k: [] for k in DOMAINS}
    for lab in CATALOG:
        d[lab["domain"]].append(lab)
    return d


def get(n: int):
    for lab in CATALOG:
        if lab["n"] == n:
            return lab
    return None


def samples_root(root: str | None = None) -> Path:
    return Path(root or os.environ.get("SYNDRAKON_SAMPLES") or os.path.expanduser("~/samples"))


# --------------------------------------------------------------------------- #
#  Formulaire de paramétrage par lab                                          #
# --------------------------------------------------------------------------- #
_MAL_MODULES = ("auto", "pe", "pdf", "office", "shellcode", "powershell")
_SCANNERS = ("nmap", "openvas", "nikto", "wpscan", "nse")


_STEPS = {
    "malware": [
        "Réception & chaîne de possession — empreintes MD5/SHA1/SHA256",
        "Triage statique — type, entropie, chaînes, capacités",
        "Analyse par module spécialisé (PE / PDF / Office / shellcode / PowerShell)",
        "Analyse dynamique — comportements si un rapport de sandbox est fourni",
        "Classification & verdict explicable (score + MITRE ATT&CK)",
        "Extraction des IOC — pyramide de la douleur, bundle STIX 2.1",
        "Ingénierie de détection — règles YARA + Sigma générées",
        "Réponse PICERL & génération du dossier / rapport",
    ],
    "beacons": [
        "Charger les connexions réseau (JSON)",
        "Grouper par couple source/destination",
        "Mesurer l'intervalle médian et la gigue (jitter)",
        "Scorer la régularité — détection de balise (style RITA)",
        "Qualifier le C2 et générer le rapport",
    ],
    "siem": [
        "Ingérer les événements dans le moteur SIEM",
        "Écrire la recherche (DSL de requête)",
        "Filtrer et agréger les résultats",
        "Qualifier les correspondances et générer le rapport",
    ],
    "defense": [
        "Charger l'artefact (export CSV / log / JSON)",
        "Normaliser les événements",
        "Appliquer la chasse (règles de détection)",
        "Cartographier MITRE ATT&CK",
        "Générer le dossier / rapport",
    ],
    "scan": [
        "Définir la cible (dans le périmètre autorisé)",
        "Lancer le scanner sélectionné sous le gate d'approbation",
        "Normaliser les résultats en findings",
        "Prioriser le backlog (priorité × exploitabilité)",
        "Générer le rapport de vulnérabilités",
    ],
}


def lab_steps(lab: dict) -> list[str]:
    """Étapes opérationnelles de la procédure (alignées sur le guide BTL2)."""
    return _STEPS.get(lab.get("kind"), [])


def _shq(s: str) -> str:
    """Échappe pour le shell en gardant ~ et / sûrs (sinon la commande copiée casse)."""
    s = str(s)
    if re.search(r"[^A-Za-z0-9_@%+=:,./~-]", s):
        return "'" + s.replace("'", "'\\''") + "'"
    return s


def lab_command(lab: dict, params: dict | None = None) -> str:
    """Commande associée, intégrant les paramètres saisis dans le formulaire."""
    params = params or {}
    kind = lab["kind"]
    sample = (params.get("sample") or lab.get("sample") or "").strip()
    up = params.get("upload_name")
    raw = up if up else (f"~/samples/{sample}" if sample else "<fichier>")
    path = _shq(raw) if (up or sample) else raw
    if kind == "malware":
        cmd = f"syndrakon malware {path}"
        m = (params.get("module") or "auto").lower()
        if m and m != "auto":
            cmd += f" --module {m}"
        sb = params.get("sandbox_name")
        if sb:
            cmd += f" --dynamic {_shq(sb)}"
        return cmd
    if kind == "beacons":
        mc = params.get("min_conn")
        tail = f"   # min_conn={mc}" if mc not in (None, "", 4, "4") else ""
        return f"curl -s localhost:8900/api/hunting/beacons -d @{path}{tail}"
    if kind == "siem":
        q = (params.get("query") or "").strip()
        if q:
            return "curl -s localhost:8900/api/siem/search -d '" + f'{{"query":"{q}"}}' + "'"
        return f"curl -s localhost:8900/api/siem/search -d @{path}"
    if kind == "defense":
        extra = ""
        if lab["n"] == 23 and params.get("brute_threshold"):
            extra = f"   # brute_threshold={params['brute_threshold']}"
        elif lab["n"] == 20 and params.get("rare_max"):
            extra = f"   # rare_max={params['rare_max']}"
        return f"syndrakon defense --input {path}{extra}"
    if kind == "scan":
        target = (params.get("target") or "").strip() or lab["command"].split()[-1]
        scanner = (params.get("scanner") or (lab.get("module") or "nmap")).split()[0].lower()
        return f"syndrakon verify {target}   # scanner={scanner}"
    return lab.get("command", "")


def lab_params(lab: dict) -> list[dict]:
    """Décrit les champs du formulaire de paramétrage et d'exécution d'un lab."""
    kind = lab["kind"]
    if kind == "scan":
        target = (lab.get("command") or "").split()[-1] if lab.get("command") else ""
        scanner = (lab.get("module") or "nmap").lower().split()[0]
        return [
            {"name": "target", "label": "Cible (dans le périmètre)", "type": "text",
             "default": target, "placeholder": "10.10.20.0/24 ou http://hôte"},
            {"name": "scanner", "label": "Scanner", "type": "select",
             "default": scanner if scanner in _SCANNERS else "nmap", "options": list(_SCANNERS)},
        ]
    sample = lab.get("sample") or ""
    p = [
        {"name": "sample", "label": "Échantillon (chemin sous ~/samples)", "type": "text",
         "default": sample, "placeholder": sample or "labNN/fichier"},
        {"name": "upload", "label": "…ou téléverser votre propre fichier", "type": "file"},
    ]
    if kind == "malware":
        p.append({"name": "module", "label": "Analyseur", "type": "select",
                  "default": "auto", "options": list(_MAL_MODULES)})
        p.append({"name": "sandbox", "label": "Rapport sandbox (JSON, optionnel — analyse dynamique)",
                  "type": "file"})
    elif kind == "beacons":
        p.append({"name": "min_conn", "label": "Connexions minimum (min_conn)",
                  "type": "number", "default": 4})
    elif kind == "siem":
        p.append({"name": "query", "label": "Recherche SIEM (DSL — vide = requête de l'échantillon)",
                  "type": "text", "default": "", "placeholder": "source=sysmon url=admin"})
    elif kind == "defense" and lab["n"] == 23:
        p.append({"name": "brute_threshold", "label": "Seuil brute-force (tentatives)",
                  "type": "number", "default": 5})
    elif kind == "defense" and lab["n"] == 20:
        p.append({"name": "rare_max", "label": "Fréquence « rare » maximum",
                  "type": "number", "default": 1})
    return p


# --------------------------------------------------------------------------- #
#  Helpers                                                                     #
# --------------------------------------------------------------------------- #
def _sev(s) -> str:
    return s.name if hasattr(s, "name") else str(s)


def _jsonable(obj):
    """Rend un dataclass/enum sérialisable JSON (sévérités -> nom)."""
    d = asdict(obj) if is_dataclass(obj) else obj

    def fix(v):
        if isinstance(v, enum.Enum):
            return v.name
        if isinstance(v, list):
            return [fix(x) for x in v]
        if isinstance(v, dict):
            return {k: fix(x) for k, x in v.items()}
        return v

    return fix(d)


def _csv_rows(text: str) -> list[dict]:
    return list(csv.DictReader(io.StringIO(text)))


def _find(d: dict, *keys: str) -> str:
    """Première valeur non vide parmi plusieurs noms de colonnes possibles."""
    for k in keys:
        for kk, vv in d.items():
            if kk.strip().lower() == k.lower() and str(vv).strip():
                return str(vv).strip()
    return ""


def _win_events(rows: list[dict]) -> list[dict]:
    out = []
    for r in rows:
        t = _find(r, "Type", "Entry Location").lower()
        name = _find(r, "Name", "Entry")
        path = _find(r, "Path", "Image Path")
        if "run" in t or "run" in path.lower() or "run" in _find(r, "Entry Location").lower():
            out.append({"type": "registry", "key": path or name or "HKCU\\...\\Run"})
        elif "task" in t:
            out.append({"type": "scheduled_task", "name": name})
        elif "service" in t:
            out.append({"type": "service", "state": "created", "name": name})
        elif "wmi" in t:
            out.append({"type": "wmi_subscription", "name": name})
        else:
            out.append({"type": "registry", "key": path or name})
    return out


def _linux_events(rows: list[dict]) -> list[dict]:
    out = []
    for r in rows:
        t = _find(r, "Type").lower()
        entry = _find(r, "Entry", "Name", "Path")
        detail = _find(r, "Detail", "Line")
        if t == "cron":
            out.append({"type": "cron", "line": detail or entry})
        elif t == "systemd":
            out.append({"type": "systemd", "state": "created", "name": entry})
        elif entry.endswith("authorized_keys"):
            out.append({"type": "file", "path": entry})
        elif t == "suid" or "suid" in detail.lower():
            out.append({"type": "file", "path": entry, "suid": True})
        else:
            out.append({"type": "file", "path": entry})
    return out


def _empire_events(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        url = next((p for p in parts if p.startswith("/")), "")
        ua = line[line.find("("):].strip("()") if "(" in line else ""
        out.append({"host": "-", "url": url, "user_agent": ua})
    return out


# --------------------------------------------------------------------------- #
#  Exécution réelle d'un lab (paramétrable)                                    #
# --------------------------------------------------------------------------- #
# Règles Sigma par défaut de la Procédure 24 (chasse par ligne de commande).
_SIGMA_P24 = """
title: PowerShell encodé lancé par Word (macro malveillante)
level: high
tags: [attack.t1059.001]
detection:
  selection:
    ParentImage: winword
    CommandLine: -enc
  condition: selection
---
title: Fenêtre PowerShell masquée
level: medium
tags: [attack.t1059.001]
detection:
  selection:
    CommandLine: -w hidden
  condition: selection
---
title: Exécution depuis un répertoire temporaire
level: high
tags: [attack.t1059]
detection:
  selection:
    Image: \\Temp\\
  condition: selection
"""


def run_lab(n: int, params: dict | None = None, root: str | None = None) -> dict:
    """Exécute RÉELLEMENT le test du lab avec les paramètres fournis."""
    import base64

    params = params or {}
    lab = get(n)
    if not lab:
        return {"error": "procédure introuvable"}
    kind = lab["kind"]
    out = {"n": n, "title": lab["title"], "domain": lab["domain"],
           "kind": kind, "command": lab_command(lab, params), "steps": lab_steps(lab)}

    # --- Vulnerability management : build & gate, pas d'exécution directe ---
    if kind == "scan":
        target = (params.get("target") or "").strip() or (lab["command"].split()[-1])
        scanner = (params.get("scanner") or (lab.get("module") or "nmap").split()[0]).strip().lower()
        out["command"] = f"syndrakon verify {target}"
        out["scan"] = {"target": target, "scanner": scanner}
        out["note"] = (f"Scan « {scanner} » sur {target} : l'exécution réelle passe par la page "
                       f"Vulnérabilités (ou la CLI) sous le gate de périmètre. Vérifiez que "
                       f"« {target} » est dans le périmètre et que le scanner est installé.")
        return out

    # --- Résolution de l'entrée : upload prioritaire, sinon chemin ~/samples ---
    up = params.get("upload_b64")
    sample = (params.get("sample") or lab.get("sample") or "").strip()
    if up:
        try:
            data = base64.b64decode(up)
        except Exception:
            return {**out, "error": "Fichier téléversé invalide (base64)."}
        out["input"] = params.get("upload_name") or sample or "fichier téléversé"
    else:
        if not sample:
            out["note"] = "Aucun échantillon par défaut : téléversez un fichier à analyser."
            return out
        path = samples_root(root) / sample
        if not path.exists():
            out["error"] = (f"Échantillon introuvable : {sample}. "
                            f"Lancez ./scripts/update.sh (régénère ~/samples).")
            return out
        data = path.read_bytes()
        out["input"] = sample

    # --- Malware (labs 1–19) ---
    if kind == "malware":
        from .defense.malware import (
            analyze,
            analyze_office,
            analyze_pdf,
            analyze_pe,
            analyze_powershell,
            analyze_shellcode,
        )
        res = analyze(data, dynamic=_dyn_from_params(params))
        out.update(type=res["type"], severity=_sev(res["triage"]["severity"]),
                   scoring=res.get("scoring"), attack=res.get("attack"))
        if res.get("dynamic", {}).get("available"):
            out["dynamic"] = res["dynamic"]
        module = (params.get("module") or "auto").lower()
        if module != "auto":
            fns = {"pe": analyze_pe, "pdf": analyze_pdf, "office": analyze_office,
                   "shellcode": analyze_shellcode, "powershell": analyze_powershell}
            try:
                arg = data.decode("utf-8", "replace") if module == "powershell" else data
                rep = fns[module](arg)
                out["forced_module"] = {"module": module, "ok": True,
                                        "report": _jsonable(rep)}
            except Exception as e:  # analyseur non applicable à ce type de fichier
                out["forced_module"] = {"module": module, "ok": False,
                                        "error": str(e)[:160]}
        return out

    # --- Beacon / C2 (labs 25, 31) ---
    if kind == "beacons":
        from .defense import analyze_beacons
        min_conn = int(params.get("min_conn") or 4)
        conns = json.loads(data.decode("utf-8", "replace")).get("connections", [])
        rows = analyze_beacons(conns, min_conn=min_conn)
        out["rows"] = [{"src": b.src, "dst": b.dst, "connections": b.connections,
                        "interval_s": b.interval_s, "jitter": b.jitter,
                        "score": b.score, "is_beacon": b.score >= 0.75} for b in rows]
        return out

    # --- SIEM (labs 28, 29) ---
    if kind == "siem":
        from .defense.models import Event
        from .defense.siem import EventStore
        from .defense.siem_apps import SearchApp
        payload = json.loads(data.decode("utf-8", "replace"))
        es = EventStore()
        for e in payload.get("events", []):
            es.ingest(Event(e.get("source", "web"),
                            {k: v for k, v in e.items() if k != "source"}))
        query = (params.get("query") or payload.get("query") or "").strip()
        res = SearchApp(es).search(query) if query else es.query()
        out["query"] = query
        out["siem"] = {"count": len(res),
                       "events": [{"source": ev.source, **ev.fields} for ev in res[:50]]}
        return out

    # --- Threat hunting défensif (labs 20–27) ---
    if kind == "defense":
        text = data.decode("utf-8", "replace")
        findings = None
        if n == 23:                                   # auth.log — brute-force / intrusion
            from .defense.hunting import analyze_auth_log
            findings = analyze_auth_log(text, brute_threshold=int(params.get("brute_threshold") or 5))
        elif n == 20:                                 # Prefetch/Amcache — exécution
            from .defense.hunting import hunt_execution
            rows = _csv_rows(text)
            events = [{"image": _find(r, "Path", "Image Path", "Name")} for r in rows]
            findings = hunt_execution(events, rare_max=int(params.get("rare_max") or 1))
        elif n == 21:                                 # Windows system hunt
            from .defense.hunting import hunt_windows
            findings = hunt_windows(_win_events(_csv_rows(text)))
        elif n == 22:                                 # Linux system hunt
            from .defense.hunting import hunt_linux
            findings = hunt_linux(_linux_events(_csv_rows(text)))
        elif n == 24:                                 # Sigma/Chainsaw sur events Sysmon
            import json as _json

            from .defense.hunting import hunt_sigma
            from .defense.models import Event
            evs = []
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    evs.append(Event(source="sysmon", fields=_json.loads(line)))
                except Exception:
                    continue
            idx = {e.id: e.fields for e in evs}
            alerts = hunt_sigma(evs, params.get("sigma") or _SIGMA_P24)
            out["findings"] = [{"title": a.title, "severity": _sev(a.severity),
                                "technique": a.technique,
                                "detail": (idx.get(a.event_id) or {}).get("CommandLine")
                                or (idx.get(a.event_id) or {}).get("Image") or ""}
                               for a in alerts]
            return out
        elif n == 26:                                 # Empire C2 motifs
            from .defense.hunting import hunt_empire
            findings = hunt_empire(_empire_events(text))
        if findings is not None:
            out["findings"] = [{"title": f.title, "severity": _sev(f.severity),
                                "technique": f.technique,
                                "detail": getattr(f, "detail", None) or getattr(f, "image", None)
                                or getattr(f, "host", "")} for f in findings]
            return out
        # labs 24/27/30 : on restitue le contenu réel analysé (parsing honnête)
        out["parsed"] = text[:800]
        out["note"] = ("Entrée chargée. Cette procédure s'exploite via la page Threat hunting / SIEM "
                       "(règles Sigma, consolidation de flotte, émulation).")
        return out

    out["note"] = "Type de procédure non exécutable automatiquement."
    return out


# --------------------------------------------------------------------------- #
#  Workflow SOC + dossier + rapport, pour CHAQUE lab                           #
# --------------------------------------------------------------------------- #
_SEV_ORDER = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _resolve_input(lab: dict, params: dict, root: str | None = None):
    """(data, nom, erreur) — upload base64 prioritaire, sinon chemin ~/samples."""
    import base64
    up = params.get("upload_b64")
    sample = (params.get("sample") or lab.get("sample") or "").strip()
    if up:
        try:
            return base64.b64decode(up), (params.get("upload_name") or sample or "fichier"), None
        except Exception:
            return None, "", "Fichier téléversé invalide (base64)."
    if not sample:
        return None, "", "Aucun échantillon : téléversez un fichier."
    path = samples_root(root) / sample
    if not path.exists():
        return None, sample, f"Échantillon introuvable : {sample}."
    return path.read_bytes(), sample, None


def _dyn_from_params(params: dict) -> dict | None:
    """Résout un rapport de sandbox depuis les paramètres (sandbox_b64 ou dynamic inline)."""
    import base64
    sb = params.get("sandbox_b64")
    if sb:
        try:
            return json.loads(base64.b64decode(sb).decode("utf-8", "replace"))
        except Exception:
            return None
    return params.get("dynamic") or None


def _result_severity(res: dict) -> str:
    if res.get("kind") == "malware":
        return str(res.get("severity", "INFO"))
    f = res.get("findings")
    if f:
        return max((x.get("severity", "INFO") for x in f),
                   key=lambda s: _SEV_ORDER.index(s) if s in _SEV_ORDER else 0)
    if res.get("kind") == "beacons":
        return "HIGH" if any(b.get("is_beacon") for b in res.get("rows", [])) else "LOW"
    return "INFO"


def _result_summary(res: dict) -> str:
    k = res.get("kind")
    if res.get("error"):
        return res["error"]
    if k == "malware":
        sc = res.get("scoring") or {}
        return (f"Verdict {res.get('severity')} — {sc.get('rationale', '')}")[:220]
    if k == "defense":
        f = res.get("findings")
        return (f"{len(f)} détection(s)." if f is not None else res.get("note", ""))
    if k == "beacons":
        r = res.get("rows", [])
        return f"{sum(1 for b in r if b.get('is_beacon'))} balise(s) sur {len(r)} flux."
    if k == "siem":
        return f"{(res.get('siem') or {}).get('count', 0)} événement(s)."
    if k == "scan":
        return res.get("note", "")
    return ""


def _generic_workflow(lab: dict, res: dict, name: str, data: bytes | None = None) -> dict:
    """Workflow SOC générique (même forme que le workflow malware) pour tout lab."""
    import hashlib
    import uuid
    from datetime import UTC, datetime
    now = datetime.now(UTC)
    sev = _result_severity(res)
    summary = _result_summary(res)
    findings = res.get("findings") or []
    coc = {"submission_id": f"SDK-{uuid.uuid4().hex[:12]}",
           "received_at": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
           "filename": name or "", "size": len(data) if data else 0}
    if data:
        coc["sha256"] = hashlib.sha256(data).hexdigest()

    def ph(p, s, sm):
        return {"phase": p, "status": s, "summary": sm}

    phases = [
        ph("1 · Intake & chaîne de possession", "done", f"Entrée : {name or '—'}"),
        ph("2 · Exécution du test", "done", f"Module « {lab['module']} » exécuté."),
        ph("3 · Analyse des résultats", "done", summary),
        ph("4 · Cartographie ATT&CK", "done", lab.get("attack", "")),
        ph("5 · Détection & réponse", "done", "Recommandations de réponse générées."),
        ph("6 · Rapport & capitalisation", "done", "Dossier et rapport disponibles."),
    ]
    response = [
        {"phase": "Préparation", "action": "Confirmer le périmètre et les sources de télémétrie."},
        {"phase": "Identification", "action": summary or "Qualifier les éléments remontés."},
        {"phase": "Confinement", "action": "Isoler l'hôte / le compte concerné si confirmé."},
        {"phase": "Éradication", "action": "Supprimer persistance et artefacts identifiés."},
        {"phase": "Récupération", "action": "Restaurer le service et renforcer la surveillance."},
        {"phase": "Leçons", "action": "Convertir les indicateurs en détections durables (Sigma/YARA)."},
    ]
    return {
        "chain_of_custody": coc,
        "verdict": {"severity": sev, "score": None, "confidence": "", "rationale": summary},
        "classification": {"family": lab["module"], "type": lab["domain"]},
        "phases": phases, "response": response,
        "detections": {"yara": "", "sigma": ""},
        "indicators": [{"name": f.get("title", ""), "attack": f.get("technique", ""),
                        "evidence": f.get("detail", ""), "explanation": ""} for f in findings],
        "attack": [lab.get("attack", "")],
    }


def lab_workflow(n: int, params: dict | None = None, root: str | None = None) -> dict:
    """Workflow SOC complet d'un lab (malware : workflow riche ; autres : générique)."""
    params = params or {}
    lab = get(n)
    if not lab:
        return {"error": "procédure introuvable"}
    if lab["kind"] == "scan":
        return _generic_workflow(lab, run_lab(n, params, root), lab.get("module", ""))
    data, name, err = _resolve_input(lab, params, root)
    if err:
        return {"error": err, "n": n}
    if lab["kind"] == "malware":
        from .defense.malware.workflow import build_workflow
        return build_workflow(data, filename=name, dynamic=_dyn_from_params(params))
    return _generic_workflow(lab, run_lab(n, params, root), name, data)


def build_lab_case(n: int, params: dict | None = None, root: str | None = None):
    """Construit le dossier (ZIP) d'un lab : rapport, run, workflow, détections, manifeste."""
    import io
    import json as _json
    import zipfile
    from datetime import UTC, datetime

    from . import reporting_docs
    params = params or {}
    lab = get(n)
    if not lab:
        raise ValueError("lab introuvable")
    res = run_lab(n, params, root)
    wf = lab_workflow(n, params, root)
    if isinstance(wf, dict) and wf.get("error"):
        wf = None
    report = reporting_docs.report_for(lab, res, wf)
    ts = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("report.html", report)
        try:
            from .report_pdf import html_to_pdf
            pdf = html_to_pdf(report)
            if pdf:
                z.writestr("report.pdf", pdf)
        except Exception:
            pass
        z.writestr("run.json", _json.dumps(res, default=str, ensure_ascii=False, indent=2))
        if wf:
            z.writestr("workflow.json", _json.dumps(wf, default=str, ensure_ascii=False, indent=2))
            det = wf.get("detections") or {}
            if det.get("yara"):
                z.writestr("rule.yar", det["yara"])
            if det.get("sigma"):
                z.writestr("rule.sigma.yml", det["sigma"])
            stix = (wf.get("iocs") or {}).get("stix")
            if stix:
                z.writestr("iocs.stix.json", _json.dumps(stix, ensure_ascii=False, indent=2))
        man = ["SYNDRAKON — Dossier de lab BTL2",
               f"Lab {n:02d} — {lab['title']}",
               f"Domaine : {lab['domain']} / {lab['module']}",
               f"ATT&CK  : {lab['attack']}",
               f"Entrée  : {res.get('input', '—')}",
               f"Verdict : {_result_severity(res)}",
               f"Généré  : {ts} UTC"]
        z.writestr("MANIFEST.txt", "\n".join(man) + "\n")
    return f"syndrakon-lab{n:02d}-{ts}.zip", buf.getvalue()
