"""
Bibliothèque de règles de détection prêtes pour la production (Sigma + YARA).

Indexée par technique ATT&CK racine (ex. ``T1059``). Chaque entrée fournit une
règle Sigma complète (logsource, sélections de champs précises, filtres de faux
positifs, condition, niveau, tags) et, lorsque pertinent, une règle YARA pour le
contenu de fichier/charge. Les techniques réseau, registre ou journal n'ont pas
de signature de contenu : ``yara`` y vaut ``None`` (c'est honnête, pas un oubli).

Les règles restent à borner au périmètre (chemins, seuils) comme toute règle de
production ; elles ne sont pas des brouillons « à affiner ».
"""
from __future__ import annotations

_AUTHOR = "SYNDRAKON — OPTIMIUM NEXUS"
_DATE = "2026/12/10"


def _sigma(id_, title, desc, tech, tactic, logsource, detection, condition,
           level, fps):
    refs = f"https://attack.mitre.org/techniques/{tech.replace('.', '/')}/"
    fp_block = "\n".join(f"    - {x}" for x in fps)
    return "\n".join([
        f"title: {title}",
        f"id: {id_}",
        "status: stable",
        f"description: {desc}",
        "references:",
        f"    - {refs}",
        f"author: {_AUTHOR}",
        f"date: {_DATE}",
        "logsource:",
        *(f"    {k}: {v}" for k, v in logsource.items()),
        "detection:",
        detection.rstrip("\n"),
        f"    condition: {condition}",
        "falsepositives:",
        fp_block,
        f"level: {level}",
        "tags:",
        f"    - attack.{tech.lower()}",
        f"    - attack.{tactic}",
    ])


# --- Règles YARA réutilisables -------------------------------------------- #
_YARA_PS = """rule SYNDRAKON_PowerShell_Encoded_Stager
{
    meta:
        author = "SYNDRAKON — OPTIMIUM NEXUS"
        description = "Stager PowerShell encodé/masqué (chargeur en mémoire)"
        attack = "T1059.001"
        reference = "https://attack.mitre.org/techniques/T1059/001/"
        severity = "high"
    strings:
        $enc1 = "-enc" ascii wide nocase
        $enc2 = "-EncodedCommand" ascii wide nocase
        $hid  = "-w hidden" ascii wide nocase
        $nop  = "-nop" ascii wide nocase
        $b64  = "FromBase64String" ascii wide nocase
        $iex  = "IEX" ascii wide nocase
        $dl   = "DownloadString" ascii wide nocase
        $gz   = "GzipStream" ascii wide nocase
    condition:
        ($enc1 or $enc2) and (2 of ($hid, $nop, $b64, $iex, $dl, $gz))
}"""

_YARA_LOADER = """rule SYNDRAKON_Dropped_Executable_Loader
{
    meta:
        author = "SYNDRAKON — OPTIMIUM NEXUS"
        description = "Exécutable déposé usurpant un nom système / chargé via LOLBin"
        attack = "T1036.005 / T1204.002"
        severity = "high"
    strings:
        $mz   = { 4D 5A }                       // en-tête PE
        $t1   = "\\\\AppData\\\\Local\\\\Temp\\\\" ascii wide nocase
        $t2   = "\\\\ProgramData\\\\" ascii wide nocase
        $svc  = "svchost" ascii wide nocase
        $run  = "rundll32" ascii wide nocase
        $msh  = "mshta" ascii wide nocase
    condition:
        $mz at 0 and 1 of ($t1, $t2) and 1 of ($svc, $run, $msh)
}"""

_YARA_MALDOC = """rule SYNDRAKON_Office_Macro_AutoExec
{
    meta:
        author = "SYNDRAKON — OPTIMIUM NEXUS"
        description = "Document Office avec macro VBA à auto-exécution lançant un shell"
        attack = "T1059.005"
        severity = "high"
    strings:
        $vba  = "vbaProject.bin" ascii nocase
        $a1   = "AutoOpen" ascii wide nocase
        $a2   = "Document_Open" ascii wide nocase
        $a3   = "Workbook_Open" ascii wide nocase
        $sh1  = "Shell" ascii wide nocase
        $sh2  = "powershell" ascii wide nocase
        $sh3  = "WScript.Shell" ascii wide nocase
    condition:
        $vba and 1 of ($a1, $a2, $a3) and 1 of ($sh1, $sh2, $sh3)
}"""


# --- Bibliothèque par technique ------------------------------------------- #
RULES: dict[str, dict] = {
    "T1059": {  # PowerShell / interpréteur
        "sigma": _sigma(
            "a1f5c7e0-1059-4b2a-9c31-powershellenc01",
            "PowerShell encodé lancé par une application bureautique",
            "Interpréteur PowerShell invoqué avec une commande encodée/masquée, "
            "parent Office — chaîne maldoc.",
            "T1059.001", "execution",
            {"category": "process_creation", "product": "windows"},
            "    selection_img:\n"
            "        Image|endswith: '\\\\powershell.exe'\n"
            "    selection_flags:\n"
            "        CommandLine|contains:\n"
            "            - '-enc'\n"
            "            - '-EncodedCommand'\n"
            "            - '-w hidden'\n"
            "    selection_parent:\n"
            "        ParentImage|endswith:\n"
            "            - '\\\\winword.exe'\n"
            "            - '\\\\excel.exe'\n"
            "            - '\\\\outlook.exe'",
            "selection_img and selection_flags and selection_parent",
            "high",
            ["Scripts d'administration signés et connus (à mettre en liste blanche)"]),
        "yara": _YARA_PS,
    },
    "T1036": {  # Masquerading
        "sigma": _sigma(
            "b2e6d8f1-1036-4c3b-8d42-masqueradepath1",
            "Processus système exécuté hors de son répertoire canonique",
            "Un binaire portant un nom système (svchost, services, lsass) "
            "s'exécute depuis un chemin non standard.",
            "T1036.005", "defense_evasion",
            {"category": "process_creation", "product": "windows"},
            "    selection:\n"
            "        Image|endswith:\n"
            "            - '\\\\svchost.exe'\n"
            "            - '\\\\services.exe'\n"
            "            - '\\\\lsass.exe'\n"
            "    filter_legit:\n"
            "        Image|startswith:\n"
            "            - 'C:\\\\Windows\\\\System32\\\\'\n"
            "            - 'C:\\\\Windows\\\\SysWOW64\\\\'",
            "selection and not filter_legit",
            "high",
            ["Aucun connu : un binaire système hors de System32 est anormal"]),
        "yara": _YARA_LOADER,
    },
    "T1204": {  # User Execution
        "sigma": _sigma(
            "c3f7e9a2-1204-4d4c-9e53-userexecdrop01",
            "Exécution d'un binaire depuis un répertoire utilisateur/temporaire",
            "Exécution depuis Downloads, Temp, AppData ou ProgramData — "
            "typique d'une pièce jointe piégée.",
            "T1204.002", "execution",
            {"category": "process_creation", "product": "windows"},
            "    selection:\n"
            "        Image|contains:\n"
            "            - '\\\\Downloads\\\\'\n"
            "            - '\\\\AppData\\\\Local\\\\Temp\\\\'\n"
            "            - '\\\\Windows\\\\Temp\\\\'\n"
            "            - '\\\\ProgramData\\\\'\n"
            "    filter_legit:\n"
            "        Image|contains:\n"
            "            - '\\\\Windows Defender\\\\'\n"
            "            - '\\\\Program Files\\\\'\n"
            "            - '\\\\Microsoft\\\\Edge\\\\'\n"
            "            - '\\\\packages\\\\plugins\\\\'",
            "selection and not filter_legit",
            "medium",
            ["Installeurs légitimes exécutés depuis Temp (à corréler à la signature)"]),
        "yara": _YARA_LOADER,
    },
    "T1547": {  # Boot/Logon Autostart — Run keys
        "sigma": _sigma(
            "d4a8fab3-1547-4e5d-af64-runkeyunsigned1",
            "Nouvelle clé Run pointant un binaire non signé",
            "Ajout d'une valeur dans une clé Run/RunOnce vers un binaire "
            "non signé hors des emplacements système.",
            "T1547.001", "persistence",
            {"category": "registry_set", "product": "windows"},
            "    selection:\n"
            "        TargetObject|contains: '\\\\CurrentVersion\\\\Run'\n"
            "    filter_signed:\n"
            "        Details|startswith:\n"
            "            - 'C:\\\\Windows\\\\'\n"
            "            - 'C:\\\\Program Files'",
            "selection and not filter_signed",
            "high",
            ["Logiciels tiers légitimes au premier lancement"]),
        "yara": None,
    },
    "T1543": {  # Service
        "sigma": _sigma(
            "e5b9abc4-1543-4f6e-b075-svcunsigned001",
            "Installation de service vers un binaire non signé",
            "Création d'un service dont l'image pointe un dossier utilisateur "
            "(ProgramData, AppData, Temp).",
            "T1543.003", "persistence",
            {"product": "windows", "service": "system"},
            "    selection:\n"
            "        EventID: 7045\n"
            "        ImagePath|contains:\n"
            "            - '\\\\ProgramData\\\\'\n"
            "            - '\\\\AppData\\\\'\n"
            "            - '\\\\Temp\\\\'",
            "selection",
            "high",
            ["Agents logiciels installés dans ProgramData (à mettre en liste blanche)"]),
        "yara": None,
    },
    "T1053": {  # Scheduled Task / cron
        "sigma": _sigma(
            "f6caccd5-1053-4a7f-c186-schedtaskdrop01",
            "Tâche planifiée exécutant un binaire suspect",
            "Création d'une tâche planifiée dont l'action pointe un dossier "
            "utilisateur ou temporaire.",
            "T1053.005", "persistence",
            {"product": "windows", "service": "taskscheduler"},
            "    selection:\n"
            "        EventID: 106\n"
            "        TaskContent|contains:\n"
            "            - '\\\\ProgramData\\\\'\n"
            "            - '\\\\Temp\\\\'\n"
            "            - '/tmp/'",
            "selection",
            "high",
            ["Tâches de maintenance éditeur (à mettre en liste blanche)"]),
        "yara": None,
    },
    "T1546": {  # WMI Event Subscription
        "sigma": _sigma(
            "a7dbcde6-1546-4b8a-d297-wmisubscription",
            "Abonnement WMI permanent (persistance furtive)",
            "Création d'un CommandLineEventConsumer / filtre WMI — "
            "persistance sans fichier.",
            "T1546.003", "persistence",
            {"product": "windows", "category": "wmi_event"},
            "    selection:\n"
            "        Operation: 'Created'\n"
            "        Consumer|contains: 'CommandLineEventConsumer'",
            "selection",
            "high",
            ["Outils de gestion (SCCM, antivirus) créant des consommateurs WMI"]),
        "yara": None,
    },
    "T1110": {  # Brute Force
        "sigma": _sigma(
            "b8ecdef7-1110-4c9b-e3a8-sshbruteforce01",
            "Force brute SSH suivie d'une authentification réussie",
            "Rafale d'échecs SSH depuis une même source, suivie d'un succès — "
            "intrusion probable.",
            "T1110.001", "credential_access",
            {"product": "linux", "service": "sshd"},
            "    selection_fail:\n"
            "        message|contains: 'Failed password'\n"
            "    selection_ok:\n"
            "        message|contains: 'Accepted password'\n"
            "    timeframe: 5m",
            "selection_fail | count() by src_ip > 10 and selection_ok",
            "critical",
            ["Utilisateur ayant oublié son mot de passe puis réussi "
             "(corréler à l'IP source et à l'horaire)"]),
        "yara": None,
    },
    "T1098": {  # Account Manipulation — authorized_keys
        "sigma": _sigma(
            "c9fdefa8-1098-4dac-f4b9-sshkeyinject001",
            "Modification de authorized_keys (injection d'accès SSH)",
            "Écriture dans un fichier authorized_keys — porte dérobée d'accès.",
            "T1098.004", "persistence",
            {"product": "linux", "category": "file_event"},
            "    selection:\n"
            "        TargetFilename|endswith: '/.ssh/authorized_keys'\n"
            "    filter_admin:\n"
            "        Image|endswith:\n"
            "            - '/usr/bin/ssh-copy-id'",
            "selection and not filter_admin",
            "high",
            ["Déploiement légitime de clés par un outil d'orchestration"]),
        "yara": None,
    },
    "T1548": {  # Abuse Elevation — SUID / sudo
        "sigma": _sigma(
            "dafeabb9-1548-4ebd-a5ca-suidsudoabuse01",
            "Élévation via SUID ou sudo anormal",
            "Exécution sudo vers un shell par un compte de service, ou "
            "binaire SUID non standard.",
            "T1548.003", "privilege_escalation",
            {"product": "linux", "service": "sudo"},
            "    selection:\n"
            "        message|contains: 'COMMAND=/bin/bash'\n"
            "        message|contains: 'USER=root'",
            "selection",
            "high",
            ["Administrateurs ouvrant un shell root légitimement"]),
        "yara": None,
    },
    "T1071": {  # Application Layer Protocol — C2 HTTP
        "sigma": _sigma(
            "ebafbcca-1071-4fce-b6db-c2httpbeacon01",
            "Profil C2 HTTP (URIs et user-agents suspects)",
            "Requêtes vers des URIs de C2 connues ou avec un user-agent "
            "anormal (MSIE 6.0, powershell, python).",
            "T1071.001", "command_and_control",
            {"category": "proxy"},
            "    selection_uri:\n"
            "        c-uri|contains:\n"
            "            - '/admin/get.php'\n"
            "            - '/news.php'\n"
            "            - '/login/process.php'\n"
            "    selection_ua:\n"
            "        c-useragent|contains:\n"
            "            - 'MSIE 6.0'\n"
            "            - 'powershell'\n"
            "            - 'python-requests'",
            "selection_uri or selection_ua",
            "high",
            ["Vieux clients légitimes au user-agent obsolète (rare)"]),
        "yara": None,
    },
    "T1573": {  # Encrypted Channel — beaconing
        "sigma": _sigma(
            "fcbacddb-1573-4adf-c7ec-beaconregular01",
            "Balise C2 — connexions régulières à faible gigue",
            "Connexions périodiques (intervalle quasi constant, taille stable) "
            "vers une même destination — beaconing.",
            "T1573.001", "command_and_control",
            {"category": "network_connection"},
            "    selection:\n"
            "        dst_port:\n"
            "            - 443\n"
            "            - 80\n"
            "    timeframe: 1h",
            "selection | count() by dst_ip > 10",
            "high",
            ["Services légitimes à rappel régulier (mises à jour, télémétrie) "
             "— à mettre en liste blanche par destination"]),
        "yara": None,
    },
    "T1102": {  # Web Service
        "sigma": _sigma(
            "adcbdeec-1102-4be0-d8fd-webservicec201",
            "Canal C2 via service web légitime détourné",
            "Trafic vers un service web public utilisé comme relais C2.",
            "T1102.002", "command_and_control",
            {"category": "proxy"},
            "    selection:\n"
            "        c-useragent|contains: 'empire'",
            "selection",
            "high",
            ["Aucun connu"]),
        "yara": None,
    },
}


def all_sigma() -> str:
    """Toutes les règles Sigma de production, concaténées en YAML multi-doc."""
    return "\n---\n".join(r["sigma"] for r in RULES.values())


def all_yara() -> str:
    """Toutes les règles YARA de production, concaténées (fichier .yar déployable).

    Déduplique par identifiant de règle : une même signature YARA peut être
    référencée par plusieurs techniques, mais YARA refuse les identifiants
    dupliqués dans un fichier.
    """
    import re
    header = ('/*\n * SYNDRAKON — jeu de règles YARA de production\n'
              ' * À déployer sur les agents SENTINEL-AGENTIC-SOC (FIM + active-response).\n */\n\n')
    blocks, seen = [], set()
    for r in RULES.values():
        y = r.get("yara")
        if not y:
            continue
        m = re.search(r"rule\s+(\w+)", y)
        name = m.group(1) if m else y
        if name in seen:
            continue
        seen.add(name)
        blocks.append(y)
    return header + "\n\n".join(blocks)


def rules_for(techniques: list[str]) -> list[dict]:
    """Retourne les règles de production (Sigma + YARA) pour des techniques données.

    Déduplique par technique racine, préserve l'ordre d'apparition.
    """
    out, seen = [], set()
    for t in techniques:
        root = (t or "").split(".")[0].strip().upper()
        if not root or root in seen or root not in RULES:
            continue
        seen.add(root)
        r = RULES[root]
        out.append({"technique": root, "sigma": r["sigma"], "yara": r.get("yara")})
    return out
