"""Outillage externe requis par les labs/adaptateurs, par domaine, + vérification.

SYNDRAKON réimplémente nativement la logique de la plupart des analyses, mais
certains adaptateurs/labs s'appuient sur des binaires externes (scanners, FLOSS,
radare2, chainsaw…). Ce manifeste les déclare et `tool_status()` vérifie leur
présence — utilisé par `syndrakon doctor --tools` et provisionné par
`deploy/provision/tools.sh`.
"""
from __future__ import annotations

import shutil

# nom de binaire -> (domaine, rôle court / labs concernés)
TOOLS: dict[str, tuple[str, str]] = {
    # --- Malware Analysis (labs 01-19) ---
    "yara": ("malware", "règles YARA (procédure 02)"),
    "ssdeep": ("malware", "similarité floue (procédure 01)"),
    "floss": ("malware", "chaînes obfusquées (procédure 01)"),
    "capa": ("malware", "capacités (labs 11-16)"),
    "upx": ("malware", "dépaquetage UPX (labs 01/05)"),
    "exiftool": ("malware", "métadonnées"),
    "radare2": ("malware", "désassemblage (labs 14-18)"),
    "gdb": ("malware", "débogage ELF (procédure 14)"),
    "pdfid": ("malware", "triage PDF (labs 06/07/12)"),
    "olevba": ("malware", "macros Office — oletools (labs 08/13)"),
    # --- Threat Hunting (labs 20-27) ---
    "chainsaw": ("hunting", "Sigma sur EVTX (procédure 24)"),
    "tshark": ("hunting", "PCAP / beacons (procédure 25)"),
    "regripper": ("hunting", "ruche de registre (labs 20/21)"),
    # --- Vulnerability Management (labs 32-36) ---
    "nmap": ("vulnmgmt", "scan réseau / NSE (labs 32/36)"),
    "nikto": ("vulnmgmt", "scan web (procédure 34)"),
    "wpscan": ("vulnmgmt", "scan WordPress (procédure 35)"),
    "gvm-cli": ("vulnmgmt", "OpenVAS / GVM (procédure 33)"),
}

# Installés dans leur lab respectif (station légère) — informatif.
PER_LAB = {
    "RITA": "beacons (procédure 25)",
    "Splunk": "SIEM (labs 28-29)",
    "CALDERA": "émulation (procédure 30)",
    "Velociraptor": "hunt-at-scale (procédure 27)",
    "Empire": "C2 (procédure 26)",
}


def tool_status(which=shutil.which):
    """-> liste (domaine, nom, présent: bool, rôle), triée par domaine puis nom."""
    rows = [(dom, name, which(name) is not None, role)
            for name, (dom, role) in TOOLS.items()]
    return sorted(rows, key=lambda r: (r[0], r[1]))


def missing(which=shutil.which):
    """Noms des outils absents du PATH."""
    return [name for _, name, ok, _ in tool_status(which) if not ok]
