"""
Linux log analysis — BTL2 "Linux Log Analysis".

Parses auth/syslog lines and surfaces the classics: SSH brute force, successful
login after failures (credential stuffing), sudo escalation and new-account
creation. Pure Python regex over raw log text.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass

from ...adapters.base import Severity

_FAIL = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")
_OK = re.compile(r"Accepted \w+ for (\S+) from (\d+\.\d+\.\d+\.\d+)")
_SUDO = re.compile(r"sudo:.*?(\S+) : .*COMMAND=(.+)$")
_NEWUSER = re.compile(r"new user: name=(\S+?),")


@dataclass
class LogFinding:
    title: str
    severity: Severity
    technique: str
    detail: str


def analyze_auth_log(text: str, *, brute_threshold: int = 5) -> list[LogFinding]:
    fails: dict[str, int] = defaultdict(int)
    fail_users: dict[str, set] = defaultdict(set)
    out: list[LogFinding] = []

    for line in text.splitlines():
        m = _FAIL.search(line)
        if m:
            user, ip = m.group(1), m.group(2)
            fails[ip] += 1
            fail_users[ip].add(user)
            continue
        m = _OK.search(line)
        if m:
            user, ip = m.group(1), m.group(2)
            if fails.get(ip, 0) >= brute_threshold:
                out.append(LogFinding(
                    f"Connexion réussie après {fails[ip]} échecs depuis {ip}",
                    Severity.CRITICAL, "T1110",
                    f"user={user} ip={ip} — bruteforce probablement réussi"))
            continue
        m = _SUDO.search(line)
        if m:
            out.append(LogFinding(f"Élévation sudo par {m.group(1)}", Severity.LOW,
                                  "T1548.003", f"cmd={m.group(2).strip()}"))
        m = _NEWUSER.search(line)
        if m:
            out.append(LogFinding(f"Nouveau compte créé : {m.group(1)}", Severity.HIGH,
                                  "T1136.001", line.strip()))

    for ip, n in fails.items():
        if n >= brute_threshold:
            out.append(LogFinding(
                f"Bruteforce SSH depuis {ip} ({n} échecs)", Severity.HIGH, "T1110",
                f"utilisateurs visés : {', '.join(sorted(fail_users[ip])[:8])}"))
    return out
