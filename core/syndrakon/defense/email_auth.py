"""
Email authentication & header analysis — BTL1 "Phishing Analysis".

Parses an email's headers and evaluates sender authentication (SPF / DKIM /
DMARC from Authentication-Results), display-name spoofing, Reply-To mismatch and
the Received hop chain. Complements defense.phishing (body/URL/IOC scoring).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import message_from_string
from email.utils import getaddresses, parseaddr

from ..adapters.base import Severity

_AUTH_RE = {m: re.compile(rf"\b{m}=(\w+)", re.I) for m in ("spf", "dkim", "dmarc")}


@dataclass
class EmailAuthReport:
    from_addr: str = ""
    from_name: str = ""
    reply_to: str = ""
    spf: str = "none"
    dkim: str = "none"
    dmarc: str = "none"
    hops: int = 0
    signals: list[str] = field(default_factory=list)
    score: int = 0
    severity: Severity = Severity.INFO


def _domain(addr: str) -> str:
    return addr.split("@")[-1].lower() if "@" in addr else ""


def analyze_headers(raw: str) -> EmailAuthReport:
    msg = message_from_string(raw)
    name, addr = parseaddr(msg.get("From", ""))
    reply_to = parseaddr(msg.get("Reply-To", ""))[1]
    rep = EmailAuthReport(from_addr=addr, from_name=name, reply_to=reply_to)

    auth = " ".join(msg.get_all("Authentication-Results", []))
    for mech, rx in _AUTH_RE.items():
        m = rx.search(auth)
        if m:
            setattr(rep, mech, m.group(1).lower())

    rep.hops = len(msg.get_all("Received", []))

    # --- signals ---
    for mech in ("spf", "dkim", "dmarc"):
        if getattr(rep, mech) in ("fail", "softfail", "none"):
            rep.signals.append(f"{mech.upper()}={getattr(rep, mech)}")
            rep.score += 20 if getattr(rep, mech) == "fail" else 10
    fdom = _domain(addr)
    if reply_to and _domain(reply_to) != fdom:
        rep.signals.append("Reply-To ≠ domaine expéditeur")
        rep.score += 20
    # display name claims a brand/domain different from the real sending domain
    if name and "@" in name and _domain(name) != fdom:
        rep.signals.append("nom d'affichage usurpe un autre domaine")
        rep.score += 25
    if fdom and re.search(r"\d{3,}|[-_]{2,}", fdom):
        rep.signals.append("domaine expéditeur d'aspect suspect")
        rep.score += 10

    rep.score = min(100, rep.score)
    rep.severity = (Severity.CRITICAL if rep.score >= 70 else
                    Severity.HIGH if rep.score >= 45 else
                    Severity.MEDIUM if rep.score >= 20 else Severity.LOW)
    return rep


def recipients(raw: str) -> list[str]:
    msg = message_from_string(raw)
    return [a for _, a in getaddresses(msg.get_all("To", []) + msg.get_all("Cc", [])) if a]
