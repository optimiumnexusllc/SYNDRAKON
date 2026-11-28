"""
syndrakon.defense.phishing
===========================

Phishing analysis: parse a raw email, extract indicators (sender, URLs,
domains), check them against threat intelligence, and return a risk assessment.
Static analysis only — nothing is fetched or executed.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import message_from_string
from email.utils import parseaddr

from ..adapters.base import Severity
from .threatintel import ThreatIntel

_URL_RE = re.compile(r"https?://[^\s\"'>)]+", re.I)
_SUSPICIOUS_WORDS = ("verify", "password", "urgent", "suspend", "gift card",
                     "wire transfer", "mot de passe", "urgent", "virement")


@dataclass
class PhishingReport:
    sender: str
    subject: str
    urls: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    ioc_hits: list[str] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)
    score: int = 0                   # 0..100
    severity: Severity = Severity.INFO


def _domain(url: str) -> str:
    m = re.sub(r"^https?://", "", url, flags=re.I)
    return m.split("/")[0].split(":")[0].lower()


def analyze_email(raw: str, ti: ThreatIntel | None = None) -> PhishingReport:
    msg = message_from_string(raw)
    sender = parseaddr(msg.get("From", ""))[1]
    subject = msg.get("Subject", "")

    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                body += part.get_payload(decode=False) or ""
    else:
        body = msg.get_payload(decode=False) or ""
    text = f"{subject}\n{body}"

    urls = sorted(set(_URL_RE.findall(text)))
    domains = sorted({_domain(u) for u in urls})

    report = PhishingReport(sender=sender, subject=subject, urls=urls, domains=domains)

    # signals
    if any(w in text.lower() for w in _SUSPICIOUS_WORDS):
        report.signals.append("vocabulaire d'ingénierie sociale")
        report.score += 25
    sender_domain = sender.split("@")[-1].lower() if "@" in sender else ""
    if sender_domain and any(d != sender_domain for d in domains):
        report.signals.append("domaine de lien différent de l'expéditeur")
        report.score += 20
    if len(urls) > 5:
        report.signals.append("nombre élevé de liens")
        report.score += 10

    # threat-intel correlation
    if ti:
        for ind in [sender, *domains, *urls]:
            hit = ti.lookup(ind)
            if hit:
                report.ioc_hits.append(ind)
                report.score += 40
        report.ioc_hits = sorted(set(report.ioc_hits))

    report.score = min(100, report.score)
    report.severity = (Severity.CRITICAL if report.score >= 80 else
                       Severity.HIGH if report.score >= 50 else
                       Severity.MEDIUM if report.score >= 25 else Severity.LOW)
    return report
