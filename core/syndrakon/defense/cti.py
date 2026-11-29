"""
Cyber threat intelligence — BTL1 "Threat Intelligence".

IOC extraction from unstructured reports (with defanging), Pyramid-of-Pain
classification (how much pain denying each indicator causes an adversary), and a
minimal STIX-2.1-style bundle export. Works with defense.threatintel for storage
and enrichment.
"""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field

from .malware.triage import extract_iocs
from .models import IOC, IOCType

# Pyramid of Pain: hash (trivial) → IP → domain → (host artifacts) → tools → TTPs.
PYRAMID = {IOCType.HASH: ("trivial", 1), IOCType.IP: ("easy", 2),
           IOCType.DOMAIN: ("simple", 3), IOCType.URL: ("simple", 3),
           IOCType.EMAIL: ("annoying", 4)}

_HASH_RE = re.compile(r"\b[a-fA-F0-9]{32,64}\b")


def _refang(text: str) -> str:
    return (text.replace("[.]", ".").replace("(.)", ".").replace("hxxp", "http")
            .replace("[@]", "@").replace("[://]", "://"))


def extract_from_report(text: str) -> list[IOC]:
    text = _refang(text)
    iocs: list[IOC] = []
    base = extract_iocs(text)
    for ip in base["ip"]:
        iocs.append(IOC(IOCType.IP, ip, source="report"))
    for dom in base["domain"]:
        iocs.append(IOC(IOCType.DOMAIN, dom, source="report"))
    for url in base["url"]:
        iocs.append(IOC(IOCType.URL, url, source="report"))
    for h in set(_HASH_RE.findall(text)):
        iocs.append(IOC(IOCType.HASH, h.lower(), source="report"))
    return iocs


def pyramid_of_pain(ioc: IOC) -> dict:
    level, rank = PYRAMID.get(ioc.type, ("unknown", 0))
    return {"value": ioc.value, "type": ioc.type.value, "pain": level, "rank": rank}


def prioritize(iocs: list[IOC]) -> list[dict]:
    """Rank IOCs by how much blocking them hurts the adversary (desc)."""
    return sorted((pyramid_of_pain(i) for i in iocs),
                  key=lambda d: d["rank"], reverse=True)


@dataclass
class StixBundle:
    objects: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": self.objects}


_STIX_PATTERN = {IOCType.IP: "ipv4-addr:value", IOCType.DOMAIN: "domain-name:value",
                 IOCType.URL: "url:value", IOCType.HASH: "file:hashes.'SHA-256'",
                 IOCType.EMAIL: "email-addr:value"}


def to_stix(iocs: list[IOC]) -> StixBundle:
    objs = []
    for i in iocs:
        lhs = _STIX_PATTERN.get(i.type, "x-custom:value")
        objs.append({
            "type": "indicator", "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid4()}",
            "pattern": f"[{lhs} = '{i.value}']", "pattern_type": "stix",
            "labels": i.tags or ["malicious-activity"],
        })
    return StixBundle(objects=objs)
