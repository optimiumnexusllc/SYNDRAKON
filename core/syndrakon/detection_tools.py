"""
Outils de détection-as-code pilotables depuis la console :

* chasse Sigma HORS-LIGNE — applique des règles Sigma à des journaux (JSONL/CSV)
  via le moteur de détection intégré (``hunt_sigma``) ; équivaut à un Chainsaw
  en process, sans binaire externe ;
* conversion Sigma → requête SIEM — traduit une règle Sigma (le sous-ensemble que
  SYNDRAKON produit : ``selection*`` + ``condition``) en requête OpenSearch/Lucene
  (SENTINEL-AGENTIC-SOC, Elastic) ou Splunk SPL.

Fonctions pures, testées hors réseau.
"""
from __future__ import annotations

import csv
import io
import json
import re

import yaml

_SEV_FROM_LEVEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
                   "low": "LOW", "informational": "INFO"}


# --- chasse hors-ligne ----------------------------------------------------- #
def parse_events(text: str) -> list[dict]:
    """Transforme des journaux (JSONL ou CSV) en dictionnaires d'événements."""
    text = (text or "").strip()
    if not text:
        return []
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if lines and lines[0].lstrip().startswith("{"):          # JSONL
        events = []
        for ln in lines:
            try:
                events.append(json.loads(ln))
            except json.JSONDecodeError:
                continue
        return events
    return [dict(r) for r in csv.DictReader(io.StringIO(text))]  # CSV


def _match_value(mod: str, expected, actual) -> bool:
    # normalise les antislashs (les logs JSON les dédoublent, pas les règles)
    a = str(actual).lower().replace("\\\\", "\\")
    e = str(expected).lower().replace("\\\\", "\\")
    if mod == "contains":
        return e in a
    if mod == "startswith":
        return a.startswith(e)
    if mod == "endswith":
        return a.endswith(e)
    return e in a               # défaut : sous-chaîne (tolérant pour la formation)


def _match_selection(sel: dict, fields: dict) -> bool:
    for key, val in sel.items():
        field, _, mod = key.partition("|")
        if field not in fields:
            return False
        actual = fields[field]
        vals = val if isinstance(val, list) else [val]
        if not any(_match_value(mod, v, actual) for v in vals):   # liste = OU
            return False
    return True


def _eval_condition(condition: str, sels: dict) -> bool:
    cond = (condition or "").strip()
    if not cond or "|" in cond or "count(" in cond or " of " in cond:
        return any(sels.values())                 # agrégation : meilleur effort
    toks = cond.replace("(", " ( ").replace(")", " ) ").split()
    expr = []
    for t in toks:
        tl = t.lower()
        if tl in ("and", "or", "not") or t in ("(", ")"):
            expr.append(tl if tl in ("and", "or", "not") else t)
        elif re.fullmatch(r"[A-Za-z0-9_]+", t):
            expr.append(str(bool(sels.get(t, False))))
        else:
            return any(sels.values())
    try:
        return bool(eval(" ".join(expr), {"__builtins__": {}}, {}))  # noqa: S307
    except Exception:
        return any(sels.values())


def _brief(fields: dict) -> str:
    for k in ("CommandLine", "Image", "message", "c-uri", "TargetObject",
              "TargetFilename", "Consumer"):
        if fields.get(k):
            return f"{k}={fields[k]}"[:160]
    return "; ".join(f"{k}={v}" for k, v in list(fields.items())[:3])[:160]


def run_hunt(events_text: str, rules_text: str) -> dict:
    """Applique des règles Sigma (modificateurs + condition) à des journaux."""
    events = parse_events(events_text)
    rules = [d for d in yaml.safe_load_all(rules_text or "") if d and "detection" in d]
    alerts = []
    for ev in events:
        for rule in rules:
            det = rule["detection"]
            sels = {name: _match_selection(sel, ev)
                    for name, sel in det.items()
                    if name != "condition" and isinstance(sel, dict)}
            if _eval_condition(str(det.get("condition", "")), sels):
                tags = rule.get("tags", []) or []
                tech = next((t.split(".", 1)[1].upper() for t in tags
                             if t.lower().startswith("attack.t")), "")
                alerts.append({
                    "rule": rule.get("title", "règle"),
                    "level": _SEV_FROM_LEVEL.get(str(rule.get("level", "")).lower(), "INFO"),
                    "technique": tech, "match": _brief(ev)})
    return {"events": len(events), "alerts": alerts}


# --- conversion Sigma → requête SIEM --------------------------------------- #
def _lucene_escape(v: str) -> str:
    for ch in '\\+-!(){}[]^"~*?:/':
        v = v.replace(ch, "\\" + ch)
    return v


def _field_fragment(backend: str, field: str, mod: str, value) -> str:
    v = str(value)
    if backend == "splunk":
        if mod == "contains":
            return f'{field}="*{v}*"'
        if mod == "startswith":
            return f'{field}="{v}*"'
        if mod == "endswith":
            return f'{field}="*{v}"'
        return f'{field}="{v}"'
    # opensearch / elastic (Lucene)
    e = _lucene_escape(v)
    if mod == "contains":
        return f"{field}:*{e}*"
    if mod == "startswith":
        return f"{field}:{e}*"
    if mod == "endswith":
        return f"{field}:*{e}"
    return f'{field}:"{e}"'


def _selection_fragment(backend: str, sel: dict) -> str:
    parts = []
    for key, val in sel.items():
        field, _, mod = key.partition("|")
        mod = mod or "exact"
        if isinstance(val, list):
            subs = [_field_fragment(backend, field, mod, x) for x in val]
            parts.append("(" + " OR ".join(subs) + ")")
        else:
            parts.append(_field_fragment(backend, field, mod, val))
    joiner = " AND " if backend != "splunk" else " "
    return "(" + joiner.join(parts) + ")"


def _combine(backend: str, condition: str, frags: dict) -> tuple[str, str | None]:
    if "|" in condition or "count(" in condition or " of " in condition:
        first = next(iter(frags.values()), "")
        return first, ("Condition d'agrégation/quantifieur — complétez le count()/by "
                       "ou le 'N of' dans le SIEM.")
    toks = condition.replace("(", " ( ").replace(")", " ) ").split()
    out = []
    for t in toks:
        tl = t.lower()
        if tl == "and":
            out.append("AND" if backend != "splunk" else "")
        elif tl == "or":
            out.append("OR")
        elif tl == "not":
            out.append("NOT")
        elif t in ("(", ")"):
            out.append(t)
        elif t in frags:
            out.append(frags[t])
        else:
            out.append(t)
    return " ".join(x for x in out if x != "").strip(), None


_BACKENDS = {"opensearch", "elastic", "splunk"}


def sigma_convert(sigma_text: str, target: str = "opensearch") -> list[dict]:
    """Convertit une ou plusieurs règles Sigma en requêtes pour un backend donné."""
    backend = target.lower()
    if backend not in _BACKENDS:
        backend = "opensearch"
    results = []
    for doc in yaml.safe_load_all(sigma_text or ""):
        if not doc or "detection" not in doc:
            continue
        det = doc["detection"]
        selections = {k: v for k, v in det.items() if k != "condition"}
        frags = {name: _selection_fragment(backend, sel)
                 for name, sel in selections.items() if isinstance(sel, dict)}
        condition = str(det.get("condition", "")) or (
            next(iter(frags), "") and " and ".join(frags))
        query, note = _combine(backend, condition, frags)
        results.append({"title": doc.get("title", "règle"), "backend": backend,
                        "query": query, "note": note})
    return results
