"""
syndrakon.reporting_docs
========================

Documents générés au-delà du rapport d'engagement brut : rapport d'**analyse
BTL2** (par échantillon/analyse), rapport de **conformité** (couverture ATT&CK →
NIST CSF), et **synthèse exécutive**. Tous partagent un thème HTML commun,
white-label, prêt à imprimer / exporter en PDF (thème clair à l'impression).

Dépend uniquement de la stdlib + des modules SYNDRAKON existants.
"""
from __future__ import annotations

from datetime import UTC, datetime

from . import __version__
from .adapters.base import FindingStatus, Severity
from .defense.attack_mapping import technique_for_finding
from .graph.attack_surface import AttackSurfaceGraph
from .reporting import _esc, _sorted_findings, attack_coverage
from .safety.scope import Scope

_SEV_COLOR = {Severity.CRITICAL: "critical", Severity.HIGH: "high",
              Severity.MEDIUM: "medium", Severity.LOW: "low", Severity.INFO: "info"}
_SEV_FR = {Severity.CRITICAL: "CRITIQUE", Severity.HIGH: "ÉLEVÉ",
           Severity.MEDIUM: "MOYEN", Severity.LOW: "FAIBLE", Severity.INFO: "INFO"}

# MITRE ATT&CK technique → fonction NIST CSF (Identify/Protect/Detect/Respond/Recover)
_CSF = {
    "T1190": ("PR", "Protect", "PR.IP — Processus & procédures de protection (durcissement applicatif)"),
    "T1552.005": ("PR", "Protect", "PR.AC — Gestion des accès (métadonnées cloud)"),
    "T1552.001": ("PR", "Protect", "PR.DS — Sécurité des données (secrets en clair)"),
    "T1595": ("DE", "Detect", "DE.CM — Surveillance continue (scan/exposition)"),
    "T1572": ("DE", "Detect", "DE.CM — Surveillance du trafic (tunneling/C2)"),
    "T1021": ("PR", "Protect", "PR.AC — Accès aux services distants"),
    "T1071.001": ("DE", "Detect", "DE.CM — Détection C2 (canaux applicatifs)"),
    "T1059": ("DE", "Detect", "DE.CM — Détection d'exécution (scripts)"),
    "T1055": ("DE", "Detect", "DE.CM — Détection d'injection de processus"),
}
_CSF_DEFAULT = ("DE", "Detect", "DE.CM — Surveillance continue")


# ----------------------------------------------------------------------------
# Thème commun
# ----------------------------------------------------------------------------
def _css(brand) -> str:
    return brand.to_css() + """
*{box-sizing:border-box;margin:0}
body{background:var(--sdk-obsidian);color:var(--sdk-pearl);font-family:Inter,Segoe UI,system-ui,sans-serif;
 line-height:1.5;padding:0;margin:0}
.page{max-width:1080px;margin:auto;padding:40px 48px 64px}
.cover{background:linear-gradient(135deg,rgba(139,92,246,.18),rgba(34,211,238,.10));
 border:1px solid var(--sdk-steel);border-radius:16px;padding:30px 34px;margin-bottom:30px;position:relative;overflow:hidden}
.cover::after{content:"";position:absolute;inset:0 0 auto 0;height:4px;background:var(--sdk-plasma)}
.brand{font-size:13px;letter-spacing:.32em;color:var(--sdk-fog);text-transform:uppercase}
.brand b{background:var(--sdk-plasma);-webkit-background-clip:text;background-clip:text;color:transparent;letter-spacing:.14em}
h1{font-size:27px;letter-spacing:.3px;margin:10px 0 6px}
.sub{color:var(--sdk-mist);font-size:14px}
.kind{display:inline-block;margin-top:14px;padding:5px 14px;border-radius:999px;background:var(--sdk-carbon);
 border:1px solid var(--sdk-steel);font-size:11px;letter-spacing:.18em;text-transform:uppercase;color:var(--sdk-mist)}
.meta{color:var(--sdk-fog);font-size:11.5px;margin-top:10px}
h2{font-size:15px;letter-spacing:.4px;margin:30px 0 12px;padding-bottom:7px;border-bottom:1px solid var(--sdk-steel)}
h3{font-size:13px;color:var(--sdk-mist);margin:18px 0 8px}
p{margin:8px 0;font-size:13.5px}.muted{color:var(--sdk-fog)}
.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px}
.cards{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:16px 0}
.card{background:var(--sdk-carbon);border:1px solid var(--sdk-steel);border-radius:12px;padding:14px 16px}
.card .v{font-size:26px;font-weight:700;line-height:1.1}.card .l{font-size:10px;color:var(--sdk-fog);text-transform:uppercase;letter-spacing:1px;margin-top:4px}
table{width:100%;border-collapse:collapse;margin:10px 0;font-size:12.5px}
th{text-align:left;color:var(--sdk-fog);font-size:10px;text-transform:uppercase;letter-spacing:.5px;padding:8px;border-bottom:1px solid var(--sdk-steel)}
td{padding:9px 8px;border-bottom:1px solid rgba(42,52,70,.5);vertical-align:top}
.kv{display:grid;grid-template-columns:200px 1fr;gap:2px 16px;font-size:13px;margin:8px 0}
.kv div:nth-child(odd){color:var(--sdk-fog)}
.sev{padding:2px 9px;border-radius:6px;font-size:11px;font-weight:700;color:#0b0b12;white-space:nowrap}
.critical{background:var(--sdk-critical)}.high{background:var(--sdk-high)}
.medium{background:var(--sdk-medium)}.low{background:var(--sdk-low)}.info{background:var(--sdk-info)}
.chip{display:inline-block;margin:3px 4px 3px 0;padding:4px 10px;border:1px solid var(--sdk-steel);border-radius:999px;font-size:11px;color:var(--sdk-mist)}
.box{background:var(--sdk-carbon);border:1px solid var(--sdk-steel);border-radius:10px;padding:14px 16px;margin:10px 0}
.verdict{display:flex;align-items:center;gap:14px;font-size:15px;font-weight:600}
pre{background:#0c0f17;border:1px solid var(--sdk-steel);border-radius:8px;padding:12px;overflow:auto;font-size:11.5px;color:var(--sdk-mist)}
ul{margin:8px 0 8px 18px;font-size:13.5px}li{margin:4px 0}
footer{margin-top:36px;color:var(--sdk-fog);font-size:11px;border-top:1px solid var(--sdk-steel);padding-top:14px}
section{page-break-inside:avoid}
@media print{
 @page{size:A4;margin:14mm}
 body{background:#fff;color:#14181f}
 .page{max-width:none;padding:0}
 .cover{background:#f3f4f8;border-color:#d7dbe3}
 .card,.box,.kind{background:#fafbfc;border-color:#d7dbe3}
 pre{background:#f6f7f9;color:#333;border-color:#d7dbe3}
 h2{border-color:#d7dbe3}.muted,.meta,.brand,th,.card .l{color:#5b6472}
 td{border-color:#e6e8ee}.sub{color:#3a4150}
 .brand b{color:#6d3bd6;-webkit-text-fill-color:#6d3bd6}
}
"""


_RULE_CSS = (
    ".rulebar{display:flex;gap:6px;justify-content:flex-end;margin:10px 0 -8px}"
    ".rbtn{font:600 11px system-ui;cursor:pointer;border:1px solid #cbd5e1;"
    "background:#f1f5f9;color:#24303f;border-radius:6px;padding:3px 10px}"
    ".rbtn:hover{background:#e2e8f0}"
    "pre[contenteditable=true]{outline:2px solid #22d3ee;background:#f8fafc}"
    "@media print{.rulebar{display:none!important}}"
)

_RULE_JS = """<script>
document.addEventListener('DOMContentLoaded',function(){
 function copy(t,btn){
  if(navigator.clipboard&&navigator.clipboard.writeText){
   navigator.clipboard.writeText(t).then(function(){done(btn);},function(){fallback(t,btn);});
  }else{fallback(t,btn);}
 }
 function fallback(t,btn){var a=document.createElement('textarea');a.value=t;document.body.appendChild(a);
  a.select();try{document.execCommand('copy');}catch(e){}document.body.removeChild(a);done(btn);}
 function done(btn){var o=btn.textContent;btn.textContent='Copié \\u2713';setTimeout(function(){btn.textContent=o;},1500);}
 document.querySelectorAll('pre').forEach(function(pre){
  var bar=document.createElement('div');bar.className='rulebar';
  var cp=document.createElement('button');cp.className='rbtn';cp.textContent='Copier';
  cp.onclick=function(){copy(pre.innerText,cp);};
  var ed=document.createElement('button');ed.className='rbtn';ed.textContent='\\u00c9diter';
  ed.onclick=function(){var on=pre.getAttribute('contenteditable')==='true';
   pre.setAttribute('contenteditable',(!on).toString());ed.textContent=on?'\\u00c9diter':'Terminer';
   if(!on){pre.focus();}};
  bar.appendChild(cp);bar.appendChild(ed);pre.parentNode.insertBefore(bar,pre);
 });
});
</script>"""


def _shell(*, title, subtitle, kind_label, body, brand=None) -> str:
    from .branding import load_brand
    b = brand or load_brand()
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!DOCTYPE html><html lang=fr><head><meta charset=UTF-8>
<title>{_esc(b.product_name)} — {_esc(title)}</title><style>{_css(b)}{_RULE_CSS}</style></head><body>
<div class=page>
 <div class=cover>
  <div class=brand><b>{_esc(b.product_name)}</b> · {_esc(b.org)}</div>
  <h1>{_esc(title)}</h1>
  <div class=sub>{_esc(subtitle)}</div>
  <span class=kind>{_esc(kind_label)}</span>
  <div class=meta>Généré le {now} · SYNDRAKON v{__version__} · usage autorisé · confidentiel</div>
 </div>
 {body}
 <footer>{_esc(b.product_name)} — {_esc(b.tagline)} · © {_esc(b.org)} · document généré automatiquement, à valider par un analyste.</footer>
</div>{_RULE_JS}</body></html>"""


def _sev_badge(sev: Severity) -> str:
    return f'<span class="sev {_SEV_COLOR[sev]}">{_SEV_FR[sev]}</span>'


# ----------------------------------------------------------------------------
# 1) Rapport d'analyse BTL2 (par échantillon / analyse)
# ----------------------------------------------------------------------------
def _sev_from_str(s) -> Severity:
    if isinstance(s, Severity):
        return s
    txt = str(s).split(".")[-1].lower()
    for sv in Severity:
        if sv.name.lower() == txt or _SEV_FR[sv].lower() == txt:
            return sv
    return Severity.INFO


def malware_analysis_report(analysis: dict, *, brand=None, fmt: str = "html",
                            filename: str = "échantillon") -> str:
    """Rapport d'analyse de malware façon BTL2, depuis le dict de dispatch()."""
    tri = analysis.get("triage", {}) or {}
    typ = analysis.get("type", "unknown")
    sev = _sev_from_str(tri.get("severity", "info"))
    entropy = tri.get("entropy", 0.0)
    packed = "oui (entropie élevée — packer/crypter probable)" if entropy and entropy > 7.0 \
        else "non (pas d'indice de packing)"
    iocs = tri.get("iocs", {}) or {}
    caps = tri.get("capabilities", []) or []
    strings_sample = tri.get("strings_sample", []) or []
    attack = sorted({v for v in (_tech_from_caps(caps) | _tech_from_type(analysis))})

    if fmt == "md":
        return _malware_md(filename, typ, tri, sev, packed, iocs, caps, attack, analysis)

    ioc_rows = "".join(
        f"<tr><td>{_esc(k)}</td><td class=mono>{_esc(', '.join(v)) if isinstance(v, list) else _esc(v)}</td></tr>"
        for k, v in iocs.items() if v)
    mod_html = _module_sections_html(analysis)
    caps_html = "".join(f"<span class=chip>{_esc(c)}</span>" for c in caps) or '<span class=muted>aucune</span>'
    attack_html = "".join(f"<span class=chip>{_esc(t)}</span>" for t in attack) or '<span class=muted>—</span>'
    strings_html = _esc("\n".join(strings_sample[:30])) or "—"
    reco = _malware_reco(sev, typ, caps, bool(iocs))
    sc = analysis.get("scoring") or {}
    risk_html = ""
    if sc:
        frows = "".join(
            f"<tr><td>{_esc(f['name'])}</td><td>{_esc(f['category'])}</td>"
            f"<td style=text-align:right>+{f['points']}</td><td class=mono>{_esc(f.get('detail',''))}</td></tr>"
            for f in sorted(sc.get("factors", []), key=lambda x: x["points"], reverse=True))
        atk = "".join(
            f"<tr><td class=mono>{_esc(a['id'])}</td><td>{_esc(a['name'])}</td><td>{_esc(a['tactic'])}</td></tr>"
            for a in sc.get("attack", []))
        irows = "".join(
            f"<tr><td><b>{_esc(i['name'])}</b><div class=muted style=font-size:11px>{_esc(i.get('category',''))}</div></td>"
            f"<td class=mono style=font-size:11px>{_esc(i.get('evidence',''))}</td>"
            f"<td class=mono>{_esc(i.get('attack') or '—')}</td>"
            f"<td style=font-size:12px>{_esc(i.get('explanation',''))}"
            + (f"<div class=muted style=font-size:11px;margin-top:3px>↳ {_esc(i['lab'])}</div>" if i.get('lab') else "")
            + "</td></tr>"
            for i in sc.get("indicators", []))
        ind_section = f"""
  <h3>Indicateurs &amp; preuves</h3>
  <table><thead><tr><th>Indicateur</th><th>Preuve</th><th>ATT&CK</th><th>Explication · procédure</th></tr></thead>
   <tbody>{irows or '<tr><td colspan=4 class=muted>Aucun indicateur — échantillon inerte/bénin.</td></tr>'}</tbody></table>""" if sc.get("indicators") or True else ""
        risk_html = f"""
 <section><h2>Analyse du risque (verdict explicable)</h2>
  <div class=box><p>{_esc(sc.get('rationale',''))}</p>
   <div class=kv><div>Score</div><div><b>{sc.get('score',0)}</b> / seuils 5·15·45·80</div>
    <div>Confiance</div><div>{_esc(sc.get('confidence','—'))}</div></div></div>
  {ind_section}
  <h3>Facteurs de score</h3>
  <table><thead><tr><th>Facteur</th><th>Catégorie</th><th>Points</th><th>Détail</th></tr></thead>
   <tbody>{frows or '<tr><td colspan=4 class=muted>Aucun facteur de risque — échantillon inerte.</td></tr>'}</tbody></table>
  <h3>Matrice MITRE ATT&CK</h3>
  <table><thead><tr><th>Technique</th><th>Nom</th><th>Tactique</th></tr></thead>
   <tbody>{atk or '<tr><td colspan=3 class=muted>Aucune technique associée.</td></tr>'}</tbody></table></section>"""
    body = f"""
 <section><div class=box><div class=verdict>Verdict : {_sev_badge(sev)}
   <span class=muted>{_esc(_verdict_text(sev))}</span></div></div></section>
 {risk_html}
 <section><h2>Identité de l'échantillon</h2>
  <div class=kv>
   <div>Nom</div><div class=mono>{_esc(filename)}</div>
   <div>Type</div><div>{_esc(typ)}</div>
   <div>Taille</div><div>{tri.get('size','—')} octets</div>
   <div>MD5</div><div class=mono>{_esc(tri.get('md5','—'))}</div>
   <div>SHA256</div><div class=mono>{_esc(tri.get('sha256','—'))}</div>
   <div>Entropie</div><div>{entropy:.3f} — {packed}</div>
  </div></section>
 <section><h2>Capacités & indicateurs</h2>
  <h3>Capacités détectées</h3><div>{caps_html}</div>
  <h3>Indicateurs de compromission (IOC)</h3>
  <table><thead><tr><th>Type</th><th>Valeur(s)</th></tr></thead>
   <tbody>{ioc_rows or '<tr><td colspan=2 class=muted>Aucun IOC extrait.</td></tr>'}</tbody></table></section>
 {mod_html}
 <section><h2>Chaînes notables</h2><pre>{strings_html}</pre></section>
 {'' if sc else f'<section><h2>MITRE ATT&CK</h2><div>{attack_html}</div></section>'}
 <section><h2>Recommandations analyste</h2><ul>{reco}</ul></section>
 <section><h2>Grille BTL2</h2>
  <div class=kv>
   <div>Domaine</div><div>Malware Analysis</div>
   <div>Exécution</div><div>Statique, sans détonation (bac à sable non requis)</div>
   <div>Confiance</div><div>{_esc(_confidence(sev, caps))}</div>
  </div></section>"""
    return _shell(title="Rapport d'analyse — " + filename,
                  subtitle=f"Analyse {typ.upper()} · BTL2 Malware Analysis",
                  kind_label="Rapport d'analyse BTL2", body=body, brand=brand)


def _tech_from_caps(caps) -> set[str]:
    m = {"inject": "T1055", "process": "T1055", "download": "T1105",
         "persist": "T1547", "c2": "T1071.001", "exec": "T1059", "shell": "T1059"}
    out = set()
    for c in caps:
        for k, t in m.items():
            if k in str(c).lower():
                out.add(t)
    return out


def _tech_from_type(analysis) -> set[str]:
    t = analysis.get("type")
    base = {"pdf": "T1204.002", "office": "T1059.005", "powershell": "T1059.001"}
    out = {base[t]} if t in base else set()
    if analysis.get("shellcode"):
        out.add("T1055.001")
    if analysis.get("powershell"):
        out.add("T1059.001")
    return out


def _module_sections_html(analysis) -> str:
    out = []
    for key, label in (("pe", "Analyse PE"), ("pdf", "Analyse PDF"),
                       ("office", "Analyse Office"), ("apk", "Analyse APK (Android)"),
                       ("shellcode", "Analyse shellcode"),
                       ("powershell", "Analyse PowerShell")):
        mod = analysis.get(key)
        if not mod:
            continue
        rows = "".join(
            f"<tr><td>{_esc(k)}</td><td class=mono>{_esc(_short(v))}</td></tr>"
            for k, v in mod.items())
        out.append(f"<section><h2>{label}</h2><table><tbody>{rows}</tbody></table></section>")
    return "\n".join(out)


def _short(v) -> str:
    s = str(v)
    return s[:300] + ("…" if len(s) > 300 else "")


def _verdict_text(sev: Severity) -> str:
    return {Severity.CRITICAL: "Échantillon malveillant à fort impact — isolement et IR immédiats.",
            Severity.HIGH: "Indicateurs malveillants marqués — traiter en priorité.",
            Severity.MEDIUM: "Indicateurs suspects — investigation complémentaire requise.",
            Severity.LOW: "Signaux faibles — surveiller.",
            Severity.INFO: "Aucun indicateur malveillant détecté (échantillon inerte/bénin)."}[sev]


def _confidence(sev, caps) -> str:
    if sev >= Severity.HIGH or len(caps) >= 3:
        return "élevée"
    if sev == Severity.MEDIUM or caps:
        return "moyenne"
    return "faible (peu de signaux ; confirmer avec un échantillon réel)"


def _malware_reco(sev, typ, caps, has_ioc) -> str:
    r = []
    if sev >= Severity.HIGH:
        r.append("<li>Isoler l'hôte concerné et déclencher la procédure PICERL.</li>")
    if has_ioc:
        r.append("<li>Diffuser les IOC (hash, domaines, URL) au SIEM et au pare-feu.</li>")
    r.append("<li>Corréler le SHA256 sur MalwareBazaar/VirusTotal pour attribution.</li>")
    if typ == "pe":
        r.append("<li>Reverse approfondi (Ghidra/radare2) si packer ou API suspectes.</li>")
    if not caps and sev == Severity.INFO:
        r.append("<li>Échantillon inerte : aucune action — utile comme témoin négatif en formation.</li>")
    r.append("<li>Générer une règle YARA (YarGen) pour la détection future.</li>")
    return "".join(r)


def _malware_md(filename, typ, tri, sev, packed, iocs, caps, attack, analysis) -> str:
    o = [f"# Rapport d'analyse BTL2 — {filename}\n",
         f"> SYNDRAKON · {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')} · confidentiel\n",
         f"\n**Verdict : {_SEV_FR[sev]}** — {_verdict_text(sev)}\n",
         "\n## Identité",
         f"- Type : `{typ}` · Taille : {tri.get('size','—')} o",
         f"- MD5 : `{tri.get('md5','—')}`",
         f"- SHA256 : `{tri.get('sha256','—')}`",
         f"- Entropie : {tri.get('entropy',0):.3f} — {packed}",
         "\n## Capacités",
         ("- " + ", ".join(caps)) if caps else "- aucune",
         "\n## IOC"]
    o += [f"- {k} : {', '.join(v) if isinstance(v,list) else v}" for k, v in iocs.items() if v] or ["- aucun"]
    o += ["\n## MITRE ATT&CK", ("- " + ", ".join(attack)) if attack else "- —",
          "\n---", "_SYNDRAKON — © OPTIMIUM NEXUS LLC_"]
    return "\n".join(o)


def malware_workflow_report(wf: dict, *, brand=None, fmt: str = "html") -> str:
    """Rapport SOC enterprise : dossier d'analyse complet multi-phases."""
    coc = wf.get("chain_of_custody", {})
    v = wf.get("verdict", {})
    cls = wf.get("classification", {})
    sev = _sev_from_str(v.get("severity", "info"))
    if fmt == "md":
        o = [f"# Dossier SOC — {coc.get('filename','échantillon')}\n",
             f"> {coc.get('submission_id','')} · {coc.get('received_at','')}\n",
             f"\n**Verdict : {_SEV_FR[sev]}** (score {v.get('score',0)}, {v.get('confidence','')})",
             f"\nFamille : {cls.get('family','')}\n", "\n## Phases"]
        o += [f"- {p['phase']} — {p['status']}" for p in wf.get("phases", [])]
        return "\n".join(o)

    phases = "".join(
        f"<tr><td>{_esc(p['phase'])}</td>"
        f"<td><span class='sev {'low' if p['status']=='done' else 'medium'}'>{_esc(p['status'])}</span></td>"
        f"<td style=font-size:12px>{_esc(p['summary'])}</td></tr>" for p in wf.get("phases", []))
    inds = wf.get("indicators", [])
    irows = "".join(
        f"<tr><td><b>{_esc(i['name'])}</b></td><td class=mono style=font-size:11px>{_esc(i.get('evidence',''))}</td>"
        f"<td class=mono>{_esc(i.get('attack') or '—')}</td><td style=font-size:12px>{_esc(i.get('explanation',''))}"
        + (f"<div class=muted style=font-size:11px>↳ {_esc(i['lab'])}</div>" if i.get('lab') else "")
        + "</td></tr>" for i in inds)
    ioc = wf.get("iocs", {})
    iocrows = "".join(
        f"<tr><td>{_esc(p['type'])}</td><td class=mono>{_esc(p['value'])}</td>"
        f"<td>{_esc(p['pain'])} (rang {p['rank']})</td></tr>" for p in ioc.get("pyramid", []))
    det = wf.get("detections", {})
    pb = "".join(f"<tr><td><b>{_esc(s['phase'])}</b></td><td style=font-size:12px>{_esc(s['action'])}</td></tr>"
                 for s in wf.get("response", []))
    atk = "".join(f"<span class=chip>{_esc(a['id'])} · {_esc(a['tactic'])}</span>" for a in wf.get("attack", []))
    body = f"""
 <section><div class=box><div class=verdict>Verdict : {_sev_badge(sev)}
   <span class=muted>score {v.get('score',0)} · confiance {_esc(v.get('confidence','—'))} · famille : {_esc(cls.get('family',''))}</span></div>
   <p class=muted style=font-size:12px>{_esc(v.get('rationale',''))}</p></div></section>
 <section><h2>Chaîne de possession</h2>
  <div class=kv>
   <div>Dossier</div><div class=mono>{_esc(coc.get('submission_id',''))}</div>
   <div>Réception</div><div>{_esc(coc.get('received_at',''))}</div>
   <div>Fichier</div><div class=mono>{_esc(coc.get('filename',''))} · {coc.get('size','')} o</div>
   <div>SHA256</div><div class=mono>{_esc(coc.get('sha256',''))}</div>
   <div>MD5</div><div class=mono>{_esc(coc.get('md5',''))}</div>
  </div></section>
 <section><h2>Workflow d'analyse (phases)</h2>
  <table><thead><tr><th>Phase</th><th>Statut</th><th>Résumé</th></tr></thead><tbody>{phases}</tbody></table></section>
 {_dynamic_section_html(wf.get('dynamic'))}
 <section><h2>Indicateurs &amp; preuves</h2>
  <table><thead><tr><th>Indicateur</th><th>Preuve</th><th>ATT&CK</th><th>Explication · procédure</th></tr></thead>
   <tbody>{irows or '<tr><td colspan=4 class=muted>Aucun — échantillon inerte.</td></tr>'}</tbody></table>
  <h3>Couverture ATT&CK</h3><div>{atk or '<span class=muted>—</span>'}</div></section>
 <section><h2>IOC — priorisation (pyramide de la douleur)</h2>
  <table><thead><tr><th>Type</th><th>Valeur</th><th>Douleur adversaire</th></tr></thead>
   <tbody>{iocrows or '<tr><td colspan=3 class=muted>Aucun IOC.</td></tr>'}</tbody></table>
  <p class=muted style=font-size:11px>Bundle STIX 2.1 disponible dans l'export JSON (partage MISP/TIP).</p></section>
 <section><h2>Ingénierie de détection</h2>
  <h3>Règle YARA (générée)</h3><pre>{_esc(det.get('yara',''))}</pre>
  {('<h3>Règle Sigma (comportement)</h3><pre>'+_esc(det.get('sigma',''))+'</pre>') if det.get('sigma') else ''}</section>
 <section><h2>Réponse à incident (PICERL)</h2>
  <table><tbody>{pb}</tbody></table></section>"""
    return _shell(title="Dossier SOC — " + coc.get("filename", "échantillon"),
                  subtitle=f"{coc.get('submission_id','')} · workflow d'analyse complet",
                  kind_label="SOC · Malware Analysis", body=body, brand=brand)


# ----------------------------------------------------------------------------
# 2) Rapport de conformité (ATT&CK → NIST CSF)
# ----------------------------------------------------------------------------
def compliance_report(graph: AttackSurfaceGraph, scope: Scope, *, brand=None,
                      framework: str = "NIST CSF 2.0", fmt: str = "html") -> str:
    counts = graph.counts()
    sev = counts["severity"]
    cov = attack_coverage(graph)
    findings = _sorted_findings(graph)
    total = len(findings)
    remediated = sum(1 for f in findings
                     if f.status in (FindingStatus.REMEDIATION_READY, FindingStatus.FALSE_POSITIVE))
    cov_pct = round(100 * remediated / total) if total else 100
    # regrouper par fonction CSF
    funcs: dict[str, dict] = {}
    for tid in cov:
        fid, fname, sub = _CSF.get(tid, _CSF_DEFAULT)
        f = funcs.setdefault(fid, {"name": fname, "subs": set(), "techs": []})
        f["subs"].add(sub)
        f["techs"].append(f"{tid} ({cov[tid]['name']})")

    if fmt == "md":
        o = [f"# Rapport de conformité — {scope.engagement_id}\n",
             f"> Cadre : {framework} · SYNDRAKON · confidentiel\n",
             f"\n- Findings : {total} · remédiation prête : {remediated} ({cov_pct}%)",
             f"- Violations de périmètre bloquées : {len(scope.violations)}",
             "\n## Couverture des contrôles (ATT&CK → CSF)"]
        for fid, d in sorted(funcs.items()):
            o.append(f"- **{fid} {d['name']}** : {', '.join(sorted(d['subs']))}")
        o.append("\n## Plan de remédiation priorisé")
        o += [f"- **{p}** — {a}" for p, a in contextual_recommendations(graph, scope)]
        return "\n".join(o)

    func_rows = "".join(
        f"<tr><td><b>{fid}</b> {_esc(d['name'])}</td>"
        f"<td>{_esc('; '.join(sorted(d['subs'])))}</td>"
        f"<td class=mono>{_esc(', '.join(d['techs']))}</td></tr>"
        for fid, d in sorted(funcs.items())) or '<tr><td colspan=3 class=muted>Aucune technique observée.</td></tr>'
    sla_rows = "".join(
        f"<tr><td>{_sev_badge(f.severity)}</td><td>{_esc(f.title)}</td>"
        f"<td class=mono>{_esc(f.target)}</td><td>{_esc(f.status.value)}</td>"
        f"<td>{_sla_for(f.severity)}</td></tr>" for f in findings) \
        or '<tr><td colspan=5 class=muted>Aucun finding.</td></tr>'
    body = f"""
 <section><h2>Attestation de périmètre</h2>
  <div class=kv>
   <div>Engagement</div><div class=mono>{_esc(scope.engagement_id)}</div>
   <div>Périmètre autorisé</div><div class=mono>{_esc(', '.join(scope.allow) or '—')}</div>
   <div>Exclusions</div><div class=mono>{_esc(', '.join(scope.deny) or '—')}</div>
   <div>Violations bloquées</div><div>{len(scope.violations)} (garde-fou actif)</div>
   <div>Cadre de référence</div><div>{_esc(framework)}</div>
  </div></section>
 <section><h2>Posture</h2>
  <div class=cards>
   <div class=card><div class=v>{total}</div><div class=l>Findings</div></div>
   <div class=card><div class=v style=color:var(--sdk-critical)>{sev['critical']}</div><div class=l>Critiques</div></div>
   <div class=card><div class=v style=color:var(--sdk-high)>{sev['high']}</div><div class=l>Élevés</div></div>
   <div class=card><div class=v>{remediated}</div><div class=l>Remédiation prête</div></div>
   <div class=card><div class=v>{cov_pct}%</div><div class=l>Couverture correctifs</div></div>
  </div></section>
 <section><h2>Couverture des contrôles — ATT&CK → {_esc(framework)}</h2>
  <table><thead><tr><th>Fonction CSF</th><th>Sous-catégories</th><th>Techniques observées</th></tr></thead>
   <tbody>{func_rows}</tbody></table></section>
 <section><h2>Findings vs SLA</h2>
  <table><thead><tr><th>Sév.</th><th>Vulnérabilité</th><th>Cible</th><th>Statut</th><th>SLA</th></tr></thead>
   <tbody>{sla_rows}</tbody></table></section>
 <section><h2>Plan de remédiation priorisé</h2>
  <table><thead><tr><th>Priorité</th><th>Action</th></tr></thead><tbody>
  {''.join(f'<tr><td><b>{_esc(p)}</b></td><td>{_esc(a)}</td></tr>' for p, a in contextual_recommendations(graph, scope))}
  </tbody></table></section>
 <section><h2>Déclaration</h2>
  <p class=muted>Ce document présente la posture de conformité dérivée de l'engagement, mappée sur
  {_esc(framework)} à partir des techniques MITRE ATT&CK observées. Il constitue une aide à la
  décision et doit être validé par le RSSI / l'auditeur avant usage réglementaire.</p></section>"""
    return _shell(title="Rapport de conformité", subtitle=f"{scope.engagement_id} · {framework}",
                  kind_label="Conformité", body=body, brand=brand)


def _sla_for(sev: Severity) -> str:
    return {Severity.CRITICAL: "7 j", Severity.HIGH: "30 j", Severity.MEDIUM: "90 j",
            Severity.LOW: "180 j", Severity.INFO: "—"}[sev]


# MITRE ATT&CK technique observée → contrôle concret recommandé.
_TECH_CONTROL = {
    "T1190": "durcir et corriger le service exposé (patch, requêtes paramétrées, WAF devant l'application)",
    "T1552.005": "forcer IMDSv2 et filtrer l'accès sortant vers l'API de métadonnées (169.254.169.254)",
    "T1552.001": "révoquer et faire tourner les secrets exposés, les stocker en coffre et activer le scan de secrets en CI",
    "T1595": "réduire la surface exposée et appliquer rate-limiting + durcissement des bannières",
    "T1572": "segmenter le réseau et inspecter le trafic sortant pour couper le tunneling",
    "T1021": "imposer le MFA et restreindre les services distants (RDP/SSH) aux comptes nécessaires",
    "T1071.001": "détecter les balises C2 et filtrer le DNS/HTTP sortant",
    "T1059": "restreindre les interpréteurs et journaliser la création de processus (Sysmon, AppLocker/WDAC)",
    "T1055": "déployer un EDR avec protection mémoire contre l'injection de processus",
}


def contextual_recommendations(graph: AttackSurfaceGraph, scope: Scope) -> list[tuple[str, str]]:
    """Recommandations priorisées dérivées des findings réels de l'engagement.

    Chaque engagement produit des recommandations distinctes : vulnérabilités
    nommées avec leur cible/CVSS/SLA, techniques ATT&CK réellement observées,
    couverture de remédiation et état du périmètre. Rien de générique.
    """
    findings = _sorted_findings(graph)
    recs: list[tuple[str, str]] = []

    # P1 — vulnérabilités critiques/élevées nommées (cible, CVSS, contrôle)
    urgent = [f for f in findings if f.severity >= Severity.HIGH
              and f.status != FindingStatus.FALSE_POSITIVE]
    cited: set[str] = set()
    for f in urgent[:3]:
        tech = technique_for_finding(f)
        cvss = f" · CVSS {f.cvss}" if f.cvss else ""
        ctl = _TECH_CONTROL.get(tech[0]) if tech else None
        if tech:
            cited.add(tech[0])
        extra = f" — {ctl}" if ctl else ""
        recs.append((f"P1 · SLA {_sla_for(f.severity)}",
                     f"Corriger « {f.title} » sur {f.target}{cvss}{extra}."))

    # P2 — techniques ATT&CK observées non déjà couvertes par un P1
    cov = attack_coverage(graph)
    for tid in sorted(cov):
        if tid in cited:
            continue
        ctl = _TECH_CONTROL.get(tid)
        if ctl:
            recs.append(("P2 · Détection & durcissement",
                         f"{tid} ({cov[tid]['name']}) observé : {ctl}."))

    # P2 — couverture de remédiation
    total = len(findings)
    remediated = sum(1 for f in findings
                     if f.status in (FindingStatus.REMEDIATION_READY, FindingStatus.FALSE_POSITIVE))
    if total and remediated < total:
        pct = round(100 * remediated / total)
        recs.append(("P2 · Suivi",
                     f"Clôturer le backlog de remédiation : {remediated}/{total} findings traités ({pct}%)."))

    # P3 — gouvernance du périmètre
    if scope.violations:
        recs.append(("P3 · Gouvernance",
                     f"{len(scope.violations)} tentative(s) hors périmètre bloquée(s) par le garde-fou — "
                     "revalider le périmètre autorisé avec le commanditaire."))

    if not recs:
        recs.append(("Posture saine",
                     "Aucun finding exploitable : maintenir la surveillance et rejouer les détections "
                     "(boucle purple) pour confirmer l'absence d'angle mort."))
    else:
        recs.append(("P3 · Durable",
                     "Versionner les règles de détection fournies (Sigma/YARA) et les intégrer au "
                     "pipeline de détection-as-code (CI) pour prévenir la régression."))
    return recs


# ----------------------------------------------------------------------------
# 3) Synthèse exécutive
# ----------------------------------------------------------------------------
def executive_summary(graph: AttackSurfaceGraph, scope: Scope, *, brand=None, fmt: str = "html") -> str:
    counts = graph.counts()
    sev = counts["severity"]
    findings = _sorted_findings(graph)
    top = findings[:5]
    posture = ("CRITIQUE" if sev["critical"] else "À RISQUE" if sev["high"]
               else "MODÉRÉE" if sev["medium"] else "SAINE")
    recs = contextual_recommendations(graph, scope)
    if fmt == "md":
        o = [f"# Synthèse exécutive — {scope.engagement_id}\n",
             f"\n**Posture : {posture}** · {counts['findings']} findings "
             f"(🔴 {sev['critical']} · 🟠 {sev['high']})\n", "\n## Risques prioritaires"]
        o += [f"- {_SEV_FR[f.severity]} — {f.title} (`{f.target}`)" for f in top] or ["- aucun"]
        o.append("\n## Recommandations")
        o += [f"- **{p}** — {a}" for p, a in recs]
        return "\n".join(o)
    top_rows = "".join(
        f"<tr><td>{_sev_badge(f.severity)}</td><td>{_esc(f.title)}</td>"
        f"<td class=mono>{_esc(f.target)}</td></tr>" for f in top) \
        or '<tr><td colspan=3 class=muted>Aucun risque majeur.</td></tr>'
    body = f"""
 <section><div class=box><div class=verdict>Posture de sécurité : <b>{posture}</b></div>
   <p class=muted>{counts['findings']} findings sur {counts['assets']} actifs ·
   {sev['critical']} critiques, {sev['high']} élevés · {len(scope.violations)} tentatives hors périmètre bloquées.</p></div></section>
 <section><h2>Risques prioritaires</h2>
  <table><thead><tr><th>Sév.</th><th>Risque</th><th>Cible</th></tr></thead><tbody>{top_rows}</tbody></table></section>
 <section><h2>Recommandations</h2>
  <table><thead><tr><th>Priorité</th><th>Action</th></tr></thead><tbody>
  {''.join(f'<tr><td><b>{_esc(p)}</b></td><td>{_esc(a)}</td></tr>' for p, a in recs)}
  </tbody></table></section>"""
    return _shell(title="Synthèse exécutive", subtitle=scope.engagement_id,
                  kind_label="Direction", body=body, brand=brand)


# ----------------------------------------------------------------------------
# 4) Rapport d'engagement (thème commun amélioré) — HTML
# ----------------------------------------------------------------------------
def engagement_report(graph: AttackSurfaceGraph, scope: Scope, *, brand=None) -> str:
    counts = graph.counts()
    sev = counts["severity"]
    cov = attack_coverage(graph)
    rows = []
    for f in _sorted_findings(graph):
        tech = technique_for_finding(f)
        attck = tech[0] if tech else "—"
        ev = (f.evidence or "").strip()
        ev = (ev[:400] + "…") if len(ev) > 400 else ev
        rows.append(
            f"<tr><td>{_sev_badge(f.severity)}</td><td>{_esc(f.title)}"
            + (f'<div class="muted mono" style="margin-top:4px">{_esc(ev)}</div>' if ev else "")
            + f"</td><td class=mono>{_esc(f.target)}</td><td class=mono>{_esc(f.source)}</td>"
            f"<td>{attck}</td><td>{f.cvss or '—'}</td><td>{_esc(f.status.value)}</td></tr>")
    cov_html = "".join(f"<span class=chip>{t} · {_esc(cov[t]['name'])}</span>" for t in sorted(cov)) \
        or '<span class=muted>—</span>'
    body = f"""
 <section><div class=cards>
  <div class=card><div class=v>{counts['assets']}</div><div class=l>Actifs</div></div>
  <div class=card><div class=v style=color:var(--sdk-critical)>{sev['critical']}</div><div class=l>Critiques</div></div>
  <div class=card><div class=v style=color:var(--sdk-high)>{sev['high']}</div><div class=l>Élevés</div></div>
  <div class=card><div class=v style=color:var(--sdk-medium)>{sev['medium']}</div><div class=l>Moyens</div></div>
  <div class=card><div class=v>{counts['findings']}</div><div class=l>Findings</div></div>
 </div></section>
 <section><h2>Couverture MITRE ATT&CK</h2><div>{cov_html}</div></section>
 <section><h2>Findings</h2>
  <table><thead><tr><th>Sév.</th><th>Vulnérabilité</th><th>Cible</th><th>Moteur</th><th>ATT&CK</th><th>CVSS</th><th>Statut</th></tr></thead>
   <tbody>{''.join(rows) or '<tr><td colspan=7 class=muted>Aucun finding.</td></tr>'}</tbody></table></section>
 <section><h2>Recommandations priorisées</h2>
  <table><thead><tr><th>Priorité</th><th>Action</th></tr></thead><tbody>
  {''.join(f'<tr><td><b>{_esc(p)}</b></td><td>{_esc(a)}</td></tr>' for p, a in contextual_recommendations(graph, scope))}
  </tbody></table></section>"""
    return _shell(title="Rapport d'engagement", subtitle=scope.engagement_id,
                  kind_label="Engagement", body=body, brand=brand)


def render_doc(kind: str, graph: AttackSurfaceGraph, scope: Scope, *, brand=None,
               fmt: str = "html") -> str:
    if kind == "compliance":
        return compliance_report(graph, scope, brand=brand, fmt=fmt)
    if kind == "executive":
        return executive_summary(graph, scope, brand=brand, fmt=fmt)
    if kind == "engagement" and fmt == "html":
        return engagement_report(graph, scope, brand=brand)
    from .reporting import render
    return render(graph, scope, fmt)


# --------------------------------------------------------------------------- #
#  Rapport générique de procédure BTL2 (contexte + exécution + workflow)            #
# --------------------------------------------------------------------------- #
def _lab_results_html(kind: str, res: dict) -> str:
    if res.get("error"):
        return f"<div class=box><b>Erreur :</b> {_esc(res['error'])}</div>"
    if kind == "malware":
        sc = res.get("scoring") or {}
        inds = sc.get("indicators") or []
        sev = str(res.get("severity", "INFO"))
        rows = "".join(
            f"<tr><td><b>{_esc(i.get('name', ''))}</b></td>"
            f"<td class=mono>{_esc(i.get('evidence', ''))}</td>"
            f"<td class=mono>{_esc(i.get('attack', '—'))}</td>"
            f"<td>{_esc(i.get('explanation', ''))}</td></tr>" for i in inds)
        tbl = (f"<table><thead><tr><th>Indicateur</th><th>Preuve</th><th>ATT&CK</th>"
               f"<th>Explication</th></tr></thead><tbody>{rows}</tbody></table>"
               if inds else "<p class=muted>Aucun indicateur (échantillon inerte/bénin).</p>")
        return (f"<div class=verdict>Verdict : <span class='sev {sev.lower()}'>{sev}</span> "
                f"<span class=muted>type {_esc(res.get('type', ''))} · "
                f"score {sc.get('score', 0)} · {_esc(sc.get('confidence', ''))}</span></div>"
                f"<p class=muted>{_esc(sc.get('rationale', ''))}</p>{tbl}")
    if kind == "defense":
        f = res.get("findings")
        if f is None:
            return f"<p class=muted>{_esc(res.get('note', ''))}</p>"
        if not f:
            return "<p class=muted>Aucune détection sur cette entrée.</p>"
        rows = "".join(
            f"<tr><td><b>{_esc(x['title'])}</b></td>"
            f"<td><span class='sev {str(x['severity']).lower()}'>{_esc(x['severity'])}</span></td>"
            f"<td class=mono>{_esc(x.get('technique', '—'))}</td>"
            f"<td class=mono>{_esc(x.get('detail', ''))}</td></tr>" for x in f)
        return (f"<table><thead><tr><th>Détection</th><th>Sévérité</th><th>ATT&CK</th>"
                f"<th>Détail</th></tr></thead><tbody>{rows}</tbody></table>")
    if kind == "beacons":
        rows = res.get("rows") or []
        tr = "".join(
            f"<tr><td class=mono>{_esc(b['src'])}</td><td class=mono>{_esc(b['dst'])}</td>"
            f"<td>{b['interval_s']}s</td><td>{b['jitter']}</td><td>{b['score']}</td></tr>" for b in rows)
        nb = sum(1 for b in rows if b.get("is_beacon"))
        return (f"<p>{nb} balise(s) détectée(s) sur {len(rows)} flux.</p>"
                f"<table><thead><tr><th>Source</th><th>Destination</th><th>Intervalle</th>"
                f"<th>Jitter</th><th>Score</th></tr></thead><tbody>{tr}</tbody></table>")
    if kind == "siem":
        s = res.get("siem") or {}
        evs = s.get("events") or []
        tr = "".join(
            "<tr><td class=mono>{}</td><td class=mono>{}</td></tr>".format(
                _esc(e.get("source", "")),
                _esc(" · ".join(f"{k}={v}" for k, v in e.items() if k != "source")))
            for e in evs)
        return (f"<p>{s.get('count', 0)} événement(s) correspondant(s).</p>"
                f"<table><thead><tr><th>Source</th><th>Champs</th></tr></thead>"
                f"<tbody>{tr}</tbody></table>")
    if kind == "scan":
        return (f"<div class=box><p>{_esc(res.get('note', ''))}</p>"
                f"<pre>{_esc(res.get('command', ''))}</pre></div>")
    return f"<pre>{_esc(str(res)[:600])}</pre>"


def _lab_workflow_html(wf: dict | None) -> str:
    if not wf or wf.get("error"):
        return ""
    ph = "".join(
        f"<tr><td>{_esc(p['phase'])}</td>"
        f"<td><span class='sev {'low' if p.get('status') == 'done' else 'medium'}'>"
        f"{_esc(p.get('status', ''))}</span></td>"
        f"<td class=muted>{_esc(p.get('summary', ''))}</td></tr>" for p in wf.get("phases", []))
    rp = "".join(
        f"<tr><td><b>{_esc(s['phase'])}</b></td><td>{_esc(s['action'])}</td></tr>"
        for s in wf.get("response", []))
    det = wf.get("detections", {}) or {}
    extra = ""
    if det.get("yara"):
        extra += f"<h3>Règle YARA générée</h3><pre>{_esc(det['yara'])}</pre>"
    if det.get("sigma"):
        extra += f"<h3>Règle Sigma</h3><pre>{_esc(det['sigma'])}</pre>"
    v = wf.get("verdict", {}) or {}
    cl = wf.get("classification", {}) or {}
    head = (f"<div class=verdict>Verdict workflow : "
            f"<span class='sev {str(v.get('severity', 'INFO')).lower()}'>"
            f"{_esc(str(v.get('severity', '')))}</span> "
            f"<span class=muted>{_esc(cl.get('family', ''))}</span></div>") if v else ""
    return (f"<h2>Workflow SOC</h2>{head}"
            f"<h3>Phases</h3><table><thead><tr><th>Phase</th><th>Statut</th>"
            f"<th>Résumé</th></tr></thead><tbody>{ph}</tbody></table>"
            f"<h3>Réponse (PICERL)</h3><table><tbody>{rp}</tbody></table>{extra}")


def lab_report_html(lab: dict, res: dict, wf: dict | None = None, *, brand=None) -> str:
    """Rapport HTML d'une procédure BTL2 : contexte + résultats d'exécution + workflow SOC."""
    n = lab["n"]
    ctx = (f"<h2>Contexte de la procédure</h2><div class=kv>"
           f"<div>Domaine</div><div>{_esc(lab.get('domain', ''))}</div>"
           f"<div>Module</div><div>{_esc(lab.get('module', ''))}</div>"
           f"<div>ATT&CK</div><div class=mono>{_esc(lab.get('attack', ''))}</div>"
           f"<div>Objectif</div><div>{_esc(lab.get('objective', ''))}</div>"
           f"<div>Compétence</div><div>{_esc(lab.get('learn', ''))}</div>"
           f"<div>Entrée</div><div class=mono>{_esc(res.get('input', '—'))}</div>"
           f"<div>Commande</div><div class=mono>{_esc(lab.get('command', ''))}</div></div>")
    from .labs import lab_steps
    steps = lab.get("steps") or lab_steps(lab)
    steps_html = ("<h2>Étapes de la procédure</h2><ol>"
                  + "".join(f"<li>{_esc(s)}</li>" for s in steps) + "</ol>") if steps else ""
    dyn = res.get("dynamic") or (wf or {}).get("dynamic")
    body = (ctx + steps_html + "<h2>Résultats d'exécution</h2>"
            + _lab_results_html(lab.get("kind", ""), res)
            + _dynamic_section_html(dyn) + _lab_workflow_html(wf))
    return _shell(title=f"Procédure {n:02d} — {lab.get('title', '')}",
                  subtitle=f"Procédure {n:02d} · {lab.get('domain', '')} · {lab.get('module', '')}",
                  kind_label="Rapport de procédure BTL2", body=body, brand=brand)


def _dynamic_section_html(dyn: dict | None) -> str:
    """Section « Comportement dynamique (sandbox) » pour les rapports."""
    if not dyn or not dyn.get("available"):
        return ""
    net = dyn.get("network", {}) or {}
    procs = "".join(
        f"<tr><td class=mono>{_esc(str(p.get('pid', '')))}</td><td>{_esc(p.get('name', ''))}</td>"
        f"<td class=mono style=font-size:11px>{_esc(p.get('command', ''))}</td>"
        f"<td class=mono>{_esc(str(p.get('parent', '')))}</td></tr>" for p in dyn.get("processes", []))
    netrows = ""
    for v in net.get("hosts", []):
        netrows += f"<tr><td>IP</td><td class=mono>{_esc(str(v))}</td></tr>"
    for v in net.get("dns", []):
        netrows += f"<tr><td>Domaine</td><td class=mono>{_esc(str(v))}</td></tr>"
    for h in net.get("http", []):
        netrows += f"<tr><td>HTTP</td><td class=mono>{_esc(h.get('uri', '') if isinstance(h, dict) else str(h))}</td></tr>"
    sigs = "".join(
        f"<tr><td><b>{_esc(s.get('name', ''))}</b></td>"
        f"<td><span class='sev {str(s.get('severity', 'INFO')).lower()}'>{_esc(s.get('severity', ''))}</span></td>"
        f"<td class=mono>{_esc(', '.join(s.get('attack', [])) or '—')}</td></tr>" for s in dyn.get("signatures", []))
    beh = "".join(f"<span class=chip>{_esc(b)}</span>" for b in dyn.get("behaviors", []))
    return f"""<section><h2>Comportement dynamique (sandbox)</h2>
  <p class=muted style=font-size:12px>Détonation ingérée depuis « {_esc(dyn.get('sandbox', 'sandbox'))} »
   · {dyn.get('duration_s', 0)} s · comportements : {beh or '<span class=muted>—</span>'}</p>
  <h3>Processus</h3>
  <table><thead><tr><th>PID</th><th>Processus</th><th>Ligne de commande</th><th>Parent</th></tr></thead>
   <tbody>{procs or '<tr><td colspan=4 class=muted>Aucun processus.</td></tr>'}</tbody></table>
  <h3>Réseau observé</h3>
  <table><thead><tr><th>Type</th><th>Valeur</th></tr></thead>
   <tbody>{netrows or '<tr><td colspan=2 class=muted>Aucun trafic.</td></tr>'}</tbody></table>
  <h3>Signatures sandbox</h3>
  <table><thead><tr><th>Signature</th><th>Sévérité</th><th>ATT&CK</th></tr></thead>
   <tbody>{sigs or '<tr><td colspan=3 class=muted>Aucune signature.</td></tr>'}</tbody></table></section>"""


# --------------------------------------------------------------------------- #
#  Rapport de chasse (Threat Hunting) — aligné PEAK / TaHiTI / MITRE ATT&CK    #
# --------------------------------------------------------------------------- #
_HUNT_KINDS = ("defense", "beacons", "siem")
_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
_TACTIC = {
    "T1036": "Defense Evasion", "T1204": "Execution", "T1057": "Discovery",
    "T1547": "Persistence", "T1543": "Persistence", "T1053": "Persistence",
    "T1546": "Persistence", "T1098": "Persistence", "T1136": "Persistence",
    "T1548": "Privilege Escalation", "T1110": "Credential Access", "T1003": "Credential Access",
    "T1552": "Credential Access", "T1071": "Command and Control", "T1572": "Command and Control",
    "T1059": "Execution", "T1055": "Defense Evasion", "T1562": "Defense Evasion",
    "T1070": "Defense Evasion", "T1021": "Lateral Movement", "T1046": "Discovery", "T1082": "Discovery",
}


def _tactic_for(tech: str) -> str:
    return _TACTIC.get((tech or "").split(".")[0], "—")


def _hunt_findings(res: dict) -> list[tuple]:
    """Normalise les résultats d'une chasse en (sévérité, titre, technique, détail)."""
    k = res.get("kind")
    if res.get("findings") is not None:
        return [(f.get("severity", "INFO"), f.get("title", ""), f.get("technique", ""),
                 f.get("detail", "") or "") for f in res["findings"]]
    if k == "beacons":
        out = []
        for b in res.get("rows", []):
            beac = b.get("is_beacon")
            out.append(("HIGH" if beac else "LOW",
                        ("Balise C2 probable : " if beac else "Flux périodique : ") + str(b.get("dst", "")),
                        "T1071.001",
                        f"intervalle={b.get('interval_s')}s · gigue={b.get('jitter')} · score={b.get('score')}"))
        return out
    if k == "siem":
        s = res.get("siem") or {}
        return [("INFO", "Événements correspondant à la recherche", "",
                 f"{s.get('count', 0)} résultat(s)")]
    return []


def _hunt_metrics(findings: list[tuple]) -> dict:
    by_sev = {s: 0 for s in _SEV_RANK}
    techs: dict[str, int] = {}
    for sev, _t, tech, _d in findings:
        by_sev[sev] = by_sev.get(sev, 0) + 1
        if tech:
            techs[tech] = techs.get(tech, 0) + 1
    return {"total": len(findings), "by_sev": by_sev, "techniques": techs}


def _hunt_exec_summary(lab: dict, findings: list[tuple], m: dict) -> str:
    crit = m["by_sev"].get("CRITICAL", 0) + m["by_sev"].get("HIGH", 0)
    verdict = ("Aucune anomalie significative." if not findings else
               (f"{crit} détection(s) à sévérité élevée ou critique" if crit else
                f"{m['total']} signal(s) de faible sévérité") + " sur le périmètre de la chasse.")
    top = sorted(findings, key=lambda f: -_SEV_RANK.get(f[0], 0))[:3]
    bullets = "".join(f"<li><span class='sev {s.lower()}'>{s}</span> {_esc(t)} "
                      f"<span class=muted>({_esc(tech) or '—'})</span></li>" for s, t, tech, _ in top)
    ntac = len({_tactic_for(t) for t in m["techniques"]} - {"—"})
    return (f"<p>{_esc(verdict)} La chasse couvre <b>{len(m['techniques'])} technique(s)</b> "
            f"ATT&CK sur <b>{ntac} tactique(s)</b>.</p>"
            + (f"<p class=muted>Signaux prioritaires :</p><ul>{bullets}</ul>" if bullets else ""))


def _hunt_metrics_html(m: dict) -> str:
    cells = ""
    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        cells += (f"<td style='text-align:center'><span class='sev {s.lower()}'>{s}</span>"
                  f"<div style='font-size:20px;font-weight:700;margin-top:4px'>{m['by_sev'].get(s, 0)}</div></td>")
    return (f"<table><thead><tr><th>Critique</th><th>Élevée</th><th>Moyenne</th><th>Faible</th>"
            f"<th>Info</th></tr></thead><tbody><tr>{cells}</tr></tbody></table>"
            f"<p class=muted>Total : {m['total']} détection(s).</p>")


def _hunt_attack_html(m: dict) -> str:
    if not m["techniques"]:
        return "<p class=muted>Aucune technique ATT&CK rattachée.</p>"
    rows = "".join(
        f"<tr><td>{_esc(_tactic_for(t))}</td><td class=mono>{_esc(t)}</td>"
        f"<td style='text-align:center'>{c}</td></tr>"
        for t, c in sorted(m["techniques"].items(), key=lambda x: _tactic_for(x[0])))
    return (f"<table><thead><tr><th>Tactique</th><th>Technique</th><th>Occurrences</th>"
            f"</tr></thead><tbody>{rows}</tbody></table>")


def _hunt_methodology_html() -> str:
    peak = [("Prepare (Préparer)", "Hypothèse, périmètre, sources de données identifiés"),
            ("Execute (Exécuter)", "Chasse menée sur la télémétrie (SYNDRAKON)"),
            ("Act (Agir & capitaliser)", "Qualification, cartographie ATT&CK, détections durables")]
    tahiti = [("Initiate", "Déclencheur : renseignement / hypothèse / TTP"),
              ("Hunt", "Investigation guidée par ATT&CK et les IOC/TTP"),
              ("Finalize", "Rapport, détections, leçons & prochaines hypothèses")]
    def t(title, rows):
        body = "".join(f"<tr><td><b>{_esc(a)}</b></td><td>{_esc(b)}</td></tr>" for a, b in rows)
        return (f"<h3>{title}</h3><table><thead><tr><th>Phase</th><th>Contenu</th></tr></thead>"
                f"<tbody>{body}</tbody></table>")
    return t("Cadre PEAK", peak) + t("Méthodologie TaHiTI", tahiti)


def _hunt_sigma_html(findings: list[tuple]) -> str:
    from .defense.ruleset import rules_for
    techniques = [tech for _sev, _title, tech, _detail in findings if tech]
    rules = rules_for(techniques)
    if not rules:
        return "<p class=muted>Aucune règle de détection associée aux techniques observées.</p>"
    blocks = ["<p class=muted>Règles de détection prêtes pour la production "
              "(Sigma + YARA), à borner au périmètre (chemins, seuils) avant "
              "déploiement :</p>"]
    for r in rules:
        blocks.append(f"<h3>{_esc(r['technique'])} — Règle Sigma</h3>"
                      f"<pre>{_esc(r['sigma'])}</pre>")
        if r.get("yara"):
            blocks.append(f"<h3>{_esc(r['technique'])} — Règle YARA</h3>"
                          f"<pre>{_esc(r['yara'])}</pre>")
    return "".join(blocks)


def _hunt_reco_html(m: dict) -> str:
    recs = []
    if m["by_sev"].get("CRITICAL") or m["by_sev"].get("HIGH"):
        recs.append(("P1 — Immédiat", "Isoler les hôtes/comptes concernés, collecter les artefacts (Module 1) "
                     "et lancer la réponse à incident (NIST SP 800-61)."))
    if m["techniques"]:
        obs = ", ".join(sorted(m["techniques"]))
        ctl = next((_TECH_CONTROL[t] for t in sorted(m["techniques"]) if t in _TECH_CONTROL), None)
        extra = f" En durcissement ciblé : {ctl}." if ctl else ""
        recs.append(("P2 — Court terme", f"Déployer les règles Sigma + YARA (SIEM/EDR) pour {obs} et "
                     f"vérifier la couverture ATT&CK sur l'ensemble de la flotte (chasse à l'échelle).{extra}"))
    recs.append(("P3 — Durable", "Capitaliser : baseline des artefacts légitimes, règles versionnées, "
                 "et planification de la chasse en continu."))
    body = "".join(f"<tr><td><b>{_esc(p)}</b></td><td>{_esc(a)}</td></tr>" for p, a in recs)
    return f"<table><thead><tr><th>Priorité</th><th>Action</th></tr></thead><tbody>{body}</tbody></table>"


def hunt_report_html(lab: dict, res: dict, wf: dict | None = None, *, brand=None) -> str:
    """Rapport de chasse détaillé, aligné PEAK / TaHiTI / MITRE ATT&CK / Pyramid of Pain."""
    import uuid
    from datetime import UTC, datetime
    n = lab["n"]
    findings = _hunt_findings(res)
    m = _hunt_metrics(findings)
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    meta = (f"<div class=kv>"
            f"<div>Référence</div><div class=mono>HUNT-{uuid.uuid4().hex[:10].upper()}</div>"
            f"<div>Procédure</div><div>{n:02d} — {_esc(lab.get('title', ''))}</div>"
            f"<div>Domaine</div><div>{_esc(lab.get('domain', ''))} · {_esc(lab.get('module', ''))}</div>"
            f"<div>Source de données</div><div class=mono>{_esc(res.get('input', '—'))}</div>"
            f"<div>Généré le</div><div>{now}</div>"
            f"<div>Classification</div><div>TLP:AMBER — diffusion restreinte</div></div>")
    hypo = (f"<div class=box><b>Hypothèse de chasse.</b> {_esc(lab.get('learn', ''))}<br>"
            f"<span class=muted>{_esc(lab.get('objective', ''))}</span></div>")
    pyramid = ("<div class=box>Les signaux comportementaux (TTP) de cette chasse se situent en haut "
               "de la <b>Pyramid of Pain</b> : ils imposent à l'adversaire un coût de contournement élevé, "
               "bien supérieur à un simple changement d'IP ou de hash.</div>")
    fp = ("<p class=muted>Toute détection doit être confrontée à une baseline de l'état normal. "
          "Certains signaux (outils légitimes, services d'administration, trafic de mise à jour) "
          "sont des faux positifs attendus : les exclure explicitement avant de conclure.</p>")
    body = ("<h2>1. Résumé exécutif</h2>" + _hunt_exec_summary(lab, findings, m)
            + "<h2>2. Métadonnées de la chasse</h2>" + meta
            + "<h2>3. Méthodologie</h2>" + _hunt_methodology_html()
            + "<h2>4. Hypothèse &amp; périmètre</h2>" + hypo
            + "<h2>5. Résultats de la chasse</h2>" + _lab_results_html(lab.get("kind", ""), res)
            + "<h2>6. Couverture MITRE ATT&CK</h2>" + _hunt_attack_html(m)
            + "<h2>7. Métriques</h2>" + _hunt_metrics_html(m)
            + "<h2>8. Pyramid of Pain</h2>" + pyramid
            + "<h2>9. Faux positifs &amp; réglage</h2>" + fp
            + "<h2>10. Règles de détection — Sigma &amp; YARA (prêtes production)</h2>" + _hunt_sigma_html(findings)
            + "<h2>11. Recommandations priorisées</h2>" + _hunt_reco_html(m)
            + "<h2>12. Leçons &amp; prochaines hypothèses</h2>"
            + "<ul><li>Documenter les faux positifs écartés pour affiner la prochaine itération.</li>"
            + "<li>Étendre la chasse aux hôtes voisins et aux sources de données corrélées.</li>"
            + "<li>Versionner les règles Sigma &amp; YARA fournies et les intégrer au pipeline de détection-as-code (CI).</li></ul>")
    return _shell(title=f"Rapport de chasse — Procédure {n:02d}",
                  subtitle=f"Threat Hunting · {_esc(lab.get('module', ''))} · {len(findings)} détection(s)",
                  kind_label="Rapport de chasse (Threat Hunting)", body=body, brand=brand)


def report_for(lab: dict, res: dict, wf: dict | None = None, *, brand=None) -> str:
    """Choisit le bon rapport : chasse détaillée pour le Threat Hunting, générique sinon."""
    if lab.get("kind") in _HUNT_KINDS:
        return hunt_report_html(lab, res, wf, brand=brand)
    return lab_report_html(lab, res, wf, brand=brand)
