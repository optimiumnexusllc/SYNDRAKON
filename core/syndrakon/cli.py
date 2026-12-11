"""
SYNDRAKON command-line entrypoint.

    syndrakon check                       # environment, engines & local-model health
    syndrakon tools                       # list the unified tool catalog
    syndrakon run --objective "..."       # run an authorized engagement
    syndrakon report [--format md|json]   # show the latest engagement report
    syndrakon serve                       # launch the console API
    syndrakon mcp                         # expose the unified tools over MCP (stdio)

Everything runs against the local model configured in config/syndrakon.yaml.
"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from . import __version__, reporting
from .config import Settings
from .orchestrator import Orchestrator


def _hdr() -> None:
    print(f"SYNDRAKON v{__version__} — Unified Autonomous Offensive Intelligence")
    print("Authorized engagements only. Targets must be in the configured scope.\n")


def _ok(fn) -> bool:
    try:
        return bool(fn())
    except Exception:
        return False


def cmd_check(s: Settings) -> int:
    excl = " (AGPL engines excluded)" if s.profile == "no-agpl" else ""
    print(f"Profile    : {s.profile}{excl}")
    print(f"Engagement : {s.scope.engagement_id}")
    print(f"Scope allow: {s.scope.allow or '(empty!)'}")
    print(f"Scope deny : {s.scope.deny}")
    print(f"Model      : {s.provider.name} · {s.provider.model} · healthy={_ok(s.provider.health)}")
    print(f"Approvals  : gate at risk >= {s.approvals.auto_below.name}")
    print("Engines    :")
    for a in s.adapters:
        up = "UP" if _ok(a.available) else ".."
        print(f"   - {a.label:7s} {up:3s} caps={a.capabilities.name}")
    if not s.scope.allow:
        print("\n! No scope configured — refusing to run. Edit config/syndrakon.yaml.")
        return 2
    return 0


def _doctor_rows(*, py, scope_allow, model_ok, engines_up, engines_total,
                 env_text, has_docker, users_yaml, cfg_ok, brand_ok):
    """Pure preflight evaluation → list of (level, name, detail). Testable."""
    rows = [
        ("ok" if py >= (3, 11) else "fail", "Python",
         f"{py[0]}.{py[1]} (>=3.11 requis)"),
        ("ok" if cfg_ok else "warn", "Config engagement",
         "config/syndrakon.yaml" if cfg_ok else "absent — copiez l'exemple"),
        ("ok" if brand_ok else "warn", "Config white-label",
         "config/branding.yaml" if brand_ok else "absent — copiez l'exemple"),
        ("ok" if scope_allow else "fail", "Périmètre",
         f"{len(scope_allow)} règle(s)" if scope_allow
         else "VIDE — la plateforme refusera de démarrer"),
        ("ok" if model_ok else "warn", "Modèle local",
         "joignable" if model_ok else "injoignable (Ollama/vLLM démarré ?)"),
        ("ok" if engines_up else "warn", "Moteurs",
         f"{engines_up}/{engines_total} UP" if engines_total else "aucun configuré"),
        ("ok" if has_docker else "warn", "Docker",
         "présent" if has_docker else "absent (requis pour la pile compose)"),
        ("warn" if (env_text and "change-me" in env_text) else "ok", "Secrets",
         "mots de passe par défaut 'change-me' — régénérez (./install.sh)"
         if (env_text and "change-me" in env_text) else "pas de secret par défaut"),
        ("ok" if users_yaml else "info", "Auth/RBAC",
         "active (config/users.yaml)" if users_yaml
         else "ouverte en localhost (pas de users.yaml)"),
    ]
    return rows


def _doctor_exit(rows) -> int:
    return 1 if any(lvl == "fail" for lvl, _, _ in rows) else 0


def cmd_doctor(s: Settings, tools: bool = False) -> int:
    import shutil
    if tools:
        return _doctor_tools()
    root = Path.cwd()
    envp = root / ".env"
    rows = _doctor_rows(
        py=sys.version_info[:2],
        scope_allow=s.scope.allow,
        model_ok=_ok(s.provider.health),
        engines_up=sum(1 for a in s.adapters if _ok(a.available)),
        engines_total=len(s.adapters),
        env_text=envp.read_text() if envp.exists() else None,
        has_docker=shutil.which("docker") is not None,
        users_yaml=(root / "config" / "users.yaml").exists(),
        cfg_ok=(root / "config" / "syndrakon.yaml").exists(),
        brand_ok=(root / "config" / "branding.yaml").exists(),
    )
    glyph = {"ok": ("1;32", "✓"), "warn": ("1;33", "!"),
             "info": ("1;36", "·"), "fail": ("1;31", "✗")}
    print("Préflight (doctor) :\n")
    for lvl, name, detail in rows:
        col, g = glyph[lvl]
        print(f"   \033[{col}m{g}\033[0m {name:20s} {detail}")
    code = _doctor_exit(rows)
    if code:
        print("\n\033[1;31m✗ préflight échoué — corrigez les points ✗ avant de lancer.\033[0m")
    else:
        print("\n\033[1;32m✓ préflight OK — prêt (syndrakon run / serve).\033[0m")
    return code


def _doctor_tools() -> int:
    from .provision import PER_LAB, tool_status
    rows = tool_status()
    print("Outillage externe des procédures (PATH) :\n")
    cur = None
    for dom, name, ok, role in rows:
        if dom != cur:
            print(f"  [{dom}]")
            cur = dom
        g = "\033[1;32m✓\033[0m" if ok else "\033[1;33m✗\033[0m"
        print(f"     {g} {name:12s} {role}")
    miss = [n for _, n, ok, _ in rows if not ok]
    print(f"\n  par procédure (installés dans leur procédure) : {', '.join(PER_LAB)}")
    if miss:
        print(f"\n\033[1;33m! {len(miss)} outil(s) absent(s) : {', '.join(miss)}\033[0m")
        print("  → provisionnez-les :  sudo ./deploy/provision/tools.sh   "
              "(ou ./install.sh --with-tools)")
    else:
        print("\n\033[1;32m✓ tout l'outillage externe est présent.\033[0m")
    return 0


def cmd_analyze(path: str, out: str | None = None, dynamic: str | None = None) -> int:
    """Workflow SOC complet : écrit un dossier d'analyse (rapport + IOC + règles)."""
    import json as _json

    from . import reporting_docs
    from .defense.malware.workflow import build_workflow
    data = Path(path).read_bytes()
    dyn = _json.loads(Path(dynamic).read_text()) if dynamic else None
    wf = build_workflow(data, filename=Path(path).name, dynamic=dyn)
    d = Path(out) if out else Path(f"cases/{wf['chain_of_custody']['submission_id']}")
    d.mkdir(parents=True, exist_ok=True)
    (d / "report.html").write_text(reporting_docs.malware_workflow_report(wf), encoding="utf-8")
    (d / "analysis.json").write_text(
        _json.dumps(wf, default=str, ensure_ascii=False, indent=2), encoding="utf-8")
    (d / "iocs.stix.json").write_text(
        _json.dumps(wf["iocs"]["stix"], ensure_ascii=False, indent=2), encoding="utf-8")
    (d / "rule.yar").write_text(wf["detections"]["yara"], encoding="utf-8")
    if wf["detections"]["sigma"]:
        (d / "rule.sigma.yml").write_text(wf["detections"]["sigma"], encoding="utf-8")
    v = wf["verdict"]
    print(f"\n  Verdict : {v['severity']} (score {v['score']}, {v['confidence']})")
    print(f"  Famille : {wf['classification']['family']}")
    print(f"  Dossier SOC écrit : {d}/ (report.html · analysis.json · iocs.stix.json · rule.yar)")
    return 0


def cmd_labs(n: int | None = None) -> int:
    from .labs import by_domain, get
    if n is not None:
        lab = get(n)
        if not lab:
            print(f"procédure {n} introuvable (1–36)")
            return 1
        print(f"\n\033[1;35mPROCÉDURE {lab['n']:02d} — {lab['title']}\033[0m")
        print(f"  Domaine  : {lab['domain']} · Module : {lab['module']} · ATT&CK : {lab['attack']}")
        print(f"  Objectif : {lab['objective']}")
        print(f"  Compétence : {lab['learn']}")
        print(f"  Lancer   : \033[36m{lab['command']}\033[0m\n")
        return 0
    for dom, labs in by_domain().items():
        print(f"\n\033[1;36m{dom}\033[0m")
        for lab in labs:
            print(f"  {lab['n']:02d} · {lab['title']:42s} {lab['attack']}")
    print("\nDétail : syndrakon procedure <n>")
    return 0


def cmd_tools(s: Settings) -> int:
    from .tools.registry import ToolRegistry
    reg = ToolRegistry({a.name for a in s.adapters})
    print("Catalogue d'outils unifié :\n")
    for cat in reg.categories():
        print(f"  [{cat}]")
        for t in reg.by_category(cat):
            gate = " (approbation)" if t.requires_approval else ""
            print(f"    - {t.key:22s} {t.name}{gate}  → {', '.join(t.engines)}")
    return 0


def cmd_token() -> int:
    from .auth import AuthConfig, new_token
    cfg = AuthConfig.load()
    print(new_token())
    if not cfg.enabled:
        print("\n# Auth désactivée (pas de config/users.yaml). Pour l'activer, copiez")
        print("# config/users.example.yaml → config/users.yaml et collez ce token.")
    return 0


def cmd_brand() -> int:
    from .branding import load_brand
    b = load_brand()
    print(f"Produit  : {b.product_name}")
    print(f"Tagline  : {b.tagline}")
    print(f"Org      : {b.org}")
    print(f"Plasma   : {b.colors['cyan']} → {b.colors['violet']} → {b.colors['magenta']}")
    print(f"Logo     : {b.logo}")
    print("\nCSS (--root) servi sur /branding.css :\n")
    print(b.to_css())
    return 0


def cmd_appliance(out: str, preview: bool) -> int:
    from . import appliance as ap
    from .branding import load_brand
    b = load_brand()
    if preview:
        print(ap.motd(b))
        return 0
    d = Path(out)
    (d / "plymouth").mkdir(parents=True, exist_ok=True)
    (d / "grub").mkdir(parents=True, exist_ok=True)
    (d / "motd").write_text(ap.motd(b), encoding="utf-8")
    (d / "issue").write_text(ap.issue(b), encoding="utf-8")
    (d / "profile.d-syndrakon.sh").write_text(ap.bashrc_snippet(b), encoding="utf-8")
    pt = ap.plymouth_theme(b)
    slug = pt.pop("_slug")
    (d / "plymouth" / "slug").write_text(slug, encoding="utf-8")
    for name, content in pt.items():
        (d / "plymouth" / name).write_text(content, encoding="utf-8")
    defaults = ap.grub_defaults(b)
    (d / "grub" / "defaults.env").write_text(
        "\n".join(f"{k}={v}" for k, v in defaults.items()) + "\n", encoding="utf-8")
    for name, content in ap.grub_theme(b).items():
        (d / "grub" / name).write_text(content, encoding="utf-8")
    print(f"Artefacts de branding système générés dans {d}/ (marque : {b.product_name})")
    print("Installez-les avec : sudo deploy/appliance/apply-branding.sh --apply")
    return 0


def cmd_scan(scanner: str, target: str) -> int:
    from . import pipeline
    res, _ = pipeline.run_scan(scanner, target)
    if not res.available:
        print(f"{scanner} : {res.note}")
        return 2
    print(f"{scanner} → {target} : {len(res.findings)} finding(s)")
    for f in res.findings[:30]:
        print(f"   [{f.severity.name:8s}] {f.title}  ({f.target})")
    return 0


def cmd_malware(path: str, report: str | None = None, out: str | None = None,
                dynamic: str | None = None) -> int:
    import json as _json

    from .defense.malware import analyze
    data = Path(path).read_bytes()
    dyn = _json.loads(Path(dynamic).read_text()) if dynamic else None
    res = analyze(data, dynamic=dyn)
    t = res["triage"]
    if report:
        from . import reporting_docs
        doc = reporting_docs.malware_analysis_report(
            res, fmt=report, filename=Path(path).name)
        dest = Path(out) if out else Path(path).with_suffix(
            Path(path).suffix + (".report.html" if report == "html" else ".report.md"))
        dest.write_text(doc, encoding="utf-8")
        print(f"Rapport d'analyse BTL2 écrit : {dest}")
        return 0
    print(f"Fichier   : {path} ({t['size']} o)")
    print(f"Type      : {res['type']}")
    print(f"SHA256    : {t['sha256']}")
    print(f"Entropie  : {t['entropy']}")
    print(f"Sévérité  : {t['severity'].name if hasattr(t['severity'], 'name') else t['severity']}")
    if t["capabilities"]:
        print(f"Capacités : {', '.join(t['capabilities'])}")
    for key in ("pe", "pdf", "office"):
        if key in res:
            sub = {k: v for k, v in res[key].items()
                   if k in ("is_dotnet", "suspicious_apis", "constructs", "packer_hint",
                            "suspicious", "has_macros", "autoexec", "javascript")}
            print(f"{key.upper():9s} : {sub}")
    return 0


def cmd_engines(action: str) -> int:
    """Active/diagnostique les moteurs de référence locaux (DRAKE/TALON/AUGUR/WRAITH/ORACLE)."""
    import subprocess
    import sys

    from .engines import provision_local_engines
    pidf = Path("runs") / "engines-ref.pid"

    if action in ("provision", "up"):
        done = provision_local_engines()
        print(f"Paquets de référence écrits : {', '.join(done) or 'déjà présents'} "
              "(TALON/ORACLE dans vendor/).")
    if action == "up":
        if pidf.exists():
            print(f"Services REST déjà lancés (PID {pidf.read_text().strip()}). "
                  "`syndrakon engines down` pour arrêter.")
        else:
            pidf.parent.mkdir(parents=True, exist_ok=True)
            p = subprocess.Popen([sys.executable, "-m", "syndrakon.engines.reference"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 start_new_session=True)
            pidf.write_text(str(p.pid))
            print(f"Services REST de référence lancés (DRAKE/AUGUR/WRAITH) — PID {p.pid}.")
        print("→ Rechargez la console : les 5 moteurs doivent passer « UP ».")
        return 0
    if action == "down":
        if pidf.exists():
            import os
            import signal
            try:
                os.killpg(os.getpgid(int(pidf.read_text().strip())), signal.SIGTERM)
            except Exception:
                pass
            pidf.unlink(missing_ok=True)
            print("Services REST de référence arrêtés.")
        else:
            print("Aucun service de référence en cours.")
        return 0
    # status (et fin de provision)
    s = Settings.load()
    print("\nÉtat des moteurs (réel) :")
    for a in s.adapters:
        print(f"   {'● UP ' if a.available() else '○ down'}  {a.label}")
    return 0


def cmd_defense() -> int:
    from .defense import DetectionEngine
    eng = DetectionEngine()
    print("Posture défensive (blue team) — tier 1\n")
    print(f"Détections chargées : {len(eng.detections)}")
    print(f"Couverture ATT&CK   : {', '.join(sorted(eng.coverage())) or '—'}\n")
    for d in eng.detections:
        print(f"   [{d.severity.name:8s}] {d.technique:10s} {d.name}")
    return 0


def _report_dir(s: Settings) -> Path:
    return Path("runs") / s.scope.engagement_id


def _ownership(s: Settings):
    from .safety.ownership import OwnershipVerifier
    return OwnershipVerifier(store_path=str(_report_dir(s) / "ownership.json"))


def cmd_challenge(s: Settings, target: str) -> int:
    from .safety.ownership import TOKEN_PREFIX, WELL_KNOWN, _host_of
    v = _ownership(s)
    token = v.challenge(target)
    host = _host_of(target)
    print(f"Preuve de propriété requise pour : {host}\n")
    print("Choisissez UNE méthode, puis lancez : syndrakon verify "
          f"{target} --method dns|http\n")
    print(f"  DNS  — ajoutez cet enregistrement TXT sur {host} :")
    print(f"         {TOKEN_PREFIX}{token}\n")
    print(f"  HTTP — publiez ce contenu à https://{host}{WELL_KNOWN} :")
    print(f"         {token}")
    return 0


def cmd_verify(s: Settings, target: str, method: str) -> int:
    from .safety.ownership import OwnershipError, _host_of
    v = _ownership(s)
    if v.token_for(target) is None:
        print(f"Aucun défi émis. Lancez d'abord : syndrakon challenge {target}")
        return 2
    try:
        ok = v.verify_dns(target) if method == "dns" else v.verify_http(target)
    except OwnershipError as e:
        print(f"Vérification impossible : {e}")
        return 2
    print(f"{_host_of(target)} : {'✓ propriété prouvée' if ok else '✗ jeton introuvable'} "
          f"(via {method})")
    return 0 if ok else 1


def cmd_run(s: Settings, objective: str, waves: int) -> int:
    if not s.scope.allow:
        print("Refusing to run: empty scope.", file=sys.stderr)
        return 2
    from .safety.audit import AuditLog
    d = _report_dir(s)
    d.mkdir(parents=True, exist_ok=True)
    audit = AuditLog(d / "audit.jsonl")
    ownership = None
    if s.require_ownership_proof:
        ownership = _ownership(s)
        for tgt in s.scope.allow:
            for method in ("verify_http", "verify_dns"):
                try:
                    if getattr(ownership, method)(tgt):
                        break
                except Exception:
                    continue
        verified = [t for t in s.scope.allow if ownership.is_verified(t)]
        print(f"Preuve de propriété : {len(verified)}/{len(s.scope.allow)} cibles vérifiées")
    from .store import Store
    store = Store(d / "syndrakon.db")
    orch = Orchestrator(s.adapters, s.provider, s.scope, s.approvals, audit=audit,
                        ownership=ownership,
                        require_ownership_proof=s.require_ownership_proof, store=store)
    orch.config_model = {"base_url": s.model_cfg.get("base_url"), "name": s.model_cfg.get("model")}
    print(f"Objective: {objective}\nTargets  : {s.scope.allow}\n")
    graph = orch.run_engagement(objective, waves=waves)
    c = graph.counts()
    # persist report
    (d / "report.md").write_text(reporting.render(graph, s.scope, "md"), encoding="utf-8")
    (d / "report.json").write_text(reporting.render(graph, s.scope, "json"), encoding="utf-8")
    (d / "report.sarif").write_text(reporting.render(graph, s.scope, "sarif"), encoding="utf-8")
    (d / "report.html").write_text(reporting.render(graph, s.scope, "html"), encoding="utf-8")
    from . import reporting_docs
    (d / "report-compliance.html").write_text(
        reporting_docs.compliance_report(graph, s.scope), encoding="utf-8")
    (d / "report-executive.html").write_text(
        reporting_docs.executive_summary(graph, s.scope), encoding="utf-8")
    print(f"\nDone. assets={c['assets']} findings={c['findings']} severity={c['severity']}")
    print(f"Report : {d/'report.md'}")
    return 0


def cmd_report(s: Settings, fmt: str, kind: str = "engagement") -> int:
    ext = {"json": "json", "sarif": "sarif", "html": "html"}.get(fmt, "md")
    stem = "report" if kind == "engagement" else f"report-{kind}"
    f = _report_dir(s) / f"{stem}.{ext}"
    if not f.exists():
        # fall back to the most recent report anywhere under runs/
        cands = (sorted(Path("runs").glob(f"*/{stem}.{ext}"),
                        key=lambda p: p.stat().st_mtime, reverse=True)
                 if Path("runs").exists() else [])
        if not cands:
            print("Aucun rapport. Lancez d'abord : syndrakon run --objective \"...\"")
            return 1
        f = cands[0]
    print(f.read_text(encoding="utf-8"))
    return 0


def cmd_deploy_kit(out: str, mon_dir: str) -> int:
    from .deploy_rules import full_kit
    d = Path(out)
    d.mkdir(parents=True, exist_ok=True)
    kit = full_kit(mon_dir)
    for name, content in kit.items():
        (d / name).write_text(content, encoding="utf-8")
    (d / "yara.sh").chmod(0o750)
    print(f"Kit de déploiement SENTINEL écrit dans {d}/ ({len(kit)} fichiers) :")
    for name in sorted(kit):
        print(f"  - {name}")
    print(f"\nDossier FIM surveillé : {mon_dir}")
    print("Déploiement flotte : deploy/sentinel-yara/ansible/ (ansible-playbook site.yml)")
    return 0


def cmd_serve(host: str, port: int) -> int:
    import uvicorn
    uvicorn.run("syndrakon.api:app", host=host, port=port)
    return 0


def cmd_mcp(config: str | None, profile: str | None) -> int:
    from . import mcp_server
    return mcp_server.serve(config, profile)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    p = argparse.ArgumentParser(prog="syndrakon")
    p.add_argument("-c", "--config", default=None)
    p.add_argument("-p", "--profile", choices=["full", "no-agpl"], default=None,
                   help="no-agpl drops copyleft (AGPL) engines")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check")
    p_doc = sub.add_parser("doctor")
    p_doc.add_argument("--tools", action="store_true",
                       help="vérifie l'outillage externe des procédures")
    p_labs = sub.add_parser("procedures")
    p_labs.add_argument("n", nargs="?", type=int, help="numéro de procédure (détail)")
    p_lab = sub.add_parser("procedure")
    p_lab.add_argument("n", type=int, help="numéro de procédure (1–36)")
    sub.add_parser("tools")
    sub.add_parser("defense")
    sub.add_parser("brand")
    sub.add_parser("token")
    pa = sub.add_parser("appliance")
    pa.add_argument("--out", default="build/appliance")
    pa.add_argument("--preview", action="store_true", help="afficher le MOTD sans écrire")
    pm = sub.add_parser("malware")
    pm.add_argument("file")
    pm.add_argument("--report", choices=["html", "md"], help="écrit un rapport d'analyse BTL2")
    pm.add_argument("--dynamic", help="rapport de sandbox JSON (Cuckoo/CAPE) — analyse dynamique")
    pm.add_argument("-o", "--out", help="chemin du rapport")
    pa = sub.add_parser("analyze")
    pa.add_argument("file")
    pa.add_argument("-o", "--out", help="dossier SOC de sortie")
    pa.add_argument("--dynamic", help="rapport de sandbox JSON (Cuckoo/CAPE) — analyse dynamique")
    from .defense.scanners import SCANNERS as _SC
    psc = sub.add_parser("scan")
    psc.add_argument("scanner", choices=list(_SC))
    psc.add_argument("target")
    pch = sub.add_parser("challenge")
    pch.add_argument("target")
    pv = sub.add_parser("verify")
    pv.add_argument("target")
    pv.add_argument("--method", choices=["dns", "http"], default="http")
    pr = sub.add_parser("run")
    pr.add_argument("--objective", required=True)
    pr.add_argument("--waves", type=int, default=3)
    prep = sub.add_parser("report")
    prep.add_argument("--format", choices=["md", "json", "sarif", "html"], default="md")
    prep.add_argument("--kind", choices=["engagement", "compliance", "executive"],
                      default="engagement")
    peng = sub.add_parser("engines")
    peng.add_argument("action", choices=["up", "down", "status", "provision"], nargs="?",
                      default="status")
    ps = sub.add_parser("serve")
    ps.add_argument("--host", default="127.0.0.1")
    ps.add_argument("--port", type=int, default=8900)
    pdk = sub.add_parser("deploy-kit")
    pdk.add_argument("--out", default="deploy/sentinel-yara/kit")
    pdk.add_argument("--fim-dir", default="/var/malware-test",
                     help="dossier surveillé par le FIM (déclenche YARA)")
    sub.add_parser("mcp")
    args = p.parse_args(argv)

    if args.cmd == "serve":
        _hdr()
        return cmd_serve(args.host, args.port)
    if args.cmd == "mcp":
        return cmd_mcp(args.config, args.profile)
    if args.cmd == "engines":
        _hdr()
        return cmd_engines(args.action)
    if args.cmd == "defense":
        _hdr()
        return cmd_defense()
    if args.cmd == "malware":
        _hdr()
        return cmd_malware(args.file, args.report, args.out, args.dynamic)
    if args.cmd == "analyze":
        _hdr()
        return cmd_analyze(args.file, args.out, args.dynamic)
    if args.cmd in ("procedures", "procedure"):
        return cmd_labs(getattr(args, "n", None))
    if args.cmd == "scan":
        _hdr()
        return cmd_scan(args.scanner, args.target)
    if args.cmd == "brand":
        _hdr()
        return cmd_brand()
    if args.cmd == "token":
        return cmd_token()
    if args.cmd == "appliance":
        return cmd_appliance(args.out, args.preview)
    if args.cmd == "deploy-kit":
        _hdr()
        return cmd_deploy_kit(args.out, args.fim_dir)

    _hdr()
    s = Settings.load(args.config, profile=args.profile)
    return {
        "check": lambda: cmd_check(s),
        "doctor": lambda: cmd_doctor(s, getattr(args, "tools", False)),
        "procedures": lambda: cmd_labs(getattr(args, "n", None)),
        "procedure": lambda: cmd_labs(args.n),
        "tools": lambda: cmd_tools(s),
        "run": lambda: cmd_run(s, args.objective, args.waves),
        "report": lambda: cmd_report(s, args.format, args.kind),
        "challenge": lambda: cmd_challenge(s, args.target),
        "verify": lambda: cmd_verify(s, args.target, args.method),
    }[args.cmd]()


if __name__ == "__main__":
    raise SystemExit(main())
