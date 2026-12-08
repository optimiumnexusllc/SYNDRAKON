"""
Génération PDF des rapports SYNDRAKON à partir de leur HTML (thème print intégré).

Essaie, dans l'ordre, les moteurs disponibles sur l'hôte — aucun n'est requis à
l'installation du cœur :
  1. wkhtmltopdf (binaire léger, `apt install wkhtmltopdf`)
  2. weasyprint (paquet Python, `pip install syndrakon-core[pdf]`)
  3. Chromium / Google Chrome headless (--print-to-pdf)

Renvoie les octets PDF, ou None si aucun moteur n'est présent (l'appelant bascule
alors sur l'impression navigateur « Enregistrer en PDF »).
"""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path


def _via_wkhtmltopdf(html: str) -> bytes | None:
    exe = shutil.which("wkhtmltopdf")
    if not exe:
        return None
    try:
        p = subprocess.run(
            [exe, "-q", "--print-media-type", "--enable-local-file-access",
             "--encoding", "utf-8", "-", "-"],
            input=html.encode("utf-8"), capture_output=True, timeout=120)
        if p.returncode == 0 and p.stdout[:4] == b"%PDF":
            return p.stdout
    except Exception:
        return None
    return None


def _via_weasyprint(html: str) -> bytes | None:
    try:
        import weasyprint  # type: ignore
    except Exception:
        return None
    try:
        return weasyprint.HTML(string=html).write_pdf()
    except Exception:
        return None


def _via_chrome(html: str) -> bytes | None:
    exe = next((shutil.which(b) for b in
                ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable")
                if shutil.which(b)), None)
    if not exe:
        return None
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / "report.html"
        out = Path(d) / "report.pdf"
        src.write_text(html, encoding="utf-8")
        common = [exe, "--disable-gpu", "--no-sandbox", "--disable-dev-shm-usage",
                  f"--print-to-pdf={out}", "--no-pdf-header-footer", src.as_uri()]
        for headless in ("--headless=new", "--headless"):
            try:
                subprocess.run([exe, headless] + common[1:], capture_output=True, timeout=120)
                if out.exists() and out.read_bytes()[:4] == b"%PDF":
                    return out.read_bytes()
            except Exception:
                continue
    return None


def pdf_available() -> bool:
    if shutil.which("wkhtmltopdf"):
        return True
    try:
        import weasyprint  # noqa: F401
        return True
    except Exception:
        pass
    return any(shutil.which(b) for b in
               ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"))


def html_to_pdf(html: str) -> bytes | None:
    """Convertit un rapport HTML en PDF. None si aucun moteur disponible."""
    for fn in (_via_wkhtmltopdf, _via_weasyprint, _via_chrome):
        out = fn(html)
        if out:
            return out
    return None
