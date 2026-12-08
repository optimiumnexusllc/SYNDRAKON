#!/usr/bin/env bash
# SYNDRAKON · update.sh — met à jour une installation existante :
# pull, sous-modules, réinstall (avec extras), rafraîchit les échantillons des
# procédures, reconstruit docker, redémarre le service, puis préflight.
#
#   ./scripts/update.sh                # mise à jour standard
#   sudo ./scripts/update.sh --with-tools   # + re-provisionne l'outillage des procédures
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WITH_TOOLS=0; [ "${1:-}" = "--with-tools" ] && WITH_TOOLS=1
c(){ printf '\033[%sm%s\033[0m\n' "$1" "$2"; }
info(){ c "1;36" "→ $*"; }; ok(){ c "1;32" "✓ $*"; }; warn(){ c "1;33" "! $*"; }

info "git pull"; git -C "$ROOT" pull --ff-only
info "mise à jour des moteurs (sous-modules)"
git -C "$ROOT" submodule update --init --recursive --remote 2>/dev/null || true

info "réinstallation de syndrakon-core (avec extras d'analyse)"
python3 -m pip install -e "$ROOT/core[malware]" --quiet --break-system-packages 2>/dev/null \
  || python3 -m pip install -e "$ROOT/core[malware]" --quiet

# (re)générer les échantillons des procédures — requis par la page « Procédures »,
# y compris pour une installation antérieure à leur introduction.
info "échantillons des procédures (~/samples)"
python3 "$ROOT/scripts/gen_samples.py" "$HOME/samples" >/dev/null && ok "échantillons à jour" || warn "échantillons non régénérés"

# moteurs de référence (TALON/ORACLE sur disque -> available ; DRAKE/AUGUR/WRAITH = profil docker)
info "moteurs de référence (vendor/talon, vendor/oracle)"
(cd "$ROOT" && SYNDRAKON_VENDOR="$ROOT/vendor" python3 -c \
  "from syndrakon.engines import provision_local_engines as p; print('provisionnés:', p() or 'déjà présents')") \
  && ok "moteurs TALON/ORACLE de référence prêts" || warn "provisioning moteurs ignoré"

# moteur d'export PDF des rapports (chromium / weasyprint ; wkhtmltopdf retiré de Debian)
info "moteur PDF des rapports"
if python3 -c "from syndrakon.report_pdf import pdf_available; exit(0 if pdf_available() else 1)" 2>/dev/null; then
  ok "moteur PDF détecté"
else
  python3 -m pip install weasyprint --quiet --break-system-packages 2>/dev/null || true
  if ! python3 -c "from syndrakon.report_pdf import pdf_available; exit(0 if pdf_available() else 1)" 2>/dev/null; then
    if [ "$(id -u)" = 0 ]; then apt-get install -y chromium >/dev/null 2>&1 || apt-get install -y chromium-browser >/dev/null 2>&1 || true; fi
  fi
  python3 -c "from syndrakon.report_pdf import pdf_available; print('  PDF prêt' if pdf_available() else '  PDF indisponible — installez chromium (sudo apt install chromium) ; sinon impression navigateur')"
fi

# outillage externe (optionnel, root)
if [ "$WITH_TOOLS" = 1 ]; then
  if [ "$(id -u)" = 0 ]; then info "re-provisionnement de l'outillage"; bash "$ROOT/deploy/provision/tools.sh" || warn "provisioning partiel"
  else warn "outillage : relancez avec sudo ./scripts/update.sh --with-tools"; fi
fi

if docker compose -f "$ROOT/docker-compose.yml" ps >/dev/null 2>&1; then
  info "reconstruction de la pile docker (+ moteurs de référence)"
  (cd "$ROOT" && docker compose --profile reference-engines up -d --build)
fi
if systemctl is-active --quiet syndrakon 2>/dev/null; then
  info "redémarrage du service"; systemctl restart syndrakon
fi

ok "SYNDRAKON à jour ($(git -C "$ROOT" rev-parse --short HEAD))"
info "préflight :"; (cd "$ROOT" && syndrakon doctor 2>/dev/null || true)
