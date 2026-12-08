#!/usr/bin/env bash
# ============================================================================
# SYNDRAKON · install.sh — industrialized installer
#
#   ./install.sh                      # install core + config (local, no root)
#   ./install.sh --with-docker        # + bring up the stack (docker compose)
#   sudo ./install.sh --service       # + install & enable the systemd service
#   sudo ./install.sh --appliance     # + generate system branding (dry-run)
#   ./install.sh --all                # core + docker + service + appliance
#   sudo ./install.sh --with-tools    # + provisionne l'outillage externe des procédures (apt/pipx)
#   ./install.sh --rotate-secrets     # regénère les secrets .env (neo4j/postgres)
#
# Idempotent. Safe to re-run. See docs/DEPLOY.md.
# ============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

WITH_DOCKER=0; WITH_SERVICE=0; WITH_APPLIANCE=0; ROTATE=0; WITH_TOOLS=0
c(){ printf '\033[%sm%s\033[0m\n' "$1" "$2"; }
info(){ c "1;36" "→ $*"; }; ok(){ c "1;32" "✓ $*"; }
warn(){ c "1;33" "! $*"; }; die(){ c "1;31" "✗ $*"; exit 1; }

while [ $# -gt 0 ]; do case "$1" in
  --with-docker) WITH_DOCKER=1; shift;;
  --service) WITH_SERVICE=1; shift;;
  --appliance) WITH_APPLIANCE=1; shift;;
  --all) WITH_DOCKER=1; WITH_SERVICE=1; WITH_APPLIANCE=1; WITH_TOOLS=1; shift;;
  --with-tools) WITH_TOOLS=1; shift;;
  --rotate-secrets) ROTATE=1; shift;;
  -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0;;
  *) die "flag inconnu: $1";;
esac; done

cat <<'B'

   ███ SYNDRAKON — installateur
   Unified Autonomous Offensive Intelligence · usage autorisé uniquement

B

# --- prerequisites ----------------------------------------------------------
command -v git >/dev/null || die "git requis"
command -v python3 >/dev/null || die "python3 requis (>=3.11)"
PYV=$(python3 -c 'import sys;print(f"{sys.version_info.major}.{sys.version_info.minor}")')
info "python $PYV"

# --- submodules (engines) ---------------------------------------------------
if [ -f "$ROOT/.gitmodules" ]; then
  info "initialisation des sous-modules (moteurs)"
  git -C "$ROOT" submodule update --init --recursive 2>/dev/null || \
    warn "sous-modules non récupérés (miroirs pas encore créés ? voir bootstrap)"
fi

# --- config -----------------------------------------------------------------
[ -f "$ROOT/.env" ] || { cp "$ROOT/.env.example" "$ROOT/.env"; ok "créé .env"; }
[ -f "$ROOT/config/syndrakon.yaml" ] || \
  { cp "$ROOT/config/syndrakon.example.yaml" "$ROOT/config/syndrakon.yaml"; ok "créé config/syndrakon.yaml (éditez le scope !)"; }
[ -f "$ROOT/config/branding.yaml" ] || \
  { cp "$ROOT/config/branding.example.yaml" "$ROOT/config/branding.yaml"; ok "créé config/branding.yaml"; }

# --- secrets (strong, idempotent) -------------------------------------------
# docker compose reads ./.env for ${VAR} interpolation (neo4j/postgres creds).
gen_secret(){ openssl rand -hex 24 2>/dev/null || python3 -c 'import secrets;print(secrets.token_hex(24))'; }
set_env(){ # set_env KEY VALUE — add if absent, or replace when --rotate-secrets
  if grep -q "^$1=" "$ROOT/.env" 2>/dev/null; then
    [ "$ROTATE" = 1 ] && { sed -i.bak "s|^$1=.*|$1=$2|" "$ROOT/.env" && rm -f "$ROOT/.env.bak"; ok "secret rotationné : $1"; }
  else echo "$1=$2" >> "$ROOT/.env"; ok "secret généré : $1"; fi
}
set_env NEO4J_AUTH "neo4j/$(gen_secret)"
set_env POSTGRES_PASSWORD "$(gen_secret)"

# --- core -------------------------------------------------------------------
info "installation de syndrakon-core"
python3 -m pip install -e "$ROOT/core[malware]" --quiet --break-system-packages 2>/dev/null \
  || python3 -m pip install -e "$ROOT/core[malware]" --quiet
ok "syndrakon-core installé ($(syndrakon --help >/dev/null 2>&1 && echo 'CLI prête' || echo 'CLI via python -m'))"

# --- échantillons des procédures (bénins, pour que les tests tournent d'emblée) ----
info "génération des échantillons des procédures (~/samples)"
python3 "$ROOT/scripts/gen_samples.py" "$HOME/samples" >/dev/null 2>&1 \
  && ok "échantillons des procédures prêts (~/samples)" || warn "échantillons non générés"

# --- moteurs de référence (TALON/ORACLE sur disque ; DRAKE/AUGUR/WRAITH REST) -
info "moteurs de référence locaux (vendor/talon, vendor/oracle)"
(cd "$ROOT" && SYNDRAKON_VENDOR="$ROOT/vendor" python3 -c \
  "from syndrakon.engines import provision_local_engines as p; p()" 2>/dev/null) \
  && ok "moteurs TALON/ORACLE de référence prêts" || warn "moteurs de référence non provisionnés"

# --- moteur d'export PDF des rapports (chromium / weasyprint) ----------------
info "moteur PDF des rapports"
if ! python3 -c "from syndrakon.report_pdf import pdf_available; exit(0 if pdf_available() else 1)" 2>/dev/null; then
  python3 -m pip install weasyprint --quiet --break-system-packages 2>/dev/null || true
  if [ "$(id -u)" = 0 ] && ! python3 -c "from syndrakon.report_pdf import pdf_available; exit(0 if pdf_available() else 1)" 2>/dev/null; then
    apt-get install -y chromium >/dev/null 2>&1 || apt-get install -y chromium-browser >/dev/null 2>&1 || true
  fi
fi
python3 -c "from syndrakon.report_pdf import pdf_available; print('  ✓ moteur PDF prêt' if pdf_available() else '  ! PDF indisponible — sudo apt install chromium (sinon impression navigateur)')" 2>/dev/null || true

# --- outillage externe des procédures ---------------------------------------------
if [ "$WITH_TOOLS" = 1 ]; then
  info "provisionnement de l'outillage externe des procédures (deploy/provision/tools.sh)"
  if [ "$(id -u)" = 0 ]; then bash "$ROOT/deploy/provision/tools.sh" || warn "provisioning partiel"
  else warn "outillage apt non posé (lancez: sudo $ROOT/deploy/provision/tools.sh)"; fi
fi

# --- docker -----------------------------------------------------------------
if [ "$WITH_DOCKER" = 1 ]; then
  command -v docker >/dev/null || die "docker requis pour --with-docker"
  info "démarrage de la pile (docker compose + moteurs de référence)"
  (cd "$ROOT" && docker compose --profile reference-engines up -d)
  ok "pile démarrée — console: http://127.0.0.1:8900"
fi

# --- systemd service --------------------------------------------------------
if [ "$WITH_SERVICE" = 1 ]; then
  [ "$(id -u)" = 0 ] || die "--service nécessite root (sudo)"
  info "installation du service systemd"
  sed "s|__ROOT__|$ROOT|g" "$ROOT/deploy/systemd/syndrakon.service" > /etc/systemd/system/syndrakon.service
  systemctl daemon-reload
  systemctl enable --now syndrakon.service
  ok "service syndrakon activé (systemctl status syndrakon)"
fi

# --- appliance branding -----------------------------------------------------
if [ "$WITH_APPLIANCE" = 1 ]; then
  info "génération du branding système (depuis config/branding.yaml)"
  (cd "$ROOT" && syndrakon appliance --out "$ROOT/build/appliance" 2>/dev/null) || \
    (cd "$ROOT" && python3 -m syndrakon.cli appliance --out "$ROOT/build/appliance")
  warn "branding système généré en DRY-RUN. Pour l'appliquer (shell/splash/GRUB):"
  echo "      sudo $ROOT/deploy/appliance/apply-branding.sh            # revue dry-run"
  echo "      sudo $ROOT/deploy/appliance/apply-branding.sh --apply    # application"
fi

cat <<N

$(ok "installation terminée")
Étapes suivantes:
  1. Éditez config/syndrakon.yaml (scope + modèle local) et config/branding.yaml
  2. syndrakon doctor          # préflight complet (bloque si périmètre vide, etc.)
  3. syndrakon engines up      # moteurs de référence (les 5 passent « UP »)
  4. syndrakon serve           # console sur http://127.0.0.1:8900
  5. Page « Procédures » → Lancer (échantillons déjà dans ~/samples)

  Moteurs : « up » lance les moteurs de référence locaux. Pour les VRAIS moteurs,
  initialisez les sous-modules (git submodule update --init --recursive) et/ou
  surchargez DRAKE_URL/AUGUR_URL/WRAITH_URL. En docker : --profile reference-engines.

  Mise à jour ultérieure :   ./scripts/update.sh
  Modèle local en conteneur (optionnel) :
     docker compose --profile local-model up -d   # démarre Ollama + pull auto du modèle
N
