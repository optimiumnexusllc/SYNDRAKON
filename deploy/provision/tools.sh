#!/usr/bin/env bash
# ============================================================================
# SYNDRAKON · tools.sh — provisionne l'outillage externe des labs BTL2.
#
# Installe, sur une station Kali/Debian, les binaires dont dépendent les
# adaptateurs SYNDRAKON et les 36 labs : analyse de malware, threat hunting,
# scan de vulnérabilités. Idempotent. apt nécessite root.
#
#   sudo ./deploy/provision/tools.sh            # apt + pipx + outils GitHub
#   sudo ./deploy/provision/tools.sh --apt-only # paquets de dépôts seulement
#
# NON couverts (par conception, voir --help) :
#   - Outils Windows (Sysinternals, FLARE-VM, Splunk UF, client Velociraptor,
#     agent CALDERA) : s'installent sur les VM Windows, pas depuis Linux.
#   - RITA / Splunk / CALDERA / Empire : installés dans leur lab (25/28/30/26)
#     pour garder la station légère — ce script pose leurs prérequis seulement.
# ============================================================================
set -euo pipefail
APT_ONLY=0
case "${1:-}" in
  --apt-only) APT_ONLY=1;;
  --help|-h) sed -n '2,24p' "$0"; exit 0;;
  "") ;;
  *) echo "flag inconnu: $1"; exit 1;;
esac

c(){ printf '\033[%sm%s\033[0m\n' "$1" "$2"; }
info(){ c "1;36" "→ $*"; }; ok(){ c "1;32" "✓ $*"; }; warn(){ c "1;33" "! $*"; }

# --- paquets de dépôts (Kali/Debian) ----------------------------------------
if command -v apt >/dev/null; then
  [ "$(id -u)" -eq 0 ] || { c "1;31" "✗ apt nécessite root (sudo)"; exit 1; }
  info "mise à jour de l'index apt"
  apt update -y
  info "installation des paquets de dépôts"
  apt install -y \
    git curl wget jq unzip p7zip-full pipx python3-pip python3-venv build-essential \
    yara ssdeep binwalk upx-ucl exiftool zbar-tools poppler-utils qpdf \
    pdfid pdf-parser radare2 gdb nasm mingw-w64 \
    wireshark tshark tcpdump inetsim \
    regripper chkrootkit rkhunter \
    nmap nikto wpscan gvm \
    graphviz || warn "certains paquets peuvent manquer hors Kali — adaptez le miroir"
  ok "paquets de dépôts posés"
else
  warn "apt introuvable — hôte non Debian/Kali ; installez l'équivalent manuellement"
fi

[ "$APT_ONLY" = 1 ] && { ok "terminé (--apt-only)"; exit 0; }

# --- outils Python (pipx / pip) ---------------------------------------------
info "outils Python (pipx)"
run_user(){ if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then sudo -u "$SUDO_USER" "$@"; else "$@"; fi; }
run_user pipx ensurepath || true
for p in oletools XLMMacroDeobfuscator speakeasy-emulator csvkit; do
  run_user pipx install "$p" 2>/dev/null && ok "pipx $p" || warn "pipx $p (déjà présent ?)"
done
run_user python3 -m pip install --user --break-system-packages pefile py-tlsh pypdf olefile \
  2>/dev/null && ok "pip pefile/py-tlsh/pypdf/olefile" || warn "pip libs (déjà présentes ?)"

# --- outils GitHub autonomes ------------------------------------------------
TOOLS_DIR="${SUDO_USER:+/home/$SUDO_USER}"; TOOLS_DIR="${TOOLS_DIR:-$HOME}/tools"
info "outils GitHub dans $TOOLS_DIR"
mkdir -p "$TOOLS_DIR"
cat <<EON
  Binaires Mandiant (FLOSS, capa) : téléchargez la dernière release Linux depuis
    github.com/mandiant/flare-floss/releases  et  github.com/mandiant/capa/releases
    puis : chmod +x floss capa && sudo mv floss capa /usr/local/bin/
  (téléchargements non automatisés ici : le proxy de build bloque ces hôtes)
EON
if ! command -v chainsaw >/dev/null; then
  warn "chainsaw absent — github.com/WithSecureLabs/chainsaw (release Linux) → /usr/local/bin/"
fi
command -v yarGen.py >/dev/null || warn "yarGen : git clone github.com/Neo23x0/yarGen (venv + requirements)"

ok "provisioning terminé — vérifiez avec : syndrakon doctor --tools"
