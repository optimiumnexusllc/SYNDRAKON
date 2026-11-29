#!/usr/bin/env bash
# SYNDRAKON · uninstall.sh — remove service + stack. Does NOT revert system
# branding (use: sudo deploy/appliance/apply-branding.sh --revert) and does NOT
# delete your config or engagement data.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
c(){ printf '\033[%sm%s\033[0m\n' "$1" "$2"; }
ok(){ c "1;32" "✓ $*"; }; info(){ c "1;36" "→ $*"; }

if systemctl list-unit-files 2>/dev/null | grep -q '^syndrakon.service'; then
  [ "$(id -u)" = 0 ] || { c "1;31" "✗ root requis pour retirer le service"; exit 1; }
  info "arrêt du service"; systemctl disable --now syndrakon.service || true
  rm -f /etc/systemd/system/syndrakon.service; systemctl daemon-reload; ok "service retiré"
fi
if docker compose -f "$ROOT/docker-compose.yml" ps >/dev/null 2>&1; then
  info "arrêt de la pile docker"; (cd "$ROOT" && docker compose down); ok "pile arrêtée"
fi
python3 -m pip uninstall -y syndrakon-core >/dev/null 2>&1 || true
ok "désinstallation terminée (config, données et branding système conservés)"
echo "  Pour restaurer le branding système : sudo deploy/appliance/apply-branding.sh --revert"
