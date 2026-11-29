#!/usr/bin/env bash
# SYNDRAKON · update.sh — pull latest, update engines, rebuild, restart.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
c(){ printf '\033[%sm%s\033[0m\n' "$1" "$2"; }
info(){ c "1;36" "→ $*"; }; ok(){ c "1;32" "✓ $*"; }

info "git pull"; git -C "$ROOT" pull --ff-only
info "mise à jour des moteurs (sous-modules)"
git -C "$ROOT" submodule update --init --recursive --remote 2>/dev/null || true
info "réinstallation de syndrakon-core"
python3 -m pip install -e "$ROOT/core" --quiet --break-system-packages 2>/dev/null \
  || python3 -m pip install -e "$ROOT/core" --quiet

if docker compose -f "$ROOT/docker-compose.yml" ps >/dev/null 2>&1; then
  info "reconstruction de la pile docker"; (cd "$ROOT" && docker compose up -d --build)
fi
if systemctl is-active --quiet syndrakon 2>/dev/null; then
  info "redémarrage du service"; systemctl restart syndrakon
fi
ok "SYNDRAKON à jour ($(git -C "$ROOT" rev-parse --short HEAD))"
