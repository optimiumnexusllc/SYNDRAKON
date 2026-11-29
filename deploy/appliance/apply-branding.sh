#!/usr/bin/env bash
# ============================================================================
# SYNDRAKON · apply-branding.sh
# Applies the generated system branding (shell banner, Plymouth boot splash,
# GRUB) to THIS host, from artifacts produced by `syndrakon appliance`.
#
#   syndrakon appliance                     # generate build/appliance/
#   sudo deploy/appliance/apply-branding.sh            # DRY-RUN (shows actions)
#   sudo deploy/appliance/apply-branding.sh --apply    # actually apply
#   sudo deploy/appliance/apply-branding.sh --revert   # restore last backup
#
# SAFETY: dry-run by default. Every file is backed up before change. GRUB and
# Plymouth changes touch the boot path — review the dry-run first. --components
# limits scope (shell,splash,grub).
# ============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ART="${SYNDRAKON_ARTIFACTS:-$ROOT/build/appliance}"
BACKUP_ROOT="/var/backups/syndrakon"
APPLY=0; REVERT=0; COMPONENTS="shell,splash,grub"

c(){ printf '\033[%sm%s\033[0m\n' "$1" "$2"; }
info(){ c "1;36" "→ $*"; }; ok(){ c "1;32" "✓ $*"; }
warn(){ c "1;33" "! $*"; }; die(){ c "1;31" "✗ $*"; exit 1; }
act(){ if [ "$APPLY" = 1 ]; then eval "$@"; else echo "   [dry-run] $*"; fi; }

while [ $# -gt 0 ]; do case "$1" in
  --apply) APPLY=1; shift;;
  --revert) REVERT=1; shift;;
  --components) COMPONENTS="$2"; shift 2;;
  *) die "flag inconnu: $1";;
esac; done

[ "$(id -u)" = 0 ] || die "exécuter en root (sudo)"
has(){ [[ ",$COMPONENTS," == *",$1,"* ]]; }

# --- revert -----------------------------------------------------------------
if [ "$REVERT" = 1 ]; then
  last="$(ls -1dt "$BACKUP_ROOT"/* 2>/dev/null | head -1 || true)"
  [ -n "$last" ] || die "aucune sauvegarde dans $BACKUP_ROOT"
  info "restauration depuis $last"
  while IFS= read -r f; do
    rel="${f#$last/files}"; act "cp -a '$f' '$rel'"; ok "restauré $rel"
  done < <(find "$last/files" -type f 2>/dev/null)
  has grub && act "update-grub 2>/dev/null || grub-mkconfig -o /boot/grub/grub.cfg"
  exit 0
fi

[ -d "$ART" ] || die "artefacts absents ($ART) — lancez d'abord: syndrakon appliance"
TS="$(date +%Y%m%d-%H%M%S)"; BK="$BACKUP_ROOT/$TS/files"
act "mkdir -p '$BK'"
backup(){ [ -e "$1" ] || return 0; local d="$BK$(dirname "$1")"; act "mkdir -p '$d'"; act "cp -a '$1' '$d/'"; }

[ "$APPLY" = 1 ] || warn "MODE DRY-RUN — rien ne sera modifié. Ajoutez --apply pour appliquer."

# --- shell ------------------------------------------------------------------
if has shell; then
  info "shell : MOTD, issue, prompt"
  backup /etc/motd;  act "cp '$ART/motd' /etc/motd"
  backup /etc/issue; act "cp '$ART/issue' /etc/issue"
  backup /etc/profile.d/syndrakon.sh
  act "install -m 0644 '$ART/profile.d-syndrakon.sh' /etc/profile.d/syndrakon.sh"
  ok "shell prêt"
fi

# --- splash (Plymouth) ------------------------------------------------------
if has splash; then
  if command -v plymouth-set-default-theme >/dev/null 2>&1; then
    slug="$(cat "$ART/plymouth/slug")"
    dest="/usr/share/plymouth/themes/$slug"
    info "splash : thème Plymouth '$slug'"
    act "mkdir -p '$dest'"
    act "cp '$ART/plymouth/$slug.plymouth' '$dest/'"
    act "cp '$ART/plymouth/$slug.script'   '$dest/'"
    # brand logo as splash image (png), if available
    [ -f "$ROOT/brand/syndrakon-mark-512.png" ] && act "cp '$ROOT/brand/syndrakon-mark-512.png' '$dest/logo.png'"
    warn "reconstruction de l'initramfs (peut prendre 1-2 min)"
    act "plymouth-set-default-theme -R '$slug'"
    ok "splash prêt"
  else
    warn "plymouth-set-default-theme absent — splash ignoré"
  fi
fi

# --- GRUB -------------------------------------------------------------------
if has grub; then
  if [ -f /etc/default/grub ]; then
    info "GRUB : /etc/default/grub + thème"
    backup /etc/default/grub
    while IFS='=' read -r k v; do
      [ -z "$k" ] && continue
      if [ "$APPLY" = 1 ]; then
        if grep -q "^$k=" /etc/default/grub; then
          sed -i "s|^$k=.*|$k=$v|" /etc/default/grub
        else
          echo "$k=$v" >> /etc/default/grub
        fi
      else echo "   [dry-run] set $k=$v dans /etc/default/grub"; fi
    done < "$ART/grub/defaults.env"
    slug="$(cat "$ART/plymouth/slug" 2>/dev/null || echo syndrakon)"
    tdir="/boot/grub/themes/$slug"
    backup "$tdir/theme.txt"
    act "mkdir -p '$tdir'"; act "cp '$ART/grub/theme.txt' '$tdir/theme.txt'"
    if [ "$APPLY" = 1 ]; then
      grep -q "^GRUB_THEME=" /etc/default/grub \
        && sed -i "s|^GRUB_THEME=.*|GRUB_THEME=\"$tdir/theme.txt\"|" /etc/default/grub \
        || echo "GRUB_THEME=\"$tdir/theme.txt\"" >> /etc/default/grub
    else echo "   [dry-run] set GRUB_THEME=$tdir/theme.txt"; fi
    warn "régénération de grub.cfg"
    act "update-grub 2>/dev/null || grub-mkconfig -o /boot/grub/grub.cfg"
    ok "GRUB prêt"
  else
    warn "/etc/default/grub absent — GRUB ignoré"
  fi
fi

echo
[ "$APPLY" = 1 ] && ok "branding système appliqué (sauvegarde: $BACKUP_ROOT/$TS)" \
  || info "dry-run terminé. Relancez avec --apply pour appliquer. Revert: --revert"
