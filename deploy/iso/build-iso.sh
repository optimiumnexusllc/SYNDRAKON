#!/usr/bin/env bash
# ============================================================================
# SYNDRAKON · build-iso.sh — build a branded, auto-installing appliance ISO.
#
# Remasters an Ubuntu Server ISO to boot straight into an unattended install
# (autoinstall / cloud-init) that deploys SYNDRAKON and applies system branding.
#
#   ./deploy/iso/build-iso.sh --iso ubuntu-24.04-live-server-amd64.iso \
#                             --out syndrakon-appliance.iso
#
# Requires a Linux host with:  xorriso  (and 7z or bsdtar to extract).
# Run on a disposable machine first — this produces an UNATTENDED installer that
# WIPES the target disk on boot. Edit deploy/iso/autoinstall/user-data (password,
# disk layout) before building.
#
# NOTE: this script is provided for building on a real Linux host; it is not
# booted/validated inside the dev sandbox.
# ============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SRC=""; OUT="syndrakon-appliance.iso"
AUTO="$ROOT/deploy/iso/autoinstall"

c(){ printf '\033[%sm%s\033[0m\n' "$1" "$2"; }
info(){ c "1;36" "→ $*"; }; ok(){ c "1;32" "✓ $*"; }; die(){ c "1;31" "✗ $*"; exit 1; }

while [ $# -gt 0 ]; do case "$1" in
  --iso) SRC="$2"; shift 2;;
  --out) OUT="$2"; shift 2;;
  *) die "flag inconnu: $1";;
esac; done

[ -n "$SRC" ] || die "--iso <ubuntu-server.iso> requis"
[ -f "$SRC" ] || die "ISO introuvable: $SRC"
command -v xorriso >/dev/null || die "xorriso requis (apt install xorriso)"
EXTRACT=""
command -v 7z >/dev/null && EXTRACT="7z" || { command -v bsdtar >/dev/null && EXTRACT="bsdtar"; }
[ -n "$EXTRACT" ] || die "7z ou bsdtar requis pour extraire l'ISO"
grep -q "CHANGE_ME" "$AUTO/user-data" && c "1;33" "! Pensez à définir le mot de passe dans $AUTO/user-data"

WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
info "extraction de $SRC"
if [ "$EXTRACT" = "7z" ]; then 7z x -y -o"$WORK/iso" "$SRC" >/dev/null
else mkdir -p "$WORK/iso"; bsdtar -C "$WORK/iso" -xf "$SRC"; fi

info "injection de l'autoinstall (nocloud)"
mkdir -p "$WORK/iso/server"
cp "$AUTO/user-data" "$WORK/iso/server/user-data"
cp "$AUTO/meta-data" "$WORK/iso/server/meta-data"

# add the autoinstall kernel args to the GRUB menu (UEFI path)
GRUB="$WORK/iso/boot/grub/grub.cfg"
if [ -f "$GRUB" ]; then
  info "adaptation de grub.cfg"
  sed -i 's#\(linux\s\+/casper/vmlinuz\)#\1 autoinstall ds=nocloud\\;s=/cdrom/server/#g' "$GRUB" || true
fi

info "reconstruction de l'ISO → $OUT"
xorriso -as mkisofs -r -V "SYNDRAKON" \
  -J -joliet-long \
  -b boot/grub/i386-pc/eltorito.img -no-emul-boot -boot-load-size 4 -boot-info-table \
  --grub2-boot-info \
  -eltorito-alt-boot -e EFI/boot/bootx64.efi -no-emul-boot \
  -o "$OUT" "$WORK/iso" 2>/dev/null \
  || xorriso -as mkisofs -r -V "SYNDRAKON" -J -o "$OUT" "$WORK/iso"

ok "ISO brandée créée : $OUT"
echo "  Gravez/écrivez-la (ex: dd if=$OUT of=/dev/sdX bs=4M), bootez : installation sans surveillance."
