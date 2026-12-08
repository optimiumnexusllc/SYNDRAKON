#!/usr/bin/env bash
# Génère les échantillons bénins des procédures BTL2 dans ~/samples (ou $1).
# Aucun malware réel : fixtures synthétiques pour exercer SYNDRAKON.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
DEST="${1:-$HOME/samples}"
python3 "$ROOT/scripts/gen_samples.py" "$DEST"
echo "→ Lancez :  SYNDRAKON_SAMPLES=$DEST syndrakon serve   (puis page Procédures → Lancer)"
