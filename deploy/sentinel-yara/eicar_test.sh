#!/bin/bash
# SYNDRAKON — test de bout en bout de la chaîne de détection YARA.
# Dépose un fichier EICAR (standard, INOFFENSIF) dans le dossier surveillé par
# le FIM, attend l'active-response, puis confirme l'alerte YARA (règle 108001).
# À lancer SUR UN AGENT (là où le FIM surveille le dossier).
#
#   sudo ./eicar_test.sh [--fim-dir /var/malware-test]

set -u
OSSEC="${OSSEC_DIR:-/var/ossec}"
FIM_DIR="/var/malware-test"
[ "${1:-}" = "--fim-dir" ] && FIM_DIR="${2:-$FIM_DIR}"
if [ -t 1 ]; then G="\033[0;32m"; R="\033[0;31m"; N="\033[0m"; else G=""; R=""; N=""; fi

AR_LOG="$OSSEC/logs/active-responses.log"
TARGET="$FIM_DIR/eicar_syndrakon_test.txt"

# Chaîne de test EICAR reconstruite à l'exécution (le token complet n'apparaît
# pas tel quel dans ce script, pour ne pas déclencher l'antivirus du poste).
P1='X5O!P%@AP[4\PZX54(P^)7CC)7}'
P2='$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
EICAR="$P1$P2"

mkdir -p "$FIM_DIR"
echo "Dépôt du fichier EICAR de test : $TARGET"
printf '%s' "$EICAR" > "$TARGET"

echo -n "Attente de l'active-response YARA "
hit=""
for _ in $(seq 1 30); do
  if grep -qs "Scan result:.*$TARGET" "$AR_LOG" 2>/dev/null; then hit=1; break; fi
  echo -n "."; sleep 2
done
echo

if [ -n "$hit" ]; then
  echo -e "${G}SUCCÈS${N} — YARA a détecté le fichier :"
  grep "Scan result:.*$TARGET" "$AR_LOG" | tail -1
  echo
  echo "Vérifiez l'alerte dans SENTINEL : Malware Detection → groupe 'yara' (règle 108001),"
  echo "ou sur le manager : grep 108001 $OSSEC/logs/alerts/alerts.log"
else
  echo -e "${R}ÉCHEC${N} — aucune détection après 60 s. Pistes :"
  echo "  - FIM temps réel actif sur $FIM_DIR ? (verify_sentinel.sh)"
  echo "  - yara + jq installés et yara.sh exécutable ?"
  echo "  - active-response 'syndrakon_yara' déclarée sur le manager (rules_id 550,554) ?"
  echo "  - journal : tail -n 20 $AR_LOG"
fi

echo
echo "Nettoyage du fichier de test…"
rm -f "$TARGET"
[ -n "$hit" ] && exit 0 || exit 1
