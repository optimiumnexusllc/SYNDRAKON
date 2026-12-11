#!/bin/bash
# SYNDRAKON — vérification du déploiement YARA/Sigma sur SENTINEL-AGENTIC-SOC.
# Auto-détecte s'il tourne sur le MANAGER ou sur un AGENT et dit, en une passe,
# ce qui est chargé et ce qui manque.
#
#   sudo ./verify_sentinel.sh [--fim-dir /var/malware-test]

set -u
OSSEC="${OSSEC_DIR:-/var/ossec}"
FIM_DIR="/var/malware-test"
[ "${1:-}" = "--fim-dir" ] && FIM_DIR="${2:-$FIM_DIR}"

if [ -t 1 ]; then G="\033[0;32m"; R="\033[0;31m"; Y="\033[0;33m"; N="\033[0m"; else G=""; R=""; Y=""; N=""; fi
fail=0
ok()   { echo -e "  ${G}OK${N}   $1"; }
miss() { echo -e "  ${R}MANQUE${N} $1"; fail=1; }
warn() { echo -e "  ${Y}~${N}    $1"; }

echo "SYNDRAKON — vérification SENTINEL-AGENTIC-SOC  ($(hostname))"
echo "OSSEC_DIR=$OSSEC  FIM_DIR=$FIM_DIR"
echo

is_manager=0; is_agent=0
[ -x "$OSSEC/bin/wazuh-analysisd" ] && is_manager=1
[ -x "$OSSEC/bin/wazuh-agentd" ] && is_agent=1

if [ "$is_manager" = 1 ]; then
  echo "== MANAGER =="
  [ -f "$OSSEC/etc/rules/0999-syndrakon_rules.xml" ]       && ok "règles de logs (Sigma→XML)"       || miss "règles de logs : $OSSEC/etc/rules/0999-syndrakon_rules.xml"
  [ -f "$OSSEC/etc/rules/0999-syndrakon_yara_rules.xml" ]  && ok "règles d'alerte YARA (108000-2)"   || miss "règles YARA : $OSSEC/etc/rules/0999-syndrakon_yara_rules.xml"
  [ -f "$OSSEC/etc/decoders/0910-syndrakon_yara_decoders.xml" ] && ok "décodeur YARA"               || miss "décodeur : $OSSEC/etc/decoders/0910-syndrakon_yara_decoders.xml"
  grep -q "syndrakon_yara" "$OSSEC/etc/ossec.conf" 2>/dev/null && ok "commande/active-response YARA (ossec.conf)" || miss "active-response absente de ossec.conf"
  if grep -rqs "$FIM_DIR" "$OSSEC/etc/shared"/*/agent.conf 2>/dev/null; then
    ok "FIM partagé du groupe surveille $FIM_DIR"
  else
    miss "bloc FIM ($FIM_DIR) absent de la config partagée (etc/shared/<groupe>/agent.conf)"
  fi
  if [ -x "$OSSEC/bin/wazuh-analysisd" ] && "$OSSEC/bin/wazuh-analysisd" -t >/dev/null 2>&1; then ok "configuration valide (wazuh-analysisd -t)"; else warn "wazuh-analysisd -t a signalé une erreur — voir $OSSEC/logs/ossec.log"; fi
  echo
fi

if [ "$is_agent" = 1 ]; then
  echo "== AGENT =="
  command -v yara >/dev/null 2>&1 && ok "binaire yara ($(yara --version 2>/dev/null))" || miss "binaire yara non installé"
  command -v jq   >/dev/null 2>&1 && ok "jq installé"                                   || miss "jq non installé (requis par yara.sh)"
  [ -f "$OSSEC/active-response/bin/yara/rules/syndrakon.yar" ] && ok "signatures syndrakon.yar" || miss "syndrakon.yar : $OSSEC/active-response/bin/yara/rules/"
  if [ -x "$OSSEC/active-response/bin/yara.sh" ]; then ok "script active-response yara.sh (exécutable)"; else miss "yara.sh absent ou non exécutable : $OSSEC/active-response/bin/yara.sh"; fi
  [ -d "$FIM_DIR" ] && ok "dossier surveillé $FIM_DIR existe" || warn "dossier surveillé $FIM_DIR absent (sera créé par le FIM/Ansible)"
  if command -v yara >/dev/null 2>&1 && [ -f "$OSSEC/active-response/bin/yara/rules/syndrakon.yar" ]; then
    yara "$OSSEC/active-response/bin/yara/rules/syndrakon.yar" "$OSSEC/active-response/bin/yara/rules/syndrakon.yar" >/dev/null 2>&1 \
      && ok "syndrakon.yar compile sans erreur" || miss "syndrakon.yar ne compile pas (yara a rejeté le fichier)"
  fi
  "$OSSEC/bin/wazuh-control" status 2>/dev/null | grep -q "wazuh-agentd is running" && ok "agent connecté (wazuh-agentd running)" || warn "wazuh-agentd ne tourne pas — démarrez l'agent"
  echo
fi

if [ "$is_manager" = 0 ] && [ "$is_agent" = 0 ]; then
  echo -e "${R}SENTINEL introuvable sous $OSSEC${N} — exécutez ce script sur le manager ou un agent."
  exit 2
fi

if [ "$fail" = 0 ]; then
  echo -e "${G}Tout est en place.${N} Lancez eicar_test.sh pour prouver la détection de bout en bout."
else
  echo -e "${R}Des éléments manquent${N} — relancez le playbook : ansible-playbook -i inventory.ini site.yml"
fi
exit $fail
