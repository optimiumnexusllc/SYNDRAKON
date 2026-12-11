#!/bin/bash
# SYNDRAKON — retrouve l'adresse actuelle du manager SENTINEL-AGENTIC-SOC,
# même si son IP a changé. Affiche l'IP (ou le nom) trouvée, pour l'inventaire :
#
#   ansible-playbook site.yml -e ansible_host=$(./find-sentinel.sh)
#
# Ordre : 1) nom mDNS (.local)  2) résolution système  3) scan du réseau (port API).
set -u
NAME="${SENTINEL_MDNS:-sentinel-agentic-soc.local}"
PORT="${SENTINEL_PORT:-55000}"        # API du manager Wazuh
CIDR="${SENTINEL_CIDR:-10.188.88.0/24}"

ip=""

# 1) mDNS direct
if command -v avahi-resolve-host-name >/dev/null 2>&1; then
  ip=$(avahi-resolve-host-name -4 "$NAME" 2>/dev/null | awk '{print $2}')
fi

# 2) résolveur système (nss-mdns, DNS, /etc/hosts)
if [ -z "$ip" ]; then
  ip=$(getent ahostsv4 "$NAME" 2>/dev/null | awk 'NR==1{print $1}')
fi

# 3) dernier recours : scan du sous-réseau pour le port de l'API manager
if [ -z "$ip" ] && command -v nmap >/dev/null 2>&1; then
  echo "mDNS indisponible — scan de $CIDR pour le port $PORT…" >&2
  ip=$(nmap -p "$PORT" --open -oG - "$CIDR" 2>/dev/null \
        | awk -v p="$PORT" '$0 ~ p"/open" {print $2; exit}')
fi

if [ -z "$ip" ]; then
  echo "Manager SENTINEL introuvable (mDNS '$NAME', port $PORT sur $CIDR)." >&2
  echo "Indiquez l'IP à la main dans inventory.ini, ou ajustez SENTINEL_CIDR." >&2
  exit 1
fi

echo "$ip"
