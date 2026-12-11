#!/bin/bash
# SYNDRAKON — retrouve l'adresse actuelle du manager SENTINEL-AGENTIC-SOC,
# même si son IP a changé. Affiche l'IP trouvée (rien d'autre sur stdout).
#
#   MGR=$(./find-sentinel.sh) && echo "$MGR"
#   SENTINEL_HOST=10.0.0.5 ./find-sentinel.sh        # override explicite
#   SENTINEL_CIDR=192.168.1.0/24 ./find-sentinel.sh  # forcer le sous-réseau scanné
#
# Ordre : override → mDNS (.local) → résolveur système → scan (signature Wazuh).
set -u
NAME="${SENTINEL_MDNS:-sentinel-agentic-soc.local}"
PORTS="${SENTINEL_PORTS:-1515,55000,1514}"   # signature d'un manager Wazuh
say() { echo "$@" >&2; }
ip=""

# 0) Override explicite (argument ou variable) — gagne toujours.
if [ -n "${1:-}" ]; then echo "$1"; exit 0; fi
if [ -n "${SENTINEL_HOST:-}" ]; then echo "$SENTINEL_HOST"; exit 0; fi

# 1) mDNS direct (fonctionne dès qu'avahi tourne sur le manager — après 1er déploiement)
if command -v avahi-resolve-host-name >/dev/null 2>&1; then
  ip=$(avahi-resolve-host-name -4 "$NAME" 2>/dev/null | awk '{print $2}')
fi

# 2) Résolveur système (nss-mdns, DNS, /etc/hosts)
[ -z "$ip" ] && ip=$(getent ahostsv4 "$NAME" 2>/dev/null | awk 'NR==1{print $1}')

# 3) Scan : sous-réseaux de la Kali (auto) ou SENTINEL_CIDR, ports Wazuh
if [ -z "$ip" ] && command -v nmap >/dev/null 2>&1; then
  if [ -n "${SENTINEL_CIDR:-}" ]; then
    cidrs="$SENTINEL_CIDR"
  else
    # sous-réseaux IPv4 connectés de la Kali (ex : 10.188.88.23/24)
    cidrs=$(ip -o -f inet addr show up scope global 2>/dev/null | awk '{print $4}' | sort -u)
  fi
  for c in $cidrs; do
    say "Scan de $c (ports $PORTS)…"
    ip=$(nmap -p "$PORTS" --open -oG - "$c" 2>/dev/null \
          | awk '/Ports:/ && (/1515\/open/ || /55000\/open/) {print $2; exit}')
    [ -n "$ip" ] && break
  done
fi

if [ -z "$ip" ]; then
  say "Manager SENTINEL introuvable (mDNS '$NAME' + scan des ports $PORTS)."
  say "Donnez l'IP courante du manager (celle de votre dashboard) :"
  say "    SENTINEL_HOST=<ip> ./find-sentinel.sh        (ou  MGR=<ip>  dans le runbook)"
  exit 1
fi
echo "$ip"
