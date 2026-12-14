#!/usr/bin/env bash
# docker-bridge-guard.sh - Control compensatorio (Reto 3)
# Detecta puentes de Docker sin IPv4, lo registra y restablece el servicio.
set -euo pipefail
falla=0
for br in docker0 $(ip -o link show type bridge | awk -F': ' '{print $2}' | grep '^br-' || true); do
  if ! ip -4 addr show dev "$br" | grep -q 'inet '; then
    logger -t docker-bridge-guard "ALERTA: el puente $br perdio su IPv4"
    falla=1
  fi
done
if [[ $falla -eq 1 ]]; then
  logger -t docker-bridge-guard "Reiniciando Docker y el stack coop-stack"
  systemctl restart docker
  docker compose -f /home/j0rg3/coop-stack/docker-compose.yml up -d
  logger -t docker-bridge-guard "Servicio restablecido"
fi
