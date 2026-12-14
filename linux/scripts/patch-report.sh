#!/usr/bin/env bash
# patch-report.sh - Reporte de parches pendientes
# Reto 3 "El Parche que Nadie Instaló" - Cooperativa Veragüense de Ahorro
# Uso: sudo ./patch-report.sh [directorio_salida]
# Salida: CSV de paquetes pendientes + resumen TXT. Código de salida 1 = NO CUMPLE.
set -euo pipefail

OUTDIR="${1:-/var/log/patch-report}"
[[ $EUID -eq 0 ]] || { echo "Ejecutar con sudo" >&2; exit 2; }
mkdir -p "$OUTDIR"
FECHA=$(date +%Y%m%d_%H%M)
HOST=$(hostname)
CSV="$OUTDIR/paquetes_${HOST}_${FECHA}.csv"
RES="$OUTDIR/resumen_${HOST}_${FECHA}.txt"

# 1. Paquetes pendientes (LC_ALL=C fuerza salida en inglés para poder procesarla)
apt-get update -qq >/dev/null 2>&1 || echo "[!] No se pudieron actualizar los índices" >&2
echo "host,paquete,version_actual,version_nueva,origen,seguridad" > "$CSV"
LC_ALL=C apt list --upgradable 2>/dev/null | tail -n +2 | while IFS= read -r l; do
  pkg=${l%%/*}
  origen=$(awk '{print $1}' <<<"$l" | cut -d/ -f2); origen=${origen//,/;}
  nueva=$(awk '{print $2}' <<<"$l")
  actual=$(sed -n 's/.*upgradable from: \(.*\)\]/\1/p' <<<"$l")
  seg=no; [[ "$origen" == *security* ]] && seg=si
  echo "$HOST,$pkg,$actual,$nueva,$origen,$seg" >> "$CSV"
done
TOTAL=$(( $(wc -l < "$CSV") - 1 ))
SEG=$(grep -c ',si$' "$CSV" || true)

# 2. Reinicio pendiente y kernel en ejecución
REINICIO=no; [[ -f /var/run/reboot-required ]] && REINICIO=si
KERNEL=$(uname -r)

# 3. Resumen, con vulnerabilidades de imágenes si hay Docker, Trivy y jq
{
  echo "=== Reporte de parches - $HOST - $(date '+%Y-%m-%d %H:%M') ==="
  echo "Paquetes pendientes: $TOTAL (de seguridad: $SEG)"
  echo "Kernel en ejecución: $KERNEL | Reinicio pendiente: $REINICIO"
  if command -v docker >/dev/null; then
    echo "--- Imágenes de contenedor en ejecución ---"
    for img in $(docker ps --format '{{.Image}}' | sort -u); do
      if command -v trivy >/dev/null && command -v jq >/dev/null; then
        n=$(trivy image -q --severity CRITICAL,HIGH --format json "$img" \
            | jq '[.Results[]?.Vulnerabilities[]?] | length')
        echo "$img -> CRITICAL+HIGH: $n"
      else
        echo "$img"
      fi
    done
  fi
  if [[ $SEG -gt 0 ]]; then echo "ESTADO: NO CUMPLE"; else echo "ESTADO: CUMPLE"; fi
} | tee "$RES"

[[ $SEG -gt 0 ]] && exit 1 || exit 0
