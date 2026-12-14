# Reto 3 — "El Parche que Nadie Instaló"
**Seguridad de Sistemas Operativos · Técnico Superior en Ciberseguridad (ITSE)**
Caso: Cooperativa Veragüense de Ahorro — gestión de vulnerabilidades y parches en Windows Server 2022, Ubuntu y contenedores.

## Integrantes y roles
| Integrante | Rol |
|---|---|
| Integrante 1 | Arquitecto/a de infraestructura |
| Integrante 2 | Especialista Windows |
| Integrante 3 | Especialista Linux y automatización |

## Laboratorio (VMware Workstation, red NAT 192.168.209.0/24)
| VM | Sistema | IP | Función |
|---|---|---|---|
| DC01 | Windows Server 2022 | 192.168.209.10 | Controlador de dominio coop.local, DNS, GPO |
| SRV-LNX01 | Ubuntu 26.04.1 LTS (autorizado por el docente) | 192.168.209.129 | Docker Compose: nginx + PostgreSQL |
| WKS01 | Windows 11 Pro | DHCP | Equipo del anillo de prueba de parches |
| ATK01 | Kali Linux | 192.168.209.137 | Escaneos Nmap y administración SSH |

## Estructura del repositorio
~~~
linux/scripts/      patch-report.sh, docker-bridge-guard.sh
linux/docker/       docker-compose.yml (final, fijado por digest) y .pre-parche (inicial)
linux/config/       unattended-upgrades, sshd, fail2ban, auditd, journald, sysctl, modprobe, pwquality, systemd
linux/evidencias/   inventario, trivy, lynis, priorizacion (CVSS + CISA KEV), reportes
windows/scripts/    Get-PatchStatus.ps1
windows/gpo/        Respaldos y reportes HTML: WU-Prueba, WU-Produccion y baseline Microsoft (SCT)
windows/evidencias/ inventario, hardeningkitty, reportes
red/nmap/           Escaneos Nmap inicial y final de DC01 y SRV-LNX01
docs/               Informe, resumen ejecutivo y politica de gestion de parches
~~~

## Resultados (antes → después)
| Indicador | Antes | Después |
|---|---|---|
| Ubuntu: paquetes pendientes (seguridad) | 57 (5) | 0 (0) |
| Contenedores: vulnerabilidades HIGH+CRITICAL (Trivy) | 452 (81 críticas) | 114 (2 críticas) |
| nginx | 1.20.2 (28 H+C, 5 críticas) | 1.31.7 mainline-slim (10 H, 0 críticas) |
| PostgreSQL | 12.0, Debian 10 sin soporte (424 H+C) | 17.12, Debian 13 (104 H+C) |
| Lynis (hardening index) | 59 | 82 |
| Windows: días sin parchear / actualizaciones de seguridad pendientes | 1 746 / 2 | 0 / 0 |
| HardeningKitty (Microsoft Security Baseline DC) | 24,1 % | 57,9 % |
| patch-report.sh / Get-PatchStatus.ps1 | NO CUMPLE | CUMPLE |

## Uso de los scripts
Linux (requiere sudo; código de salida 1 = NO CUMPLE):
~~~
sudo ./linux/scripts/patch-report.sh /ruta/salida
~~~
Windows (PowerShell como administrador; código de salida 1 = NO CUMPLE):
~~~
.\windows\scripts\Get-PatchStatus.ps1 -OutputDir C:\Reportes -MaxDiasSinParche 30
~~~

## Proceso de parcheo implementado
1. Inventario y escaneo inicial (Nmap, Trivy, Lynis, HardeningKitty, scripts propios).
2. Priorización por CVSS, CISA KEV y exposición del servicio.
3. Anillo de prueba (WKS01, GPO WU-Prueba: instalación automática diaria 03:00) antes que producción (DC01, GPO WU-Produccion: descarga y notifica; instalación aprobada).
4. Instantánea VMware pre-parche → parcheo → verificación → instantánea post-parche (reversión disponible).
5. Imágenes de contenedor probadas con Trivy antes de desplegarlas y fijadas por digest.
6. Escaneo final y comparación.

## Secretos
db_password.txt, respaldos .sql y claves SSH están excluidos con .gitignore. Los reportes de Trivy muestran el secreto detectado en la imagen de PostgreSQL enmascarado.
