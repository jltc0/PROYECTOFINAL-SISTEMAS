# Comandos del Reto 3 — "El Parche que Nadie Instaló"

Registro de los comandos usados para resolver el proyecto, en el orden en que se ejecutaron y con su versión final (ya corregida).
Cada bloque indica la **máquina** donde se ejecuta.

| Máquina | Sistema | IP |
|---|---|---|
| SRV-LNX01 | Ubuntu 26.04.1 LTS (autorizado por el docente) | 192.168.209.129 |
| DC01 | Windows Server 2022 | 192.168.209.10 |
| WKS01 | Windows 11 Pro | DHCP |
| ATK01 | Kali Linux | 192.168.209.137 |

> Los archivos completos (scripts, `docker-compose.yml`, configuraciones) están en las carpetas `linux/` y `windows/` de este repositorio. Aquí se indica cómo se crearon y aplicaron.
> Ningún comando contiene contraseñas: cuando se piden, se escriben de forma interactiva.

---

## Parte 1 · Linux (SRV-LNX01)

### 1.1 Instalar Docker Engine y Docker Compose
*No se ejecuta `apt upgrade` en este paso, para conservar el estado sin parchear.*
```bash
sudo apt update
sudo apt install -y ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}") stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo docker --version
sudo docker compose version
sudo docker run hello-world
sudo docker container prune -f
sudo docker rmi hello-world
```

### 1.2 Desplegar el stack desactualizado (línea base insegura)
```bash
mkdir -p ~/coop-stack && cd ~/coop-stack
nano docker-compose.yml        # contenido: linux/docker/docker-compose.yml.pre-parche
openssl rand -base64 24 > db_password.txt
chmod 644 db_password.txt      # el contenedor corre como usuario postgres y debe leerlo
sudo docker compose config --quiet && echo "YAML OK"
sudo docker compose up -d      # si da "TLS handshake timeout", repetir
sudo docker compose ps
sudo docker images
sudo docker image inspect --format '{{index .RepoTags 0}}  ->  creada: {{.Created}}' nginxinc/nginx-unprivileged:1.20-alpine postgres:12.0
curl -I http://localhost:8080
```
**VMware:** instantánea `Linea base insegura` de SRV-LNX01.

### 1.3 Inventario
```bash
mkdir -p ~/evidencias/inventario
lsb_release -a > ~/evidencias/inventario/so.txt 2>/dev/null; uname -r >> ~/evidencias/inventario/so.txt
sudo apt update
apt list --upgradable 2>/dev/null | tee ~/evidencias/inventario/apt_upgradable_inicial.txt
sudo ss -tulpn | tee ~/evidencias/inventario/puertos_inicial.txt
sudo docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}' | tee ~/evidencias/inventario/contenedores_inicial.txt
echo "Paquetes pendientes: $(($(wc -l < ~/evidencias/inventario/apt_upgradable_inicial.txt)-1))  |  De seguridad: $(grep -c security ~/evidencias/inventario/apt_upgradable_inicial.txt)"
```

### 1.4 Trivy: instalación y escaneo inicial de imágenes
```bash
sudo apt install -y wget gnupg jq
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg > /dev/null
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" | sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt update
sudo apt install -y trivy
trivy --version

mkdir -p ~/evidencias/trivy && cd ~/coop-stack
for img in $(sudo docker compose config --images); do n=$(echo "$img" | tr '/:' '__'); sudo trivy image --severity HIGH,CRITICAL "$img" > ~/evidencias/trivy/inicial_$n.txt; sudo trivy image --format json -o ~/evidencias/trivy/inicial_$n.json "$img"; done

# El reporte de texto de postgres quedó vacío en la primera pasada; se regeneró:
sudo trivy image --severity HIGH,CRITICAL postgres:12.0 > ~/evidencias/trivy/inicial_postgres_12.0.txt

grep -h -B2 "^Total:" ~/evidencias/trivy/inicial_*.txt
for f in ~/evidencias/trivy/inicial_*.json; do echo "$(basename $f) -> CRITICAL: $(jq '[.Results[]?.Vulnerabilities[]?|select(.Severity=="CRITICAL")]|length' $f)  HIGH: $(jq '[.Results[]?.Vulnerabilities[]?|select(.Severity=="HIGH")]|length' $f)"; done
```

### 1.5 Diagnóstico inicial con Lynis
```bash
mkdir -p ~/evidencias/lynis
sudo apt install -y lynis
sudo lynis audit system --quick | tee ~/evidencias/lynis/lynis_inicial.txt
sudo cp /var/log/lynis-report.dat ~/evidencias/lynis/lynis_inicial_report.dat && sudo chown $USER: ~/evidencias/lynis/lynis_inicial_report.dat
echo "Hardening index: $(grep '^hardening_index=' ~/evidencias/lynis/lynis_inicial_report.dat | cut -d= -f2)  |  Warnings: $(grep -c '^warning\[\]' ~/evidencias/lynis/lynis_inicial_report.dat)  |  Sugerencias: $(grep -c '^suggestion\[\]' ~/evidencias/lynis/lynis_inicial_report.dat)"
```

### 1.6 Priorización con CVSS + CISA KEV
```bash
mkdir -p ~/evidencias/priorizacion && cd ~/evidencias/priorizacion
wget https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv -O kev.csv

(echo '"imagen","cve","paquete","version_instalada","version_corregida","severidad","cvss_v3"'; for f in ~/evidencias/trivy/inicial_*.json; do img=$(jq -r '.ArtifactName' $f); jq -r --arg img "$img" '.Results[]?.Vulnerabilities[]? | select(.Severity=="CRITICAL" or .Severity=="HIGH") | [$img, .VulnerabilityID, .PkgName, .InstalledVersion, (.FixedVersion // "sin fix"), .Severity, ((.CVSS.nvd.V3Score // .CVSS.redhat.V3Score // "") | tostring)] | @csv' $f; done | sort -u) > cves_trivy.csv
cut -d, -f2 cves_trivy.csv | tr -d '"' | grep '^CVE' | sort -u > cves.txt
grep -F -w -f cves.txt kev.csv > cves_en_kev.csv
grep -F -w -f <(cut -d, -f1 cves_en_kev.csv | tr -d '"') cves_trivy.csv > priorizacion_P1.csv
echo "CVE únicos HIGH/CRITICAL: $(wc -l < cves.txt)  |  En CISA KEV (P1): $(wc -l < cves_en_kev.csv)"

# Prueba de control del método (CVE-2021-3156 sí está en KEV):
grep -c "^CVE-" kev.csv
echo "CVE-2021-3156" | grep -F -w -f - kev.csv | cut -d, -f1-3

# Matriz: P2 si CVSS >= 9 o la imagen está expuesta (nginx); P3 en el resto
awk -F, 'NR==1{print $0",\"prioridad\",\"plazo\""; next} {g=$0; gsub(/"/,"",g); split(g,a,","); c=(a[7]==""?(a[6]=="CRITICAL"?9.0:7.0):a[7]+0); if (c>=9) {p="P2";t="7-15 dias"} else if (a[1] ~ /nginx/) {p="P2";t="7-15 dias"} else {p="P3";t="30 dias"}; print $0",\""p"\",\""t"\""}' cves_trivy.csv > matriz_priorizacion.csv
tail -n +2 matriz_priorizacion.csv | tr -d '"' | awk -F, '{print $1" -> "$8}' | sort | uniq -c
tail -n +2 matriz_priorizacion.csv | tr -d '"' | sort -t, -k7 -nr | head -10 | cut -d, -f1,2,3,5,7,8
grep security ~/evidencias/inventario/apt_upgradable_inicial.txt
```

### 1.7 Script `patch-report.sh` (ejecución "antes")
```bash
mkdir -p ~/scripts && cd ~/scripts
nano patch-report.sh            # contenido: linux/scripts/patch-report.sh
chmod +x patch-report.sh
sudo apt install -y shellcheck
shellcheck patch-report.sh && echo "ShellCheck: sin observaciones"
sudo ./patch-report.sh ~/evidencias/reportes; echo "Código de salida: $?"
head -4 ~/evidencias/reportes/paquetes_*.csv
```

### 1.8 Incidente: puentes de Docker sin IPv4 (diagnóstico y corrección)
Síntoma: desde Kali, el puerto 8080 aparecía `filtered`.
```bash
sudo ufw status verbose
sysctl net.ipv4.ip_forward
sudo iptables -L FORWARD -n -v | head -15
sudo iptables -t nat -L DOCKER -n
ip route get 172.19.0.2
ip -br addr
networkctl list
systemctl is-active NetworkManager
# Corrección:
sudo systemctl restart docker
cd ~/coop-stack && sudo docker compose up -d
ip -br addr | grep -E "docker0|br-"
```

### 1.9 unattended-upgrades
```bash
sudo apt install -y unattended-upgrades apt-listchanges needrestart
# Contenido de los dos archivos: linux/config/20auto-upgrades y linux/config/52unattended-upgrades-cooperativa
sudo nano /etc/apt/apt.conf.d/20auto-upgrades
sudo nano /etc/apt/apt.conf.d/52unattended-upgrades-cooperativa
apt-config dump | grep -E "APT::Periodic|Package-Blacklist|Automatic-Reboot|Remove-Unused"
systemctl list-timers 'apt-daily*' --no-pager
sudo unattended-upgrade --dry-run --debug 2>&1 | grep -i -E "allowed origins|blacklist|packages that will be upgraded|no packages" | head
```

### 1.10 Parcheo del sistema
**VMware:** instantánea `pre-parche` de SRV-LNX01.
```bash
sudo apt upgrade -y
ls /var/run/reboot-required 2>/dev/null && cat /var/run/reboot-required.pkgs || echo "No requiere reinicio"
ip -br addr | grep -E "docker0|br-"
cd ~/coop-stack && sudo docker compose up -d
sudo docker compose ps
curl -I http://localhost:8080 | head -2
echo "Pendientes ahora: $(LC_ALL=C apt list --upgradable 2>/dev/null | tail -n +2 | wc -l)"
```

### 1.11 Actualización de imágenes (probar antes de desplegar)
```bash
# Candidatas
sudo docker pull postgres:17
sudo docker pull nginxinc/nginx-unprivileged:stable-alpine
sudo docker pull nginxinc/nginx-unprivileged:stable-alpine-slim
sudo docker pull nginxinc/nginx-unprivileged:mainline-alpine-slim
sudo docker image inspect postgres:17 --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -E "PG_VERSION|PGDATA"
sudo docker run --rm --entrypoint nginx nginxinc/nginx-unprivileged:mainline-alpine-slim -v
for i in stable-alpine stable-alpine-slim mainline-alpine-slim; do echo "== $i"; sudo trivy image -q --severity HIGH,CRITICAL nginxinc/nginx-unprivileged:$i | grep -B2 "^Total"; done
sudo trivy image -q --severity HIGH,CRITICAL postgres:17 | grep -B2 "^Total"
sudo docker image inspect nginxinc/nginx-unprivileged:mainline-alpine-slim --format '{{index .RepoDigests 0}}'

# Respaldo (el < /dev/null evita que el comando quede colgado)
cd ~/coop-stack
timeout 30 sudo docker compose exec -T db pg_dumpall -U postgres -w < /dev/null > ~/evidencias/respaldo_db_pre_migracion.sql; echo "Código: $?"
cp docker-compose.yml docker-compose.yml.pre-parche

# Migración
sudo docker compose down
sudo docker volume rm coop-stack_dbdata
nano docker-compose.yml          # contenido: linux/docker/docker-compose.yml (imágenes fijadas por digest)
grep -n "image:" docker-compose.yml
sudo docker compose up -d
sleep 15 && cat ~/evidencias/respaldo_db_pre_migracion.sql | sudo docker compose exec -T db psql -U postgres -q
sudo docker compose ps --format 'table {{.Name}}\t{{.Image}}\t{{.Status}}'
sudo docker compose exec -T db psql -U postgres -c "SELECT version();" < /dev/null
curl -sI http://localhost:8080 | head -2
```

### 1.12 Escaneo final
```bash
cd ~/coop-stack && for img in $(sudo docker compose config --images); do n=$(echo "$img" | cut -d@ -f1 | tr '/:' '__'); sudo trivy image -q --severity HIGH,CRITICAL "$img" > ~/evidencias/trivy/final_$n.txt; sudo trivy image -q --format json -o ~/evidencias/trivy/final_$n.json "$img"; done
grep -h -B2 "^Total:" ~/evidencias/trivy/final_*.txt
sudo lynis audit system --quick > ~/evidencias/lynis/lynis_final.txt 2>&1
sudo cp /var/log/lynis-report.dat ~/evidencias/lynis/lynis_final_report.dat && sudo chown $USER: ~/evidencias/lynis/lynis_final_report.dat
sudo ~/scripts/patch-report.sh ~/evidencias/reportes; echo "Código de salida: $?"
```
**VMware:** instantánea `post-parche` de SRV-LNX01.

### 1.13 Núcleo común y hardening
```bash
# Paquetes y servicios
sudo apt install -y apt-show-versions debsums libpam-tmpdir libpam-pwquality acct auditd fail2ban openssh-server
dpkg -l | awk '/^rc/{print $2}' | xargs -r sudo apt purge -y
sudo systemctl disable --now avahi-daemon.service avahi-daemon.socket
sudo systemctl enable --now auditd acct fail2ban ssh

# Banner legal (contenido en /etc/issue y /etc/issue.net)
sudo nano /etc/issue.net
sudo cp /etc/issue.net /etc/issue

# SSH solo con claves (contenido: linux/config/10-hardening.conf)
sudo nano /etc/ssh/sshd_config.d/10-hardening.conf
sudo sshd -t && sudo systemctl reload ssh && echo "SSH recargado OK"
sudo sshd -T | grep -E "^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|pubkeyauthentication|allowusers|maxauthtries|banner) "

# Política de contraseñas
sudo cp /etc/login.defs /etc/login.defs.bak
sudo sed -i -E 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS\t90/; s/^PASS_MIN_DAYS.*/PASS_MIN_DAYS\t1/; s/^PASS_WARN_AGE.*/PASS_WARN_AGE\t7/' /etc/login.defs
printf "SHA_CRYPT_MIN_ROUNDS 5000\nSHA_CRYPT_MAX_ROUNDS 50000\n" | sudo tee -a /etc/login.defs
echo -e "UMASK\t\t027" | sudo tee -a /etc/login.defs
sudo chage -M 90 -m 1 -W 7 j0rg3
sudo mkdir -p /etc/security/pwquality.conf.d
sudo nano /etc/security/pwquality.conf.d/10-cooperativa.conf     # contenido: linux/config/10-cooperativa.conf

# Registros con retención
sudo mkdir -p /etc/systemd/journald.conf.d /var/log/journal
sudo nano /etc/systemd/journald.conf.d/10-retencion.conf          # contenido: linux/config/10-retencion.conf
sudo systemctl restart systemd-journald
sudo sed -i -E 's/^max_log_file\s*=.*/max_log_file = 50/; s/^num_logs\s*=.*/num_logs = 10/; s/^max_log_file_action\s*=.*/max_log_file_action = ROTATE/' /etc/audit/auditd.conf
sudo nano /etc/audit/rules.d/50-cooperativa.rules                 # contenido: linux/config/50-cooperativa.rules
# En Ubuntu 26.04 sudo es sudo-rs: la regla vigila la ruta real
readlink -f /usr/bin/sudo
sudo sed -i "s#^-w /usr/bin/sudo -p x#-w $(readlink -f /usr/bin/sudo) -p x#" /etc/audit/rules.d/50-cooperativa.rules
sudo augenrules --load
sudo systemctl restart auditd
sudo auditctl -l
sudo true && sleep 1 && sudo ausearch -k sudo_uso -i --start recent | grep "syscall=execve" | tail -2

# Kernel y superficie (contenido: linux/config/cooperativa-hardening.conf y 90-cooperativa-hardening.conf)
sudo nano /etc/modprobe.d/cooperativa-hardening.conf
sudo nano /etc/sysctl.d/90-cooperativa-hardening.conf
sudo sysctl --system > /dev/null && echo "sysctl aplicado"
for c in as cc gcc g++ c++ clang; do p=$(command -v $c) && sudo chmod o-rwx "$(readlink -f "$p")" && echo "Restringido: $(readlink -f "$p")"; done
sudo modprobe -n -v usb-storage; sudo modprobe -n -v sctp

# Ajustes finales según Lynis
sudo nano /etc/fail2ban/jail.local                                # contenido: linux/config/jail.local
sudo systemctl restart fail2ban && sleep 3 && sudo fail2ban-client status sshd
sudo sed -i 's/^CRON_CHECK=.*/CRON_CHECK=weekly/' /etc/default/debsums
sudo apt install -y --no-install-recommends rkhunter
sudo rkhunter --propupd
sudo chmod 600 /etc/crontab /etc/ssh/sshd_config && sudo chmod 700 /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly

# Medición
sudo lynis audit system --quick > ~/evidencias/lynis/lynis_hardening.txt 2>&1 && sudo cp /var/log/lynis-report.dat ~/evidencias/lynis/lynis_hardening_report.dat && sudo chown $USER: ~/evidencias/lynis/lynis_hardening_report.dat
for e in inicial final hardening; do f=~/evidencias/lynis/lynis_${e}_report.dat; echo "Lynis $e -> Hardening index: $(grep '^hardening_index=' $f | cut -d= -f2) | Warnings: $(grep -c '^warning\[\]' $f) | Sugerencias: $(grep -c '^suggestion\[\]' $f)"; done
```
**VMware:** instantánea `Hardening final` de SRV-LNX01.

### 1.14 Control compensatorio `docker-bridge-guard`
```bash
sudo nano /usr/local/sbin/docker-bridge-guard.sh                  # contenido: linux/scripts/docker-bridge-guard.sh
sudo chmod 750 /usr/local/sbin/docker-bridge-guard.sh
sudo shellcheck /usr/local/sbin/docker-bridge-guard.sh
sudo nano /etc/systemd/system/docker-bridge-guard.service         # contenido: linux/config/docker-bridge-guard.service
sudo nano /etc/systemd/system/docker-bridge-guard.timer           # contenido: linux/config/docker-bridge-guard.timer
sudo chmod 644 /etc/systemd/system/docker-bridge-guard.* && sudo systemctl daemon-reload && sudo systemctl enable --now docker-bridge-guard.timer

# Prueba: se provoca la falla y el control la recupera
BR=$(ip -br addr | awk '/172\.19\.0\.1/{print $1}'); sudo ip -4 addr flush dev "$BR"
sleep 70; sudo journalctl -t docker-bridge-guard --no-pager -o short-iso | tail -5; curl -sI http://localhost:8080 | head -2
```
**VMware:** instantánea `Hardening final v2` de SRV-LNX01.

### 1.15 Automatización semanal del reporte
```bash
sudo install -m 750 ~/scripts/patch-report.sh /usr/local/sbin/patch-report.sh
echo "0 6 * * 1 root /usr/local/sbin/patch-report.sh /var/log/patch-report >/dev/null 2>&1" | sudo tee /etc/cron.d/patch-report
sudo /usr/local/sbin/patch-report.sh /var/log/patch-report >/dev/null 2>&1; echo "Código: $?"
```

---

## Parte 2 · Kali (ATK01)

### 2.1 Nmap inicial
```bash
mkdir -p ~/evidencias/nmap && cd ~/evidencias/nmap
sudo nmap -sV -O -p- 192.168.209.129 -oA inicial_srvlnx01
sudo nmap -sU -p 5353 192.168.209.129 -oA inicial_udp_srvlnx01
sudo nmap -sV --script vuln 192.168.209.129 -oA vuln_inicial_srvlnx01
sudo nmap -sV --script vulners -p 8080 192.168.209.129 -oA vulners_inicial_srvlnx01
sudo nmap -sV -O -p- 192.168.209.10 -oA inicial_dc01
sudo nmap -sV --script "vuln and not dos" -p 53,88,135,139,389,445,464,593,636,3268,3269,5985,9389 192.168.209.10 -oA vuln_inicial_dc01
sudo nmap -p 445 --script smb-protocols,smb2-security-mode,smb-os-discovery 192.168.209.10 -oA smb_inicial_dc01
```

### 2.2 Clave SSH del administrador
```bash
ssh-keygen -t ed25519 -C "admin-cooperativa@atk01" -f ~/.ssh/id_ed25519_coop
ssh-copy-id -i ~/.ssh/id_ed25519_coop.pub j0rg3@192.168.209.129
ssh -i ~/.ssh/id_ed25519_coop j0rg3@192.168.209.129 "hostname; whoami"
# Después de desactivar contraseñas en el servidor:
ssh -i ~/.ssh/id_ed25519_coop j0rg3@192.168.209.129 "echo Acceso con clave OK"
ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password j0rg3@192.168.209.129   # Permission denied (publickey)
```

### 2.3 Nmap final y comparativo
```bash
cd ~/evidencias/nmap
sudo nmap -sV -O -p- 192.168.209.10 -oA final_dc01
sudo nmap -p 445 --script smb-protocols,smb2-security-mode 192.168.209.10 -oA smb_final_dc01
sudo nmap -sV -O -p- 192.168.209.129 -oA final_srvlnx01
sudo nmap -sU -p 5353 192.168.209.129 -oA final_udp_srvlnx01
sudo nmap -sV --script vulners -p 8080 192.168.209.129 -oA vulners_final_srvlnx01
for h in dc01 srvlnx01; do for e in inicial final; do echo "$e $h -> $(grep -o '[0-9]*/open/[a-z]*' ${e}_${h}.gnmap | cut -d/ -f1 | tr '\n' ' ')"; done; done
```

---

## Parte 3 · Windows (DC01 y WKS01)

### 3.1 DC01: IP fija, nombre y controlador de dominio
```powershell
Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Select-Object InterfaceAlias, NextHop
Set-NetIPInterface -InterfaceAlias "Ethernet0" -Dhcp Disabled
Remove-NetIPAddress -InterfaceAlias "Ethernet0" -AddressFamily IPv4 -Confirm:$false
Remove-NetRoute -InterfaceAlias "Ethernet0" -AddressFamily IPv4 -Confirm:$false
New-NetIPAddress -InterfaceAlias "Ethernet0" -IPAddress 192.168.209.10 -PrefixLength 24 -DefaultGateway 192.168.209.2
Set-DnsClientServerAddress -InterfaceAlias "Ethernet0" -ServerAddresses 192.168.209.2
Rename-Computer -NewName "DC01" -Restart

Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Install-ADDSForest -DomainName "coop.local" -DomainNetbiosName "COOP" -InstallDns -SafeModeAdministratorPassword (Read-Host -AsSecureString "Contraseña DSRM") -Force

Get-ComputerInfo | Select-Object CsName, CsDomain, CsDomainRole
Get-ADDomain | Select-Object DNSRoot, NetBIOSName, DomainMode
Add-DnsServerForwarder -IPAddress 192.168.209.2
Resolve-DnsName www.microsoft.com | Select-Object -First 2 Name, IPAddress
```
**VMware:** instantánea `Linea base insegura` de DC01.

### 3.2 DC01: inventario, hora y diagnóstico de cumplimiento
```powershell
New-Item -ItemType Directory -Path C:\evidencias\inventario -Force | Out-Null
Get-ComputerInfo | Select-Object CsName, CsDomain, WindowsProductName, OsBuildNumber, OsLastBootUpTime | Tee-Object -FilePath C:\evidencias\inventario\so.txt
Get-HotFix | Sort-Object InstalledOn -Descending | Tee-Object -FilePath C:\evidencias\inventario\hotfix_inicial.txt | Format-Table HotFixID, Description, InstalledOn
Get-NetTCPConnection -State Listen | Sort-Object LocalPort -Unique | Select-Object LocalAddress, LocalPort, @{n='Proceso';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} | Tee-Object -FilePath C:\evidencias\inventario\puertos_inicial.txt | Format-Table -AutoSize
Get-Service | Where-Object Status -eq Running | Export-Csv C:\evidencias\inventario\servicios_inicial.csv -NoTypeInformation -Encoding UTF8
Set-TimeZone -Id "SA Pacific Standard Time"; Get-Date

# HardeningKitty (lista Microsoft Security Baseline para DC)
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
New-Item -ItemType Directory -Path C:\herramientas -Force | Out-Null; Set-Location C:\herramientas
$r = Invoke-RestMethod https://api.github.com/repos/scipag/HardeningKitty/releases/latest; Invoke-WebRequest $r.zipball_url -OutFile HardeningKitty.zip -UseBasicParsing
Expand-Archive .\HardeningKitty.zip -DestinationPath .\HK -Force; $hk = (Get-ChildItem .\HK -Directory | Select-Object -First 1).FullName
New-Item -ItemType Directory -Path C:\evidencias\hardeningkitty -Force | Out-Null
Import-Module "$hk\HardeningKitty.psm1"
Invoke-HardeningKitty -Mode Audit -Log -LogFile C:\evidencias\hardeningkitty\hk_inicial.log -Report -ReportFile C:\evidencias\hardeningkitty\hk_inicial.csv -FileFindingList "$hk\lists\finding_list_msft_security_baseline_windows_server_2022_21h2_dc_machine.csv"
```

### 3.3 DC01: script `Get-PatchStatus.ps1` (ejecución "antes")
```powershell
New-Item -ItemType Directory -Path C:\scripts -Force | Out-Null; notepad C:\scripts\Get-PatchStatus.ps1   # contenido: windows/scripts/Get-PatchStatus.ps1
Install-PackageProvider -Name NuGet -Force | Out-Null; Install-Module PSScriptAnalyzer -Force -Scope CurrentUser
Invoke-ScriptAnalyzer -Path C:\scripts\Get-PatchStatus.ps1 -Severity Error,Warning
& C:\scripts\Get-PatchStatus.ps1 -OutputDir C:\evidencias\reportes; "Codigo de salida: $LASTEXITCODE"
```

### 3.4 DC01: GPO de Windows Update por anillos
```powershell
Import-Module ActiveDirectory, GroupPolicy; New-Item -ItemType Directory -Path C:\evidencias\gpo -Force | Out-Null
New-ADOrganizationalUnit -Name "Parches-Prueba" -Path "DC=coop,DC=local"; New-ADOrganizationalUnit -Name "Parches-Produccion" -Path "DC=coop,DC=local"
New-GPO -Name "WU-Prueba" -Comment "Anillo de prueba: instala parches automaticamente" | New-GPLink -Target "OU=Parches-Prueba,DC=coop,DC=local"
New-GPO -Name "WU-Produccion" -Comment "Anillo de produccion: descarga y notifica" | New-GPLink -Target "OU=Domain Controllers,DC=coop,DC=local"
New-GPLink -Name "WU-Produccion" -Target "OU=Parches-Produccion,DC=coop,DC=local"

$au = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU"; $wu = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate"
Set-GPRegistryValue -Name "WU-Prueba" -Key $au -ValueName NoAutoUpdate -Type DWord -Value 0
Set-GPRegistryValue -Name "WU-Prueba" -Key $au -ValueName AUOptions -Type DWord -Value 4
Set-GPRegistryValue -Name "WU-Prueba" -Key $au -ValueName ScheduledInstallDay -Type DWord -Value 0
Set-GPRegistryValue -Name "WU-Prueba" -Key $au -ValueName ScheduledInstallTime -Type DWord -Value 3
Set-GPRegistryValue -Name "WU-Produccion" -Key $au -ValueName NoAutoUpdate -Type DWord -Value 0
Set-GPRegistryValue -Name "WU-Produccion" -Key $au -ValueName AUOptions -Type DWord -Value 3
foreach ($g in "WU-Prueba","WU-Produccion") {
  Set-GPRegistryValue -Name $g -Key $au -ValueName NoAutoRebootWithLoggedOnUsers -Type DWord -Value 1
  Set-GPRegistryValue -Name $g -Key $wu -ValueName SetActiveHours -Type DWord -Value 1
  Set-GPRegistryValue -Name $g -Key $wu -ValueName ActiveHoursStart -Type DWord -Value 7
  Set-GPRegistryValue -Name $g -Key $wu -ValueName ActiveHoursEnd -Type DWord -Value 19
}
gpupdate /force
foreach ($g in "WU-Prueba","WU-Produccion") { Get-GPOReport -Name $g -ReportType Html -Path "C:\evidencias\gpo\$g.html"; Backup-GPO -Name $g -Path C:\evidencias\gpo | Out-Null }
gpresult /r /scope computer | Select-String "WU-"
reg query "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU"
```

### 3.5 WKS01: unión al dominio en el anillo de prueba
**VMware:** instantánea de la VM antes de unirla (pertenecía a otro proyecto).
```powershell
Rename-Computer -NewName "WKS01" -Restart
$if = (Get-NetAdapter | Where-Object Status -eq Up | Select-Object -First 1).Name
Set-DnsClientServerAddress -InterfaceAlias $if -ServerAddresses 192.168.209.10; Resolve-DnsName coop.local
Add-Computer -DomainName coop.local -OUPath "OU=Parches-Prueba,DC=coop,DC=local" -Credential COOP\Administrador -Restart
# Después del reinicio:
gpupdate /force
gpresult /r /scope computer | Select-String "WU-"
reg query "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU"
```
DC01: `Get-ADComputer WKS01 | Select-Object Name, DistinguishedName`

### 3.6 Ventana de parcheo (prueba → producción)
WKS01: **Configuración → Windows Update → Buscar actualizaciones**. Validación:
```powershell
"Pendientes en WKS01: " + (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search("IsInstalled=0 and Type='Software' and IsHidden=0").Updates.Count
Test-ComputerSecureChannel; Resolve-DnsName coop.local | Select-Object -First 1 Name, IPAddress
```
**VMware:** instantánea `pre-parche` de DC01. Luego, en DC01:
```powershell
Get-PSDrive C | Select-Object @{n='Libre(GB)';e={[math]::Round($_.Free/1GB,1)}}
Install-Module PSWindowsUpdate -Force -Scope AllUsers; Import-Module PSWindowsUpdate
Get-WindowsUpdate
Install-WindowsUpdate -AcceptAll -AutoReboot -Verbose *>&1 | Tee-Object -FilePath C:\evidencias\reportes\wu_instalacion_dc01.txt -Append
# Repetir hasta que Get-WindowsUpdate no devuelva nada (apareció una segunda acumulativa)
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 6 HotFixID, Description, InstalledOn
& C:\scripts\Get-PatchStatus.ps1 -OutputDir C:\evidencias\reportes; "Codigo de salida: $LASTEXITCODE"
```
**VMware:** instantánea `post-parche` de DC01.

### 3.7 Baseline de Microsoft (Security Compliance Toolkit) y Spooler
Descarga de *Windows Server 2022 Security Baseline.zip* desde https://www.microsoft.com/en-us/download/details.aspx?id=55319
```powershell
Expand-Archive "$env:USERPROFILE\Downloads\Windows Server 2022 Security Baseline.zip" -DestinationPath C:\herramientas\SCT_WS2022 -Force
$ruta = "C:\herramientas\SCT_WS2022\Windows Server-2022-Security-Baseline-FINAL\GPOs"
Import-GPO -BackupId E2B8214C-729F-4324-A876-F067E58B740B -Path $ruta -TargetName "MSFT WS2022 - Domain Controller" -CreateIfNeeded
Import-GPO -BackupId AAC7C960-51D3-4BEE-89BD-7FB10361AA16 -Path $ruta -TargetName "MSFT WS2022 - Domain Security" -CreateIfNeeded
Import-GPO -BackupId 966B53AB-4B25-43F6-BACA-9738F0053331 -Path $ruta -TargetName "MSFT WS2022 - Defender Antivirus" -CreateIfNeeded
New-GPLink -Name "MSFT WS2022 - Domain Controller" -Target "OU=Domain Controllers,DC=coop,DC=local" -Order 1
New-GPLink -Name "MSFT WS2022 - Defender Antivirus" -Target "OU=Domain Controllers,DC=coop,DC=local" -Order 2
New-GPLink -Name "MSFT WS2022 - Domain Security" -Target "DC=coop,DC=local" -Order 1
Stop-Service Spooler -Force; Set-Service Spooler -StartupType Disabled
foreach ($g in "MSFT WS2022 - Domain Controller","MSFT WS2022 - Domain Security","MSFT WS2022 - Defender Antivirus") { Backup-GPO -Name $g -Path C:\evidencias\gpo | Out-Null }
gpupdate /force; Restart-Computer

# Medición final
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force; $hk = (Get-ChildItem C:\herramientas\HK -Directory | Select-Object -First 1).FullName; Import-Module "$hk\HardeningKitty.psm1"
Invoke-HardeningKitty -Mode Audit -Log -LogFile C:\evidencias\hardeningkitty\hk_final.log -Report -ReportFile C:\evidencias\hardeningkitty\hk_final.csv -FileFindingList "$hk\lists\finding_list_msft_security_baseline_windows_server_2022_21h2_dc_machine.csv"
foreach ($e in "inicial","final") { $c = Import-Csv "C:\evidencias\hardeningkitty\hk_$e.csv"; $t = $c.Count; $p = @($c | Where-Object Severity -eq 'Passed').Count; "HardeningKitty {0}: {1}/{2} cumplen = {3:N1} %" -f $e, $p, $t, (100*$p/$t) }
gpresult /r /scope computer | Select-String "MSFT|WU-"; Get-Service Spooler | Select-Object Status, StartType
```
**VMware:** instantánea `Hardening final` de DC01.

### 3.8 Automatización semanal del reporte
Contenido: `windows/scripts/Registrar-TareaPatchStatus.ps1`
```powershell
& C:\scripts\Registrar-TareaPatchStatus.ps1
Start-ScheduledTask -TaskName "Reto3-GetPatchStatus"; Start-Sleep 90; Get-ScheduledTaskInfo -TaskName "Reto3-GetPatchStatus" | Select-Object LastRunTime, LastTaskResult, NextRunTime
```

---

## Parte 4 · Repositorio en GitHub (SRV-LNX01)

```bash
git config --global user.name "jltc0"; git config --global credential.helper 'cache --timeout=7200'
cd ~ && git clone https://github.com/jltc0/PROYECTOFINAL-SISTEMAS.git
R=~/PROYECTOFINAL-SISTEMAS; mkdir -p $R/linux/{scripts,docker,config,evidencias} $R/windows $R/red/nmap $R/docs
# Se copian scripts, docker-compose, configuraciones y evidencias (sin db_password.txt ni el respaldo .sql)
cd $R && grep -rIl -E "BEGIN [A-Z ]*PRIVATE KEY|POSTGRES_PASSWORD=|db_password\.txt:" .    # verificación de secretos
git add -A && git commit -m "mensaje" && git push origin main
```
Kali → repositorio: `scp -i ~/.ssh/id_ed25519_coop ~/evidencias/nmap/* j0rg3@192.168.209.129:~/PROYECTOFINAL-SISTEMAS/red/nmap/`
DC01 → Kali → repositorio:
```bash
smbclient //192.168.209.10/C$ -U 'COOP\Administrador' -c 'prompt OFF; recurse ON; cd evidencias; mget *; cd ..\scripts; mget Get-PatchStatus.ps1'
scp -r -i ~/.ssh/id_ed25519_coop ~/windows_dc01/* j0rg3@192.168.209.129:~/PROYECTOFINAL-SISTEMAS/windows/
```
