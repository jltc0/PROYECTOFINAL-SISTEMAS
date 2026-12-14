<#
.SYNOPSIS
    Reporte de parches pendientes - Reto 3 "El Parche que Nadie Instalo"
    Cooperativa Veraguense de Ahorro
.DESCRIPTION
    Muestra el ultimo parche instalado, los dias sin parchear, las actualizaciones
    pendientes (API de Windows Update) y si hay reinicio pendiente.
    Genera CSV de pendientes y de resumen. Codigo de salida 1 = NO CUMPLE.
.EXAMPLE
    .\Get-PatchStatus.ps1 -OutputDir C:\evidencias\reportes -MaxDiasSinParche 30
#>
[CmdletBinding()]
param(
    [string]$OutputDir = "C:\Reportes",
    [int]$MaxDiasSinParche = 30
)

New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
$fecha  = Get-Date -Format "yyyyMMdd_HHmm"
$equipo = $env:COMPUTERNAME
$os     = Get-CimInstance Win32_OperatingSystem

# 1. Ultimo parche instalado y dias sin parchear
$ultimo = Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1
$dias   = if ($ultimo) { (New-TimeSpan -Start $ultimo.InstalledOn -End (Get-Date)).Days } else { -1 }

# 2. Actualizaciones pendientes (API de Windows Update; puede tardar varios minutos)
Write-Information "Buscando actualizaciones pendientes en Windows Update..." -InformationAction Continue
$searcher   = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
$resultado  = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
$pendientes = foreach ($u in $resultado.Updates) {
    [pscustomobject]@{
        Equipo    = $equipo
        KB        = ($u.KBArticleIDs | ForEach-Object { "KB$_" }) -join ';'
        Titulo    = $u.Title
        Severidad = if ($u.MsrcSeverity) { $u.MsrcSeverity } else { 'Sin clasificar' }
        Categoria = ($u.Categories | ForEach-Object { $_.Name }) -join ';'
    }
}

# 3. Reinicio pendiente
$reinicio = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
            (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')

# 4. Resumen y estado
$criticas = @($pendientes | Where-Object Severidad -eq 'Critical').Count
$seguridad = @($pendientes | Where-Object { $_.Categoria -match 'Security|seguridad|Critical|cr.ticas' -or $_.Severidad -in 'Critical','Important' }).Count
$estado   = if ($criticas -gt 0 -or $seguridad -gt 0 -or $dias -gt $MaxDiasSinParche) { 'NO CUMPLE' } else { 'CUMPLE' }
$resumen  = [pscustomobject]@{
    Equipo            = $equipo
    SO                = $os.Caption
    Build             = $os.BuildNumber
    UltimoKB          = $ultimo.HotFixID
    FechaUltimoKB     = $ultimo.InstalledOn
    DiasSinParche     = $dias
    Pendientes        = @($pendientes).Count
    Criticas          = $criticas
    Seguridad         = $seguridad
    ReinicioPendiente = $reinicio
    Estado            = $estado
}

$pendientes | Export-Csv "$OutputDir\pendientes_${equipo}_$fecha.csv" -NoTypeInformation -Encoding UTF8
$resumen    | Export-Csv "$OutputDir\resumen_${equipo}_$fecha.csv"    -NoTypeInformation -Encoding UTF8
$resumen | Format-List
$pendientes | Format-Table KB, Severidad, Categoria, Titulo -AutoSize -Wrap
if ($estado -eq 'NO CUMPLE') { exit 1 } else { exit 0 }
