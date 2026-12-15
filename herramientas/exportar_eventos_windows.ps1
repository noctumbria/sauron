<#
.SYNOPSIS
  Exporta eventos de seguridad de Windows a CSV para analizarlos en SAURON. SOLO LECTURA.

.DESCRIPTION
  Lee los registros Security y System (no los modifica ni los borra) y deja un CSV con
  los campos que SAURON necesita. Al final muestra el SHA-256 del archivo generado para
  la cadena de custodia.

  Requiere: PowerShell 5.1 o superior, permiso de lectura del registro de seguridad
  (administrador local o grupo "Lectores del registro de eventos").

.EXAMPLE
  .\exportar_eventos_windows.ps1 -Horas 48
  .\exportar_eventos_windows.ps1 -Horas 24 -Equipo DC01 -SinInicios
#>
[CmdletBinding()]
param(
  [int]$Horas = 24,
  [string]$Equipo = $env:COMPUTERNAME,
  [string]$Salida = "",
  [int]$MaxEventos = 200000,
  # Omite los 4624 (inicios de sesión correctos), que en un DC pueden ser cientos de miles.
  # Sin ellos SAURON no puede ver "acceso tras fuerza bruta" ni movimiento lateral en Windows.
  [switch]$SinInicios
)

$ErrorActionPreference = 'Stop'
if (-not $Salida) { $Salida = Join-Path (Get-Location) ("eventos_{0}_{1:yyyyMMdd-HHmm}.csv" -f $Equipo, (Get-Date)) }
$desde = (Get-Date).AddHours(-$Horas)

$idsSeguridad = @(4625, 4648, 4720, 4722, 4724, 4728, 4732, 4756, 4740, 4697, 4698, 4719, 1102, 4771)
if (-not $SinInicios) { $idsSeguridad = @(4624) + $idsSeguridad }
$idsSistema = @(7045, 104)

function Resolver-Sid([string]$sid) {
  if (-not $sid -or $sid -eq '-') { return '' }
  try { return ([System.Security.Principal.SecurityIdentifier]$sid).Translate([System.Security.Principal.NTAccount]).Value }
  catch { return $sid }
}

function Leer([string]$log, [int[]]$ids) {
  try {
    Get-WinEvent -ComputerName $Equipo -MaxEvents $MaxEventos -FilterHashtable @{ LogName = $log; Id = $ids; StartTime = $desde }
  } catch [System.Exception] {
    if ($_.Exception.Message -match 'No events were found|No se encontraron') { @() }
    else { Write-Warning "No se pudo leer $log en ${Equipo}: $($_.Exception.Message)"; @() }
  }
}

Write-Host "Leyendo eventos de $Equipo desde $($desde.ToString('dd-MM-yyyy HH:mm'))..." -ForegroundColor Cyan
$eventos = @(Leer 'Security' $idsSeguridad) + @(Leer 'System' $idsSistema)
Write-Host ("  {0} eventos encontrados" -f $eventos.Count)

$filas = foreach ($e in $eventos) {
  $x = [xml]$e.ToXml()
  $d = @{}
  if ($x.Event.EventData) { foreach ($n in $x.Event.EventData.Data) { if ($n.Name) { $d[$n.Name] = [string]$n.'#text' } } }
  if ($x.Event.UserData) {   # 1102 / 104: los datos vienen en UserData
    foreach ($nodo in $x.Event.UserData.ChildNodes) { foreach ($c in $nodo.ChildNodes) { $d[$c.LocalName] = [string]$c.InnerText } }
  }
  $grupo = ''
  $miembro = $d['MemberName']
  if ($e.Id -in 4728, 4732, 4756) {
    $grupo = $d['TargetUserName']
    if (-not $miembro -or $miembro -eq '-') { $miembro = Resolver-Sid $d['MemberSid'] }
  }
  $mensaje = ''
  if ($e.Id -notin 4624, 4625) { try { $mensaje = (($e.Message -split "`r?`n")[0]).Trim() } catch { } }
  [pscustomobject]@{
    TimeCreated      = $e.TimeCreated.ToString('o')
    Id               = $e.Id
    MachineName      = $e.MachineName
    TargetUserName   = $d['TargetUserName']
    TargetDomainName = $d['TargetDomainName']
    SubjectUserName  = if ($d['SubjectUserName']) { $d['SubjectUserName'] } else { $d['AccountName'] }
    IpAddress        = $d['IpAddress']
    LogonType        = $d['LogonType']
    WorkstationName  = $d['WorkstationName']
    GroupName        = $grupo
    MemberName       = $miembro
    ServiceName      = $d['ServiceName']
    ImagePath        = if ($d['ImagePath']) { $d['ImagePath'] } else { $d['ServiceFileName'] }
    TaskName         = $d['TaskName']
    Status           = $d['Status']
    Message          = $mensaje
  }
}

$filas | Sort-Object TimeCreated | Export-Csv -Path $Salida -NoTypeInformation -Encoding UTF8
$h = Get-FileHash -Algorithm SHA256 -Path $Salida
Write-Host ""
Write-Host "Listo: $Salida" -ForegroundColor Green
Write-Host ("  {0} filas  ·  SHA-256 {1}" -f @($filas).Count, $h.Hash.ToLower())
Write-Host "  Arrástralo a SAURON junto con los demás registros."
