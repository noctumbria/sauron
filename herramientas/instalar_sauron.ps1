<#
.SYNOPSIS
  Instala SAURON en este equipo para el usuario actual (sin privilegios de administrador).

.DESCRIPTION
  - Verifica Python e instala pywinrm si falta.
  - Crea %USERPROFILE%\.sauron\config.json desde la plantilla si no existe (sin secretos).
  - Registra una tarea programada que inicia el servicio colector al iniciar sesión y lo reinicia si se cae.
  - Crea accesos directos "SAURON" (menú Inicio y escritorio) que abren la consola como aplicación.
  Reversa: .\instalar_sauron.ps1 -Desinstalar  (conserva la configuración).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\instalar_sauron.ps1
  powershell -ExecutionPolicy Bypass -File .\instalar_sauron.ps1 -Desinstalar
#>
param([switch]$Desinstalar, [int]$Puerto = 8765, [switch]$SinIniciar)

$ErrorActionPreference = 'Stop'
$raiz = Split-Path -Parent $PSScriptRoot
$casa = Join-Path $env:USERPROFILE '.sauron'
$tarea = 'SAURON - servicio colector'
$accesos = @((Join-Path ([Environment]::GetFolderPath('Programs')) 'SAURON.lnk'), (Join-Path ([Environment]::GetFolderPath('Desktop')) 'SAURON.lnk'))

if ($Desinstalar) {
  Stop-ScheduledTask -TaskName $tarea -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $tarea -Confirm:$false -ErrorAction SilentlyContinue
  Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*sauron_servicio.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Confirm:$false -ErrorAction SilentlyContinue }
  $accesos | ForEach-Object { Remove-Item $_ -ErrorAction SilentlyContinue }
  Write-Host "SAURON desinstalado. La configuración en $casa se conservó." -ForegroundColor Green
  return
}

Write-Host 'Instalando SAURON…' -ForegroundColor Red
$py = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $py) { throw 'Falta Python 3.9 o superior (https://www.python.org).' }
$pyw = Join-Path (Split-Path $py) 'pythonw.exe'
if (-not (Test-Path $pyw)) { $pyw = $py }

& $py -c 'import winrm' 2>$null
if ($LASTEXITCODE -ne 0) { Write-Host '  instalando pywinrm…'; & $py -m pip install --user -q pywinrm }

New-Item -ItemType Directory -Force $casa | Out-Null
if (-not (Test-Path (Join-Path $casa 'config.json'))) {
  Copy-Item (Join-Path $raiz 'herramientas\config.ejemplo.json') (Join-Path $casa 'config.json')
  Write-Host "  creé $casa\config.json desde la plantilla: complétalo antes de usar." -ForegroundColor Yellow
}
& $py (Join-Path $raiz 'herramientas\construir.py') | Out-Null

$accion = New-ScheduledTaskAction -Execute $pyw -Argument ('"{0}"' -f (Join-Path $raiz 'herramientas\sauron_servicio.py')) -WorkingDirectory $raiz
$disparador = New-ScheduledTaskTrigger -AtLogOn -User ("{0}\{1}" -f $env:USERDOMAIN, $env:USERNAME)
$ajustes = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
  -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $tarea -Action $accion -Trigger $disparador -Settings $ajustes -Force `
  -Description "SAURON: colector SOC en solo lectura y consola en http://127.0.0.1:$Puerto" | Out-Null
Write-Host "  tarea «$tarea» registrada (inicia con la sesión y se reinicia si se cae)"

$edge = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
$ws = New-Object -ComObject WScript.Shell
foreach ($l in $accesos) {
  $s = $ws.CreateShortcut($l)
  if ($edge) { $s.TargetPath = $edge; $s.Arguments = "--app=http://127.0.0.1:$Puerto/" } else { $s.TargetPath = "http://127.0.0.1:$Puerto/" }
  $s.IconLocation = (Join-Path $raiz 'img\sauron.ico')
  $s.Description = 'SAURON — Centro de operaciones de seguridad'
  $s.Save()
}
Write-Host '  accesos directos «SAURON» creados en el menú Inicio y el escritorio'

if (-not $SinIniciar) {
  $corriendo = $false
  try { Invoke-WebRequest -UseBasicParsing "http://127.0.0.1:$Puerto/api/estado" -TimeoutSec 2 | Out-Null; $corriendo = $true } catch { }
  if (-not $corriendo) { Start-ScheduledTask -TaskName $tarea; Start-Sleep -Seconds 4 }
  if ($edge) { Start-Process $edge "--app=http://127.0.0.1:$Puerto/" }
}
Write-Host 'SAURON instalado.' -ForegroundColor Green
