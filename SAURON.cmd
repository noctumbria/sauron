@echo off
rem SAURON: inicia el servicio colector (si no esta corriendo) y abre la consola como aplicacion.
title SAURON
cd /d "%~dp0"
powershell -NoProfile -Command "try { Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8765/api/estado -TimeoutSec 2 | Out-Null; exit 0 } catch { exit 1 }"
if errorlevel 1 (
  echo Iniciando el servicio SAURON...
  start "SAURON - servicio (no cerrar)" /min python herramientas\sauron_servicio.py
  powershell -NoProfile -Command "for($i=0;$i -lt 20;$i++){ try { Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8765/api/estado -TimeoutSec 2 | Out-Null; exit 0 } catch { Start-Sleep 1 } }"
)
start "" msedge --app=http://127.0.0.1:8765/
