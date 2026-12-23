"""SAURON — servicio colector en tiempo real y servidor de la consola.

Corre en un equipo de la red (hoy, el notebook del administrador; mañana, un servidor 24/7) y:
  - lee en SOLO LECTURA las fuentes configuradas, en forma continua:
      FortiGate (API REST), controladores de dominio (eventos de seguridad por WinRM),
      Active Directory (inventario y postura por LDAP), servidores Linux (SSH + journalctl),
      Bitdefender GravityZone (cuarentenas e inventario), Entra ID (Graph: roles, cuentas, invitados),
      syslog entrante (opcional) y VirusTotal (reputación, opcional);
  - detecta cambios entre inventarios (cuentas nuevas, altas en grupos privilegiados…);
  - sirve la consola en http://127.0.0.1:PUERTO/ y la API que la alimenta (/api/...).

Las credenciales se resuelven al arrancar (variable de entorno, bóveda de claves con pass.py, archivo .env o
archivo propio) y solo viven en memoria: nunca se escriben en disco ni en la consola.
Configuración: %USERPROFILE%\\.sauron\\config.json (ver config.ejemplo.json).

Uso:
  python sauron_servicio.py                 # usa ~/.sauron/config.json
  python sauron_servicio.py --config X.json
  python sauron_servicio.py --probar        # prueba cada fuente una vez y termina
Requiere Python 3.9+; para los controladores de dominio, `pip install pywinrm`.
"""
import argparse
import base64
import collections
import email.utils
import gzip
import hashlib
import html
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from xml.etree import ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sauron_defensa
import sauron_sigma
import sauron_exposicion
import sauron_salud
import sauron_auth  # noqa: E402  (inteligencia de IP, avisos, agentes de defensa y aprendizaje)

VERSION = "1.16.0"
CASA = os.path.join(os.path.expanduser("~"), ".sauron")
RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORIGENES_BASE = ["https://noctumbria.github.io", "null", "http://127.0.0.1", "http://localhost"]
SIN_VENTANA = 0x08000000 if os.name == "nt" else 0  # no abrir consolas de PowerShell/SSH


def log(msg):
    print(time.strftime("%H:%M:%S"), msg, flush=True)


def ahora():
    return time.time()


def ip_local(destino):
    """IP de este equipo hacia un destino (sin enviar nada)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((destino, 22))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return ""


def fecha_iso(v):
    """'2026-12-14T15:10:22' (UTC si no trae zona) o '...+00:00' -> segundos epoch."""
    from datetime import datetime, timezone
    if not v:
        return None
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.timestamp()


# ====================================================================== secretos
class Secretos:
    """Resuelve un secreto desde: {"env": X} | {"boveda": entrada, "campo": clave|usuario|url} |
    {"dotenv": ruta, "clave": NOMBRE} | {"archivo": ruta} | "texto literal" (solo para lo que no es secreto)."""

    def __init__(self, cfg):
        b = cfg.get("boveda") or {}
        self.pass_py, self.cwd = b.get("pass_py"), b.get("cwd")
        self.cache = {}

    def _dotenv(self, ruta):
        if ruta not in self.cache:
            d = {}
            with open(os.path.expanduser(ruta), encoding="utf-8-sig") as fh:
                for l in fh:
                    if "=" in l and not l.lstrip().startswith("#"):
                        k, v = l.strip().split("=", 1)
                        d[k.strip()] = v.strip().strip('"').strip("'")
            self.cache[ruta] = d
        return self.cache[ruta]

    def obtener(self, spec):
        if spec is None:
            return None
        if isinstance(spec, str):
            return spec
        if "env" in spec:
            v = os.environ.get(spec["env"])
            if v:
                return v
        if "dotenv" in spec:
            return self._dotenv(spec["dotenv"]).get(spec["clave"])
        if "archivo" in spec:
            p = os.path.expanduser(spec["archivo"])
            if os.path.exists(p):
                with open(p, encoding="utf-8") as fh:
                    return fh.read().strip()
            return None
        if "boveda" in spec:
            if not self.pass_py:
                raise RuntimeError("falta 'boveda.pass_py' en la configuración")
            campo = spec.get("campo", "clave")
            clave = ("boveda", spec["boveda"], campo)
            if clave in self.cache:
                return self.cache[clave]
            args = [sys.executable, self.pass_py, "obtener", spec["boveda"], "--campo", campo]
            if campo in ("clave", "totp"):
                args.append("--mostrar")
            r = subprocess.run(args, cwd=self.cwd, capture_output=True, text=True, timeout=90, creationflags=SIN_VENTANA,
                               encoding="utf-8", errors="replace")
            salida = [l for l in r.stdout.splitlines() if l.strip()]
            if r.returncode != 0 or not salida:
                motivo = "BOVEDA_BLOQUEADA" if "BLOQUEADA" in (r.stdout + r.stderr) else "no se pudo leer"
                raise RuntimeError(f"bóveda: {motivo} ({spec['boveda'][:40]}…, campo {campo})")
            self.cache[clave] = salida[-1].strip()
            return self.cache[clave]
        return None


# ====================================================================== flujo de registros en memoria
class Flujo:
    """Búfer de la ventana (24 h por defecto). Se guarda comprimido en ~/.sauron/estado para no perder la ventana al reiniciar."""

    def __init__(self, ventana_h, maximo, archivo=None):
        self.ventana, self.maximo = ventana_h * 3600, maximo
        self.reg = collections.deque()
        self.seq = 0
        self.lock = threading.Lock()
        self.archivo = archivo
        self.precargados, self.precarga_hasta = set(), 0
        self.guardado_seq = 0
        if archivo:
            self.cargar()

    @staticmethod
    def _huella(fuente, formato, d):
        return hashlib.sha1(json.dumps([fuente, formato, d], ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")).digest()

    def cargar(self):
        if not os.path.exists(self.archivo):
            return
        limite = ahora() - self.ventana
        n = 0
        try:
            with gzip.open(self.archivo, "rt", encoding="utf-8") as fh:
                for linea in fh:
                    try:
                        t, f, fm, d = json.loads(linea)
                    except ValueError:
                        continue  # línea cortada por un apagado brusco
                    if t < limite:
                        continue
                    self.seq += 1
                    self.reg.append((self.seq, t, f, fm, d))
                    self.precargados.add(self._huella(f, fm, d))
                    n += 1
        except (OSError, EOFError) as e:
            log(f"No se pudo leer el búfer guardado ({e}); se parte de cero.")
        while len(self.reg) > self.maximo:
            self.reg.popleft()
        # las fuentes vuelven a pedir su historia al arrancar: lo ya cargado se descarta durante unas horas
        self.precarga_hasta = ahora() + 12 * 3600
        self.guardado_seq = self.seq
        if n:
            log(f"Búfer recuperado: {n} registros de la ventana anterior")

    def guardar(self, forzar=False):
        if not self.archivo or (self.seq == self.guardado_seq and not forzar):
            return
        with self.lock:
            copia = [(t, f, fm, d) for (_, t, f, fm, d) in self.reg]
            seq = self.seq
        os.makedirs(os.path.dirname(self.archivo), exist_ok=True)
        tmp = self.archivo + ".tmp"
        with gzip.open(tmp, "wt", encoding="utf-8", compresslevel=5) as fh:
            for x in copia:
                fh.write(json.dumps(x, ensure_ascii=False, default=str))
                fh.write("\n")
        os.replace(tmp, self.archivo)
        self.guardado_seq = seq

    def agregar(self, fuente, formato, datos):
        if not datos:
            return 0
        t = ahora()
        if self.precargados:
            if t > self.precarga_hasta:
                self.precargados = set()
            else:
                nuevos = []
                for d in datos:
                    h = self._huella(fuente, formato, d)
                    if h in self.precargados:
                        self.precargados.discard(h)
                    else:
                        nuevos.append(d)
                datos = nuevos
                if not datos:
                    return 0
        with self.lock:
            for d in datos:
                self.seq += 1
                self.reg.append((self.seq, t, fuente, formato, d))
            limite = t - self.ventana
            while self.reg and (len(self.reg) > self.maximo or self.reg[0][1] < limite):
                self.reg.popleft()
        return len(datos)

    def desde(self, seq, maximo=20000):
        with self.lock:
            if not self.reg or seq >= self.seq:
                return self.seq, []
            primero = self.reg[0][0]
            ini = max(0, seq + 1 - primero)
            out = [{"s": s, "f": f, "fmt": fm, "d": d} for (s, _, f, fm, d) in list(self.reg)[ini:ini + maximo]]
            return (out[-1]["s"] if out else self.seq), out


# ====================================================================== fuentes
class FuentePendiente(Exception):
    """La fuente está bien configurada pero espera algo externo (un permiso, una licencia). No es una falla."""


class Fuente(threading.Thread):
    nombre = "fuente"
    formato = "linux"

    def __init__(self, fid, cfg, servicio):
        super().__init__(daemon=True, name=fid)
        self.fid, self.cfg, self.srv = fid, cfg, servicio
        self.cada = float(cfg.get("cada_s", 30))
        self.estado = {"id": fid, "nombre": self.nombre, "estado": "iniciando", "ultimo": None, "ultimo_ok": None,
                       "error": "", "total": 0, "detalle": "", "por_min": 0}
        self.marcas = collections.deque(maxlen=5000)  # (momento, cuántos registros entraron)
        self.detener = threading.Event()

    def preparar(self):
        pass

    def ciclo(self):
        """Devuelve [(formato, [datos...]), ...]"""
        return []

    def emitir(self, formato, datos):
        n = self.srv.flujo.agregar(self.fid, formato, datos)
        if n:
            self.marcas.append((ahora(), n))
        self.estado["total"] += n
        return n

    def run(self):
        espera_error = self.cada
        while not self.detener.is_set():
            self.estado["ultimo"] = ahora()
            try:
                if self.estado["estado"] == "iniciando":
                    self.preparar()
                for formato, datos in self.ciclo() or []:
                    self.emitir(formato, datos)
                self.estado.update(estado="ok", ultimo_ok=ahora(), error="")
                espera_error = self.cada
                espera = self.cada
            except FuentePendiente as e:
                self.estado.update(estado="pendiente", error=str(e)[:300])
                espera = max(self.cada, 1800)
            except Exception as e:  # una fuente caída no detiene a las demás
                self.estado.update(estado="error", error=str(e)[:300])
                if self.srv.depurar:
                    traceback.print_exc()
                espera = espera_error
                espera_error = min(espera_error * 2, 600)
            t = ahora()
            self.estado["por_min"] = round(sum(n for m, n in self.marcas if t - m < 300) / 5, 1)
            self.detener.wait(espera)


# ---------------------------------------------------------------------- FortiGate (API REST)
class FortiGate(Fuente):
    nombre = "FortiGate"
    CONSULTAS = [
        ("event", "vpn", "event/vpn", "subtype==vpn", 500),
        ("event", "user", "event/user", "subtype==user", 300),
        ("event", "system", "event/system", "logdesc=@login", 300),
        ("utm", "dns", "dns", "action==redirect", 500),
        ("utm", "dns", "dns", "action==block", 500),
        ("utm", "webfilter", "webfilter", "action==blocked", 500),
        ("utm", "ips", "ips", None, 500),
        ("utm", "virus", "virus", None, 300),
        ("utm", "anomaly", "anomaly", None, 300),
        ("traffic", "forward", "traffic/forward", "action==deny", 1000),
        ("traffic", "forward", "traffic/forward", "sentbyte>=5000000", 500),
    ]

    def preparar(self):
        self.url = self.cfg["url"].rstrip("/")
        self.token = self.srv.secretos.obtener(self.cfg["token"])
        if not self.token:
            raise RuntimeError("sin token de API")
        self.ctx = ssl.create_default_context() if self.cfg.get("verificar_tls") else ssl._create_unverified_context()
        self.vistos = collections.OrderedDict()
        self.dhcp_t = 0
        self.estado["detalle"] = "API REST · eventos, DNS y web bloqueados, tráfico denegado, subidas grandes y DHCP"

    def _get(self, ruta):
        r = urllib.request.Request(self.url + ruta, headers={"Authorization": "Bearer " + self.token})
        with urllib.request.urlopen(r, context=self.ctx, timeout=30) as x:
            return json.load(x)

    @staticmethod
    def kv(o, tipo, subtipo):
        o = dict(o)
        o.pop("_metadata", None)
        o.setdefault("type", tipo)
        o.setdefault("subtype", subtipo)
        partes = [f"date={o.pop('date', '')}", f"time={o.pop('time', '')}"]
        for k, v in o.items():
            if v is None or isinstance(v, (list, dict)):
                continue
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                partes.append(f"{k}={v}")
            else:
                s = str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")
                partes.append(f'{k}="{s}"')
        return " ".join(partes)

    def leer_politicas(self):
        """Orígenes de internet que las políticas del firewall dejan entrar (solo lectura, /cmdb): así SAURON sabe qué
        integraciones autorizó TI (proveedores por SSH, SFTP…) aunque no vea el registro de cada conexión."""
        if ahora() - getattr(self, "pol_t", 0) < float(self.cfg.get("politicas_cada_s", 6 * 3600)):
            return
        self.pol_t = ahora()
        q = urllib.parse.quote
        cache = {}

        def resolver(nombre, prof=0):
            if nombre in cache or prof > 4:
                return cache.get(nombre, [])
            rangos = []
            try:
                a = (self._get("/api/v2/cmdb/firewall/address/" + q(nombre, safe="")).get("results") or [{}])[0]
                if a.get("type") == "ipmask" and a.get("subnet"):
                    red = ipaddress.ip_network(a["subnet"].replace(" ", "/"), strict=False)
                    rangos.append((int(red.network_address), int(red.broadcast_address)))
                elif a.get("type") == "iprange" and a.get("start-ip"):
                    rangos.append((int(ipaddress.ip_address(a["start-ip"])), int(ipaddress.ip_address(a["end-ip"]))))
            except urllib.error.HTTPError:
                try:
                    g = (self._get("/api/v2/cmdb/firewall/addrgrp/" + q(nombre, safe="")).get("results") or [{}])[0]
                    for m in g.get("member") or []:
                        rangos += resolver(m["name"], prof + 1)
                except Exception:
                    pass
            except Exception:
                pass
            cache[nombre] = rangos
            return rangos

        try:
            pols = self._get("/api/v2/cmdb/firewall/policy?format=policyid|name|srcintf|srcaddr|dstaddr|service|action|status").get("results") or []
            ext = []
            for p in pols:
                if p.get("action") != "accept" or p.get("status") == "disable":
                    continue
                if not any(re.search(r"wan|internet|isp", i.get("name", ""), re.I) for i in p.get("srcintf") or []):
                    continue
                for a in p.get("srcaddr") or []:
                    if a.get("name", "").lower() in ("all", "none", "any"):
                        continue
                    for ini, fin in resolver(a["name"]):
                        ext.append([ini, fin, a["name"], str(p.get("policyid")), p.get("name") or "",
                                    ", ".join(d["name"] for d in p.get("dstaddr") or [])[:60]])
            self.srv.fichas["externas_autorizadas"] = sorted(ext)
            self.srv.fichas["externas_leido"] = ahora()
        except Exception as e:
            log(f"FortiGate: no pude leer las políticas ({str(e)[:120]})")

    def leer_dhcp(self):
        """Concesiones DHCP vigentes: dan el nombre del equipo que tiene cada IP ahora (solo lectura, /monitor)."""
        if ahora() - self.dhcp_t < float(self.cfg.get("dhcp_cada_s", 120)):
            return
        self.dhcp_t = ahora()
        try:
            j = self._get("/api/v2/monitor/system/dhcp")
            res = j.get("results") or []
            if j.get("version"):
                self.srv.fichas["fortigate_version"] = {"version": str(j["version"]).lstrip("v"), "build": j.get("build"), "serie": j.get("serial")}
        except Exception as e:
            log(f"FortiGate: no se pudieron leer las concesiones DHCP ({e})")
            return
        self.srv.fichas["dhcp"] = {x["ip"]: {"n": (x.get("hostname") or "").strip(), "mac": x.get("mac") or "", "red": x.get("interface") or "",
                                             "vence": x.get("expire_time")} for x in res if x.get("ip")}
        self.srv.fichas["dhcp_leido"] = ahora()
        self.srv.fichas.pop("_nombres", None)

    def ciclo(self):
        if self.cfg.get("dhcp", True):
            self.leer_dhcp()
        if self.cfg.get("politicas", True):
            self.leer_politicas()
        lineas, errores = [], []
        if self.cfg.get("logs") is False:  # el tráfico llega completo por syslog: la API solo aporta DHCP y versión
            return []
        for tipo, sub, ruta, filtro, filas in self.CONSULTAS:
            q = f"/api/v2/log/memory/{ruta}?rows={filas}" + (f"&filter={urllib.parse.quote(filtro)}" if filtro else "")
            try:
                res = self._get(q).get("results") or []
            except urllib.error.HTTPError as e:
                if e.code == 401:
                    raise RuntimeError("el FortiGate rechazó el token (401)")
                if e.code != 404:
                    errores.append(f"{ruta}: HTTP {e.code}")
                continue
            for o in res:
                k = hashlib.sha1(json.dumps(o, sort_keys=True, default=str).encode()).digest()
                if k in self.vistos:
                    continue
                self.vistos[k] = 1
                try:
                    self.srv.intel.registrar(o)
                except Exception:
                    pass
                lineas.append(self.kv(o, tipo, sub))
        while len(self.vistos) > 300000:
            self.vistos.popitem(last=False)
        if errores and not lineas:
            raise RuntimeError("; ".join(errores[:3]))
        return [("fortigate", lineas)]


# ---------------------------------------------------------------------- Controladores de dominio (WinRM)
PS_EVENTOS = r"""
# SAURON-COLECTOR (lectura de eventos; SAURON ignora este mismo script en el registro de PowerShell)
$ErrorActionPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }  # con PowerShell Remoting no hay consola
$ids = @(__IDS_BASE__)
$idsExtra = @(__IDS__)
$idsSys = @(__IDS_SYS__)
$cid = '__CAMPOS__' | ConvertFrom-Json   # campos extra que piden las reglas Sigma, por EventID ('*' = cualquiera)
# Windows rechaza consultas con muchas condiciones: los EventID van en grupos de 20, todos sobre el mismo tramo
function Rango($a) { if ($ult -gt 0) { "EventRecordID > $ult and EventRecordID <= $tope" } else { "EventRecordID <= $tope and TimeCreated[timediff(@SystemTime) <= __MS__]" } }
function Leer-Grupos($lista, $max) {
  $out = @()
  for ($i = 0; $i -lt $lista.Count; $i += 20) {
    $c = ($lista[$i..([Math]::Min($i + 19, $lista.Count - 1))] | ForEach-Object { "EventID=$_" }) -join ' or '
    try {
      $q = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery('Security', [System.Diagnostics.Eventing.Reader.PathType]::LogName, "*[System[($c) and $(Rango)]]")
      $r = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($q); $k = 0
      while ($k -lt $max) { $e = $r.ReadEvent(); if (-not $e) { break }; $out += $e; $k++ }
      $r.Dispose()
    } catch { }
  }
  $out
}
# Lector rápido: del registro más nuevo hacia atrás hasta la marca, sin armar el texto de cada evento.
# (Get-WinEvent con filtro obliga a Windows a recorrer el registro entero, y el de un DC pesa gigas.)
function Leer-Rapido($log, $ult, $max, $quiero, $excluir, $desde) {
  $lista = New-Object System.Collections.Generic.List[object]
  $tope = [int64]$ult; $completo = $false; $n = 0
  try {
    $q = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($log, [System.Diagnostics.Eventing.Reader.PathType]::LogName)
    $q.ReverseDirection = $true
    $r = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($q)
  } catch { return @{ ev = @(); tope = $tope; completo = $true } }
  while ($n -lt $max) {
    $e = $r.ReadEvent()
    if (-not $e) { $completo = $true; break }
    $n++
    if ($n -eq 1) { $tope = [int64]$e.RecordId }
    if ($ult -gt 0 -and [int64]$e.RecordId -le $ult) { $completo = $true; break }
    if ($ult -le 0 -and $e.TimeCreated -lt $desde) { $completo = $true; break }
    $id = [int]$e.Id
    if (($quiero -eq $null -or $quiero.ContainsKey($id)) -and -not ($excluir -and $excluir.ContainsKey($id))) { $lista.Add($e) }
  }
  $r.Dispose()
  @{ ev = @($lista | Sort-Object RecordId); tope = $tope; completo = $completo }
}
$desde = (Get-Date).AddMilliseconds(-__MS__)
$ult = __ULTIMO__
$quiero = @{}; foreach ($i in @($ids + $idsExtra)) { $quiero[[int]$i] = 1 }
$rs = Leer-Rapido 'Security' $ult __RAPIDO__ $quiero $null $desde
$tope = $rs.tope; $ev = $rs.ev; $leidos = 0
if (-not $rs.completo -and $ult -gt 0) {
  # Camino lento (solo para ponerse al día tras una caída): consulta filtrada desde la marca, en tramos
  $ev = @(Leer-Grupos $ids __MAX__ | Sort-Object RecordId)  # del más antiguo al más nuevo: no se salta nada
  $leidos = $ev.Count
  if ($ev.Count -ge __MAX__) { $tope = [int64]$ev[-1].RecordId }  # el resto llega en el próximo ciclo
  $ev = @($ev + @(Leer-Grupos @($idsExtra | Where-Object { $_ -notin $ids }) 500) | Sort-Object RecordId -Unique)
}
$qs = @{}; foreach ($i in $idsSys) { $qs[[int]$i] = 1 }
$ultS = __ULTIMO_SYS__
$rsS = Leer-Rapido 'System' $ultS 20000 $qs $null $desde; $sys = $rsS.ev
# PowerShell (bloques de script, 4104) y Defender: solo si el equipo los registra
$ultP = __ULTIMO_PS__
$rsP = Leer-Rapido 'Microsoft-Windows-PowerShell/Operational' $ultP 3000 @{ 4104 = 1 } $null $desde; $psl = $rsP.ev
$ultD = __ULTIMO_DEF__
$rsD = Leer-Rapido 'Microsoft-Windows-Windows Defender/Operational' $ultD 2000 $null @{ 1151 = 1 } $desde; $def = $rsD.ev
$propios = @{}
$arriba = @{ TargetUserName = 1; TargetDomainName = 1; SubjectUserName = 1; IpAddress = 1; LogonType = 1; WorkstationName = 1; ServiceName = 1; ImagePath = 1; TaskName = 1; Status = 1 }  # ya van como campos propios
$fil = foreach ($e in @($ev + $sys + $psl + $def)) {
  $x = [xml]$e.ToXml(); $d = @{}
  if ($x.Event.EventData) { foreach ($n in $x.Event.EventData.Data) { if ($n.Name) { $d[$n.Name] = [string]$n.'#text' } } }
  if ($x.Event.UserData) { foreach ($nd in $x.Event.UserData.ChildNodes) { foreach ($c in $nd.ChildNodes) { $d[$c.LocalName] = [string]$c.InnerText } } }
  if ($e.Id -eq 4776 -and ($d['Status'] -eq '0x0' -or -not $d['Status'])) { continue }
  if ($e.Id -eq 4624 -and ([string]$d['TargetUserName']).EndsWith('$')) { continue }
  if ($e.Id -eq 4104) {  # los bloques del propio colector no son actividad sospechosa
    $sb = [string]$d['ScriptBlockId']
    if ($propios[$sb] -or ([string]$d['ScriptBlockText']).Contains('SAURON-COLECTOR')) { $propios[$sb] = 1; continue }
    if (([string]$d['ScriptBlockText']).Length -gt 8000) { $d['ScriptBlockText'] = ([string]$d['ScriptBlockText']).Substring(0, 8000) }
  }
  $grupo = ''; $miembro = $d['MemberName']
  if ($e.Id -in 4728,4729,4732,4733,4756,4757) { $grupo = $d['TargetUserName']; if (-not $miembro -or $miembro -eq '-') { try { $miembro = ([Security.Principal.SecurityIdentifier]$d['MemberSid']).Translate([Security.Principal.NTAccount]).Value } catch { $miembro = $d['MemberSid'] } } }
  $tu = $d['TargetUserName']
  $lista = $cid."$($e.Id)"; if ($e.Id -notin 4624,4634,4776) { $lista = @($lista) + @($cid.'*') }
  $sg = @{}; foreach ($k in $lista) { if ($k -and -not $arriba.ContainsKey($k) -and $d.ContainsKey($k) -and $d[$k] -ne $null -and $d[$k] -ne '') { $v = [string]$d[$k]; if ($v.Length -gt 2000 -and $k -ne 'ScriptBlockText') { $v = $v.Substring(0, 2000) }; $sg[$k] = $v } }
  if ($e.LogName -ne 'Security' -and $e.LogName -ne 'System') { foreach ($k in $d.Keys) { if (-not $sg.ContainsKey($k) -and $d[$k]) { $v = [string]$d[$k]; if ($v.Length -gt 8000) { $v = $v.Substring(0, 8000) }; $sg[$k] = $v } } }
  [pscustomobject]@{ RecordId = $e.RecordId; Log = $e.LogName; Provider = $e.ProviderName; TimeCreated = $e.TimeCreated.ToString('o'); Id = $e.Id; MachineName = $e.MachineName
    TargetUserName = $tu; TargetDomainName = $d['TargetDomainName']; SubjectUserName = $(if ($d['SubjectUserName']) { $d['SubjectUserName'] } else { $d['AccountName'] })
    IpAddress = $d['IpAddress']; LogonType = $d['LogonType']; WorkstationName = $(if ($d['WorkstationName']) { $d['WorkstationName'] } else { $d['Workstation'] })
    GroupName = $grupo; MemberName = $miembro; ServiceName = $d['ServiceName']; ImagePath = $(if ($d['ImagePath']) { $d['ImagePath'] } else { $d['ServiceFileName'] })
    TaskName = $d['TaskName']; Status = $(if ($d['Status']) { $d['Status'] } else { $d['FailureReason'] }); D = $sg }
}
@{ eventos = @($fil); leidos = $leidos; ultimo = $(if ($tope -gt 0) { $tope } else { $ult }); ultimo_sys = $rsS.tope; ultimo_ps = $rsP.tope; ultimo_def = $rsD.tope } | ConvertTo-Json -Depth 5 -Compress
"""


RECHAZO_CREDENCIAL = ("credentials were rejected", "Failed to authenticate", "logon failure", "401")


def gz_rpc(url, clave, api, metodo, params, timeout=60):
    """JSON-RPC de GravityZone. Las service keys van en «X-API-Key»; las API keys de usuario (Mi cuenta) en Basic.
    Se prueba la primera forma y, si GravityZone la rechaza, la segunda."""
    import base64 as _b64
    body = json.dumps({"jsonrpc": "2.0", "method": metodo, "params": params, "id": "sauron"}).encode()
    cabeceras = [{"X-API-Key": clave}, {"Authorization": "Basic " + _b64.b64encode((clave + ":").encode()).decode()}]
    ultimo = None
    for h in cabeceras:
        r = urllib.request.Request(f"{url.rstrip('/')}/v1.0/jsonrpc/{api}", data=body, headers=dict(h, **{"Content-Type": "application/json"}))
        try:
            with urllib.request.urlopen(r, timeout=timeout) as x:
                j = json.load(x)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                ultimo = e
                continue
            raise
        if "error" in j:
            raise RuntimeError((j["error"].get("data") or {}).get("details") or j["error"].get("message", "error de API"))
        return j.get("result") or {}
    raise RuntimeError(f"GravityZone rechazó la key ({ultimo})")


def ps_remoto(host, usuario, clave, script, timeout=100):
    """Corre PowerShell en un equipo Windows y devuelve (stdout, stderr, código).
    Prefiere PowerShell Remoting (PSRP, librería pypsrp): una cuenta de solo lectura en «Usuarios de administración
    remota» y «Lectores del registro de eventos» basta, y el script no tiene tope de largo. Sin pypsrp usa la consola
    remota de WinRM (WinRS), que en los DC suele exigir ser administrador."""
    try:
        from pypsrp.client import Client
    except ImportError:
        import winrm
        return ps_por_stdin(winrm.Session(f"http://{host}:5985/wsman", auth=(usuario, clave), transport="ntlm",
                                          read_timeout_sec=timeout + 20, operation_timeout_sec=timeout), script)
    cl = Client(host, username=usuario, password=clave, ssl=False, auth="ntlm", connection_timeout=30,
                operation_timeout=timeout, read_timeout=timeout + 30)
    out, streams, con_error = cl.execute_ps(script)
    err = "\n".join(str(x) for x in streams.error)
    return (out or "").encode("utf-8"), err.encode("utf-8"), (1 if con_error and not out else 0)


def ps_por_stdin(sesion, script):
    """Corre un script de PowerShell largo por WinRM enviándolo por la entrada estándar.
    run_ps lo pasa en la línea de comandos (tope de 8 KB); comprimirlo sería lo mismo que hace el malware."""
    p = sesion.protocol
    shell = p.open_shell(codepage=65001)
    try:
        # pywinrm junta los argumentos con espacios sin comillas: la orden va completa y entre comillas
        cmd = p.run_command(shell, 'powershell -NoProfile -NonInteractive -Command "& ([ScriptBlock]::Create([Console]::In.ReadToEnd()))"')
        p.send_command_input(shell, cmd, script.encode("utf-8"), end=True)
        out, err, rc = p.get_command_output(shell, cmd)
        p.cleanup_command(shell, cmd)
    finally:
        p.close_shell(shell)
    return out, err, rc


class Controladores(Fuente):
    nombre = "Controladores de dominio"

    def preparar(self):
        import winrm  # noqa: F401  (pip install pywinrm)
        self.usuario = self.srv.secretos.obtener(self.cfg["usuario"])
        self.clave = self.srv.secretos.obtener(self.cfg["clave"])
        self.marca = {ip: {"sec": 0, "sys": 0, "ps": 0, "def": 0} for ip in self.cfg["servidores"]}
        # Hasta dónde se leyó cada DC: al reiniciar solo se lee lo que pasó mientras el servicio estuvo apagado
        self.archivo_marcas = os.path.join(CASA, "estado", "dc_marcas.json")
        try:
            with open(self.archivo_marcas, encoding="utf-8") as fh:
                g = json.load(fh)
            if ahora() - g.get("t", 0) < float(self.cfg.get("historia_min", 60)) * 60:
                for ip, m in (g.get("marcas") or {}).items():
                    if ip in self.marca:
                        self.marca[ip] = {k: int(m.get(k) or 0) for k in ("sec", "sys", "ps", "def")}
        except (OSError, ValueError):
            pass
        self.sesiones = {}
        self.cada_base = self.cada
        self.estado["detalle"] = "WinRM · eventos de seguridad de " + ", ".join(self.cfg["servidores"])

    IDS_BASE = [4624, 4625, 4648, 4720, 4722, 4724, 4725, 4726, 4728, 4729, 4732, 4733, 4740, 4756, 4757, 4767, 4719, 1102, 4697, 4698, 4771, 4776]
    IDS_SYS_BASE = [7045, 104]
    # eventos que, si estuvieran auditados, inundarían el colector: Sigma no los pide a SAURON
    IDS_EXCLUIDOS = {4634, 4656, 4658, 4660, 4663, 4673, 4674, 4690, 5145, 5156, 5157, 5158, 5447, 4957}

    def requisitos(self):
        """EventID y campos a leer: los de SAURON y los que piden las reglas Sigma activas."""
        ids, ids_sys = set(self.IDS_BASE), set(self.IDS_SYS_BASE)
        por_id = {}
        sg = getattr(self.srv, "sigma", None)
        if sg is not None and self.cfg.get("sigma", True):
            excl = self.IDS_EXCLUIDOS | set(self.cfg.get("ids_excluidos") or [])
            req = sg.requisitos_windows()
            ids |= {i for i in req["ids"]["security"] if i not in excl}
            ids_sys |= {i for i in req["ids"]["system"] if i not in excl}
            por_id = req["campos"]
        return sorted(ids), sorted(ids_sys), json.dumps(por_id).replace("'", "")

    def ciclo(self):
        import winrm
        todos, errores, atrasado = [], [], False
        maximo = int(self.cfg.get("max_por_ciclo", 4000))
        for ip in self.cfg["servidores"]:
            try:
                m = self.marca[ip]
                ids, ids_sys, campos = self.requisitos()
                ps = (PS_EVENTOS.replace("__ULTIMO__", str(m["sec"])).replace("__ULTIMO_SYS__", str(m["sys"]))
                      .replace("__ULTIMO_PS__", str(m.get("ps", 0))).replace("__ULTIMO_DEF__", str(m.get("def", 0)))
                      .replace("__IDS_BASE__", ",".join(map(str, self.IDS_BASE)))
                      .replace("__IDS__", ",".join(map(str, ids))).replace("__IDS_SYS__", ",".join(map(str, ids_sys)))
                      .replace("__CAMPOS__", campos)
                      .replace("__MS__", str(int(self.cfg.get("historia_min", 60)) * 60000)).replace("__MAX__", str(maximo))
                      .replace("__RAPIDO__", str(int(self.cfg.get("lectura_rapida", 8000)))))
                out, err, rc = ps_remoto(ip, self.usuario, self.clave, ps, timeout=100)
                if rc != 0 and not out:
                    raise RuntimeError(err.decode("utf-8", "replace")[:200])
                j = json.loads(out.decode("utf-8-sig", "replace").strip() or "{}")
                evs = j.get("eventos") or []
                if isinstance(evs, dict):
                    evs = [evs]
                m["sec"] = int(j.get("ultimo") or m["sec"])
                m["sys"] = int(j.get("ultimo_sys") or m["sys"])
                m["ps"] = int(j.get("ultimo_ps") or m.get("ps", 0))
                m["def"] = int(j.get("ultimo_def") or m.get("def", 0))
                atrasado = atrasado or int(j.get("leidos") or 0) >= maximo
                todos.extend(evs)
            except Exception as e:
                msg = str(e)
                if any(x in msg for x in RECHAZO_CREDENCIAL):  # no insistir: la política bloquea a los 5 intentos
                    self.detener.set()
                    msg = "credenciales rechazadas; se detiene esta fuente para no bloquear la cuenta"
                errores.append(f"{ip}: {msg[:160]}")
        try:
            os.makedirs(os.path.dirname(self.archivo_marcas), exist_ok=True)
            with open(self.archivo_marcas, "w", encoding="utf-8") as fh:
                json.dump({"t": ahora(), "marcas": self.marca}, fh)
        except OSError:
            pass
        # si quedó atraso (al arrancar o tras una ráfaga), el próximo ciclo va de inmediato hasta ponerse al día
        self.cada = 2 if atrasado else self.cada_base
        self.estado["detalle"] = "WinRM · eventos de seguridad de " + ", ".join(self.cfg["servidores"]) + (" · poniéndose al día" if atrasado else "")
        if errores:
            self.estado["error"] = "; ".join(errores)
            if not todos and len(errores) == len(self.cfg["servidores"]):
                raise RuntimeError(self.estado["error"])
        return [("windows", todos)]


# ---------------------------------------------------------------------- Active Directory (LDAP) — inventario y postura
PS_AD = r"""
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
$srv = '__SERVIDOR__'
$auth = [DirectoryServices.AuthenticationTypes]"Secure, Sealing"
function Abrir-Ldap($ruta) { New-Object DirectoryServices.DirectoryEntry("LDAP://$srv/$ruta", $env:SAURON_AD_USER, $env:SAURON_AD_PASS, $auth) }
$rootDse = Abrir-Ldap 'RootDSE'
$nc = [string]$rootDse.Properties['defaultNamingContext'][0]
$dom = Abrir-Ldap $nc
$sidDom = [Security.Principal.SecurityIdentifier]::new([byte[]]$dom.Properties['objectSid'][0], 0).Value
function Leer-FileTime($v) { if ($v -eq $null) { return $null }; try { $n = [int64]$v; if ($n -le 0 -or $n -ge 9223372036854775807) { return $null }; return [int64](([DateTime]::FromFileTimeUtc($n) - [DateTime]'1970-01-01').TotalSeconds) } catch { return $null } }
function Leer-FechaGen($v) { if ($v -eq $null) { return $null }; return [int64](([DateTime]$v).ToUniversalTime() - [DateTime]'1970-01-01').TotalSeconds }
function Buscar-Ldap($filtro, $props) {
  $ds = New-Object DirectoryServices.DirectorySearcher($dom); $ds.PageSize = 1000; $ds.Filter = $filtro
  [void]$ds.PropertiesToLoad.AddRange([string[]]$props); $ds.FindAll()
}
function Leer-Prop($r, $n) { $v = $r.Properties[$n]; if ($v -and $v.Count) { return $v[0] } else { return $null } }
$dnSam = @{}
$usuarios = foreach ($r in (Buscar-Ldap '(&(objectCategory=person)(objectClass=user))' @('samaccountname','displayname','useraccountcontrol','lastlogontimestamp','pwdlastset','whencreated','admincount','serviceprincipalname','lockouttime','objectsid','userprincipalname','distinguishedname','title','department','mail','description'))) {
  $sid = [Security.Principal.SecurityIdentifier]::new([byte[]](Leer-Prop $r 'objectsid'), 0).Value
  $dnSam[[string](Leer-Prop $r 'distinguishedname')] = [string](Leer-Prop $r 'samaccountname')
  [pscustomobject]@{ cargo = [string](Leer-Prop $r 'title'); depto = [string](Leer-Prop $r 'department'); correo = [string](Leer-Prop $r 'mail'); desc = [string](Leer-Prop $r 'description')
 sam = [string](Leer-Prop $r 'samaccountname'); nombre = [string](Leer-Prop $r 'displayname'); upn = [string](Leer-Prop $r 'userprincipalname'); uac = [int](Leer-Prop $r 'useraccountcontrol')
    ultimo = Leer-FileTime (Leer-Prop $r 'lastlogontimestamp'); clave = Leer-FileTime (Leer-Prop $r 'pwdlastset'); creado = Leer-FechaGen (Leer-Prop $r 'whencreated'); admincount = [int](Leer-Prop $r 'admincount')
    spn = [int]$r.Properties['serviceprincipalname'].Count; bloqueo = Leer-FileTime (Leer-Prop $r 'lockouttime'); rid = [int]($sid.Split('-')[-1]) }
}
$equipos = foreach ($r in (Buscar-Ldap '(objectCategory=computer)' @('name','operatingsystem','operatingsystemversion','lastlogontimestamp','useraccountcontrol','whencreated','primarygroupid','dnshostname','description','managedby','location'))) {
  $mb = [string](Leer-Prop $r 'managedby')
  [pscustomobject]@{ desc = [string](Leer-Prop $r 'description'); ubic = [string](Leer-Prop $r 'location')
    resp = $(if (-not $mb) { '' } elseif ($dnSam.ContainsKey($mb)) { $dnSam[$mb] } else { ($mb -split ',')[0] -replace '^CN=','' })
 nombre = [string](Leer-Prop $r 'name'); so = [string](Leer-Prop $r 'operatingsystem'); version = [string](Leer-Prop $r 'operatingsystemversion'); ultimo = Leer-FileTime (Leer-Prop $r 'lastlogontimestamp')
    uac = [int](Leer-Prop $r 'useraccountcontrol'); creado = Leer-FechaGen (Leer-Prop $r 'whencreated'); dc = ([int](Leer-Prop $r 'primarygroupid') -eq 516) }
}
$privSids = @("$sidDom-512","$sidDom-518","$sidDom-519","$sidDom-520","$sidDom-526","$sidDom-527",'S-1-5-32-544','S-1-5-32-548','S-1-5-32-549','S-1-5-32-550','S-1-5-32-551')
$extra = @(__EXTRA__)
$grupos = @()
foreach ($s in $privSids) {
  $g = @(Buscar-Ldap "(&(objectCategory=group)(objectSid=$s))" @('cn','distinguishedname'))
  if (-not $g.Count) { continue }
  $dn = [string](Leer-Prop $g[0] 'distinguishedname'); $dnEsc = $dn.Replace('\','\5c').Replace('(','\28').Replace(')','\29')
  $miembros = @(Buscar-Ldap "(&(|(objectCategory=person)(objectCategory=computer))(memberOf:1.2.840.113556.1.4.1941:=$dnEsc))" @('samaccountname') | ForEach-Object { [string](Leer-Prop $_ 'samaccountname') })
  $grupos += [pscustomobject]@{ nombre = [string](Leer-Prop $g[0] 'cn'); sid = $s; privilegiado = $true; miembros = $miembros }
}
foreach ($n in $extra) {
  $g = @(Buscar-Ldap "(&(objectCategory=group)(cn=$n))" @('cn','distinguishedname'))
  if (-not $g.Count) { continue }
  $dn = [string](Leer-Prop $g[0] 'distinguishedname'); $dnEsc = $dn.Replace('\','\5c').Replace('(','\28').Replace(')','\29')
  $miembros = @(Buscar-Ldap "(&(|(objectCategory=person)(objectCategory=computer))(memberOf:1.2.840.113556.1.4.1941:=$dnEsc))" @('samaccountname') | ForEach-Object { [string](Leer-Prop $_ 'samaccountname') })
  $grupos += [pscustomobject]@{ nombre = $n; sid = ''; privilegiado = $false; miembros = $miembros }
}
$gpos = @(Buscar-Ldap '(objectClass=groupPolicyContainer)' @('displayname')).Count
$politica = [pscustomobject]@{ largo_min = [int]$dom.Properties['minPwdLength'][0]; umbral_bloqueo = [int]$dom.Properties['lockoutThreshold'][0]; historial = [int]$dom.Properties['pwdHistoryLength'][0]
    vigencia_dias = $(try { [int]([TimeSpan]::FromTicks([Math]::Abs([int64]$dom.ConvertLargeIntegerToInt64($dom.Properties['maxPwdAge'][0]))).TotalDays) } catch { -1 }) }
# Zona DNS integrada en el AD: registros A del dominio (IP -> nombre de equipo). ts = horas desde 1601 (0 = estático)
$dominio = ($nc -replace 'DC=','' -replace ',','.')
$dnsA = @()
foreach ($base in @("DC=DomainDnsZones,$nc", "CN=MicrosoftDNS,CN=System,$nc")) {
  try {
    $ds = New-Object DirectoryServices.DirectorySearcher((Abrir-Ldap $base)); $ds.PageSize = 1000; $ds.Filter = '(&(objectClass=dnsNode)(!(dNSTombstoned=TRUE)))'
    [void]$ds.PropertiesToLoad.AddRange([string[]]@('name','dnsrecord','distinguishedname'))
    foreach ($r in $ds.FindAll()) {
      $n = [string](Leer-Prop $r 'name'); $zona = (([string](Leer-Prop $r 'distinguishedname')) -split ',')[1] -replace '^DC=',''
      if ($zona -ne $dominio -or $n -match '^[@_]|\.|^(DomainDnsZones|ForestDnsZones)$') { continue }
      foreach ($b in $r.Properties['dnsrecord']) { $b = [byte[]]$b
        if ($b.Length -ge 28 -and [BitConverter]::ToUInt16($b, 2) -eq 1) { $dnsA += [pscustomobject]@{ n = [string]$n; ip = [string]('{0}.{1}.{2}.{3}' -f $b[24], $b[25], $b[26], $b[27]); ts = [int64][BitConverter]::ToUInt32($b, 20) } } }
    }
  } catch { }
}
[pscustomobject]@{ dominio = ($nc -replace 'DC=','' -replace ',','.'); sid = $sidDom; servidor = $srv
  politica = $politica
  gpos = $gpos; usuarios = @($usuarios); equipos = @($equipos); grupos = @($grupos); dns = @($dnsA) } | ConvertTo-Json -Depth 5 -Compress
"""

UAC_DESHABILITADA, UAC_SIN_CLAVE, UAC_NO_VENCE, UAC_SIN_PREAUT = 0x2, 0x20, 0x10000, 0x400000
SO_SIN_SOPORTE = [  # (patrón, texto) — fin de soporte extendido de Microsoft
    (r"windows (xp|vista|7|8(\.1)?)\b", "sin soporte"),
    (r"windows 10", "sin soporte desde oct-2025 (salvo ESU)"),
    (r"server 200[38]|server 2012", "sin soporte"),
    (r"server 2016", "soporte extendido termina el 12-01-2027"),
]


def dias(t):
    return None if not t else (ahora() - t) / 86400


def postura_ad(inv):
    hall = []
    us = inv.get("usuarios") or []
    eq = inv.get("equipos") or []
    hab = [u for u in us if not (u["uac"] & UAC_DESHABILITADA)]
    priv = {}
    for g in inv.get("grupos") or []:
        if g.get("privilegiado"):
            for m in g.get("miembros") or []:
                priv.setdefault(m.lower(), []).append(g["nombre"])
    por_sam = {u["sam"].lower(): u for u in us}
    admins = [por_sam[m] for m in priv if m in por_sam]
    admins_hab = [a for a in admins if not (a["uac"] & UAC_DESHABILITADA)]

    SINGULAR = [("cuentas de usuario con SPN", "cuenta de usuario con SPN"), ("incluye administradores", "es administradora"), ("equipos activos", "equipo activo"),
                ("cuentas habilitadas", "cuenta habilitada"), ("cuentas con", "cuenta con"), ("cuentas sin", "cuenta sin"), ("cuentas que", "cuenta que"),
                ("administradores con", "administrador con"), ("administradores sin", "administrador sin"), ("equipos habilitados", "equipo habilitado"),
                ("controlador(es)", "controlador"), ("1 miembros", "1 miembro")]

    def H(sev, titulo, detalle, objetos, accion, tipo="cuentas"):
        if len(objetos) == 1:
            for a, b in SINGULAR:
                titulo = titulo.replace(a, b)
        titulo = titulo.replace("(incluye 1 controlador(es)", "(incluye 1 controlador").replace("controlador(es)", "controladores")
        hall.append({"origen": "AD", "sev": sev, "titulo": titulo, "detalle": detalle, "objetos": objetos[:300], "n": len(objetos), "accion": accion, "tipo": tipo})

    inact = [u for u in hab if u.get("ultimo") and dias(u["ultimo"]) > 90]
    if inact:
        H(2, f"{len(inact)} cuentas habilitadas sin iniciar sesión hace más de 90 días", "Cuentas olvidadas que siguen activas: si alguien obtiene la clave, nadie notará su uso.",
          sorted(u["sam"] for u in inact), "Deshabilitar las que no tengan dueño vigente (revisar con Personas) y documentarlo.")
    nunca = [u for u in hab if not u.get("ultimo") and u.get("creado") and dias(u["creado"]) > 30]
    if nunca:
        H(1, f"{len(nunca)} cuentas habilitadas que nunca han iniciado sesión", "Creadas hace más de 30 días y nunca usadas.", sorted(u["sam"] for u in nunca),
          "Confirmar si se necesitan; si no, deshabilitarlas.")
    novence = [u for u in hab if u["uac"] & UAC_NO_VENCE]
    if novence:
        adm = [u for u in novence if u["sam"].lower() in priv]
        H(3 if adm else 2, f"{len(novence)} cuentas con contraseña que nunca vence" + (f" ({len(adm)} con privilegios)" if adm else ""),
          "La clave no se renueva nunca; si se filtró, sigue sirviendo.", sorted(u["sam"] for u in novence), "Quitar la marca salvo cuentas de servicio documentadas; para servicios, usar gMSA.")
    sinclave = [u for u in hab if u["uac"] & UAC_SIN_CLAVE]
    if sinclave:
        H(3, f"{len(sinclave)} cuentas que pueden no tener contraseña (PASSWD_NOTREQD)", "El dominio permite dejarles la clave vacía.", sorted(u["sam"] for u in sinclave),
          "Quitar la marca PASSWD_NOTREQD y asignar una clave robusta.")
    asrep = [u for u in hab if u["uac"] & UAC_SIN_PREAUT]
    if asrep:
        H(4, f"{len(asrep)} cuentas sin preautenticación Kerberos (AS-REP roasting)", "Cualquiera puede pedir un ticket y descifrar la clave sin conexión.",
          sorted(u["sam"] for u in asrep), "Activar la preautenticación Kerberos en esas cuentas.")
    spn = [u for u in hab if u["spn"] and u["sam"].lower() != "krbtgt"]
    if spn:
        adm = [u for u in spn if u["sam"].lower() in priv]

        def servicios(u):
            s = sorted({x.split("/")[0] + " en " + x.split("/")[1].split(":")[0].split(".")[0] for x in u.get("spns") or [] if "/" in x})
            return f"{u['sam']}: {', '.join(s[:8])}" if s else u["sam"]
        sql_adm = [u for u in adm if any(x.lower().startswith("mssqlsvc/") for x in u.get("spns") or [])]
        H(4 if adm else 2, f"{len(spn)} cuentas de usuario con SPN (kerberoasting)" + (" — incluye administradores" if adm else ""),
          "Su clave puede descifrarse sin conexión pidiendo un ticket de servicio."
          + (" SQL Server corre con una cuenta administradora: si descifran su clave, el atacante queda dueño del dominio." if sql_adm else ""),
          [servicios(u) for u in sorted(spn, key=lambda u: u["sam"])],
          "Mover cada servicio a una cuenta de servicio administrada (gMSA) o a una cuenta dedicada sin privilegios con clave de 25+ caracteres, "
          "y después quitar el SPN de la cuenta administradora. Mientras tanto, asegurar que su clave sea larga y aleatoria.")
    da = sorted({m for g in inv.get("grupos") or [] if g.get("sid", "").endswith("-512") for m in g.get("miembros") or []})
    da_eq = [m for m in da if m.endswith("$")]
    da_off = [m for m in da if not m.endswith("$") and m.lower() in por_sam and por_sam[m.lower()]["uac"] & UAC_DESHABILITADA]
    da_on = [m for m in da if m not in da_eq and m not in da_off]
    if len(da_on) > 5:
        H(3, f"{len(da_on)} cuentas habilitadas en Admins. del dominio", "Cada cuenta de administrador de dominio es una llave maestra; lo recomendable es muy pocas (2 a 4).",
          da_on, "Dejar solo cuentas administrativas personales (separadas de la cuenta de uso diario) y quitar el resto.")
    if da_off:
        H(2, f"{len(da_off)} cuentas deshabilitadas siguen en Admins. del dominio", "Si alguien vuelve a habilitar una, queda como administrador del dominio al instante.",
          da_off, "Sacarlas del grupo (no cambia nada para nadie: ya están deshabilitadas).")
    if da_eq:
        H(2, f"{len(da_eq)} cuentas de equipo en Admins. del dominio", "Quien controle cualquiera de esos servidores controla el dominio. Suele quedar así al instalar un clúster.",
          da_eq, "Quitar los equipos del grupo y darle al clúster solo el permiso de crear objetos en su unidad organizativa.", "equipos")
    viejas = [a for a in admins_hab if a.get("clave") and dias(a["clave"]) > 365]
    if viejas:
        H(3, f"{len(viejas)} administradores con la misma contraseña hace más de un año", "Cuentas privilegiadas con claves antiguas.", sorted(a["sam"] for a in viejas),
          "Rotar sus contraseñas y revisar si siguen necesitando el privilegio.")
    adm_inact = [a for a in admins_hab if a.get("ultimo") and dias(a["ultimo"]) > 90]
    if adm_inact:
        H(3, f"{len(adm_inact)} administradores sin uso hace más de 90 días", "Privilegio que nadie usa pero que sigue disponible.", sorted(a["sam"] for a in adm_inact),
          "Quitarles el privilegio o deshabilitarlas.")
    residuo = [u for u in hab if u.get("admincount") == 1 and u["sam"].lower() not in priv and u["sam"].lower() != "krbtgt"]
    if residuo:
        H(1, f"{len(residuo)} cuentas con marca de administrador residual (adminCount=1)", "Fueron administradoras y conservan permisos heredados bloqueados.",
          sorted(u["sam"] for u in residuo), "Limpiar adminCount y restaurar la herencia de permisos.")
    krb = por_sam.get("krbtgt")
    if krb and krb.get("clave") and dias(krb["clave"]) > 180:
        d = int(dias(krb["clave"]))
        H(3 if d > 365 else 2, f"La clave de krbtgt tiene {d} días", "Si se robó alguna vez, permite fabricar tickets (golden ticket) mientras no se cambie.", ["krbtgt"],
          "Rotar la clave de krbtgt dos veces, con al menos 10 horas de diferencia.")
    pol = inv.get("politica") or {}
    if pol.get("largo_min", 0) and pol["largo_min"] < 12:
        H(2, f"Largo mínimo de contraseña: {pol['largo_min']} caracteres", "Recomendado: 12 o más (14+ para administradores).", [], "Subir el largo mínimo en la directiva de dominio o con PSO.")
    if pol.get("umbral_bloqueo", 1) == 0:
        H(3, "El dominio no bloquea cuentas por intentos fallidos", "Permite adivinar claves sin límite.", [], "Definir un umbral de bloqueo.")
    eq_hab = [e for e in eq if not (e["uac"] & UAC_DESHABILITADA)]
    eq_inact = [e for e in eq_hab if e.get("ultimo") and dias(e["ultimo"]) > 90]
    if eq_inact:
        H(1, f"{len(eq_inact)} equipos habilitados sin conectarse hace más de 90 días", "Cuentas de equipo huérfanas.", sorted(e["nombre"] for e in eq_inact), "Deshabilitar y luego eliminar las que ya no existen.", "equipos")
    for patron, texto in SO_SIN_SOPORTE:
        lista = [e for e in eq_hab if re.search(patron, (e.get("so") or "").lower()) and not (e.get("ultimo") and dias(e["ultimo"]) > 90)]
        if lista:
            dcs = [e for e in lista if e.get("dc")]
            H(4 if dcs else 3, f"{len(lista)} equipos activos con {lista[0]['so'].split(' ')[0]} {re.search(patron, lista[0]['so'].lower()).group(0).replace('windows ', '').title()}: {texto}"
              + (f" (incluye {len(dcs)} controlador(es) de dominio)" if dcs else ""),
              "Sin parches de seguridad (o por quedar sin ellos).", sorted(f"{e['nombre']} ({e['so']})" for e in lista), "Planificar la actualización o el reemplazo.", "equipos")
    return hall


class ActiveDirectory(Fuente):
    nombre = "Active Directory"

    def preparar(self):
        self.cada = float(self.cfg.get("cada_min", 10)) * 60
        self.usuario = self.srv.secretos.obtener(self.cfg["usuario"])
        self.clave = self.srv.secretos.obtener(self.cfg["clave"])
        self.archivo = os.path.join(CASA, "estado", "ad.json")
        self.anterior = None
        if os.path.exists(self.archivo):
            with open(self.archivo, encoding="utf-8") as fh:
                self.anterior = json.load(fh)
            self.srv.fichas["ad"] = self.anterior
        self.estado["detalle"] = f"LDAP · inventario y postura (cada {int(self.cada / 60)} min)"

    def leer_ldap(self):
        """Inventario por LDAPS con ldap3 (Linux o contenedor): misma estructura que PS_AD."""
        import sauron_ldap
        ultimo = None
        for s in [self.cfg["servidor"]] + [x for x in self.cfg.get("servidores_respaldo", []) if x != self.cfg["servidor"]]:
            try:
                a = sauron_ldap.AD(s, self.usuario, self.clave)
                try:
                    return a.inventario(self.cfg.get("grupos_extra", []))
                finally:
                    a.cerrar()
            except Exception as e:
                ultimo = e
        raise RuntimeError(f"LDAPS: {ultimo}")

    def ciclo(self):
        if self.cfg.get("modo") == "ldap" or os.name != "nt":
            inv = self.leer_ldap()
            return self.publicar_inv(inv)
        extra = ",".join("'" + g.replace("'", "''") + "'" for g in self.cfg.get("grupos_extra", []))
        ps = PS_AD.replace("__SERVIDOR__", self.cfg["servidor"]).replace("__EXTRA__", extra)
        env = dict(os.environ, SAURON_AD_USER=self.usuario, SAURON_AD_PASS=self.clave)
        cod = base64.b64encode(ps.encode("utf-16-le")).decode()
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", cod], env=env,
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300, creationflags=SIN_VENTANA)
        if r.returncode != 0 or not r.stdout.strip():
            err = [l for l in (r.stderr or r.stdout or "").splitlines() if l.strip() and not l.startswith("#<")]
            raise RuntimeError(" ".join(err[:3])[:300] or "sin respuesta")
        inv = json.loads(r.stdout.strip().splitlines()[-1])
        return self.publicar_inv(inv)

    def publicar_inv(self, inv):
        inv["leido"] = ahora()
        cambios = self.comparar(self.anterior, inv) if self.anterior else []
        self.anterior = inv
        self.srv.fichas["ad"] = inv
        self.srv.fichas.pop("_nombres", None)
        os.makedirs(os.path.dirname(self.archivo), exist_ok=True)
        with open(self.archivo, "w", encoding="utf-8") as fh:
            json.dump(inv, fh)
        self.srv.inventario["ad"] = {"resumen": self.resumen(inv), "hallazgos": postura_ad(inv), "leido": inv["leido"],
                                     "grupos": [{"nombre": g["nombre"], "privilegiado": g["privilegiado"], "miembros": g["miembros"]} for g in inv.get("grupos", [])]}
        return [("inventario", cambios)]

    @staticmethod
    def resumen(inv):
        us, eq = inv.get("usuarios") or [], inv.get("equipos") or []
        hab = [u for u in us if not (u["uac"] & UAC_DESHABILITADA)]
        return {"dominio": inv.get("dominio"), "usuarios": len(us), "habilitados": len(hab), "equipos": len(eq),
                "equipos_habilitados": sum(1 for e in eq if not (e["uac"] & UAC_DESHABILITADA)), "dcs": sorted(e["nombre"] for e in eq if e.get("dc")),
                "privilegiados": len({m.lower() for g in inv.get("grupos", []) if g.get("privilegiado") for m in g["miembros"]}),
                "bloqueadas": sum(1 for u in hab if u.get("bloqueo") and dias(u["bloqueo"]) < 1), "gpos": inv.get("gpos"), "politica": inv.get("politica")}

    def comparar(self, a, b):
        t = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        dc = self.cfg["servidor"]
        cambios = []
        ua = {u["sam"].lower(): u for u in a.get("usuarios", [])}
        for u in b.get("usuarios", []):
            k = u["sam"].lower()
            if k not in ua:
                cambios.append({"Origen": "AD", "Cambio": "cuenta-creada", "TimeCreated": t, "Cuenta": u["sam"], "Host": dc, "Detalle": "Cuenta nueva en el AD (detectada por inventario)"})
            else:
                was = bool(ua[k]["uac"] & UAC_DESHABILITADA)
                now = bool(u["uac"] & UAC_DESHABILITADA)
                if was and not now:
                    cambios.append({"Origen": "AD", "Cambio": "cuenta-habilitada", "TimeCreated": t, "Cuenta": u["sam"], "Host": dc, "Detalle": "Cuenta rehabilitada"})
                if not (ua[k]["uac"] & UAC_NO_VENCE) and (u["uac"] & UAC_NO_VENCE):
                    cambios.append({"Origen": "AD", "Cambio": "clave-no-vence", "TimeCreated": t, "Cuenta": u["sam"], "Host": dc, "Detalle": "Se marcó «la contraseña nunca vence»"})
        ga = {g["nombre"]: {m.lower() for m in g["miembros"]} for g in a.get("grupos", [])}
        for g in b.get("grupos", []):
            antes = ga.get(g["nombre"], set())
            for m in g["miembros"]:
                if m.lower() not in antes and g["nombre"] in ga:
                    cambios.append({"Origen": "AD", "Cambio": "grupo-alta", "TimeCreated": t, "Cuenta": m, "Grupo": g["nombre"], "Host": dc,
                                    "Privilegiado": g["privilegiado"], "Detalle": f"Alta en «{g['nombre']}» (detectada por inventario)"})
            for m in antes - {x.lower() for x in g["miembros"]}:
                cambios.append({"Origen": "AD", "Cambio": "grupo-baja", "TimeCreated": t, "Cuenta": m, "Grupo": g["nombre"], "Host": dc,
                                "Privilegiado": g["privilegiado"], "Detalle": f"Baja de «{g['nombre']}»"})
        ea = {e["nombre"].lower() for e in a.get("equipos", [])}
        for e in b.get("equipos", []):
            if e["nombre"].lower() not in ea:
                cambios.append({"Origen": "AD", "Cambio": "equipo-creado", "TimeCreated": t, "Cuenta": "", "Host": e["nombre"], "Detalle": f"Equipo nuevo en el dominio ({e.get('so') or 's/i'})"})
        return cambios


# ---------------------------------------------------------------------- Linux (SSH + journalctl)
_FUENTES_DEB = [(r"^linux-(image|headers|modules|kbuild|compiler)", "linux"), (r"^openssh-|^ssh$", "openssh"), (r"^libssl|^openssl", "openssl"),
                (r"^(?:libapache2-mod-)?(php\d+\.\d+)", r"\1"), (r"^libc6|^libc-|^locales$", "glibc"), (r"^libsystemd|^libudev|^udev$|^systemd", "systemd"),
                (r"^nginx", "nginx"), (r"^apache2|^libapache2-mod-", "apache2"), (r"^libcurl|^curl$", "curl"), (r"^libxml2", "libxml2"),
                (r"^(openjdk-\d+)", r"\1"), (r"^(?:lib)?(python3\.\d+)", r"\1"), (r"^git(-man)?$", "git"), (r"^bind9|^dnsutils$", "bind9"),
                (r"^libexpat", "expat"), (r"^libgnutls", "gnutls28"), (r"^zlib1g", "zlib"), (r"^libsqlite3|^sqlite3$", "sqlite3"),
                (r"^libpam", "pam"), (r"^(postgresql-\d+)", r"\1"), (r"^mariadb", "mariadb"), (r"^libnss3", "nss"), (r"^liblzma|^xz-utils", "xz-utils"),
                (r"^libkrb5|^libgssapi-krb5|^libk5crypto|^krb5", "krb5"), (r"^libldap", "openldap"), (r"^libsasl2", "cyrus-sasl2"),
                (r"^vim", "vim"), (r"^libmount|^libblkid|^libuuid|^libsmartcols|^util-linux|^mount$|^bsdutils$|^fdisk$", "util-linux"),
                (r"^libpcre2", "pcre2"), (r"^libtiff", "tiff"), (r"^libpng16", "libpng1.6"), (r"^libjpeg62-turbo", "libjpeg-turbo"),
                (r"^libssh2", "libssh2"), (r"^libssh-", "libssh"), (r"^samba|^libsmbclient|^libwbclient", "samba"), (r"^libgcrypt", "libgcrypt20"),
                (r"^libgnutls", "gnutls28"), (r"^libtasn1", "libtasn1-6"), (r"^libnghttp2", "nghttp2"), (r"^libsnmp|^snmp", "net-snmp"),
                (r"^libcap2", "libcap2"), (r"^libgd3", "libgd2"), (r"^libzstd", "libzstd"), (r"^libbz2|^bzip2$", "bzip2")]


def fuente_debian(paquete):
    """Paquete fuente de Debian de un paquete binario, aproximado (dpkg-query -W sin formato no lo entrega)."""
    for patron, fuente in _FUENTES_DEB:
        m = re.match(patron, paquete)
        if m:
            return m.expand(fuente) if "\\" in fuente else fuente
    return paquete


class Linux(Fuente):
    nombre = "Servidores Linux"

    def preparar(self):
        self.desde = {s["host"] + ":" + str(s.get("puerto", 22)): ahora() - float(self.cfg.get("historia_min", 60)) * 60 for s in self.cfg["servidores"]}
        self.vistos = collections.OrderedDict()
        # El propio colector deja huellas (login SSH + sudo journalctl): se filtran para que SAURON no se detecte a sí mismo
        mi_ip = self.cfg.get("ip_origen") or ip_local(self.cfg["servidores"][0]["host"])
        self.restringido = bool(self.cfg.get("restringido"))
        u = re.escape(self.cfg["usuario"])
        self.ruido = re.compile(r"COMMAND=\S*journalctl|" + (re.escape(f"from {mi_ip} ") + "|" + re.escape(f"{mi_ip} port") + "|" if mi_ip else "")
                                + rf"session (opened|closed) for user ({u}|root)\b.*by {u}\(|session (opened|closed) for user {u}\b"
                                + "".join("|" + x for x in self.cfg.get("ignorar", [])))
        self.estado["detalle"] = "SSH · sshd, sudo, su, useradd en " + ", ".join(s.get("nombre", s["host"]) for s in self.cfg["servidores"])

    def ciclo(self):
        lineas, errores = [], []
        for s in self.cfg["servidores"]:
            k = s["host"] + ":" + str(s.get("puerto", 22))
            desde = int(self.desde[k]) - 5
            jc = (f"journalctl -q --no-pager -o short-iso --since=@{desde} _COMM=sshd _COMM=sshd-session _COMM=sudo _COMM=su "
                  "_COMM=useradd _COMM=usermod _COMM=userdel _COMM=passwd _COMM=groupadd")
            # cuenta restringida: un solo comando, sin sudo, comillas, $ ni redirecciones
            remoto = jc if self.restringido else f"sudo -n {jc} 2>/dev/null || {jc}"
            cmd = self._ssh(s) + [remoto]
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, creationflags=SIN_VENTANA)
                if r.returncode not in (0, 1) and not r.stdout:
                    raise RuntimeError((r.stderr or "").strip()[:150] or f"código {r.returncode}")
                for l in r.stdout.splitlines():
                    if not l.strip() or l.startswith("--"):
                        continue
                    partes_l = l.split(None, 2)
                    if len(partes_l) >= 2:  # el journal trae el hostname real del servidor (p. ej. «debian» en el .41)
                        self.srv.fichas.setdefault("linux_nombres", {})[partes_l[1].lower()] = {"nombre": s.get("nombre") or s["host"], "ip": s["host"], "puerto": s.get("puerto", 22)}
                    if self.ruido.search(l):
                        continue
                    h = hashlib.sha1((k + l).encode()).digest()
                    if h in self.vistos:
                        continue
                    self.vistos[h] = 1
                    lineas.append(l)
                self.desde[k] = ahora()
            except Exception as e:
                errores.append(f"{s.get('nombre', s['host'])}: {str(e)[:120]}")
        while len(self.vistos) > 100000:
            self.vistos.popitem(last=False)
        if errores:
            self.estado["error"] = "; ".join(errores)
            if len(errores) == len(self.cfg["servidores"]):
                raise RuntimeError(self.estado["error"])
        if self.cfg.get("paquetes", True) and ahora() - getattr(self, "paquetes_t", 0) > float(self.cfg.get("paquetes_cada_h", 6)) * 3600:
            self.paquetes_t = ahora()
            self.leer_paquetes()
        return [("linux", lineas)]

    def _ssh(self, s):
        return ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new", "-p", str(s.get("puerto", 22)),
                "-i", os.path.expanduser(self.cfg["llave"]), f"{self.cfg['usuario']}@{s['host']}"]

    def _uno(self, s, comando, timeout=90):
        r = subprocess.run(self._ssh(s) + [comando], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, creationflags=SIN_VENTANA)
        if r.returncode != 0 and not r.stdout:
            raise RuntimeError((r.stderr or "").strip()[:150] or f"código {r.returncode}")
        return r.stdout

    def leer_paquetes_restringido(self, s):
        """Lo mismo que leer_paquetes, con comandos sueltos que admite la cuenta de solo lectura."""
        cab = self._uno(s, "cat /etc/os-release")
        # la cuenta solo admite «uname -a»: «Linux HOST <release> <versión…> x86_64 GNU/Linux»
        ua = self._uno(s, "uname -a").split()
        kr = ua[2] if len(ua) > 2 else ""
        fin = len(ua) - (2 if ua[-1:] == ["GNU/Linux"] else 0)
        kv_ = " ".join(ua[3:fin]) if len(ua) > 3 else ""
        pk, src = {}, {}
        for l in self._uno(s, "dpkg-query -W", 180).splitlines():
            c = l.split("\t")
            if len(c) >= 2 and c[0].strip() and c[1].strip():
                nom = c[0].strip().split(":")[0]
                pk[nom] = c[1].strip()
                src.setdefault(fuente_debian(nom), c[1].strip())
                src.setdefault(nom, c[1].strip())
        if not pk:
            return None
        so = re.search(r'PRETTY_NAME="?([^"\n]+)', cab)
        cn = re.search(r'VERSION_CODENAME="?(\w+)', cab)
        kv = re.search(r"Debian (\S+)", kv_)
        kver = kv.group(1) if kv else ""
        reinicio = False
        if kver:  # sin acceso a /var/run/reboot-required: hay reinicio pendiente si hay un kernel instalado más nuevo que el que corre
            from sauron_exposicion import cmp_debian
            reinicio = any(n.startswith("linux-image-") and n[12:13].isdigit() and cmp_debian(v, kver) > 0 for n, v in pk.items())
        return {"ip": s["host"], "so": so.group(1) if so else "", "pk": pk, "src": src, "leido": ahora(),
                "codename": cn.group(1) if cn else "", "kernel": kr, "kernel_version": kver, "reinicio": reinicio}

    def leer_paquetes(self):
        """Software instalado en cada servidor (dpkg o rpm, sin sudo): sirve para cruzar las alertas del CSIRT con versiones reales."""
        if self.restringido:
            inv = self.srv.fichas.setdefault("linux_paquetes", {})
            for s in self.cfg["servidores"]:
                try:
                    x = self.leer_paquetes_restringido(s)
                    if x:
                        inv[s.get("nombre") or s["host"]] = x
                except Exception as e:
                    log(f"Linux: no se pudo leer el software de {s.get('nombre') or s['host']} ({e})")
            return
        # versión real de cada paquete, su paquete fuente (para el tracker de seguridad de Debian) y el kernel EN USO
        cmd_rem = ("grep -h '^PRETTY_NAME=\\|^VERSION_CODENAME=' /etc/os-release 2>/dev/null; echo \"KERNEL=$(uname -r)|$(uname -v)\"; "
                   "[ -f /var/run/reboot-required ] && echo REINICIO=1; echo '--'; "
                   "dpkg-query -W -f='${Package}\\t${Version}\\t${source:Package}\\t${db:Status-Abbrev}\\n' 2>/dev/null || rpm -qa --qf '%{NAME}\\t%{VERSION}\\n' 2>/dev/null")
        inv = self.srv.fichas.setdefault("linux_paquetes", {})
        for s in self.cfg["servidores"]:
            cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new", "-p", str(s.get("puerto", 22)),
                   "-i", os.path.expanduser(self.cfg["llave"]), f"{self.cfg['usuario']}@{s['host']}", cmd_rem]
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90, creationflags=SIN_VENTANA)
                cab, _, cuerpo = r.stdout.partition("--")
                pk, src = {}, {}
                for l in cuerpo.splitlines():
                    c = l.split("\t")
                    if len(c) >= 2 and c[0].strip():
                        if len(c) >= 4 and not c[3].startswith("ii"):
                            continue  # solo lo instalado
                        pk[c[0].strip()] = c[1].strip()
                        fuente = (c[2].strip().split(" ")[0] if len(c) >= 3 and c[2].strip() else c[0].strip())
                        src.setdefault(fuente, c[1].strip())
                if pk:
                    so = re.search(r'PRETTY_NAME="?([^"\n]+)', cab)
                    cn = re.search(r'VERSION_CODENAME="?(\w+)', cab)
                    kn = re.search(r'KERNEL=([^|\n]*)\|([^\n]*)', cab)
                    kv = re.search(r"Debian (\S+)", kn.group(2)) if kn else None
                    inv[s.get("nombre") or s["host"]] = {"ip": s["host"], "so": so.group(1) if so else "", "pk": pk, "src": src, "leido": ahora(),
                                                         "codename": cn.group(1) if cn else "", "kernel": kn.group(1) if kn else "",
                                                         "kernel_version": kv.group(1) if kv else "", "reinicio": "REINICIO=1" in cab}
            except Exception as e:
                log(f"Linux: no se pudo leer el software de {s.get('nombre') or s['host']} ({e})")


# ---------------------------------------------------------------------- Bitdefender GravityZone
class Bitdefender(Fuente):
    nombre = "Bitdefender GravityZone"

    def preparar(self):
        self.url = self.srv.secretos.obtener(self.cfg["url"]).rstrip("/")
        self.clave = self.srv.secretos.obtener(self.cfg["clave"])
        self.vistos = set()
        self.ultimo_inv = 0
        self.primera = True
        self.estado["detalle"] = "API · cuarentenas e inventario de equipos"

    def rpc(self, api, metodo, params):
        return gz_rpc(self.url, self.clave, api, metodo, params)

    def ultimo_reporte(self, eid):
        """Último contacto del agente con GravityZone (epoch). Caché de 12 h; a lo más 120 consultas por ciclo."""
        cache = self.srv.fichas.setdefault("bd_reporte", {})
        c = cache.get(eid)
        if c and ahora() - c[0] < 12 * 3600:
            return c[1]
        if getattr(self, "_consultas", 0) >= 120:
            return c[1] if c else None
        self._consultas = getattr(self, "_consultas", 0) + 1
        d = self.rpc("network", "getManagedEndpointDetails", {"endpointId": eid}) or {}
        v = d.get("lastSeen") or (d.get("agent") or {}).get("lastSeen") or ""
        ts = None
        if v:
            try:
                import calendar
                ts = calendar.timegm(time.strptime(str(v)[:19], "%Y-%m-%dT%H:%M:%S"))
            except ValueError:
                ts = None
        if not getattr(self, "_campos_log", False):
            self._campos_log = True
            log(f"Bitdefender: detalle de endpoint trae {sorted(d.keys())[:25]} · lastSeen={v!r}")
        cache[eid] = (ahora(), ts)
        return ts

    def ciclo(self):
        lineas = []
        horas = float(self.cfg.get("historia_h", 72))
        for pagina in range(1, 6) if not getattr(self, "sin_cuarentena", False) else ():
            try:
                res = self.rpc("quarantine/computers", "getQuarantineItemsList", {"page": pagina, "perPage": 100})
            except RuntimeError as e:
                if "403" not in str(e) and "rechazó" not in str(e):
                    raise
                # la key no tiene el módulo Quarantine: se sigue con el inventario y se avisa en el estado
                self.sin_cuarentena = True
                self.estado["detalle"] = "API · inventario de equipos (la key no tiene el módulo Quarantine: sin detecciones de malware)"
                break
            items = res.get("items") or []
            for it in items:
                if it.get("id") in self.vistos:
                    continue
                self.vistos.add(it.get("id"))
                ts = fecha_iso(it.get("quarantinedOn")) or ahora()
                if self.primera and ahora() - ts > horas * 3600:
                    continue
                det = it.get("details") or {}
                ruta = det.get("filePath", "") if isinstance(det, dict) else ""
                ext = (f"dvchost={self._cef(it.get('endpointName', ''))} dvc={it.get('endpointIP', '')} rt={int(ts * 1000)} act=quarantined "
                       f"BitdefenderGZMalwareName={self._cef(it.get('threatName', ''))}" + (f" filePath={self._cef(ruta)}" if ruta else ""))
                lineas.append(f"CEF:0|Bitdefender|GravityZone|api|quarantine|Amenaza en cuarentena|7|{ext}")
            if len(items) < 100 or res.get("pagesCount", 1) <= pagina:
                break
        self.primera = False
        if ahora() - self.ultimo_inv > 900:
            self.inventario()
        return [("cef", lineas)]

    @staticmethod
    def _cef(v):
        return str(v).replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ")

    def inventario(self):
        equipos = []
        for pagina in range(1, 30):
            res = self.rpc("network", "getEndpointsList", {"page": pagina, "perPage": 100})
            equipos += res.get("items") or []
            if pagina >= res.get("pagesCount", 1):
                break
        self.srv.fichas["bitdefender"] = [{"id": e.get("id") or "", "nombre": e.get("name") or "", "fqdn": e.get("fqdn") or "", "ip": e.get("ip") or "", "macs": e.get("macs") or [],
                                            "so": e.get("operatingSystemVersion") or "", "protegido": bool(e.get("isManaged")), "etiqueta": e.get("label") or "",
                                            "tipo": {1: "equipo", 2: "máquina virtual", 3: "EC2", 4: "VM de Azure"}.get(e.get("machineType"), ""),
                                            "politica": ((e.get("policy") or {}).get("name") or "") if isinstance(e.get("policy"), dict) else "",
                                            "aplicada": bool((e.get("policy") or {}).get("applied")) if isinstance(e.get("policy"), dict) else None,
                                            "visto": e.get("firstSeen") or "", "ip_publica": e.get("publicIp") or ""} for e in equipos]
        self.srv.fichas["bitdefender_leido"] = ahora()
        self.srv.fichas.pop("_nombres", None)
        sin = [e for e in equipos if not e.get("isManaged")]
        so = collections.Counter((e.get("operatingSystemVersion") or "s/i").split(" (")[0] for e in equipos)
        hall = []
        self._consultas = 0
        cob = cobertura_bitdefender(self.srv, ultimo_reporte=self.ultimo_reporte)
        if cob:
            falta = [x for x in cob["equipos"] if x["estado"] in ("desconocido", "sin_agente")]
            srvs = [x for x in falta if x["tipo"] == "servidor"]
            if falta:
                hall.append({"origen": "Bitdefender", "sev": 4 if srvs else 3,
                             "titulo": f"{len(falta)} computador{'es' if len(falta) != 1 else ''} activo{'s' if len(falta) != 1 else ''} sin Bitdefender"
                                       + (f" ({len(srvs)} servidor{'es' if len(srvs) != 1 else ''})" if srvs else ""),
                             "detalle": f"Cruce de AD, Entra ID y la red del FortiGate con GravityZone (actividad en los últimos {cob['dias']} días). "
                                        "Incluye los que GravityZone nunca vio, que su propia consola no muestra.",
                             "objetos": [f"{x['nombre']} ({'servidor, ' if x['tipo'] == 'servidor' else ''}{'nunca visto por GravityZone' if x['estado'] == 'desconocido' else 'sin agente'})" for x in falta][:300],
                             "n": len(falta), "tipo": "equipos", "accion": "Instalar el agente (paquete de GravityZone o despliegue por GPO) o confirmar que el equipo ya no existe y deshabilitarlo en el AD."})
        self.srv.inventario["bitdefender"] = {"resumen": {"equipos": len(equipos), "protegidos": len(equipos) - len(sin), "sin_agente": len(sin),
                                                          "sistemas": so.most_common(8), "cobertura": (cob or {}).get("resumen")},
                                              "cobertura": cob, "hallazgos": hall, "leido": ahora()}
        self.ultimo_inv = ahora()



# ---------------------------------------------------------------------- cobertura de Bitdefender
RE_PC_SUELTO = re.compile(r"^(DESKTOP|LAPTOP|PC|WIN)-[A-Z0-9]{5,}$|-(NB|PC|NT)\d*$")


def _nombre_corto(n):
    n = str(n or "").strip().split(".")[0].upper()
    return n[:-1] if n.endswith("$") else n


def _mac_norm(m):
    return re.sub(r"[^0-9a-f]", "", str(m or "").lower())


def _iso_epoch(t):
    try:
        import calendar
        return calendar.timegm(time.strptime(str(t)[:19], "%Y-%m-%dT%H:%M:%S")) if t else 0
    except ValueError:
        return 0


def cobertura_bitdefender(srv, dias=45, ultimo_reporte=None):
    """Cruza los computadores activos (AD, Entra ID y la red del FortiGate) con GravityZone.
    GravityZone solo conoce lo que descubrió: un PC que nunca vio no aparece en su lista, y es el más peligroso."""
    bd = srv.fichas.get("bitdefender")
    if bd is None:
        return None
    t = ahora()
    lim = t - dias * 86400
    # GravityZone por nombre exacto, por nombre «alfanumérico» (DIEGO_NT = DIEGO-NT) y por MAC
    gz, gz_alnum, gz_mac = {}, {}, {}
    for b in bd:
        rec = {"id": b.get("id") or "", "protegido": bool(b.get("protegido")), "macs": {_mac_norm(m) for m in b.get("macs") or [] if _mac_norm(m)},
               "ip": b.get("ip") or "", "politica": b.get("politica") or ""}
        for n in {_nombre_corto(b.get("nombre")), _nombre_corto(b.get("fqdn"))} - {""}:
            gz.setdefault(n, []).append(rec)
            gz_alnum.setdefault(re.sub(r"[^A-Z0-9]", "", n), []).append(rec)
        for m in rec["macs"]:
            gz_mac[m] = gz_mac.get(m) or rec["protegido"]
    apagados = {x.upper() for x in ((srv.cfg.get("exposicion") or {}).get("apagados") or [])}
    eqs = {}

    def reg(nombre, fuente, ultimo=0, **kw):
        n = _nombre_corto(nombre)
        if not n:
            return None
        e = eqs.setdefault(n, {"nombre": n, "fuentes": [], "ultimo": 0, "so": "", "ip": "", "mac": "", "tipo": "equipo"})
        if fuente not in e["fuentes"]:
            e["fuentes"].append(fuente)
        e["ultimo"] = max(e["ultimo"], ultimo or 0)
        for k, v in kw.items():
            if v and (not e.get(k) or (k == "tipo" and v == "servidor")):
                e[k] = v
        return e

    for q in (srv.fichas.get("ad") or {}).get("equipos") or []:
        so = q.get("so") or ""
        # sin sistema declarado en el AD = NAS, almacenamiento o Linux unido al dominio: no lleva el agente de Windows
        if int(q.get("uac") or 0) & 2 or not re.search(r"windows|mac", so, re.I) or _nombre_corto(q.get("nombre")) in apagados:
            continue
        u = float(q.get("ultimo") or 0)
        if u >= lim:
            reg(q.get("nombre"), "AD", u, so=so, tipo="servidor" if "server" in so.lower() else "equipo")
    personales = 0
    pcs = (srv.exposicion.est.get("pcs") if getattr(srv, "exposicion", None) else None) or {}
    for n, d in pcs.items():
        u = _iso_epoch(d.get("visto"))
        if u < lim:
            continue
        if d.get("tipo") == "Workplace":  # registrado por la persona (equipo personal): no se le exige el agente
            if _nombre_corto(n) not in eqs:
                personales += 1
            continue
        reg(n, "Entra ID", u, so=f"Windows {d.get('v') or ''}".strip())
    for ip, d in (srv.fichas.get("dhcp") or {}).items():
        n = _nombre_corto(d.get("n"))
        if n and (n in eqs or RE_PC_SUELTO.search(n)):
            reg(n, "Red (DHCP)", t, ip=ip, mac=d.get("mac") or "")
    def reporte(r):
        """Último reporte del agente (epoch) o None si no se pudo saber."""
        try:
            return ultimo_reporte(r["id"]) if ultimo_reporte and r["id"] else None
        except Exception:
            return None

    fecha = lambda x: time.strftime("%d-%m-%Y", time.localtime(x))
    out = []
    for e in eqs.values():
        mac = _mac_norm(e["mac"])
        recs = gz.get(e["nombre"]) or [r for r in gz_alnum.get(re.sub(r"[^A-Z0-9]", "", e["nombre"]), [])
                                       if (mac and mac in r["macs"]) or (e["ip"] and e["ip"] == r["ip"]) or not (mac or e["ip"])]
        mismo = [r for r in recs if (mac and mac in r["macs"]) or (e["ip"] and e["ip"] == r["ip"])]
        if not recs and mac and mac in gz_mac:  # renombrado: la tarjeta de red la conoce GravityZone con otro nombre
            mismo = recs = [{"id": "", "protegido": gz_mac[mac], "politica": "", "macs": {mac}, "ip": ""}]
        estado, nota = "desconocido", ""
        if not recs:
            nota = ("Fuera del dominio: GravityZone nunca lo ha visto." if e["fuentes"] == ["Red (DHCP)"]
                    else "GravityZone no lo conoce: nunca se instaló el agente ni lo descubrió en la red.")
        elif not any(r["protegido"] for r in recs):
            estado, nota = "sin_agente", "GravityZone lo descubrió en la red, pero el agente no está instalado."
        else:
            # hay un registro protegido con su nombre: ¿es este equipo y el agente sigue vivo?
            prot = [r for r in (mismo or recs) if r["protegido"]] or [r for r in recs if r["protegido"]]
            vistos = [v for v in (reporte(r) for r in prot) if v]
            ult = max(vistos) if vistos else None
            # el agente falla si el equipo SIGUIÓ en uso más de 7 días después de su último reporte
            # (un notebook guardado no reporta, pero tampoco aparece en el AD, Entra ni la red: eso no es falla)
            vivo = ult and ult >= (e["ultimo"] or t) - 7 * 86400
            sin_nic = not (mac or e["ip"])  # sin MAC ni IP no hay con qué contrastar: vale el nombre
            if not mismo and not sin_nic and any(not r["protegido"] for r in recs):
                # nombre duplicado en GravityZone (uno protegido y otro sin agente) y ninguna tarjeta coincide: no se puede afirmar cuál es
                out.append({**e, "estado": "verificar", "nota": f"GravityZone tiene {len(recs)} equipos con este nombre: uno protegido y otro sin agente, y ninguno coincide con la tarjeta de red de este. Revisar en GravityZone cuál es este equipo (suele ser el SIN agente: un PC reinstalado o renombrado)."})
                continue
            if vivo:
                estado = "protegido"
                nota = next((r["politica"] for r in prot if r["politica"]), "") + ("" if mismo or sin_nic else " · conectado con otra tarjeta de red (dock o adaptador USB)")
            elif ult:
                estado = "sin_agente" if (mismo or sin_nic) else "desconocido"
                nota = (f"El agente dejó de reportar a GravityZone el {fecha(ult)}, pero el equipo se siguió usando: desinstalado, dañado o reinstalado." if (mismo or sin_nic) else
                        f"El único registro protegido con este nombre dejó de reportar el {fecha(ult)}: es un equipo antiguo o reinstalado; este no tiene el agente.")
            elif mismo or sin_nic:
                estado, nota = "protegido", next((r["politica"] for r in prot if r["politica"]), "")
            else:
                estado, nota = "verificar", "GravityZone tiene un equipo protegido con este nombre, pero con otra tarjeta de red: confirmar que sea el mismo (dock o adaptador USB) y no un duplicado."
        out.append({**e, "estado": estado, "nota": nota.strip(" ·")})
    orden = {"desconocido": 0, "sin_agente": 1, "verificar": 2, "protegido": 3}
    out.sort(key=lambda x: (orden[x["estado"]], 0 if x["tipo"] == "servidor" else 1, -x["ultimo"]))
    sin = [x for x in out if x["estado"] in ("desconocido", "sin_agente")]
    # Cómo se le instala a cada uno: SAURON no instala nada (sus cuentas son de solo lectura); esto ordena el trabajo de TI
    for x in sin:
        so = (x.get("so") or "").lower()
        if "mac" in so:
            x["ruta"] = "macos"
        elif x["tipo"] == "servidor":
            x["ruta"] = "servidor"
        elif "AD" in x["fuentes"]:
            x["ruta"] = "dominio"
        elif "Entra ID" in x["fuentes"]:
            x["ruta"] = "entra"
        else:
            x["ruta"] = "red"
    rutas = collections.Counter(x["ruta"] for x in sin)
    return {"equipos": out, "dias": dias, "personales": personales, "leido": t,
            "resumen": {"activos": len(out), "protegidos": sum(1 for x in out if x["estado"] == "protegido"), "sin_bitdefender": len(sin),
                        "servidores_sin": sum(1 for x in sin if x["tipo"] == "servidor"), "en_red_ahora": sum(1 for x in sin if "Red (DHCP)" in x["fuentes"]),
                        "verificar": sum(1 for x in out if x["estado"] == "verificar"), "rutas": dict(rutas),
                        "porcentaje": round(100 * sum(1 for x in out if x["estado"] == "protegido") / len(out)) if out else None}}

# ---------------------------------------------------------------------- Entra ID (Graph)
class Entra(Fuente):
    nombre = "Entra ID"

    def preparar(self):
        self.cada = float(self.cfg.get("cada_min", 10)) * 60
        p = self.cfg.get("prefijo", "GRAPH_REPORTES")
        sec = lambda k: self.srv.secretos.obtener({"dotenv": self.cfg["env"], "clave": f"{p}_{k}"})  # noqa: E731
        self.tenant, self.cliente, self.secreto = sec("TENANT_ID"), sec("CLIENT_ID"), sec("CLIENT_SECRET")
        if not all([self.tenant, self.cliente, self.secreto]):
            raise RuntimeError(f"faltan claves {p}_* en el .env")
        self.tok, self.tok_vence = None, 0
        self.archivo = os.path.join(CASA, "estado", "entra.json")
        self.anterior = None
        if os.path.exists(self.archivo):
            with open(self.archivo, encoding="utf-8") as fh:
                self.anterior = json.load(fh)
            self.srv.fichas["entra"] = self.anterior
        self.estado["detalle"] = (f"Graph · roles, cuentas, invitados (cada {int(self.cada / 60)} min) y aplicaciones, consentimientos y credenciales "
                                  f"(cada {int(float(self.cfg.get('apps_cada_min', 30)))} min).")
        self.apps_cada = float(self.cfg.get("apps_cada_min", 30)) * 60
        self.apps_t = 0
        self.apps_archivo = os.path.join(CASA, "estado", "entra_apps.json")
        self.apps_ant = None
        if os.path.exists(self.apps_archivo):
            try:
                with open(self.apps_archivo, encoding="utf-8") as fh:
                    self.apps_ant = json.load(fh)
            except (OSError, ValueError):
                self.apps_ant = None

    def token(self):
        if ahora() < self.tok_vence - 120:
            return self.tok
        d = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": self.cliente, "client_secret": self.secreto,
                                    "scope": "https://graph.microsoft.com/.default"}).encode()
        with urllib.request.urlopen(urllib.request.Request(f"https://login.microsoftonline.com/{self.tenant}/oauth2/v2.0/token", data=d), timeout=30) as x:
            j = json.load(x)
        self.tok, self.tok_vence = j["access_token"], ahora() + int(j.get("expires_in", 3600))
        return self.tok

    def todo(self, ruta):
        url, out = "https://graph.microsoft.com/v1.0" + ruta, []
        while url:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"Authorization": "Bearer " + self.token()}), timeout=60) as x:
                j = json.load(x)
            out += j.get("value", [])
            url = j.get("@odata.nextLink")
        return out

    def ciclo(self):
        us = self.todo("/users?$select=id,userPrincipalName,displayName,accountEnabled,userType,createdDateTime&$top=999")
        roles = self.todo("/directoryRoles?$select=id,displayName&$expand=members($select=id,userPrincipalName,displayName)")
        inv = {"usuarios": [{"id": u["id"], "upn": (u.get("userPrincipalName") or "").lower(), "habilitado": bool(u.get("accountEnabled")),
                             "tipo": u.get("userType") or "Member", "creado": u.get("createdDateTime")} for u in us],
               "roles": [{"nombre": r["displayName"], "miembros": sorted((m.get("userPrincipalName") or m.get("displayName") or m["id"]).lower() for m in r.get("members", []))}
                         for r in roles], "leido": ahora()}
        cambios = self.comparar(self.anterior, inv) if self.anterior else []
        self.anterior = inv
        self.srv.fichas["entra"] = inv
        os.makedirs(os.path.dirname(self.archivo), exist_ok=True)
        with open(self.archivo, "w", encoding="utf-8") as fh:
            json.dump(inv, fh)
        if ahora() - self.apps_t >= self.apps_cada:
            try:
                cambios += self.leer_apps(inv)
                self.apps_t = ahora()
            except Exception as e:  # sin esto, Entra sigue entregando cuentas y roles
                self.apps_t = ahora() - self.apps_cada + 600
                log(f"Entra: no se pudieron leer las aplicaciones ({e})")
        hall = self.postura(inv) + self.postura_apps(self.apps_ant)
        self.srv.inventario["entra"] = {"resumen": {**self.resumen(inv), **self.resumen_apps(self.apps_ant)}, "hallazgos": hall, "leido": inv["leido"],
                                        "roles": [r for r in inv["roles"] if r["miembros"]]}
        return [("inventario", cambios)]

    # ------------------------------------------------------------ aplicaciones (persistencia en la nube)
    # Permisos que, en manos de una app maliciosa, dan acceso a correo, archivos o al control del tenant
    RIESGO = {"mail.read", "mail.readwrite", "mail.send", "mail.readbasic.all", "mailboxsettings.readwrite", "files.read.all", "files.readwrite.all",
              "sites.read.all", "sites.readwrite.all", "sites.fullcontrol.all", "sites.manage.all", "directory.readwrite.all", "directory.accessasuser.all",
              "user.readwrite.all", "application.readwrite.all", "approleassignment.readwrite.all", "rolemanagement.readwrite.directory",
              "domain.readwrite.all", "full_access_as_app", "ews.accessasuser.all", "exchange.manageasapp", "chat.read.all", "chat.readwrite.all",
              "channelmessage.read.all", "notes.readwrite.all", "policy.readwrite.conditionalaccess", "userauthenticationmethod.readwrite.all",
              "group.readwrite.all", "groupmember.readwrite.all", "mail.read.shared", "mail.readwrite.shared", "mail.send.shared", "imap.accessasuser.all",
              "pop.accessasuser.all", "smtp.send", "files.readwrite", "mail.readwrite.all"}
    MICROSOFT = {"f8cdef31-a31e-4b4a-93e4-5f571e91255a", "72f988bf-86f1-41af-91ab-2d7cd011db47", "cdc5aeea-15c5-4db6-b079-fcadd2505dc2"}
    RECURSOS = {"00000003-0000-0000-c000-000000000000": "Microsoft Graph", "00000002-0000-0ff1-ce00-000000000000": "Exchange Online",
                "00000003-0000-0ff1-ce00-000000000000": "SharePoint Online"}

    def leer_apps(self, inv):
        sps = self.todo("/servicePrincipals?$select=id,appId,displayName,appOwnerOrganizationId,servicePrincipalType,accountEnabled,passwordCredentials,keyCredentials&$top=999")
        apps = self.todo("/applications?$select=id,appId,displayName,passwordCredentials,keyCredentials&$top=999")
        grants = self.todo("/oauth2PermissionGrants?$top=999")
        upn = {u["id"]: u["upn"] for u in inv["usuarios"]}
        mio = self.tenant.lower()
        sp = {}
        for x in sps:
            dueno = (x.get("appOwnerOrganizationId") or "").lower()
            sp[x["id"]] = {"n": x.get("displayName") or x.get("appId"), "app": x.get("appId"), "ext": bool(dueno) and dueno != mio and dueno not in self.MICROSOFT,
                           "ms": dueno in self.MICROSOFT, "on": x.get("accountEnabled", True)}
        g = {}
        for x in grants:
            k = f"{x['clientId']}|{x['consentType']}|{x.get('principalId') or '*'}|{x['resourceId']}"
            g[k] = sorted(set((x.get("scope") or "").split()))
        # permisos de aplicación (sin usuario): los más peligrosos; se leen desde el recurso (Graph, Exchange, SharePoint)
        ra = {}
        for app_id, rnom in self.RECURSOS.items():
            try:
                r = self.todo(f"/servicePrincipals(appId='{app_id}')/appRoleAssignedTo?$top=999")
                d = json.loads(urllib.request.urlopen(urllib.request.Request(
                    f"https://graph.microsoft.com/v1.0/servicePrincipals(appId='{app_id}')?$select=appRoles",
                    headers={"Authorization": "Bearer " + self.token()}), timeout=60).read())
            except Exception:
                continue
            val = {a["id"]: a.get("value") or a.get("displayName") for a in d.get("appRoles") or []}
            for a in r:
                if a.get("principalType") != "ServicePrincipal":
                    continue
                ra[f"{a['principalId']}|{a['appRoleId']}"] = {"sp": a["principalId"], "perm": val.get(a["appRoleId"], a["appRoleId"]), "res": rnom}
        cr = {}
        administradas = {"p2p server", "sharepoint online client extensibility web application principal"}
        sps_propios = [x for x in sps if not sp[x["id"]]["ms"] and (x.get("displayName") or "").lower() not in administradas]
        for x, tipo_obj in [(a, "app") for a in apps if (a.get("displayName") or "").lower() not in administradas] + [(a, "sp") for a in sps_propios]:
            for c in (x.get("passwordCredentials") or []) + (x.get("keyCredentials") or []):
                cr[f"{x['id']}|{c.get('keyId')}"] = {"app": x.get("displayName") or x.get("appId"), "appId": x.get("appId"), "obj": tipo_obj,
                                                    "tipo": "certificado" if "usage" in c or "type" in c else "secreto",
                                                    "ini": c.get("startDateTime"), "fin": c.get("endDateTime"), "nota": c.get("displayName") or ""}
        nuevo = {"sp": sp, "grants": g, "roles_app": ra, "creds": cr, "leido": ahora()}
        cambios = self.comparar_apps(self.apps_ant, nuevo, upn) if self.apps_ant else []
        self.apps_ant = nuevo
        os.makedirs(os.path.dirname(self.apps_archivo), exist_ok=True)
        with open(self.apps_archivo, "w", encoding="utf-8") as fh:
            json.dump(nuevo, fh)
        return cambios

    def _riesgo(self, permisos):
        return sorted(p for p in permisos if p.lower() in self.RIESGO)

    def comparar_apps(self, a, b, upn):
        t = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        out = []
        nombre = lambda i: (b["sp"].get(i) or a["sp"].get(i) or {}).get("n") or i  # noqa: E731
        ext = lambda i: bool((b["sp"].get(i) or {}).get("ext"))  # noqa: E731
        app_de = {v.get("appId"): v.get("app") for v in b["creds"].values()}
        for k, sc in b["grants"].items():
            antes = set(a["grants"].get(k) or [])
            nuevos = [x for x in sc if x not in antes]
            if not nuevos:
                continue
            cli, tipo, prin, res = k.split("|")
            quien = "toda la organización" if tipo == "AllPrincipals" else upn.get(prin, prin)
            rg = self._riesgo(nuevos)
            out.append({"Origen": "Entra ID", "Cambio": "consentimiento-app", "TimeCreated": t, "Cuenta": "" if tipo == "AllPrincipals" else quien,
                        "App": nombre(cli), "Permisos": nuevos[:40], "Riesgo": rg, "Externa": ext(cli), "Admin": tipo == "AllPrincipals",
                        "Detalle": f"«{nombre(cli)}»{' (de otra organización)' if ext(cli) else ''} recibió acceso delegado de {quien} a {nombre(res)}: {', '.join(nuevos[:12])}"})
        for k, r in b["roles_app"].items():
            if k in a["roles_app"]:
                continue
            rg = self._riesgo([r["perm"]])
            out.append({"Origen": "Entra ID", "Cambio": "permiso-app", "TimeCreated": t, "Cuenta": "", "App": nombre(r["sp"]), "Permisos": [r["perm"]],
                        "Riesgo": rg, "Externa": ext(r["sp"]), "Admin": True,
                        "Detalle": f"«{nombre(r['sp'])}»{' (de otra organización)' if ext(r['sp']) else ''} recibió el permiso de aplicación {r['perm']} sobre {r['res']} (actúa sin usuario, sobre todo el tenant)"})
        for k, c in b["creds"].items():
            if k in a["creds"]:
                continue
            anios = None
            try:
                anios = round((_iso_epoch(c["fin"]) - _iso_epoch(c["ini"])) / (365.25 * 86400), 1)
            except Exception:
                pass
            # permisos de aplicación que ya tiene esa app: una credencial nueva en una app poderosa es la persistencia clásica
            sp_ids = [i for i, v in b["sp"].items() if v.get("app") == c.get("appId")]
            poder = sorted({r["perm"] for r in b["roles_app"].values() if r["sp"] in sp_ids})
            det = f"Nuevo {c['tipo']} en la aplicación «{c['app']}»"
            if c.get("nota"):
                det += f" ({c['nota']})"
            if anios:
                det += f", válido por {anios} años"
            if poder:
                det += ". La app tiene permisos de aplicación: " + ", ".join(poder[:6])
            out.append({"Origen": "Entra ID", "Cambio": "credencial-app", "TimeCreated": t, "Cuenta": "", "App": c["app"], "Permisos": poder[:20],
                        "Riesgo": self._riesgo(poder), "Externa": False, "Admin": True, "Detalle": det})
        return out

    def resumen_apps(self, x):
        if not x:
            return {}
        ext = [v for v in x["sp"].values() if v.get("ext")]
        poder = {r["sp"] for r in x["roles_app"].values() if self._riesgo([r["perm"]])}
        return {"apps_empresariales": len(x["sp"]), "apps_externas": len(ext), "apps_con_permisos_riesgosos": len(poder),
                "consentimientos": len(x["grants"])}

    def postura_apps(self, x):
        if not x:
            return []
        hall = []
        sp = x["sp"]
        por_sp = collections.defaultdict(set)
        for r in x["roles_app"].values():
            if self._riesgo([r["perm"]]) and not (sp.get(r["sp"]) or {}).get("ms"):
                por_sp[r["sp"]].add(f"{r['perm']} ({r['res']})")
        if por_sp:
            objs = sorted(f"{(sp.get(i) or {}).get('n', i)}{' [externa]' if (sp.get(i) or {}).get('ext') else ''}: {', '.join(sorted(p))}" for i, p in por_sp.items())
            hall.append({"origen": "Entra ID", "sev": 3 if any((sp.get(i) or {}).get("ext") for i in por_sp) else 2,
                         "titulo": f"{len(por_sp)} aplicación(es) con permisos de aplicación de alto riesgo",
                         "detalle": "Pueden leer correo, archivos o cambiar el directorio de toda la organización sin que nadie inicie sesión. "
                                    "Si a una de ellas le roban la credencial, el atacante entra sin MFA.",
                         "objetos": objs[:300], "n": len(por_sp),
                         "accion": "Confirmar que cada una se usa y la necesita; quitar permisos sobrantes y preferir certificados con vencimiento corto."})
        g_ext = collections.defaultdict(set)
        for k, sc in x["grants"].items():
            cli, tipo = k.split("|")[:2]
            v = sp.get(cli) or {}
            rg = self._riesgo(sc)
            if v.get("ext") and rg:
                g_ext[cli].update(rg)
        if g_ext:
            hall.append({"origen": "Entra ID", "sev": 2, "titulo": f"{len(g_ext)} app(s) de otras organizaciones con acceso delegado a correo o archivos",
                         "detalle": "Alguien les dio consentimiento. Es la vía del «consentimiento ilícito»: una app falsa pide leer el correo y la persona acepta.",
                         "objetos": sorted(f"{(sp.get(i) or {}).get('n', i)}: {', '.join(sorted(p)[:6])}" for i, p in g_ext.items())[:300], "n": len(g_ext),
                         "accion": "Revisar en Entra → Aplicaciones empresariales; bloquear el consentimiento de usuarios a apps no verificadas."})
        largos, vencidos = [], []
        for c in x["creds"].values():
            try:
                fin, ini = _iso_epoch(c["fin"]), _iso_epoch(c["ini"])
            except Exception:
                continue
            if fin - ini > 2.1 * 365.25 * 86400 and fin > ahora():
                largos.append(f"{c['app']} ({c['tipo']}, vence {str(c['fin'])[:10]})")
            if 0 < fin - ahora() < 30 * 86400:
                vencidos.append(f"{c['app']} ({c['tipo']}, vence {str(c['fin'])[:10]})")
        if largos:
            hall.append({"origen": "Entra ID", "sev": 1, "titulo": f"{len(largos)} credencial(es) de aplicación con vigencia de más de 2 años",
                         "detalle": "Un secreto robado sirve hasta que vence.", "objetos": sorted(largos)[:300], "n": len(largos),
                         "accion": "Rotarlas con vigencia de 6 a 12 meses."})
        if vencidos:
            hall.append({"origen": "Entra ID", "sev": 1, "titulo": f"{len(vencidos)} credencial(es) de aplicación vencen en menos de 30 días",
                         "detalle": "Si vencen, la integración que las usa deja de funcionar.", "objetos": sorted(vencidos)[:300], "n": len(vencidos),
                         "accion": "Renovarlas antes del vencimiento."})
        return hall

    @staticmethod
    def resumen(inv):
        u = inv["usuarios"]
        ga = next((r for r in inv["roles"] if r["nombre"] in ("Global Administrator", "Administrador global")), {"miembros": []})
        return {"cuentas": len(u), "habilitadas": sum(1 for x in u if x["habilitado"]), "invitados": sum(1 for x in u if x["tipo"] == "Guest"),
                "admins_globales": len(ga["miembros"]), "roles_con_miembros": sum(1 for r in inv["roles"] if r["miembros"]),
                "con_privilegio": len({m for r in inv["roles"] for m in r["miembros"]})}

    @staticmethod
    def postura(inv):
        hall = []
        ga = next((r for r in inv["roles"] if r["nombre"] in ("Global Administrator", "Administrador global")), None)
        if ga and len(ga["miembros"]) > 4:
            hall.append({"origen": "Entra ID", "sev": 3, "titulo": f"{len(ga['miembros'])} administradores globales en Entra ID",
                         "detalle": "Microsoft recomienda menos de 5. Cada uno controla todo el tenant.", "objetos": ga["miembros"], "n": len(ga["miembros"]),
                         "accion": "Reducir y asignar roles específicos (Exchange, Usuarios, Helpdesk)."})
        inv_h = [x for x in inv["usuarios"] if x["tipo"] == "Guest" and x["habilitado"]]
        if inv_h:
            hall.append({"origen": "Entra ID", "sev": 1, "titulo": f"{len(inv_h)} invitados externos habilitados",
                         "detalle": "Cuentas de otras organizaciones con acceso al tenant.", "objetos": sorted(x["upn"] for x in inv_h)[:300], "n": len(inv_h),
                         "accion": "Revisar periódicamente y quitar los que ya no colaboran."})
        return hall

    def comparar(self, a, b):
        t = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        cambios = []
        ua = {u["id"] for u in a.get("usuarios", [])}
        for u in b["usuarios"]:
            if u["id"] not in ua:
                cambios.append({"Origen": "Entra ID", "Cambio": "cuenta-creada", "TimeCreated": t, "Cuenta": u["upn"],
                                "Detalle": "Invitado externo agregado" if u["tipo"] == "Guest" else "Cuenta nueva en Entra ID"})
        ra = {r["nombre"]: set(r["miembros"]) for r in a.get("roles", [])}
        for r in b["roles"]:
            for m in set(r["miembros"]) - ra.get(r["nombre"], set()):
                if r["nombre"] in ra:
                    cambios.append({"Origen": "Entra ID", "Cambio": "rol-admin", "TimeCreated": t, "Cuenta": m, "Grupo": r["nombre"], "Privilegiado": True,
                                    "Detalle": f"Asignado el rol «{r['nombre']}»"})
        return cambios


# ---------------------------------------------------------------------- Microsoft 365 (registro de auditoría unificado)
def _ip_sin_puerto(v):
    v = str(v or "").strip()
    if v.startswith("[") and "]" in v:
        return v[1:v.index("]")]
    if v.count(":") == 1:
        return v.split(":")[0]
    return v


class Microsoft365(Fuente):
    """Office 365 Management Activity API: inicios de sesión en la nube, reglas y reenvíos de buzones, permisos, consentimientos,
    roles, alertas de Microsoft y descargas o borrados masivos en SharePoint y OneDrive. Funciona con E3 (no necesita Entra P1).
    Necesita el permiso de aplicación ActivityFeed.Read (Office 365 Management APIs) en la app de SAURON; sin él queda «pendiente»."""
    nombre = "Microsoft 365"
    TIPOS = ("Audit.AzureActiveDirectory", "Audit.Exchange", "Audit.SharePoint", "Audit.General")
    # Exchange: solo lo que cambia quién recibe o ve el correo
    OPS_EXO = {"new-inboxrule", "set-inboxrule", "updateinboxrules", "set-mailbox", "add-mailboxpermission", "add-recipientpermission",
               "add-mailboxfolderpermission", "new-transportrule", "set-transportrule", "new-managementroleassignment", "new-inboundconnector",
               "set-remotedomain", "set-hostedoutboundspamfilterpolicy", "new-mailboxsearch", "new-compliancesearchaction", "set-casmailbox"}
    # Entra (por la API de actividad): inicios de sesión + cambios de identidad que importan
    RE_AAD = re.compile(r"^(userloggedin|userloginfailed|add member to role|add eligible member to role|consent to application|add delegated permission grant|"
                        r"add app role assignment to service principal|add service principal credentials|update application.*certificates and secrets|"
                        r"set domain authentication|set federation settings on domain|add domain to company|verify domain|disable strong authentication|"
                        r"user deleted security info|admin deleted security info|delete user|add user|add partner to company|reset user password|"
                        r"add service principal|add application|update stsrefreshtokenvalidfrom timestamp|set company information|"
                        r"update conditional access policy|delete conditional access policy|add conditional access policy)\.?$", re.I)
    # SharePoint/OneDrive: se agregan por persona y operación (un usuario que baja 3.000 archivos es una fila, no 3.000)
    OPS_SPO = {"filedownloaded": "descarga", "filesyncdownloadedfull": "descarga", "filedeleted": "borrado", "filerecycled": "borrado",
               "filedeletedfirststagerecyclebin": "borrado", "filedeletedsecondstagerecyclebin": "borrado", "filerenamed": "renombre",
               "anonymouslinkcreated": "enlace-anonimo", "anonymouslinkupdated": "enlace-anonimo", "sharinginvitationcreated": "invitacion-externa",
               "addedtosecurelink": "invitacion-externa"}

    def preparar(self):
        self.cada = float(self.cfg.get("cada_min", 5)) * 60
        p = self.cfg.get("prefijo", "SAURON_GRAPH")
        sec = lambda k: self.srv.secretos.obtener({"dotenv": self.cfg["env"], "clave": f"{p}_{k}"})  # noqa: E731
        self.tenant, self.cliente, self.secreto = sec("TENANT_ID"), sec("CLIENT_ID"), sec("CLIENT_SECRET")
        if not all([self.tenant, self.cliente, self.secreto]):
            raise RuntimeError(f"faltan claves {p}_* en el .env")
        self.tok, self.tok_vence = None, 0
        self.base = f"https://manage.office.com/api/v1.0/{self.tenant}/activity/feed"
        self.archivo = os.path.join(CASA, "estado", "m365.json")
        self.marca, self.vistos, self.suscritos = {}, {}, set()
        try:
            with open(self.archivo, encoding="utf-8") as fh:
                g = json.load(fh)
            self.marca, self.vistos = g.get("marca") or {}, g.get("vistos") or {}
        except (OSError, ValueError):
            pass
        self.resumen = collections.Counter()
        self.estado["detalle"] = ("Registro de auditoría unificado (Office 365 Management API): inicios de sesión, buzones, consentimientos, roles, "
                                  "alertas de Microsoft y SharePoint/OneDrive. Microsoft publica cada registro con 30 min a 12 h de atraso.")

    def token(self):
        if ahora() < self.tok_vence - 120:
            return self.tok
        d = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": self.cliente, "client_secret": self.secreto,
                                    "scope": "https://manage.office.com/.default"}).encode()
        with urllib.request.urlopen(urllib.request.Request(f"https://login.microsoftonline.com/{self.tenant}/oauth2/v2.0/token", data=d), timeout=30) as x:
            j = json.load(x)
        roles = []
        try:
            roles = json.loads(base64.urlsafe_b64decode(j["access_token"].split(".")[1] + "==")).get("roles") or []
        except Exception:
            pass
        if "ActivityFeed.Read" not in roles:
            raise FuentePendiente("Falta el permiso de aplicación ActivityFeed.Read (Office 365 Management APIs) en la app de SAURON. "
                                  "Cuando TI lo otorgue, esta fuente se activa sola.")
        self.tok, self.tok_vence = j["access_token"], ahora() + int(j.get("expires_in", 3600))
        return self.tok

    def pedir(self, url, metodo="GET"):
        r = urllib.request.Request(url, method=metodo, data=b"" if metodo == "POST" else None,
                                   headers={"Authorization": "Bearer " + self.token(), "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r, timeout=90) as x:
                cuerpo = x.read()
                return (json.loads(cuerpo) if cuerpo else None), x.headers.get("NextPageUri")
        except urllib.error.HTTPError as e:
            txt = e.read()[:400].decode("utf-8", "replace")
            if e.code in (401, 403):
                raise FuentePendiente(f"Microsoft rechazó la lectura ({e.code}): {txt[:200]}")
            if e.code == 400 and "AF20022" in txt:  # la suscripción todavía no existe
                return {"__sin_suscripcion": True}, None
            raise RuntimeError(f"HTTP {e.code}: {txt[:200]}")

    def suscribir(self, tipo):
        if tipo in self.suscritos:
            return
        try:
            self.pedir(f"{self.base}/subscriptions/start?contentType={tipo}", "POST")
        except RuntimeError as e:
            if "AF20024" not in str(e):  # AF20024 = ya estaba activa
                raise
        self.suscritos.add(tipo)

    def ciclo(self):
        self.token()
        fin = ahora()
        registros = []
        for tipo in self.TIPOS:
            self.suscribir(tipo)
            desde = max(float(self.marca.get(tipo) or 0), fin - 24 * 3600 + 120)  # la API acepta hasta 24 h por consulta
            url = (f"{self.base}/subscriptions/content?contentType={tipo}"
                   f"&startTime={time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(desde))}&endTime={time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(fin))}")
            blobs = []
            while url:
                lista, url = self.pedir(url)
                if isinstance(lista, dict) and lista.get("__sin_suscripcion"):
                    self.suscritos.discard(tipo)
                    break
                blobs += lista or []
            for b in blobs:
                cid = b.get("contentId")
                if not cid or cid in self.vistos:
                    continue
                datos, _ = self.pedir(b["contentUri"])
                self.vistos[cid] = ahora()
                registros += self.filtrar(tipo, datos or [])
            # Microsoft puede publicar tarde contenido de horas anteriores: la marca retrocede 12 h y lo ya visto se omite por contentId
            self.marca[tipo] = max(float(self.marca.get(tipo) or 0), fin - 12 * 3600)
        limite = ahora() - 8 * 86400
        self.vistos = {k: v for k, v in self.vistos.items() if v >= limite}
        os.makedirs(os.path.dirname(self.archivo), exist_ok=True)
        with open(self.archivo, "w", encoding="utf-8") as fh:
            json.dump({"marca": self.marca, "vistos": self.vistos}, fh)
        for r in registros:
            self.resumen[r.get("_tipo", "otro")] += 1
        self.srv.inventario["m365"] = {"leido": ahora(), "por_tipo": dict(self.resumen)}
        return [("m365", [{k: v for k, v in r.items() if k != "_tipo"} for r in registros])] if registros else []

    def _pais(self, ip):
        intel = getattr(self.srv, "intel", None)
        if not intel or not ip or not ip_publica(ip):
            return ""
        try:
            d = intel._rango(ip)
            if d is None and self._rdap_restantes > 0:
                self._rdap_restantes -= 1
                d = intel._rdap(ip)
            return (d or {}).get("pais", "")
        except Exception:
            return ""

    def filtrar(self, tipo, datos):
        out, agg = [], {}
        self._rdap_restantes = 40
        for a in datos:
            op = str(a.get("Operation") or "")
            opl = op.lower().rstrip(".")
            ip = _ip_sin_puerto(a.get("ClientIP") or a.get("ActorIpAddress") or a.get("ClientIPAddress"))
            base = {"CreationTime": a.get("CreationTime"), "Operation": op, "UserId": a.get("UserId"), "ClientIP": ip,
                    "Workload": a.get("Workload"), "ObjectId": str(a.get("ObjectId") or "")[:300]}
            if tipo == "Audit.AzureActiveDirectory":
                if not self.RE_AAD.match(op):
                    continue
                ext = {p.get("Name"): p.get("Value") for p in a.get("ExtendedProperties") or [] if isinstance(p, dict)}
                base.update({"ErrorNumber": a.get("ErrorNumber"), "LogonError": a.get("LogonError"), "UserAgent": ext.get("UserAgent", "")[:200],
                             "RequestType": ext.get("RequestType", ""), "ResultStatusDetail": ext.get("ResultStatusDetail", ""),
                             "Target": [t.get("ID") for t in a.get("Target") or [] if isinstance(t, dict)][:6],
                             "Modified": [{"n": m.get("Name"), "v": str(m.get("NewValue") or "")[:400]} for m in a.get("ModifiedProperties") or [] if isinstance(m, dict)][:12],
                             "Actor": [x.get("ID") for x in a.get("Actor") or [] if isinstance(x, dict)][:4]})
                if opl in ("userloggedin", "userloginfailed"):
                    base["Pais"] = self._pais(ip)
                base["_tipo"] = "inicio de sesión" if opl.startswith("userlog") else "identidad"
                out.append(base)
            elif tipo == "Audit.Exchange":
                if opl not in self.OPS_EXO:
                    continue
                params = {p.get("Name"): p.get("Value") for p in a.get("Parameters") or [] if isinstance(p, dict)}
                if opl == "updateinboxrules":  # reglas creadas desde Outlook: vienen en OperationProperties
                    props = {p.get("Name"): p.get("Value") for p in a.get("OperationProperties") or [] if isinstance(p, dict)}
                    acc = str(props.get("RuleActions") or "")
                    params["Name"] = props.get("RuleName") or ""
                    correos = re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", acc)
                    if re.search(r"forward|redirect", acc, re.I) and correos:
                        params["ForwardTo"] = ";".join(sorted(set(correos)))[:300]
                    if re.search(r"delete", acc, re.I):
                        params["DeleteMessage"] = "True"
                    if re.search(r"markasread", acc, re.I):
                        params["MarkAsRead"] = "True"
                    m = re.search(r'"?FolderName"?\s*[:=]\s*"?([^",}]+)', acc)
                    if m:
                        params["MoveToFolder"] = m.group(1)
                if opl == "set-mailbox" and not any(k in params for k in ("ForwardingSmtpAddress", "ForwardingAddress", "DeliverToMailboxAndForward")):
                    continue
                base.update({"Parameters": [{"Name": k, "Value": str(v)[:500]} for k, v in params.items()][:30], "_tipo": "correo"})
                out.append(base)
            elif tipo == "Audit.SharePoint":
                g = self.OPS_SPO.get(opl)
                if not g:
                    continue
                if g == "invitacion-externa" and "#ext#" not in str(a.get("TargetUserOrGroupName") or "").lower() and "@" not in str(a.get("TargetUserOrGroupName") or ""):
                    continue
                k = (a.get("UserId"), g, ip)
                x = agg.get(k)
                if not x:
                    x = agg[k] = {**base, "Operation": op, "Grupo": g, "Cantidad": 0, "Muestra": [], "Sitios": [], "Extensiones": collections.Counter(),
                                  "Ultimo": a.get("CreationTime"), "_tipo": "archivos"}
                x["Cantidad"] += 1
                x["Ultimo"] = max(str(x["Ultimo"] or ""), str(a.get("CreationTime") or ""))
                nombre = a.get("DestinationFileName") or a.get("SourceFileName") or ""
                if nombre and len(x["Muestra"]) < 6:
                    x["Muestra"].append(nombre[:120])
                sitio = a.get("SiteUrl") or ""
                if sitio and sitio not in x["Sitios"] and len(x["Sitios"]) < 4:
                    x["Sitios"].append(sitio[:160])
                ext = (a.get("DestinationFileExtension") if g == "renombre" else a.get("SourceFileExtension")) or ""
                if ext:
                    x["Extensiones"][str(ext).lower()[:20]] += 1
                if g == "invitacion-externa":
                    x.setdefault("Destinatarios", [])
                    d = str(a.get("TargetUserOrGroupName") or "")[:120]
                    if d and d not in x["Destinatarios"] and len(x["Destinatarios"]) < 10:
                        x["Destinatarios"].append(d)
            elif tipo == "Audit.General":
                if opl != "alerttriggered":
                    continue
                data = {}
                try:
                    data = json.loads(a.get("Data") or "{}")
                except ValueError:
                    pass
                base.update({"Name": a.get("Name") or data.get("an") or "", "Severity": a.get("Severity") or data.get("sev") or "",
                             "Category": a.get("Category") or "", "AlertId": a.get("AlertId") or "", "Status": a.get("Status") or "",
                             "UserId": data.get("f3u") or a.get("UserId"),
                             "Detalle": (a.get("Comments") or data.get("ad") or "")[:400], "_tipo": "alerta de Microsoft"})
                out.append(base)
        for x in agg.values():
            x["Extensiones"] = dict(x["Extensiones"].most_common(6))
            out.append(x)
        return out


# ---------------------------------------------------------------------- Syslog entrante (opcional)
RE_KV = re.compile(r'(\w+)=("([^"]*)"|\S+)')


def kv_fortigate(l):
    return {m.group(1): (m.group(3) if m.group(3) is not None else m.group(2)) for m in RE_KV.finditer(l)}


def fortigate_relevante(d):
    """Con el syslog llega TODO el tráfico (~11 mil registros por minuto). Se queda lo mismo que SAURON pide por API:
    lo bloqueado, los ataques al firewall, las salidas grandes, los eventos de seguridad y los del sistema."""
    t, st, ac = d.get("type", ""), d.get("subtype", ""), (d.get("action") or "").lower()
    if t == "traffic":
        if ac in ("deny", "block", "ip-conn", "drop"):
            return True
        try:
            return int(d.get("sentbyte") or 0) >= 2_000_000  # posible fuga de datos
        except ValueError:
            return False
    if t == "utm":
        if st == "app-ctrl":
            return ac in ("block", "reset", "dropped", "drop")
        if st == "dns":
            return ac in ("block", "redirect", "blocked") or "botnet" in (d.get("catdesc") or "").lower()
        if st in ("webfilter", "ssl"):
            return ac not in ("pass", "passthrough", "")
        return True  # ips, virus, anomaly, file-filter, dlp, waf, emailfilter
    if t == "event":
        if st == "sdwan":
            return False
        if st == "rest-api" and (d.get("user") or "").lower().startswith("api-sauron"):
            return False  # las propias lecturas de SAURON
        return True
    return True


class Syslog(Fuente):
    nombre = "Syslog entrante"

    def preparar(self):
        self.cola = collections.deque(maxlen=200000)
        self.cada = 3
        self.descartados = 0
        if self.cfg.get("archivo"):  # rsyslog del servidor ya recibe el 514 y lo escribe a un archivo: se sigue como «tail -F»
            threading.Thread(target=self.seguir_archivo, args=(self.cfg["archivo"],), daemon=True).start()
            self.estado["detalle"] = f"Archivo {self.cfg['archivo']} (syslog del FortiGate vía rsyslog)"
            return
        p = int(self.cfg.get("puerto", 5514))
        threading.Thread(target=self.udp, args=(p,), daemon=True).start()
        threading.Thread(target=self.tcp, args=(p,), daemon=True).start()
        self.estado["detalle"] = f"UDP/TCP {p} · FortiGate, Linux (rsyslog), CEF"

    def seguir_archivo(self, ruta):
        """Lee lo nuevo del archivo desde el final, y sigue al archivo nuevo si lo rotan."""
        fh, ino, resto = None, None, b""
        while True:
            try:
                st = os.stat(ruta)
                if fh is None or st.st_ino != ino or st.st_size < fh.tell():
                    if fh:
                        fh.close()
                    fh = open(ruta, "rb")
                    if ino is None:
                        fh.seek(0, os.SEEK_END)  # al arrancar, solo lo nuevo
                    ino, resto = st.st_ino, b""
                d = fh.read(4 * 1024 * 1024)
                if not d:
                    time.sleep(1)
                    continue
                *lineas, resto = (resto + d).split(b"\n")
                for l in lineas:
                    if l.strip():
                        self.cola.append(l.decode("utf-8", "replace").strip())
            except FileNotFoundError:
                time.sleep(5)
            except Exception as e:
                log(f"Syslog: {e}")
                time.sleep(5)

    def udp(self, p):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((self.cfg.get("escuchar", "0.0.0.0"), p))
        while True:
            d, _ = s.recvfrom(65535)
            self.cola.append(d.decode("utf-8", "replace").strip())

    def tcp(self, p):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.cfg.get("escuchar", "0.0.0.0"), p))
        srv.listen(20)
        while True:
            c, _ = srv.accept()
            threading.Thread(target=self._cliente, args=(c,), daemon=True).start()

    def _cliente(self, c):
        buf = b""
        with c:
            while True:
                d = c.recv(65536)
                if not d:
                    break
                buf += d
                *lineas, buf = re.split(rb"\r?\n", buf)
                for l in lineas:
                    if l.strip():
                        self.cola.append(l.decode("utf-8", "replace").strip())

    def ciclo(self):
        grupos = {"fortigate": [], "cef": [], "linux": []}
        while self.cola:
            l = re.sub(r"^\d+\s+(?=<\d+>)", "", self.cola.popleft())  # octet counting
            if "CEF:" in l:
                grupos["cef"].append(l)
            elif "date=" in l and ("devname=" in l or "logid=" in l):
                l = re.sub(r"^<\d+>", "", l)
                l = l[l.find("date="):] if "date=" in l else l  # sin la cabecera de rsyslog
                d = kv_fortigate(l)
                try:
                    self.srv.intel.registrar(d)  # nombre del servicio de cada IP (aunque el registro se descarte)
                except Exception:
                    pass
                if self.cfg.get("filtrar", True) and not fortigate_relevante(d):
                    self.descartados += 1
                    continue
                grupos["fortigate"].append(l)
            else:
                grupos["linux"].append(l)
        return [(k, v) for k, v in grupos.items() if v]


# ====================================================================== VirusTotal (reputación)
RE_HASH = re.compile(r"^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$", re.I)
RE_DOM = re.compile(r"^(?=.{3,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$", re.I)
RE_IP = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
RUTAS_VT = {"ip": ("ip_addresses", "ip-address"), "dominio": ("domains", "domain"), "hash": ("files", "file")}


def ip_publica(ip):
    m = RE_IP.match(ip)
    if not m or any(int(x) > 255 for x in m.groups()):
        return False
    a, b, c, _ = (int(x) for x in m.groups())
    privada = (a in (0, 10, 127) or (a == 169 and b == 254) or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)
               or (a == 100 and 64 <= b <= 127) or a >= 224)
    return not privada and (a, b, c) not in ((192, 0, 2), (198, 51, 100), (203, 0, 113))


class VirusTotal:
    def __init__(self, cfg, secretos):
        self.cfg = cfg or {}
        self.key = secretos.obtener(self.cfg.get("clave")) if self.cfg.get("activo") else None
        self.base = self.cfg.get("base", "https://www.virustotal.com/api/v3").rstrip("/")
        self.por_minuto, self.por_dia = int(self.cfg.get("por_minuto", 4)), int(self.cfg.get("por_dia", 500))
        self.minuto, self.dia, self.dia_fecha = [], 0, time.strftime("%Y-%m-%d")
        self.lock = threading.Lock()
        self.ttl = float(self.cfg.get("cache_horas", 24)) * 3600
        self.arch = os.path.join(CASA, "cache_virustotal.json")
        try:
            with open(self.arch, encoding="utf-8") as fh:
                self.cache = json.load(fh)
        except (OSError, ValueError):
            self.cache = {}

    def cuota(self):
        t = ahora()
        return {"por_minuto": self.por_minuto, "por_dia": self.por_dia, "usadas_minuto": len([x for x in self.minuto if t - x < 60]), "usadas_dia": self.dia}

    def turno(self, max_espera=75):
        fin = ahora() + max_espera
        while True:
            with self.lock:
                if time.strftime("%Y-%m-%d") != self.dia_fecha:
                    self.dia_fecha, self.dia = time.strftime("%Y-%m-%d"), 0
                if self.dia >= self.por_dia:
                    return False
                t = ahora()
                self.minuto = [x for x in self.minuto if t - x < 60]
                if len(self.minuto) < self.por_minuto:
                    self.minuto.append(t)
                    self.dia += 1
                    return True
                espera = 60 - (t - self.minuto[0]) + 0.2
            if ahora() + espera > fin:
                return False
            time.sleep(min(espera, 5))

    def consultar(self, tipo, valor, fresco=False):
        if not self.key:
            return 503, {"error": "VirusTotal no está activado en el servicio (falta la API key en la configuración)"}
        valor = valor.strip().lower()
        ok = ip_publica(valor) if tipo == "ip" else RE_DOM.match(valor) if tipo == "dominio" else RE_HASH.match(valor) if tipo == "hash" else False
        if not ok:
            return 400, {"error": "indicador no consultable (privado, de documentación o mal formado)", "tipo": tipo, "valor": valor}
        k = f"{tipo}:{valor}"
        c = self.cache.get(k)
        if c and not fresco and ahora() - c.get("consultado", 0) < self.ttl:
            return 200, dict(c, desde_cache=True)
        if not self.turno():
            return 429, {"error": "cuota de VirusTotal agotada por ahora", "cuota": self.cuota()}
        url = f"{self.base}/{RUTAS_VT[tipo][0]}/{urllib.parse.quote(valor, safe='')}"
        gui = f"https://www.virustotal.com/gui/{RUTAS_VT[tipo][1]}/{urllib.parse.quote(valor)}"
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"x-apikey": self.key, "accept": "application/json"}), timeout=30) as r:
                res = self.resumir(tipo, valor, json.load(r), gui)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                res = {"tipo": tipo, "valor": valor, "encontrado": False, "consultado": ahora(), "enlace": gui}
            elif e.code == 401:
                return 401, {"error": "VirusTotal rechazó la API key"}
            elif e.code == 429:
                return 429, {"error": "VirusTotal dice que se agotó la cuota"}
            else:
                return 502, {"error": f"VirusTotal respondió {e.code}"}
        except (urllib.error.URLError, socket.timeout, OSError) as e:
            return 502, {"error": f"No se pudo llegar a VirusTotal: {e}"}
        with self.lock:
            self.cache[k] = res
            os.makedirs(CASA, exist_ok=True)
            with open(self.arch + ".tmp", "w", encoding="utf-8") as fh:
                json.dump(self.cache, fh)
            os.replace(self.arch + ".tmp", self.arch)
        return 200, dict(res, desde_cache=False)

    @staticmethod
    def resumir(tipo, valor, cuerpo, gui):
        a = (cuerpo.get("data") or {}).get("attributes") or {}
        st = a.get("last_analysis_stats") or {}
        motores = sorted([(v.get("engine_name") or k, v.get("result") or v.get("category")) for k, v in (a.get("last_analysis_results") or {}).items()
                          if v.get("category") == "malicious"], key=lambda x: x[0].lower())[:10]
        out = {"tipo": tipo, "valor": valor, "encontrado": True, "malicioso": int(st.get("malicious", 0)), "sospechoso": int(st.get("suspicious", 0)),
               "inofensivo": int(st.get("harmless", 0)), "sin_deteccion": int(st.get("undetected", 0)),
               "total": sum(int(st.get(k, 0)) for k in ("malicious", "suspicious", "harmless", "undetected")), "reputacion": a.get("reputation"),
               "etiquetas": (a.get("tags") or [])[:8], "motores": [f"{m}: {r}" for m, r in motores], "enlace": gui, "consultado": ahora()}
        if tipo == "ip":
            out.update(pais=a.get("country"), red=a.get("as_owner"))
        elif tipo == "dominio":
            out.update(categorias=sorted(set((a.get("categories") or {}).values()))[:5])
        else:
            out.update(nombre=a.get("meaningful_name"), tipo_archivo=a.get("type_description"),
                       etiqueta_amenaza=(a.get("popular_threat_classification") or {}).get("suggested_threat_label"))
        return out



# ---------------------------------------------------------------------- CSIRT Nacional / ANCI: alertas públicas de vulnerabilidades
RE_COD_ALERTA = re.compile(r"\b([A-Z]{3}\d{2}-\d{5})\b")
TIPOS_ALERTA = {"AVC": "Vulnerabilidad", "VSA": "Vulnerabilidad", "ACF": "Campaña fraudulenta", "AFD": "Filtración de datos", "AMV": "Malware", "IOC": "Indicadores de compromiso"}
# Familias que SAURON reconoce solo, desde el inventario (patrón sobre el texto de la alerta -> qué activos toca)
FAMILIAS = [  # (nombre, patrón, fuente, exclusión sobre el título)
    ("Fortinet FortiGate", r"\bforti(os|gate|proxy)\b", "fortigate", None),  # FortiManager/FortiAnalyzer no están en el inventario
    ("FortiClient (VPN SSL)", r"\bforticlient\b", "fortigate", None),
    ("Active Directory", r"active directory|\bkerberos\b|\bnetlogon\b|domain controller|controlador de dominio", "dc", None),
    ("Microsoft 365", r"microsoft 365|office 365|exchange online|\bentra\b|azure ad|sharepoint online|\bteams\b|\boutlook\b", "entra", None),
    ("Bitdefender", r"\bbitdefender\b|gravityzone", "bitdefender", None),
    ("Linux (servidores)", r"\bdebian\b|\blinux kernel\b|\bkernel de linux\b|\bopenssh\b|\bsudo\b|\bglibc\b|\bsystemd\b", "linux", r"microsoft|windows"),
]
# Software de los servidores Linux (dpkg/rpm) -> patrón en el texto de la alerta
PAQUETES = [
    ("nginx", r"\bnginx\b", r"^nginx(-core|-full|-light|-extras)?$"), ("Apache HTTP Server", r"\bapache http|\bapache2\b|\bhttpd\b", r"^(apache2|httpd)$"),
    ("PHP", r"\bphp\b", r"^php\d+\.\d+(-fpm|-cli|-common)?$"), ("OpenSSH", r"\bopenssh\b", r"^openssh-server$"),
    ("OpenSSL", r"\bopenssl\b", r"^openssl$"), ("sudo", r"\bsudo\b", r"^sudo$"), ("Docker", r"\bdocker\b", r"^(docker-ce|docker\.io|docker-engine)$"),
    ("PostgreSQL", r"\bpostgre(s|sql)\b", r"^postgresql-\d+$"), ("MySQL / MariaDB", r"\bmysql\b|\bmariadb\b", r"^(mariadb-server|mysql-server)(-\d.*)?$"),
    ("Samba", r"\bsamba\b", r"^samba$"), ("Kernel de Linux", r"linux kernel|kernel de linux|kernel linux", r"^linux-image-\d"),
    ("glibc", r"\bglibc\b", r"^libc6$"), ("Node.js", r"\bnode\.?js\b", r"^nodejs$"), ("Redis", r"\bredis\b", r"^redis-server$"),
    ("Java (OpenJDK)", r"\bjava\b|\bopenjdk\b", r"^openjdk-\d+-j(re|dk)(-headless)?$"), ("Postfix", r"\bpostfix\b", r"^postfix$"),
    ("Exim", r"\bexim\b", r"^exim4(-daemon.*)?$"), ("BIND", r"\bbind ?9\b|\bisc bind\b", r"^bind9$"), ("curl", r"\bcurl\b|\blibcurl\b", r"^curl$"),
    ("systemd", r"\bsystemd\b", r"^systemd$"), ("Grafana", r"\bgrafana\b", r"^grafana"), ("Apache Tomcat", r"\btomcat\b", r"^tomcat\d+$"),
    ("Git", r"\bgit\b", r"^git$"), ("Squid", r"\bsquid\b", r"^squid$"), ("vsftpd / ProFTPD", r"\bvsftpd\b|\bproftpd\b", r"^(vsftpd|proftpd.*)$"),
]


def _limpiar(t):
    t = re.sub(r"<!\[CDATA\[|\]\]>", " ", t or "")
    t = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", t))).strip()
    return re.sub(r"^[\]>\s]+|[\s\]>]+$", "", t)


class Csirt(Fuente):
    """Alertas del CSIRT Nacional (ANCI): RSS público + página de cada alerta (CVE, CVSS, productos y versiones).
    Cruza cada alerta con el inventario real (sistemas operativos del AD, FortiGate, Linux, Bitdefender, M365 y las
    tecnologías declaradas en el config) para decir si nos afecta y a qué equipos. Solo lee páginas públicas."""
    nombre = "CSIRT Nacional (ANCI)"
    BASE = "https://www.csirt.gob.cl"

    def preparar(self):
        self.cada_rss = float(self.cfg.get("cada_min", 30)) * 60
        self.cada = 120  # el cruce con el inventario se recalcula seguido (el AD y los paquetes Linux llegan después)
        self.rss_t = ahora() - self.cada_rss + 75  # primera lectura del RSS a los 75 s, con el inventario ya cargado
        self.archivo = os.path.join(CASA, "estado", "csirt.json")
        self.alertas = {}
        if os.path.exists(self.archivo):
            with open(self.archivo, encoding="utf-8") as fh:
                self.alertas = json.load(fh).get("alertas", {})
        self.historial_hecho = bool(self.alertas)
        self.kev_archivo = os.path.join(CASA, "estado", "kev.json")
        self.kev, self.kev_t = {}, 0
        if os.path.exists(self.kev_archivo):
            with open(self.kev_archivo, encoding="utf-8") as fh:
                d = json.load(fh)
            self.kev, self.kev_t = d.get("cves", {}), d.get("leido", 0)
            if self.kev and not any("n" in v for v in self.kev.values()):
                self.kev_t = 0  # catálogo guardado por una versión anterior, sin el detalle de las recientes: se vuelve a leer
        self.publicar()
        self.estado["detalle"] = f"Alertas públicas del CSIRT Nacional, cruzadas con el inventario y con el catálogo KEV de CISA (cada {int(self.cada_rss / 60)} min)"

    def _get(self, ruta):
        u = ruta if ruta.startswith("http") else self.BASE + ruta
        u = re.sub(r"^http://(www\.)?csirt\.gob\.cl", self.BASE, u)
        r = urllib.request.Request(u, headers={"User-Agent": f"SAURON/{VERSION} (lector de alertas publicas del CSIRT)"})
        with urllib.request.urlopen(r, timeout=30) as x:
            return x.read().decode("utf-8", "replace")

    def detalle(self, cod):
        """Página de una alerta: CVE con CVSS, productos con versiones, etiquetas y fecha."""
        p = self._get(f"/alertas/{cod.lower()}/")
        out = {"cves": [], "productos": [], "etiquetas": []}
        for tabla in re.findall(r"<table.*?</table>", p, re.S | re.I):
            cab = [_limpiar(h).lower() for h in re.findall(r"<th[^>]*>(.*?)</th>", tabla, re.S | re.I)]
            filas = [[_limpiar(c) for c in re.findall(r"<td[^>]*>(.*?)</td>", f, re.S | re.I)] for f in re.findall(r"<tr[^>]*>(.*?)</tr>", tabla, re.S | re.I)]
            filas = [f for f in filas if f]
            if "cvss" in cab and cab and cab[0] in ("id", "cve"):
                for f in filas:
                    if re.match(r"CVE-\d{4}-\d+", f[0] or ""):
                        try:
                            cv = float(f[cab.index("cvss")].replace(",", ".")) if len(f) > cab.index("cvss") and f[cab.index("cvss")] else None
                        except ValueError:
                            cv = None
                        out["cves"].append({"id": f[0], "cvss": cv})
            elif "producto" in cab:
                iv = cab.index("versiones") if "versiones" in cab else None
                for f in filas:
                    if f[0]:
                        out["productos"].append({"p": f[0][:120], "v": (f[iv][:300] if iv is not None and len(f) > iv else "")})
        out["etiquetas"] = sorted({_limpiar(t) for t in re.findall(r'<a[^>]+\?tags=[^"]*"[^>]*>(.*?)</a>', p, re.S | re.I)} - {""})[:40]
        m = re.search(r"(\d{1,2}) de (\w+) de (\d{4}) a las (\d{1,2}):(\d{2})", p)
        if m:
            out["fecha_local"] = m.group(0)
        return out

    def leer_rss(self):
        x = self._get("/rss/alertas")
        raiz = ET.fromstring(x.encode("utf-8"))
        res = []
        for it in raiz.findall("./channel/item"):
            link = it.findtext("link") or ""
            m = re.search(r"/alertas/([a-z]{3}\d{2}-\d{5})/", link)
            if not m:
                continue
            try:
                ts = email.utils.parsedate_to_datetime(it.findtext("pubDate")).timestamp()
            except Exception:
                ts = ahora()
            res.append({"cod": m.group(1).upper(), "titulo": _limpiar(it.findtext("title")), "ts": ts, "link": link.replace("http://", "https://"),
                        "resumen": _limpiar(it.findtext("description"))[:600], "categorias": [_limpiar(c.text) for c in it.findall("category") if c.text][:30]})
        return res

    def alerta_de_pagina(self, cod):
        """Para el historial: arma la alerta solo desde su página (sin RSS)."""
        p = self._get(f"/alertas/{cod.lower()}/")
        tit = re.search(r"<h1[^>]*>(.*?)</h1>", p, re.S | re.I)
        m = re.search(r"(\d{1,2}) de (\w+) de (\d{4}) a las (\d{1,2}):(\d{2})", p)
        meses = ["enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto", "septiembre", "octubre", "noviembre", "diciembre"]
        ts = ahora()
        if m and m.group(2).lower() in meses:
            ts = time.mktime((int(m.group(3)), meses.index(m.group(2).lower()) + 1, int(m.group(1)), int(m.group(4)), int(m.group(5)), 0, 0, 0, -1))
        desc = re.search(r'<meta[^>]+name="description"[^>]+content="([^"]*)"', p, re.I)
        return {"cod": cod.upper(), "titulo": _limpiar(tit.group(1)) if tit else cod.upper(), "ts": ts, "link": f"{self.BASE}/alertas/{cod.lower()}/",
                "resumen": _limpiar(desc.group(1))[:600] if desc else "", "categorias": []}

    def leer_kev(self):
        """Catálogo CISA KEV: CVE que se están explotando de verdad (público, una vez al día)."""
        if not self.cfg.get("kev", True) or ahora() - self.kev_t < 86400:
            return
        try:
            r = urllib.request.Request("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                                       headers={"User-Agent": f"SAURON/{VERSION}"})
            with urllib.request.urlopen(r, timeout=60) as x:
                d = json.load(x)
            reciente = time.strftime("%Y-%m-%d", time.localtime(ahora() - 120 * 86400))
            self.kev = {}
            for v in d.get("vulnerabilities") or []:
                if not v.get("cveID"):
                    continue
                x = {"f": v.get("dateAdded"), "r": v.get("knownRansomwareCampaignUse") == "Known", "p": f"{v.get('vendorProject', '')} {v.get('product', '')}".strip()}
                if (v.get("dateAdded") or "") >= reciente:  # de las recientes se guarda el detalle para mostrarlas
                    x.update({"n": (v.get("vulnerabilityName") or "")[:200], "d": v.get("dueDate") or "", "a": (v.get("requiredAction") or "")[:300],
                              "s": (v.get("shortDescription") or "")[:400]})
                self.kev[v["cveID"]] = x
            self.kev_t = ahora()
            with open(self.kev_archivo, "w", encoding="utf-8") as fh:
                json.dump({"leido": self.kev_t, "cves": self.kev}, fh)
        except Exception as e:
            self.kev_t = ahora() - 86400 + 3600  # reintenta en una hora
            log(f"CSIRT: no se pudo leer el catálogo KEV de CISA ({e})")

    def ciclo(self):
        self.leer_kev()
        if ahora() - self.rss_t < self.cada_rss:
            self.publicar()
            return []
        self.rss_t = ahora()
        nuevas = []
        for a in self.leer_rss():
            if a["cod"] not in self.alertas:
                nuevas.append(a)
        # Historial inicial: el RSS trae solo 10; los códigos son correlativos, así que se piden hacia atrás (de a poco)
        if not self.historial_hecho:
            cods = [a["cod"] for a in nuevas] + list(self.alertas)
            for pref in ("AVC",):
                nums = [int(c[-5:]) for c in cods if c.startswith(pref)]
                if not nums:
                    continue
                anio = next(c[3:5] for c in cods if c.startswith(pref))
                for n in range(max(nums) - 1, max(0, max(nums) - int(self.cfg.get("historia", 40))), -1):
                    cod = f"{pref}{anio}-{n:05d}"
                    if cod in self.alertas or any(a["cod"] == cod for a in nuevas):
                        continue
                    try:
                        nuevas.append(self.alerta_de_pagina(cod))
                    except urllib.error.HTTPError:
                        pass
                    except Exception as e:
                        log(f"CSIRT: {cod}: {e}")
                    time.sleep(1.2)
        for a in nuevas:
            a["tipo"] = TIPOS_ALERTA.get(a["cod"][:3], "Alerta")
            if a["tipo"] == "Vulnerabilidad":
                try:
                    a.update(self.detalle(a["cod"]))
                    time.sleep(1.2)
                except Exception as e:
                    a["error"] = str(e)[:120]
            a["visto"] = ahora()
            self.alertas[a["cod"]] = a
        self.historial_hecho = True
        # se guardan las de los últimos 180 días
        limite = ahora() - 180 * 86400
        self.alertas = {k: v for k, v in self.alertas.items() if v.get("ts", 0) >= limite}
        os.makedirs(os.path.dirname(self.archivo), exist_ok=True)
        with open(self.archivo, "w", encoding="utf-8") as fh:
            json.dump({"alertas": self.alertas}, fh)
        self.publicar()
        # cada alerta nueva que nos afecta entra también al flujo de eventos (formato inventario)
        cambios = []
        t = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        for a in nuevas:
            x = self.cruce.get(a["cod"]) or {}
            if x.get("afecta") and ahora() - a.get("ts", 0) < 7 * 86400:
                cambios.append({"Origen": "CSIRT", "Cambio": "alerta-anci", "TimeCreated": t, "Cuenta": "", "Host": "",
                                "Detalle": f"{a['cod']} {a['titulo']} · afecta a: {', '.join(z['tec'] for z in x['afecta'])}" + (f" · CVSS máx. {x['cvss']}" if x.get("cvss") else "")
                                + (f" · {len(x['kev'])} CVE explotado(s) activamente (CISA KEV)" if x.get("kev") else "")})
        return [("inventario", cambios)] if cambios else []

    def tecnologias(self):
        """Lo que tenemos, sacado del inventario real + lo que se declara en el config (SQL Server, SAP, PHP…)."""
        tec = []
        ad = self.srv.fichas.get("ad") or {}
        eq = [e for e in ad.get("equipos") or [] if not ((e.get("uac") or 0) & UAC_DESHABILITADA) and e.get("so")]
        por_so = collections.defaultdict(list)
        for e in eq:
            so = e["so"]
            m = re.search(r"windows (server )?(\d{4}|\d{1,2})(?: r2)?", so.lower())
            clave = ("Windows Server " + m.group(2) + (" R2" if " r2" in so.lower() else "")) if m and m.group(1) else ("Windows " + m.group(2)) if m else so
            por_so[clave].append(e["nombre"])
        win = [n for k, v in por_so.items() if k.lower().startswith("windows") for n in v]
        for k, v in sorted(por_so.items(), key=lambda x: -len(x[1])):
            if k.lower().startswith("windows"):
                pat = re.escape(k.lower()).replace(r"\ ", r"\s+")
                tec.append({"tec": k, "re": pat, "activos": sorted(v), "nivel": "específico"})
        if win:
            tec.append({"tec": "Windows", "re": r"\bwindows\b|microsoft update tuesday|patch tuesday|\.net framework", "activos": sorted(win), "nivel": "familia",
                        "solo_titulo": r"microsoft|windows|\.net"})  # «FortiClient para Windows» no es una alerta de Windows
        dcs = sorted(e["nombre"] for e in eq if e.get("dc"))
        fu = self.srv.cfg.get("fuentes") or {}
        paq = self.srv.fichas.get("linux_paquetes") or {}
        for nom, pat_t, re_pk in PAQUETES:  # software real de cada servidor Linux, con su versión
            act = []
            for srv_n, d in paq.items():
                for pk, ver in d["pk"].items():
                    if re.match(re_pk, pk):
                        act.append(f"{srv_n} ({pk} {ver})")
                        break
            if act:
                tec.append({"tec": nom, "re": pat_t, "activos": sorted(act), "nivel": "instalado", "excl": r"microsoft|windows"})
        for nom, pat, fid, excl in FAMILIAS:
            if not (fu.get(fid) or {}).get("activo") and not (fid == "dc" and dcs):
                continue
            if fid == "linux" and paq:  # con el software leído basta la distribución; OpenSSH, sudo, etc. van por paquete
                pat = r"\bdebian\b|\bubuntu\b|\bred hat\b|\brhel\b"
            act = {"fortigate": ["Equipos con FortiClient para la VPN SSL (probable)"] if "FortiClient" in nom else [f"FortiGate (FortiOS {(self.srv.fichas.get('fortigate_version') or {}).get('version', '?')})"], "dc": dcs,
                   "entra": ["Tenant de Microsoft 365"], "bitdefender": [f"{len(self.srv.fichas.get('bitdefender') or [])} equipos con agente"],
                   "linux": [f"{k} ({v['so']})" for k, v in paq.items()] or [s.get("nombre") or s.get("host") for s in (fu.get("linux") or {}).get("servidores") or []]}.get(fid, [])
            t0 = {"tec": nom, "re": pat, "activos": act, "nivel": "familia", "excl": excl}
            if fid == "linux":  # «Red Hat build of Keycloak» no es una alerta de la distribución
                t0["solo_titulo"] = r"debian|ubuntu|red hat enterprise linux|\brhel\b|\blinux\b"
            tec.append(t0)
        for t in self.cfg.get("tecnologias") or []:  # declaradas: {"nombre", "patrones": [...], "activos": [...]}
            pats = [p for p in t.get("patrones") or [t.get("nombre", "")] if p]
            if pats:
                tec.append({"tec": t.get("nombre") or pats[0], "re": "|".join(f"(?:{p})" for p in pats), "activos": t.get("activos") or [], "nivel": "declarado"})
        return tec

    def publicar(self):
        tec = self.tecnologias() if hasattr(self, "alertas") else []
        self.cruce = {}
        lista = []
        for a in sorted(self.alertas.values(), key=lambda x: -x.get("ts", 0)):
            texto = " ".join([a.get("titulo", ""), " ".join(a.get("categorias") or []), " ".join(a.get("etiquetas") or []),
                              " ".join(p["p"] for p in a.get("productos") or [])]).lower()
            afecta = []
            for t in tec:
                try:
                    if t.get("excl") and re.search(t["excl"], a.get("titulo", ""), re.I):
                        continue
                    if t.get("solo_titulo") and not re.search(t["solo_titulo"], a.get("titulo", ""), re.I):
                        continue
                    if re.search(t["re"], texto, re.I):
                        afecta.append({"tec": t["tec"], "nivel": t["nivel"], "n": len(t["activos"]), "activos": t["activos"][:25]})
                except re.error:
                    pass
            # si calza una versión específica de Windows, la familia genérica sobra
            if any(x["nivel"] == "específico" for x in afecta):
                afecta = [x for x in afecta if x["tec"] != "Windows"]
            cv = [c["cvss"] for c in a.get("cves") or [] if c.get("cvss") is not None]
            kev = [c["id"] for c in a.get("cves") or [] if c["id"] in self.kev]
            x = {"afecta": afecta, "cvss": max(cv) if cv else None, "n_cves": len(a.get("cves") or []),
                 "kev": kev[:30], "ransomware": any(self.kev[c]["r"] for c in kev)}
            self.cruce[a["cod"]] = x
            lista.append({**{k: a.get(k) for k in ("cod", "titulo", "ts", "link", "resumen", "tipo", "productos", "fecha_local")},
                          "cves": sorted(a.get("cves") or [], key=lambda c: (c["id"] not in self.kev, -(c.get("cvss") or 0)))[:60], **x,
                          "etiquetas": (a.get("etiquetas") or a.get("categorias") or [])[:20]})
        vul = [a for a in lista if a["tipo"] == "Vulnerabilidad"]
        rec = [a for a in vul if ahora() - (a["ts"] or 0) < 30 * 86400]
        # Explotadas activamente (CISA KEV) en los últimos 30 días que tocan lo que tenemos, aunque la ANCI no haya publicado alerta
        en_anci = {c["id"] for a in lista for c in a.get("cves") or []}
        desde = time.strftime("%Y-%m-%d", time.localtime(ahora() - 30 * 86400))
        kev_stack = []
        for cve, v in self.kev.items():
            if (v.get("f") or "") < desde:
                continue
            texto = f"{v.get('p', '')} {v.get('n', '')}"
            calza = []
            for t in tec:
                try:
                    if t.get("excl") and re.search(t["excl"], texto, re.I):
                        continue
                    if t.get("solo_titulo") and not re.search(t["solo_titulo"], texto, re.I):
                        continue
                    if re.search(t["re"], texto.lower(), re.I):
                        calza.append({"tec": t["tec"], "nivel": t["nivel"], "n": len(t["activos"]), "activos": t["activos"][:25]})
                except re.error:
                    pass
            if any(x["nivel"] == "específico" for x in calza):
                calza = [x for x in calza if x["tec"] != "Windows"]
            if calza:
                kev_stack.append({"cve": cve, "producto": v.get("p", ""), "nombre": v.get("n", ""), "agregado": v.get("f"), "vence": v.get("d", ""),
                                  "accion": v.get("a", ""), "descripcion": v.get("s", ""), "ransomware": v.get("r", False), "afecta": calza, "en_anci": cve in en_anci})
        kev_stack.sort(key=lambda x: x["agregado"] or "", reverse=True)
        self.srv.inventario["csirt"] = {
            "leido": ahora(), "alertas": lista, "kev_stack": kev_stack[:80],
            "tecnologias": [{"tec": t["tec"], "nivel": t["nivel"], "n": len(t["activos"])} for t in tec],
            "fortios": (self.srv.fichas.get("fortigate_version") or {}).get("version"),
            "resumen": {"total": len(lista), "vulnerabilidades": len(vul), "recientes_30d": len(rec),
                        "nos_afectan_30d": sum(1 for a in rec if a["afecta"]), "criticas_30d": sum(1 for a in rec if a["afecta"] and (a["cvss"] or 0) >= 9),
                        "explotadas_30d": sum(1 for a in rec if a["afecta"] and a["kev"]), "kev_leido": self.kev_t or None,
                        "kev_stack_30d": len(kev_stack), "kev_stack_sin_anci": sum(1 for x in kev_stack if not x["en_anci"]),
                        "campanas_30d": sum(1 for a in lista if a["tipo"] != "Vulnerabilidad" and ahora() - (a["ts"] or 0) < 30 * 86400)}}


# ====================================================================== SAURON Móvil: todo lo importante en un solo pedido liviano
def resumen_movil(srv):
    """Lo que necesita la app del teléfono, ya calculado en el servidor (no baja los ~400 mil eventos)."""
    import sauron_salud
    d = srv.defensa
    est = srv.estado()
    de = d.estado()
    hoy = ahora() - 86400
    inc24 = sauron_salud.incidentes_desde(srv, hoy)
    incs = sorted(list(d.incidentes or []), key=lambda i: (-(i.get("score") or 0), -(i.get("tsFin") or 0)))[:40]
    reg = de.get("registro") or []
    inv = srv.inventario
    ad = inv.get("ad") or {}
    hall = sorted(ad.get("hallazgos") or [], key=lambda h: -int(h.get("sev") or 0))
    cs = inv.get("csirt") or {}
    expo = (inv.get("exposicion") or {}).get("alertas") or {}
    anci = []
    for a in cs.get("alertas") or []:
        if a.get("tipo") != "Vulnerabilidad" or not a.get("afecta") or ahora() - (a.get("ts") or 0) > 45 * 86400:
            continue
        x = expo.get(a["cod"]) or {}
        anci.append({"cod": a["cod"], "titulo": a.get("titulo", ""), "cvss": a.get("cvss"), "kev": bool(a.get("kev")), "ts": a.get("ts"),
                     "afecta": [f"{z['tec']} ({z['n']})" for z in a.get("afecta") or []][:5], "exposicion": x.get("estado") or "sin_dato",
                     "cuenta": x.get("cuenta") or {}, "acciones": (x.get("acciones") or [])[:6]})
    sen = next((f for f in srv.fuentes if f.fid == "senuelos"), None)
    return {
        "version": VERSION, "equipo": est.get("equipo"), "ts": ahora(), "modo": de.get("modo"), "motor": de.get("motor"),
        "fuentes": [{k: f.get(k) for k in ("id", "nombre", "estado", "por_min", "ultimo_ok", "error")} for f in est.get("fuentes") or []],
        "sigma": (est.get("sigma") or {}).get("activas"),
        "kpi": {"inc24": {s: sum(1 for v in inc24 if v.get("v") == s) for s in (4, 3, 2, 1)},
                "ejecutadas24": sum(1 for r in reg if r.get("estado") == "ejecutada" and (r.get("ts") or 0) >= hoy),
                "propuestas": len(de.get("propuestas") or []), "eventos": (de.get("motor") or {}).get("eventos"),
                "postura": sauron_salud.nota_postura(ad.get("hallazgos")),
                "postura_total": sauron_salud.nota_postura((ad.get("hallazgos") or []) + ((inv.get("entra") or {}).get("hallazgos") or [])
                                                           + ((inv.get("bitdefender") or {}).get("hallazgos") or [])),
                "ultima_defensa": max([r.get("ts") or 0 for r in reg if r.get("estado") == "ejecutada"] or [0]) or None,
                "kev_stack": ((inv.get("csirt") or {}).get("resumen") or {}).get("kev_stack_30d"), "anci_expuestas": sum(1 for a in anci if a["exposicion"] == "expuesto"),
                "bitdefender": ((inv.get("bitdefender") or {}).get("cobertura") or {}).get("resumen")},
        "incidentes": incs, "propuestas": de.get("propuestas") or [],
        "acciones": [r for r in reg if r.get("estado") in ("ejecutada", "revertida", "fallida", "descartada")][:40],
        "agentes": de.get("agentes"), "avisos": de.get("avisos"), "limites": de.get("limites"),
        "anci": sorted(anci, key=lambda a: (a["exposicion"] != "expuesto", -(a["cvss"] or 0)))[:20],
        "postura": {"nota": sauron_salud.nota_postura(ad.get("hallazgos")), "hallazgos": [{k: h.get(k) for k in ("sev", "titulo", "detalle", "n", "accion")} for h in hall[:12]],
                    "resumen": ad.get("resumen")},
        "senuelos": list(getattr(sen, "ultimos", []))[-30:][::-1] if sen else [],
    }


# ====================================================================== ficha de una entidad (cuenta, equipo, IP)
ES_IP = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


def _dns_inverso(ip, espera=1.5):
    res = {}

    def f():
        try:
            res["n"] = socket.gethostbyaddr(ip)[0]
        except Exception:
            pass
    th = threading.Thread(target=f, daemon=True)
    th.start()
    th.join(espera)
    return res.get("n")


FILETIME_HORAS_EPOCH = 11644473600  # segundos entre 1601-01-01 y 1970-01-01


def mapa_nombres(srv):
    """IP interna -> nombre del equipo que la tiene, cruzando (en este orden de confianza) las concesiones DHCP del FortiGate,
    la zona DNS del AD (registros recientes de equipos del dominio), los servidores Linux vigilados y, al final, la IP que
    reporta el agente de Bitdefender (puede ser la de la casa del usuario: 192.168.0.x choca con la red de servidores).
    Se recalcula cada 30 s."""
    cache = srv.fichas.get("_nombres")
    if cache and ahora() - cache[0] < 30:
        return cache[1]
    ad = srv.fichas.get("ad") or {}
    eq_ad = {e["nombre"].lower(): e for e in ad.get("equipos") or []}
    cand = collections.defaultdict(list)  # ip -> [(prioridad, -fecha, nombre, fuente, extra)]

    def poner(ip, nombre, prio, fuente, fecha=0, **extra):
        nombre = (nombre or "").strip()
        if not ip or not nombre or not ES_IP.fullmatch(ip) or ip.startswith(("127.", "0.", "169.254.")):
            return
        corto = nombre.split(".")[0] if not ES_IP.fullmatch(nombre) else nombre
        cand[ip].append((prio, -(fecha or 0), corto, fuente, extra))
    for ip, d in (srv.fichas.get("dhcp") or {}).items():
        poner(ip, d.get("n"), 0, "DHCP del FortiGate", ahora(), mac=d.get("mac"), red=d.get("red"))
    for b in srv.fichas.get("bitdefender") or []:
        poner(b.get("ip"), b.get("nombre"), 6, "Bitdefender", ahora() - 60)
    for r in ad.get("dns") or []:
        ts = int(r.get("ts") or 0)
        fecha = (ts * 3600 - FILETIME_HORAS_EPOCH) if ts else 1
        es_eq = (r.get("n") or "").lower() in eq_ad
        prio = 4 if ts == 0 else 1 if es_eq and ahora() - fecha < 15 * 86400 else 5
        poner(r.get("ip"), r.get("n"), prio, "DNS del AD" + (" (estático)" if ts == 0 else ""), fecha)
    fu = srv.cfg.get("fuentes") or {}
    for sv in (fu.get("linux") or {}).get("servidores") or []:
        poner(sv.get("host"), sv.get("nombre"), 2, "SAURON (servidor Linux vigilado)", 1)
    for hn, sv in (srv.fichas.get("linux_nombres") or {}).items():
        poner(sv.get("ip"), hn, 3, "SAURON (hostname del servidor)", 2)
    out = {}
    for ip, cs in cand.items():
        cs.sort(key=lambda x: (x[0], x[1]))
        mejor = cs[0]
        n = mejor[2]
        e = eq_ad.get(n.lower())
        d = {"n": n, "f": sorted({c[3] for c in cs if c[2].lower() == n.lower()}), "ad": bool(e)}
        if e:
            d.update(so=e.get("so") or "", resp=e.get("resp") or "")
        for c in cs:
            if c[2].lower() == n.lower() and c[4]:
                d.update({k: v for k, v in c[4].items() if v})
        otros = []
        for c in cs:
            if c[2].lower() != n.lower() and c[2].lower() not in [o.lower() for o in otros]:
                otros.append(c[2])
        if otros:
            d["otros"] = otros[:5]
        out[ip] = d
    srv.fichas["_nombres"] = (ahora(), out)
    return out


def equipos_de_cuenta(ad, u, nombres):
    """Equipos asignados a una cuenta: «Administrado por» (managedBy), la cuenta o su nombre en la descripción, o el nombre
    del equipo con la cuenta (convención habitual: JPEREZ-NB, JPEREZ-PC). Incluye dispositivos de la red con ese nombre."""
    sam = u["sam"].lower()
    re_sam = re.compile(rf"(?<![a-z0-9]){re.escape(sam)}(?![a-z0-9])") if len(sam) >= 4 else None
    nom = (u.get("nombre") or "").lower().strip()
    por_nombre = {}
    for ip, d in nombres.items():
        por_nombre.setdefault(d["n"].lower(), []).append(ip)
    res = []
    for e in ad.get("equipos") or []:
        desc = (e.get("desc") or "").lower()
        por = "administrado por (managedBy)" if (e.get("resp") or "").lower() == sam else \
              "descripción del equipo" if ((re_sam and re_sam.search(desc)) or (len(nom) > 5 and nom in desc)) else \
              "nombre del equipo" if re_sam and re_sam.search(e["nombre"].lower()) else None
        if por:
            res.append({"nombre": e["nombre"], "so": e.get("so"), "por": por, "desc": e.get("desc") or "", "ultimo": e.get("ultimo"), "ad": True,
                        "habilitado": not ((e.get("uac") or 0) & UAC_DESHABILITADA), "ips": por_nombre.get(e["nombre"].lower(), [])[:3]})
    if re_sam:  # teléfonos y equipos fuera del dominio que se anuncian con su nombre (DHCP)
        ya = {x["nombre"].lower() for x in res}
        for n, ips in por_nombre.items():
            if n not in ya and re_sam.search(n):
                d = nombres[ips[0]]
                ya.add(n)
                res.append({"nombre": d["n"], "so": "", "por": "dispositivo en la red (" + ", ".join(d["f"]) + ")", "ad": False, "habilitado": True, "ips": ips[:3]})
    return res[:10]


def buscar_directorio(srv, q, maximo=8):
    """Búsqueda simple en el inventario: cuentas y equipos del AD, Entra ID, Bitdefender e IPs con nombre."""
    q = (q or "").lower().strip()
    if len(q) < 2:
        return []
    ad = srv.fichas.get("ad") or {}
    en = srv.fichas.get("entra") or {}
    nombres = mapa_nombres(srv)
    ip_de = {}
    for ip, d in nombres.items():
        ip_de.setdefault(d["n"].lower(), []).append(ip)
    res, vistos = [], set()

    def agregar(cat, t, v, etq, sub, campos, extra=None):
        k = (t, v.lower())
        if k in vistos:
            return
        hay = " ".join(x for x in campos if x).lower()
        if q not in hay:
            return
        vistos.add(k)
        exacto = 0 if v.lower() == q else 1 if v.lower().startswith(q) else 2 if any(str(x).lower().startswith(q) for x in campos if x) else 3
        res.append({"cat": cat, "t": t, "v": v, "etq": etq, "sub": sub, "r": exacto, **(extra or {})})
    for u in ad.get("usuarios") or []:
        hab = not (u["uac"] & UAC_DESHABILITADA)
        agregar("Cuentas del AD", "usuario", u["sam"].lower(), u["sam"], " · ".join(x for x in [u.get("nombre"), u.get("cargo"), u.get("depto"), "" if hab else "deshabilitada"] if x),
                [u["sam"], u.get("nombre"), u.get("upn"), u.get("correo"), u.get("cargo"), u.get("depto")], {"hab": hab})
    for e in ad.get("equipos") or []:
        hab = not ((e.get("uac") or 0) & UAC_DESHABILITADA)
        ips = ip_de.get(e["nombre"].lower(), [])
        agregar("Equipos del AD", "host", e["nombre"].lower(), e["nombre"],
                " · ".join(x for x in [e.get("so"), ", ".join(ips[:2]), e.get("resp") and "de " + e["resp"], e.get("desc"), "" if hab else "deshabilitado"] if x),
                [e["nombre"], e.get("desc"), e.get("resp"), e.get("so"), *ips], {"hab": hab})
    for ip, d in nombres.items():
        agregar("Direcciones IP", "ip", ip, ip, f"{d['n']} · {', '.join(d['f'])}" + (f" · {d['mac']}" if d.get("mac") else ""), [ip, d["n"], d.get("mac"), *(d.get("otros") or [])])
    for b in srv.fichas.get("bitdefender") or []:
        agregar("Equipos con Bitdefender", "host", b["nombre"].split(".")[0].lower(), b["nombre"], " · ".join(x for x in [b.get("ip"), b.get("so"), "" if b.get("protegido") else "sin agente"] if x),
                [b["nombre"], b.get("fqdn"), b.get("ip")])
    for u in en.get("usuarios") or []:
        base = u["upn"].split("@")[0].lower()
        if ("usuario", base) in vistos:
            continue
        agregar("Cuentas de Entra ID", "usuario", u["upn"].lower(), u["upn"], "invitado externo" if u.get("tipo") == "Guest" else "Microsoft 365", [u["upn"], u.get("nombre")])
    res.sort(key=lambda x: (x["r"], x["etq"].lower()))
    por_cat = collections.defaultdict(list)
    for x in res:
        if len(por_cat[x["cat"]]) < maximo:
            por_cat[x["cat"]].append(x)
    return [x for cat in por_cat.values() for x in cat]


def ficha_entidad(srv, t, v, alias):
    """Todo lo que el inventario sabe de una cuenta, un equipo o una IP. Solo lee lo que ya está en memoria (más un DNS inverso)."""
    ad = srv.fichas.get("ad") or {}
    en = srv.fichas.get("entra") or {}
    bd = srv.fichas.get("bitdefender") or []
    v = (v or "").strip()
    out = {"t": t, "v": v, "leido": {"ad": ad.get("leido"), "entra": en.get("leido"), "bitdefender": srv.fichas.get("bitdefender_leido")},
           "dominio": ad.get("dominio"), "ad": None, "entra": None, "bitdefender": [], "dns": {}, "vigilado": []}
    if t == "usuario":
        c = v.lower().rsplit("\\", 1)[-1]
        base = c.split("@")[0]
        u = next((x for x in ad.get("usuarios") or [] if x["sam"].lower() == base or (x.get("upn") or "").lower() == c), None)
        if u:
            uac = u.get("uac") or 0
            out["ad"] = {"tipo": "cuenta", "sam": u["sam"], "nombre": u.get("nombre"), "upn": u.get("upn"), "habilitada": not (uac & UAC_DESHABILITADA),
                         "ultimo": u.get("ultimo"), "clave": u.get("clave"), "creado": u.get("creado"), "bloqueo": u.get("bloqueo"),
                         "clave_no_vence": bool(uac & UAC_NO_VENCE), "sin_clave": bool(uac & UAC_SIN_CLAVE), "sin_preaut": bool(uac & UAC_SIN_PREAUT),
                         "spn": u.get("spn") or 0, "admincount": u.get("admincount") or 0, "rid": u.get("rid"),
                         "cargo": u.get("cargo") or "", "depto": u.get("depto") or "", "correo": u.get("correo") or "", "desc": u.get("desc") or "",
                         "equipos": equipos_de_cuenta(ad, u, mapa_nombres(srv)),
                         "grupos": sorted({g["nombre"] for g in ad.get("grupos") or [] if u["sam"].lower() in {m.lower() for m in g.get("miembros") or []}}),
                         "grupos_priv": sorted({g["nombre"] for g in ad.get("grupos") or [] if g.get("privilegiado") and u["sam"].lower() in {m.lower() for m in g.get("miembros") or []}})}
        upns = {c} | ({u["upn"].lower()} if u and u.get("upn") else set())
        e = next((x for x in en.get("usuarios") or [] if x["upn"] in upns), None)
        if e:
            out["entra"] = {"upn": e["upn"], "habilitada": e["habilitado"], "tipo": e["tipo"], "creado": e.get("creado"),
                            "roles": sorted(r["nombre"] for r in en.get("roles") or [] if e["upn"] in r["miembros"])}
        return out
    ips = [x for x in [v] + list(alias) if ES_IP.fullmatch(x or "")][:4]
    nombres = set()
    mapa = mapa_nombres(srv)
    if t == "host":
        nombres.add(v.split(".")[0].lower())
        for ip, d in mapa.items():  # IPs que hoy tiene ese equipo
            if d["n"].lower() in nombres and ip not in ips and len(ips) < 6:
                ips.append(ip)
    out["red"] = {}
    for ip in ips:
        if ip in mapa:
            out["red"][ip] = mapa[ip]
            nombres.add(mapa[ip]["n"].lower())
        else:
            n = _dns_inverso(ip)
            out["dns"][ip] = n
            if n:
                nombres.add(n.split(".")[0].lower())
    if t == "dominio":
        return out
    eq = next((x for x in ad.get("equipos") or [] if x["nombre"].lower() in nombres), None)
    if eq:
        out["ad"] = {"tipo": "equipo", "nombre": eq["nombre"], "so": eq.get("so"), "version": eq.get("version"), "ultimo": eq.get("ultimo"),
                     "creado": eq.get("creado"), "habilitada": not ((eq.get("uac") or 0) & UAC_DESHABILITADA), "dc": bool(eq.get("dc")),
                     "desc": eq.get("desc") or "", "resp": eq.get("resp") or "", "ubic": eq.get("ubic") or ""}
        if eq.get("resp"):
            u = next((x for x in ad.get("usuarios") or [] if x["sam"].lower() == eq["resp"].lower()), None)
            if u:
                out["ad"]["resp_nombre"] = u.get("nombre") or ""
    out["bitdefender"] = [b for b in bd if b["nombre"].lower() in nombres or b["fqdn"].split(".")[0].lower() in nombres or (b["ip"] and b["ip"] in ips)][:5]
    fu = srv.cfg.get("fuentes") or {}
    vistos = set()
    for s in ((fu.get("linux") or {}).get("servidores") or []) if (fu.get("linux") or {}).get("activo") else []:
        if s.get("host") in ips or (s.get("nombre") or "").lower() in nombres:
            vistos.add(s["host"])
            out["vigilado"].append(f"Servidor Linux vigilado por SSH: {s.get('nombre') or s['host']} ({s['host']})")
    for hn, s in (srv.fichas.get("linux_nombres") or {}).items():
        if hn in nombres and s["ip"] not in vistos:
            vistos.add(s["ip"])
            out["vigilado"].append(f"Servidor Linux vigilado por SSH: {s['nombre']} ({s['ip']}); su hostname es «{hn}»")
    dcs = (fu.get("dc") or {}).get("servidores") or [] if (fu.get("dc") or {}).get("activo") else []
    if any(ip in dcs for ip in ips) or (eq and eq.get("dc")):
        out["vigilado"].append("Controlador de dominio: SAURON lee su registro de seguridad por WinRM")
    fg = str((fu.get("fortigate") or {}).get("url") or "")
    if any(ip and ip in fg for ip in ips):
        out["vigilado"].append("Es el FortiGate: SAURON lee sus registros por la API")
    return out


# ---------------------------------------------------------------------- Señuelos (deception)
class Senuelos(Fuente):
    """Servicios y credenciales trampa (herramientas/sauron_senuelo.py): cualquier contacto es un ataque."""
    nombre = "Señuelos"

    def preparar(self):
        import sauron_senuelo
        sauron_senuelo.log = log
        self.cada = 5
        trampa = (self.srv.cfg.get("consola") or {}).get("cuentasTrampa") or []
        self.s = sauron_senuelo.Senuelos(self.cfg, trampa)
        self.s.iniciar()
        self.estado["detalle"] = "Trampas: " + ", ".join(f"{s} ({p})" for p, s in sorted(self.s.puertos.items())) + f" · {len(trampa)} credenciales trampa"

    def ciclo(self):
        out = []
        while self.s.cola:
            out.append(self.s.cola.popleft())
        if not hasattr(self, "ultimos"):
            self.ultimos = collections.deque(maxlen=60)
        self.ultimos.extend(out)
        return [("senuelo", out)] if out else []


# ====================================================================== servicio y API HTTP
FUENTES = {"fortigate": FortiGate, "dc": Controladores, "ad": ActiveDirectory, "linux": Linux, "bitdefender": Bitdefender, "entra": Entra, "m365": Microsoft365, "syslog": Syslog, "csirt": Csirt, "senuelos": Senuelos}


class Servicio:
    def __init__(self, cfg, depurar=False):
        self.cfg, self.depurar = cfg, depurar
        self.inicio = ahora()
        self.secretos = Secretos(cfg)
        self.flujo = Flujo(float(cfg.get("ventana_horas", 24)), int(cfg.get("max_registros", 400000)),
                           None if cfg.get("persistir") is False else os.path.join(CASA, "estado", "flujo.jsonl.gz"))
        self.inventario = {}
        self.fichas = {}  # inventario completo (AD, Entra, Bitdefender) para la ficha de cada entidad; solo en memoria
        self.fuentes = []
        for fid, fc in (cfg.get("fuentes") or {}).items():
            if fid in FUENTES and fc.get("activo"):
                self.fuentes.append(FUENTES[fid](fid, fc, self))
        try:
            self.vt = VirusTotal((cfg.get("fuentes") or {}).get("virustotal"), self.secretos)
        except Exception as e:
            log(f"VirusTotal desactivado: {e}")
            self.vt = VirusTotal({}, self.secretos)
        sauron_defensa.log = log
        self.intel = sauron_defensa.Inteligencia(self)
        self.defensa = sauron_defensa.Defensa(self)
        sauron_sigma.log = log
        sc = cfg.get("sigma") or {}
        self.sigma = sauron_sigma.ReglasSigma(self, sc, CASA) if sc.get("activo", True) else None
        sauron_exposicion.log = log
        ec = cfg.get("exposicion") or {}
        self.exposicion = sauron_exposicion.Exposicion(self, ec, CASA, ps_remoto) if ec.get("activo", True) else None
        sauron_salud.log = log
        self.salud = sauron_salud.Salud(self, CASA)
        sauron_auth.log = log
        self.auth = sauron_auth.Auth(self, cfg.get("acceso"), CASA)

    def estado(self):
        return {"ok": True, "version": VERSION, "equipo": socket.gethostname(), "desde": self.inicio, "seq": self.flujo.seq,
                "ventana_horas": self.cfg.get("ventana_horas", 24), "fuentes": [f.estado for f in self.fuentes],
                "virustotal": bool(self.vt.key), "cuota": self.vt.cuota(), "vigilando": [], "consola": self.cfg.get("consola", {}),
                "sigma": self.sigma.resumen() if self.sigma else None}


def crear_manejador(srv, origenes, hosts=("127.0.0.1", "localhost")):
    # «/» es SAURON OFICIAL (datos reales); «/beta» es la edición de demostración (no se conecta a nada)
    estaticos = {"/": ("oficial.html", "text/html; charset=utf-8"), "/oficial.html": ("oficial.html", "text/html; charset=utf-8"),
                 "/beta": ("index.html", "text/html; charset=utf-8"), "/beta.html": ("index.html", "text/html; charset=utf-8"),
                 "/index.html": ("index.html", "text/html; charset=utf-8"),
                 "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json"),
                 "/manifest-beta.webmanifest": ("manifest-beta.webmanifest", "application/manifest+json"), "/sw.js": ("sw.js", "text/javascript; charset=utf-8"),
                 "/icono-192.png": ("img/icono-192.png", "image/png"), "/icono-512.png": ("img/icono-512.png", "image/png"),
                 "/icono.svg": ("img/icono.svg", "image/svg+xml"),
                 "/movil": ("movil.html", "text/html; charset=utf-8"), "/movil/": ("movil.html", "text/html; charset=utf-8"),
                 "/manifest-movil.webmanifest": ("manifest-movil.webmanifest", "application/manifest+json"),
                 "/apple-touch-icon.png": ("img/apple-touch-icon.png", "image/png"), "/favicon.ico": ("img/sauron.ico", "image/x-icon")}

    class M(BaseHTTPRequestHandler):
        server_version = f"sauron/{VERSION}"

        def log_message(self, *a):
            pass

        def _origen(self):
            if (self.headers.get("Host") or "").split(":")[0].lower() not in hosts:
                return None  # DNS rebinding: solo los nombres propios del servicio
            o = self.headers.get("Origin")
            if o is None:
                return "*"
            return o if (o in origenes or re.sub(r":\d+$", "", o) in origenes) else None

        def _cors(self, o):
            if o and o != "*":
                self.send_header("Access-Control-Allow-Origin", o)
                self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Sauron-Token, If-None-Match")
            self.send_header("Access-Control-Allow-Private-Network", "true")

        def _enviar(self, codigo, datos, tipo, o):
            # ETag: la consola lo devuelve en If-None-Match y, si nada cambió, recibe un 304 sin cuerpo
            etag = None
            if codigo == 200 and len(datos) > 2048 and tipo.startswith(("application/json", "text/")):
                etag = '"' + hashlib.sha1(datos).hexdigest()[:20] + '"'
                if self.headers.get("If-None-Match") == etag:
                    self.send_response(304)
                    self._cors(o)
                    self.send_header("ETag", etag)
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    return
            comprimido = False
            if len(datos) > 1400 and "gzip" in (self.headers.get("Accept-Encoding") or "") and tipo.startswith(("application/json", "text/", "application/javascript")):
                datos = gzip.compress(datos, 4)
                comprimido = True
            self.send_response(codigo)
            self._cors(o)
            self.send_header("Content-Type", tipo)
            self.send_header("Content-Length", str(len(datos)))
            if comprimido:
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Vary", "Accept-Encoding")
            if etag:
                self.send_header("ETag", etag)
                self.send_header("Access-Control-Expose-Headers", "ETag")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            try:
                self.wfile.write(datos)
            except (BrokenPipeError, ConnectionResetError):
                pass  # el navegador cerró antes de terminar (cambio de pestaña, recarga): no es un error

        def _json(self, codigo, obj, o):
            self._enviar(codigo, json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8"), "application/json; charset=utf-8", o)

        # --- acceso con Microsoft Entra ID: lo que llega por el proxy HTTPS exige sesión; lo local (motor, vigilante) no
        def _por_proxy(self):
            return bool(self.headers.get("X-Forwarded-For"))

        def _usuario(self):
            if not srv.auth.activo or not self._por_proxy():
                return {"correo": "local", "nombre": "SAURON (interno)", "rol": "admin"}
            return srv.auth.sesion(self.headers.get("Cookie"))

        def _redir(self, url, cookie=None):
            self.send_response(302)
            self.send_header("Location", url)
            if cookie:
                self.send_header("Set-Cookie", cookie)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _rutas_acceso(self, u, o):
            """/auth/login, /auth/callback, /auth/salir y /auth/yo. Devuelve True si atendió la petición."""
            q = urllib.parse.parse_qs(u.query)
            if u.path == "/auth/login":
                if not srv.auth.activo:
                    self._redir("/")
                else:
                    self._redir(srv.auth.url_login((q.get("vuelta") or ["/"])[0]))
                return True
            if u.path == "/auth/callback":
                try:
                    cookie, vuelta, _ = srv.auth.callback(u.query)
                    self._redir(vuelta, cookie)
                except Exception as e:
                    msg = html.escape(str(e) if isinstance(e, PermissionError) else "No se pudo validar el inicio de sesión con Microsoft.")
                    self._enviar(403, sauron_auth.PAGINA_ERROR.replace("__MSG__", msg).encode(), "text/html; charset=utf-8", o)
                return True
            if u.path == "/auth/salir":
                srv.auth.cerrar(self.headers.get("Cookie"))
                self._redir("/auth/login" if srv.auth.activo else "/", "sauron_sesion=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0")
                return True
            if u.path == "/auth/yo":
                usr = self._usuario()
                if not usr:
                    self._json(401, {"error": "sin sesión"}, o)
                else:
                    self._json(200, {"correo": usr["correo"], "nombre": usr["nombre"], "rol": usr["rol"], "activo": srv.auth.activo,
                                     "puede_operar": sauron_auth.Auth.puede(usr, "operar")}, o)
                return True
            return False

        def do_POST(self):
            o = self._origen()
            if not o:
                return self._json(403, {"error": "origen no permitido"}, None)
            u = urllib.parse.urlparse(self.path)
            partes = [x for x in u.path.strip("/").split("/") if x]
            n = int(self.headers.get("Content-Length") or 0)
            if n > 20 * 1024 * 1024:
                return self._json(413, {"error": "demasiado grande"}, o)
            try:
                datos = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return self._json(400, {"error": "JSON inválido"}, o)
            del_motor = self.headers.get("X-Sauron-Token") == srv.defensa.token
            usr = self._usuario()
            if not del_motor and self._por_proxy():
                if not usr:
                    return self._json(401, {"error": "inicia sesión con tu cuenta de Microsoft"}, o)
                if not sauron_auth.Auth.puede(usr, "operar"):
                    return self._json(403, {"error": f"tu rol ({usr['rol']}) es de solo lectura: no puedes ejecutar acciones"}, o)
            if usr and isinstance(datos, dict):
                datos["_por"] = usr.get("correo")
            if partes == ["api", "motor"]:
                if not del_motor:
                    return self._json(403, {"error": "solo el motor de SAURON"}, o)
                threading.Thread(target=srv.defensa.recibir, args=(datos,), daemon=True).start()
                return self._json(200, {"ok": True}, o)
            # desde la consola: exige un Origin propio (una página ajena no puede falsificarlo) o el token
            if o == "*" and not del_motor:
                return self._json(403, {"error": "falta el origen de la consola"}, o)
            if partes == ["api", "defensa"]:
                return self._json(200, srv.defensa.operar(datos.get("op"), datos.get("id"), datos), o)
            if partes == ["api", "aprendizaje"]:
                return self._json(200, srv.defensa.aprender(datos.get("op"), datos), o)
            if partes == ["api", "salud", "resumen"]:  # envía el resumen diario ahora (prueba)
                return self._json(200, {"enviado": srv.salud.resumen(forzar=True)}, o)
            return self._json(404, {"error": "ruta desconocida"}, o)

        def do_OPTIONS(self):
            o = self._origen()
            self.send_response(204 if o else 403)
            if o:
                self._cors(o)
            self.end_headers()

        def do_GET(self):
            o = self._origen()
            if not o:
                return self._json(403, {"error": "origen no permitido"}, None)
            u = urllib.parse.urlparse(self.path)
            q = urllib.parse.parse_qs(u.query)
            if u.path.startswith("/auth/") and self._rutas_acceso(u, o):
                return
            publico = u.path in ("/favicon.ico", "/apple-touch-icon.png", "/icono-192.png", "/icono-512.png", "/icono.svg", "/sw.js",
                                 "/manifest.webmanifest", "/manifest-beta.webmanifest", "/manifest-movil.webmanifest") or u.path.startswith("/img/")
            if not publico and not self._usuario():
                if u.path.startswith("/api/"):
                    return self._json(401, {"error": "inicia sesión con tu cuenta de Microsoft"}, o)
                return self._redir("/auth/login?vuelta=" + urllib.parse.quote(self.path))
            if u.path.startswith("/img/") and re.fullmatch(r"/img/[\w.-]+\.(png|svg|ico)", u.path):
                estaticos[u.path] = (u.path.lstrip("/"), {"png": "image/png", "svg": "image/svg+xml", "ico": "image/x-icon"}[u.path.rsplit(".", 1)[1]])
            if u.path in estaticos:
                ruta, tipo = estaticos[u.path]
                p = os.path.join(RAIZ, ruta)
                if not os.path.exists(p):
                    return self._json(404, {"error": f"falta {ruta}; ejecuta herramientas/construir.py"}, o)
                with open(p, "rb") as fh:
                    return self._enviar(200, fh.read(), tipo, o)
            partes = [urllib.parse.unquote(x) for x in u.path.strip("/").split("/")]
            if partes and partes[0] == "api":
                partes = partes[1:]
            if partes == ["informe"]:  # informe mensual listo para imprimir o guardar como PDF
                mes = (q.get("mes") or [""])[0]
                if mes and not re.fullmatch(r"20\d\d-(0[1-9]|1[0-2])", mes):
                    return self._json(400, {"error": "mes inválido (AAAA-MM)"}, o)
                import sauron_informe
                return self._enviar(200, sauron_informe.generar(srv, mes or None, VERSION).encode("utf-8"), "text/html; charset=utf-8", o)
            if partes == ["estado"]:
                return self._json(200, srv.estado(), o)
            if partes == ["vivo"]:
                seq, regs = srv.flujo.desde(int((q.get("desde") or ["0"])[0]), int((q.get("max") or ["20000"])[0]))
                return self._json(200, {"seq": seq, "registros": regs}, o)
            if partes == ["inventario"]:
                return self._json(200, srv.inventario, o)
            if partes == ["entidad"]:
                t = (q.get("t") or [""])[0]
                if t not in ("usuario", "host", "ip", "dominio", "hash"):
                    return self._json(400, {"error": "tipo de entidad desconocido"}, o)
                alias = [a for a in (q.get("alias") or [""])[0].split(",") if a][:8]
                return self._json(200, ficha_entidad(srv, t, (q.get("v") or [""])[0][:256], alias), o)
            if partes == ["ip"]:  # nombre del servicio y reputación de IPs externas
                ips = [x for x in (q.get("ips") or [""])[0].split(",") if x][:300]
                return self._json(200, {ip: srv.intel.ficha(ip) for ip in ips}, o)
            if partes == ["intel"]:
                return self._json(200, {"listas": list(srv.intel.listas.values()), "hits": sorted(srv.intel.hits.values(), key=lambda h: -h.get("n", 0))[:300],
                                        "rdap_pendientes": len(srv.intel.pendientes)}, o)
            if partes == ["defensa"]:
                return self._json(200, srv.defensa.estado(), o)
            if partes == ["historial"]:  # incidentes de 90 días y registro completo de defensa
                return self._json(200, srv.defensa.historial_publico(), o)
            if partes == ["movil"]:
                return self._json(200, resumen_movil(srv), o)
            if partes == ["sigma"]:  # reglas Sigma activas, ya convertidas; con ?firma= igual responde sin reglas
                if not srv.sigma:
                    return self._json(200, {"activo": False, "reglas": []}, o)
                d = srv.sigma.publico()
                if (q.get("firma") or [""])[0] == d["firma"]:
                    return self._json(200, {"firma": d["firma"], "igual": True}, o)
                return self._json(200, d, o)
            if partes == ["motor", "contexto"]:
                return self._json(200, srv.defensa.contexto_motor(), o)
            if partes == ["nombres"]:
                return self._json(200, {"leido": srv.fichas.get("dhcp_leido"), "ips": mapa_nombres(srv)}, o)
            if partes == ["buscar"]:
                return self._json(200, {"resultados": buscar_directorio(srv, (q.get("q") or [""])[0][:80])}, o)
            if partes == ["vigilancia"]:
                return self._json(200, {"carpetas": [], "archivos": []}, o)
            if len(partes) == 3 and partes[0] == "vt" and partes[1] in RUTAS_VT:
                codigo, res = srv.vt.consultar(partes[1], partes[2], fresco=q.get("fresco") == ["1"])
                return self._json(codigo, res, o)
            return self._json(404, {"error": "ruta desconocida"}, o)

    return M


def cargar_config(ruta):
    if not os.path.exists(ruta):
        sys.exit(f"No existe {ruta}. Copia herramientas/config.ejemplo.json a esa ruta y ajústala.")
    with open(ruta, encoding="utf-8") as fh:
        return json.load(fh)


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    ap = argparse.ArgumentParser(description="SAURON: servicio colector y consola")
    ap.add_argument("--config", default=os.path.join(CASA, "config.json"))
    ap.add_argument("--probar", action="store_true", help="prueba cada fuente una vez y termina")
    ap.add_argument("--depurar", action="store_true")
    a = ap.parse_args()
    cfg = cargar_config(a.config)
    srv = Servicio(cfg, a.depurar)
    if a.probar:
        for f in srv.fuentes:
            t0 = ahora()
            try:
                f.preparar()
                n = sum(len(d) for _, d in f.ciclo() or [])
                log(f"OK    {f.nombre:28} {n:6} registros en {ahora() - t0:5.1f} s  {f.estado.get('error') or ''}")
            except Exception as e:
                log(f"ERROR {f.nombre:28} {e}")
        for k, v in srv.inventario.items():
            log(f"      inventario {k}: {json.dumps(v.get('resumen'), ensure_ascii=False, default=str)[:200]} · {len(v.get('hallazgos', []))} hallazgos")
        return
    for f in srv.fuentes:
        f.start()
    srv.intel.start()
    srv.defensa.start()
    if srv.sigma:
        srv.sigma.start()
    if srv.exposicion:
        srv.exposicion.start()
    srv.salud.start()

    def guardar_periodico():  # la tarea programada se detiene sin aviso: se guarda cada 2 min
        while True:
            time.sleep(120)
            try:
                srv.flujo.guardar()
            except Exception as e:
                log(f"No se pudo guardar el búfer: {e}")
    threading.Thread(target=guardar_periodico, daemon=True, name="guardar").start()
    puerto = int(cfg.get("puerto", 8765))
    origenes = ORIGENES_BASE + cfg.get("origenes", [])
    hosts = ["127.0.0.1", "localhost"] + [h.lower() for h in cfg.get("hosts", [])]
    escuchar = cfg.get("escuchar", "127.0.0.1")
    http = ThreadingHTTPServer((escuchar, puerto), crear_manejador(srv, origenes, hosts))
    log(f"SAURON {VERSION} en http://{escuchar}:{puerto}/ · fuentes: {', '.join(f.nombre for f in srv.fuentes) or 'ninguna'}"
        + (" · VirusTotal activo" if srv.vt.key else ""))
    log("Deja este proceso abierto. Ctrl+C para cerrar.")
    try:
        http.serve_forever()
    except KeyboardInterrupt:
        log("SAURON detenido.")
    finally:
        try:
            srv.flujo.guardar(forzar=True)
        except Exception as e:
            log(f"No se pudo guardar el búfer: {e}")


if __name__ == "__main__":
    main()
