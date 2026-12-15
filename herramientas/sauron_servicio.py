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
import gzip
import hashlib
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

VERSION = "2.2"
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
class Fuente(threading.Thread):
    nombre = "fuente"
    formato = "linux"

    def __init__(self, fid, cfg, servicio):
        super().__init__(daemon=True, name=fid)
        self.fid, self.cfg, self.srv = fid, cfg, servicio
        self.cada = float(cfg.get("cada_s", 30))
        self.estado = {"id": fid, "nombre": self.nombre, "estado": "iniciando", "ultimo": None, "ultimo_ok": None,
                       "error": "", "total": 0, "detalle": "", "por_min": 0}
        self.marcas = collections.deque(maxlen=5000)
        self.detener = threading.Event()

    def preparar(self):
        pass

    def ciclo(self):
        """Devuelve [(formato, [datos...]), ...]"""
        return []

    def emitir(self, formato, datos):
        n = self.srv.flujo.agregar(self.fid, formato, datos)
        t = ahora()
        for _ in range(min(n, 2000)):
            self.marcas.append(t)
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
            except Exception as e:  # una fuente caída no detiene a las demás
                self.estado.update(estado="error", error=str(e)[:300])
                if self.srv.depurar:
                    traceback.print_exc()
                espera = espera_error
                espera_error = min(espera_error * 2, 600)
            t = ahora()
            self.estado["por_min"] = round(sum(1 for m in self.marcas if t - m < 300) / 5, 1)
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

    def leer_dhcp(self):
        """Concesiones DHCP vigentes: dan el nombre del equipo que tiene cada IP ahora (solo lectura, /monitor)."""
        if ahora() - self.dhcp_t < float(self.cfg.get("dhcp_cada_s", 120)):
            return
        self.dhcp_t = ahora()
        try:
            res = self._get("/api/v2/monitor/system/dhcp").get("results") or []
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
        lineas, errores = [], []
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
                lineas.append(self.kv(o, tipo, sub))
        while len(self.vistos) > 300000:
            self.vistos.popitem(last=False)
        if errores and not lineas:
            raise RuntimeError("; ".join(errores[:3]))
        return [("fortigate", lineas)]


# ---------------------------------------------------------------------- Controladores de dominio (WinRM)
PS_EVENTOS = r"""
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$ids = @(4624,4625,4648,4720,4722,4724,4725,4726,4728,4729,4732,4733,4740,4756,4757,4767,4719,1102,4697,4698,4771,4776)
$cond = ($ids | ForEach-Object { "EventID=$_" }) -join ' or '
$ult = __ULTIMO__
if ($ult -gt 0) { $x = "*[System[($cond) and EventRecordID > $ult]]" } else { $x = "*[System[($cond) and TimeCreated[timediff(@SystemTime) <= __MS__]]]" }
$ev = @(Get-WinEvent -LogName Security -FilterXPath $x -MaxEvents __MAX__ | Sort-Object RecordId)
$sys = @()
$ultS = __ULTIMO_SYS__
if ($ultS -gt 0) { $xs = "*[System[(EventID=7045 or EventID=104) and EventRecordID > $ultS]]" } else { $xs = "*[System[(EventID=7045 or EventID=104) and TimeCreated[timediff(@SystemTime) <= __MS__]]]" }
$sys = @(Get-WinEvent -LogName System -FilterXPath $xs -MaxEvents 200 | Sort-Object RecordId)
$fil = foreach ($e in @($ev + $sys)) {
  $x = [xml]$e.ToXml(); $d = @{}
  if ($x.Event.EventData) { foreach ($n in $x.Event.EventData.Data) { if ($n.Name) { $d[$n.Name] = [string]$n.'#text' } } }
  if ($x.Event.UserData) { foreach ($nd in $x.Event.UserData.ChildNodes) { foreach ($c in $nd.ChildNodes) { $d[$c.LocalName] = [string]$c.InnerText } } }
  if ($e.Id -eq 4776 -and ($d['Status'] -eq '0x0' -or -not $d['Status'])) { continue }
  if ($e.Id -eq 4624 -and ([string]$d['TargetUserName']).EndsWith('$')) { continue }
  $grupo = ''; $miembro = $d['MemberName']
  if ($e.Id -in 4728,4729,4732,4733,4756,4757) { $grupo = $d['TargetUserName']; if (-not $miembro -or $miembro -eq '-') { try { $miembro = ([Security.Principal.SecurityIdentifier]$d['MemberSid']).Translate([Security.Principal.NTAccount]).Value } catch { $miembro = $d['MemberSid'] } } }
  $tu = $d['TargetUserName']; if ($e.Id -eq 4776) { $tu = $d['TargetUserName'] }
  [pscustomobject]@{ RecordId = $e.RecordId; Log = $e.LogName; TimeCreated = $e.TimeCreated.ToString('o'); Id = $e.Id; MachineName = $e.MachineName
    TargetUserName = $tu; TargetDomainName = $d['TargetDomainName']; SubjectUserName = $(if ($d['SubjectUserName']) { $d['SubjectUserName'] } else { $d['AccountName'] })
    IpAddress = $d['IpAddress']; LogonType = $d['LogonType']; WorkstationName = $(if ($d['WorkstationName']) { $d['WorkstationName'] } else { $d['Workstation'] })
    GroupName = $grupo; MemberName = $miembro; ServiceName = $d['ServiceName']; ImagePath = $(if ($d['ImagePath']) { $d['ImagePath'] } else { $d['ServiceFileName'] })
    TaskName = $d['TaskName']; Status = $(if ($d['Status']) { $d['Status'] } else { $d['FailureReason'] }) }
}
@{ eventos = @($fil); ultimo = $(if ($ev.Count) { $ev[-1].RecordId } else { $ult }); ultimo_sys = $(if ($sys.Count) { $sys[-1].RecordId } else { $ultS }) } | ConvertTo-Json -Depth 4 -Compress
"""


class Controladores(Fuente):
    nombre = "Controladores de dominio"

    def preparar(self):
        import winrm  # noqa: F401  (pip install pywinrm)
        self.usuario = self.srv.secretos.obtener(self.cfg["usuario"])
        self.clave = self.srv.secretos.obtener(self.cfg["clave"])
        self.marca = {ip: {"sec": 0, "sys": 0} for ip in self.cfg["servidores"]}
        self.sesiones = {}
        self.estado["detalle"] = "WinRM · eventos de seguridad de " + ", ".join(self.cfg["servidores"])

    def ciclo(self):
        import winrm
        todos, errores = [], []
        for ip in self.cfg["servidores"]:
            try:
                if ip not in self.sesiones:
                    self.sesiones[ip] = winrm.Session(f"http://{ip}:5985/wsman", auth=(self.usuario, self.clave), transport="ntlm",
                                                      read_timeout_sec=120, operation_timeout_sec=100)
                m = self.marca[ip]
                ps = (PS_EVENTOS.replace("__ULTIMO__", str(m["sec"])).replace("__ULTIMO_SYS__", str(m["sys"]))
                      .replace("__MS__", str(int(self.cfg.get("historia_min", 60)) * 60000)).replace("__MAX__", str(self.cfg.get("max_por_ciclo", 4000))))
                r = self.sesiones[ip].run_ps(ps)
                if r.status_code != 0 and not r.std_out:
                    raise RuntimeError(r.std_err.decode("utf-8", "replace")[:200])
                j = json.loads(r.std_out.decode("utf-8-sig", "replace").strip() or "{}")
                evs = j.get("eventos") or []
                if isinstance(evs, dict):
                    evs = [evs]
                m["sec"] = int(j.get("ultimo") or m["sec"])
                m["sys"] = int(j.get("ultimo_sys") or m["sys"])
                todos.extend(evs)
            except Exception as e:
                self.sesiones.pop(ip, None)
                msg = str(e)
                if "credentials were rejected" in msg:  # no insistir: la política bloquea a los 5 intentos
                    self.detener.set()
                    msg = "credenciales rechazadas; se detiene esta fuente para no bloquear la cuenta"
                errores.append(f"{ip}: {msg[:160]}")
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
        H(4 if adm else 2, f"{len(spn)} cuentas de usuario con SPN (kerberoasting)" + (" — incluye administradores" if adm else ""),
          "Su clave puede descifrarse sin conexión pidiendo un ticket de servicio.", sorted(u["sam"] for u in spn), "Claves largas (25+), gMSA o quitar el SPN si no se usa.")
    n_da = 0
    for g in inv.get("grupos") or []:
        if g.get("sid", "").endswith("-512"):
            n_da = len(g.get("miembros") or [])
    if n_da > 5:
        H(3, f"{n_da} miembros en Admins. del dominio", "Cada cuenta de administrador de dominio es una llave maestra; lo recomendable es muy pocas.",
          sorted(m for g in inv["grupos"] if g.get("sid", "").endswith("-512") for m in g["miembros"]), "Reducir al mínimo y separar cuentas personales de las administrativas.")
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

    def ciclo(self):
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
class Linux(Fuente):
    nombre = "Servidores Linux"

    def preparar(self):
        self.desde = {s["host"] + ":" + str(s.get("puerto", 22)): ahora() - float(self.cfg.get("historia_min", 60)) * 60 for s in self.cfg["servidores"]}
        self.vistos = collections.OrderedDict()
        # El propio colector deja huellas (login SSH + sudo journalctl): se filtran para que SAURON no se detecte a sí mismo
        mi_ip = ip_local(self.cfg["servidores"][0]["host"])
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
            jc = (f"journalctl -q --no-pager -o short-iso --since @{desde} _COMM=sshd _COMM=sshd-session _COMM=sudo _COMM=su "
                  "_COMM=useradd _COMM=usermod _COMM=userdel _COMM=passwd _COMM=groupadd")
            cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new", "-p", str(s.get("puerto", 22)),
                   "-i", os.path.expanduser(self.cfg["llave"]), f"{self.cfg['usuario']}@{s['host']}", f"sudo -n {jc} 2>/dev/null || {jc}"]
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
        return [("linux", lineas)]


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
        body = json.dumps({"jsonrpc": "2.0", "method": metodo, "params": params, "id": "sauron"}).encode()
        r = urllib.request.Request(f"{self.url}/v1.0/jsonrpc/{api}", data=body, headers={"X-API-Key": self.clave, "Content-Type": "application/json"})
        with urllib.request.urlopen(r, timeout=60) as x:
            j = json.load(x)
        if "error" in j:
            raise RuntimeError(j["error"].get("message", "error de API"))
        return j.get("result") or {}

    def ciclo(self):
        lineas = []
        horas = float(self.cfg.get("historia_h", 72))
        for pagina in range(1, 6):
            res = self.rpc("quarantine/computers", "getQuarantineItemsList", {"page": pagina, "perPage": 100})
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
        self.srv.fichas["bitdefender"] = [{"nombre": e.get("name") or "", "fqdn": e.get("fqdn") or "", "ip": e.get("ip") or "", "macs": e.get("macs") or [],
                                            "so": e.get("operatingSystemVersion") or "", "protegido": bool(e.get("isManaged")), "etiqueta": e.get("label") or "",
                                            "tipo": {1: "equipo", 2: "máquina virtual", 3: "EC2", 4: "VM de Azure"}.get(e.get("machineType"), ""),
                                            "politica": ((e.get("policy") or {}).get("name") or "") if isinstance(e.get("policy"), dict) else ""} for e in equipos]
        self.srv.fichas["bitdefender_leido"] = ahora()
        self.srv.fichas.pop("_nombres", None)
        sin = [e for e in equipos if not e.get("isManaged")]
        so = collections.Counter((e.get("operatingSystemVersion") or "s/i").split(" (")[0] for e in equipos)
        hall = []
        if sin:
            hall.append({"origen": "Bitdefender", "sev": 3, "titulo": f"{len(sin)} equipo{'s' if len(sin) != 1 else ''} conocido{'s' if len(sin) != 1 else ''} sin el agente de Bitdefender",
                         "detalle": "Aparecen en la red pero no están protegidos ni reportan.", "objetos": sorted(e.get("name", "?") for e in sin)[:300], "n": len(sin), "tipo": "equipos",
                         "accion": "Instalar el agente o confirmar que esos equipos ya no existen."})
        self.srv.inventario["bitdefender"] = {"resumen": {"equipos": len(equipos), "protegidos": len(equipos) - len(sin), "sin_agente": len(sin),
                                                          "sistemas": so.most_common(8)}, "hallazgos": hall, "leido": ahora()}
        self.ultimo_inv = ahora()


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
        self.estado["detalle"] = f"Graph · roles, cuentas e invitados (cada {int(self.cada / 60)} min). Sin licencia P1 no hay inicios de sesión."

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
        self.srv.inventario["entra"] = {"resumen": self.resumen(inv), "hallazgos": self.postura(inv), "leido": inv["leido"],
                                        "roles": [r for r in inv["roles"] if r["miembros"]]}
        return [("inventario", cambios)]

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


# ---------------------------------------------------------------------- Syslog entrante (opcional)
class Syslog(Fuente):
    nombre = "Syslog entrante"

    def preparar(self):
        self.cola = collections.deque(maxlen=200000)
        self.cada = 3
        p = int(self.cfg.get("puerto", 5514))
        threading.Thread(target=self.udp, args=(p,), daemon=True).start()
        threading.Thread(target=self.tcp, args=(p,), daemon=True).start()
        self.estado["detalle"] = f"UDP/TCP {p} · FortiGate, Linux (rsyslog), CEF"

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
                grupos["fortigate"].append(re.sub(r"^<\d+>", "", l))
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


# ====================================================================== servicio y API HTTP
FUENTES = {"fortigate": FortiGate, "dc": Controladores, "ad": ActiveDirectory, "linux": Linux, "bitdefender": Bitdefender, "entra": Entra, "syslog": Syslog}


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

    def estado(self):
        return {"ok": True, "version": VERSION, "equipo": socket.gethostname(), "desde": self.inicio, "seq": self.flujo.seq,
                "ventana_horas": self.cfg.get("ventana_horas", 24), "fuentes": [f.estado for f in self.fuentes],
                "virustotal": bool(self.vt.key), "cuota": self.vt.cuota(), "vigilando": [], "consola": self.cfg.get("consola", {})}


def crear_manejador(srv, origenes):
    estaticos = {"/": ("index.html", "text/html; charset=utf-8"), "/index.html": ("index.html", "text/html; charset=utf-8"),
                 "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json"), "/sw.js": ("sw.js", "text/javascript; charset=utf-8"),
                 "/icono-192.png": ("img/icono-192.png", "image/png"), "/icono-512.png": ("img/icono-512.png", "image/png"),
                 "/icono.svg": ("img/icono.svg", "image/svg+xml")}

    class M(BaseHTTPRequestHandler):
        server_version = f"sauron/{VERSION}"

        def log_message(self, *a):
            pass

        def _origen(self):
            if (self.headers.get("Host") or "").split(":")[0] not in ("127.0.0.1", "localhost"):
                return None  # DNS rebinding
            o = self.headers.get("Origin")
            if o is None:
                return "*"
            return o if (o in origenes or re.sub(r":\d+$", "", o) in origenes) else None

        def _cors(self, o):
            if o and o != "*":
                self.send_header("Access-Control-Allow-Origin", o)
                self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Access-Control-Allow-Private-Network", "true")

        def _enviar(self, codigo, datos, tipo, o):
            self.send_response(codigo)
            self._cors(o)
            self.send_header("Content-Type", tipo)
            self.send_header("Content-Length", str(len(datos)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(datos)

        def _json(self, codigo, obj, o):
            self._enviar(codigo, json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8"), "application/json; charset=utf-8", o)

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
    http = ThreadingHTTPServer(("127.0.0.1", puerto), crear_manejador(srv, origenes))
    log(f"SAURON {VERSION} en http://127.0.0.1:{puerto}/ · fuentes: {', '.join(f.nombre for f in srv.fuentes) or 'ninguna'}"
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
