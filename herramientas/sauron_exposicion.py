"""SAURON — exposición real a las alertas del CSIRT Nacional.

El cruce del CSIRT dice «este producto lo tenemos». Este módulo responde lo que importa: ¿estamos expuestos con la
versión que tenemos?, ¿en qué equipos? y ¿qué hay que hacer? Compara la versión instalada en cada equipo con la
versión que corrige cada CVE, según las fuentes oficiales:

- Linux (Debian): el tracker de seguridad de Debian (security-tracker.debian.org), por CVE y por versión de Debian.
  Para el kernel cuenta el que está EN USO (uname), no el instalado: sin reiniciar, el parche no rige.
- Windows y Microsoft: la API CVRF del MSRC (api.msrc.microsoft.com), con la build corregida de cada versión de
  Windows, la versión corregida de .NET Framework y de SQL Server.
  - Servidores: build y revisión reales, .NET, SQL Server y reinicio pendiente, leídos por WinRM (solo lectura).
  - PC: última versión que informaron a Entra ID. Puede ir atrasada unos días: se muestra como tal.
- Productos fuera de soporte: si Microsoft ya no publica la corrección para esa versión, no hay parche posible.

Solo lectura. Las credenciales son las mismas del colector de los DC; un equipo que las rechaza no se reintenta en
24 h (la política de bloqueo es de 5 intentos).
"""
import json
import os
import re
import socket
import threading
import time
import urllib.request

log = print
ahora = time.time
UA = "SAURON (cruce de vulnerabilidades con fuentes oficiales)"
MESES = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def mes_msrc(ts):
    t = time.localtime(ts)
    return f"{t.tm_year}-{MESES[t.tm_mon - 1]}"

# --------------------------------------------------------------------------- versiones de Debian (algoritmo de dpkg)


def _orden(c):
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _cmp_parte(a, b):
    while a or b:
        na = re.match(r"^[^\d]*", a).group(0)
        nb = re.match(r"^[^\d]*", b).group(0)
        for i in range(max(len(na), len(nb))):
            x = _orden(na[i]) if i < len(na) else 0
            y = _orden(nb[i]) if i < len(nb) else 0
            if x != y:
                return -1 if x < y else 1
        a, b = a[len(na):], b[len(nb):]
        da = re.match(r"^\d*", a).group(0)
        db = re.match(r"^\d*", b).group(0)
        x, y = int(da or 0), int(db or 0)
        if x != y:
            return -1 if x < y else 1
        a, b = a[len(da):], b[len(db):]
    return 0


def cmp_debian(a, b):
    """Compara dos versiones de paquetes Debian como lo hace dpkg: -1, 0 o 1."""
    def partes(v):
        v = v.strip()
        ep, _, r = v.partition(":") if ":" in v else ("0", "", v)
        up, _, rev = r.rpartition("-") if "-" in r else (r, "", "0")
        return int(ep or 0), up, rev
    ea, ua, ra = partes(a)
    eb, ub, rb = partes(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _cmp_parte(ua, ub) or _cmp_parte(ra, rb)


def linea_net(v):
    """4.8.4813.0 -> «4.8»; 4.8.9366.0 -> «4.8.1» (la 4.8.1 numera sus archivos desde 9000); 4.7.4152.0 -> «4.7»."""
    p = [int(n) for n in re.findall(r"\d+", v or "")] + [0, 0, 0]
    return f"{p[0]}.{p[1]}" + (".1" if p[0] == 4 and p[1] == 8 and p[2] >= 9000 else "")


def cmp_puntos(a, b):
    """Compara versiones con puntos (10.0.26100.7171, 4.8.4813.0, 17.0.5065.9)."""
    x = [int(n) for n in re.findall(r"\d+", a or "")]
    y = [int(n) for n in re.findall(r"\d+", b or "")]
    return (x > y) - (x < y)


# --------------------------------------------------------------------------- Windows: versión de cada build
PRODUCTO_CLIENTE = {"14393": "Windows 10 Version 1607", "17763": "Windows 10 Version 1809", "19044": "Windows 10 Version 21H2",
                    "19045": "Windows 10 Version 22H2", "22000": "Windows 11 Version 21H2", "22621": "Windows 11 Version 22H2",
                    "22631": "Windows 11 Version 23H2", "26100": "Windows 11 Version 24H2", "26200": "Windows 11 Version 25H2",
                    "26300": "Windows 11 Version 26H2", "28000": "Windows 11 version 26H1"}
PRODUCTO_SERVIDOR = {"9200": "Windows Server 2012", "9600": "Windows Server 2012 R2", "14393": "Windows Server 2016",
                     "17763": "Windows Server 2019", "20348": "Windows Server 2022", "26100": "Windows Server 2025"}
SQL_MAYOR = {"11": "SQL Server 2012", "12": "SQL Server 2014", "13": "SQL Server 2016", "14": "SQL Server 2017", "15": "SQL Server 2019",
             "16": "SQL Server 2022", "17": "SQL Server 2025"}
# Fin de soporte (Microsoft Lifecycle). Se muestra como contexto; la prueba de «sin parche» es que el boletín ya no lo trae.
FIN_SOPORTE = {"Windows Server 2012": "10-10-2023 (ESU hasta 13-10-2026)", "Windows Server 2012 R2": "10-10-2023 (ESU hasta 13-10-2026)",
               "Windows Server 2016": "12-01-2027", "Windows 10 Version 22H2": "14-10-2025 (luego solo con ESU)",
               "Windows 11 Version 21H2": "08-10-2024", "Windows 11 Version 22H2": "14-10-2025", "SQL Server 2016": "14-07-2026",
               "SQL Server 2014": "09-07-2024", "SQL Server 2012": "12-07-2022"}
WIN10_ULTIMA_GRATIS = 6466  # 19045.6456 (oct-2025) y su corrección fuera de banda .6466: lo último sin ESU

PS_WIN = r"""
# SAURON-COLECTOR (nivel de parche, solo lectura)
$ErrorActionPreference = 'SilentlyContinue'
$k = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$os = Get-CimInstance Win32_OperatingSystem
$boot = if ($os) { $os.LastBootUpTime } else { $e = Get-WinEvent -FilterHashtable @{LogName='System'; Id=12; ProviderName='Microsoft-Windows-Kernel-General'} -MaxEvents 1; if ($e) { $e.TimeCreated } }
$hf = try { @(Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 12 | ForEach-Object { "$($_.HotFixID)|$($_.InstalledOn.ToString('yyyy-MM-dd'))" }) } catch { @() }  # en los DC Get-HotFix corta el script con «Access denied»
$pend = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
$sql = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\MSSQL*\Setup' | ForEach-Object { "$($_.Edition)|$($_.PatchLevel)|$($_.PSParentPath -replace '.*\\','')" })
$net = (Get-Item "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\mscorlib.dll").VersionInfo.FileVersion
$iis = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\W3SVC'
@{ producto = $k.ProductName; build = "$($k.CurrentBuildNumber).$($k.UBR)"; version = $k.DisplayVersion; arranque = $(if ($boot) { $boot.ToString('yyyy-MM-dd HH:mm') } else { '' });
   kb = $hf; reinicio = $pend; sql = $sql; net = $(if ($net) { ($net -split ' ')[0] } else { '' }); iis = $(if ($iis) { 'instalado' } else { '' }) } | ConvertTo-Json -Compress
"""


class Exposicion(threading.Thread):
    def __init__(self, srv, cfg, casa, ps_remoto):
        super().__init__(daemon=True, name="exposicion")
        self.srv, self.cfg = srv, cfg or {}
        self.ps = ps_remoto
        self.dir = os.path.join(casa, "estado", "exposicion")
        os.makedirs(self.dir, exist_ok=True)
        self.archivo = os.path.join(self.dir, "estado.json")
        self.msrc = {}  # boletines del MSRC resumidos: en memoria y en un archivo por mes
        self.est = {"debian": {}, "windows": {}, "rechazos": {}, "pcs": {}, "pcs_t": 0, "win_t": 0, "res": {}}
        if os.path.exists(self.archivo):
            try:
                with open(self.archivo, encoding="utf-8") as fh:
                    self.est.update(json.load(fh))
            except (OSError, ValueError):
                pass
        self.forzar = threading.Event()
        self.publicar()

    # ------------------------------------------------------------------ utilidades
    def _get(self, url, json_=False, timeout=60):
        h = {"User-Agent": UA}
        if json_:
            h["Accept"] = "application/json"
        with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=timeout) as x:
            b = x.read()
        return json.loads(b) if json_ else b.decode("utf-8", "replace")

    def guardar(self):
        tmp = self.archivo + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.est, fh, ensure_ascii=False)
        os.replace(tmp, self.archivo)

    def publicar(self):
        self.srv.inventario["exposicion"] = {"calculado": self.est.get("calculado"), "alertas": self.est.get("res", {}),
                                             "pcs_leido": self.est.get("pcs_t") or None, "win_leido": self.est.get("win_t") or None}

    # ------------------------------------------------------------------ Debian
    def debian(self, cve):
        """{paquete fuente: {release: versión corregida | None (sin corrección aún) | "no-afectado"}} (caché de 12 h)."""
        c = self.est["debian"].get(cve)
        if c and ahora() - c["t"] < 12 * 3600:
            return c["d"]
        import html as _h
        try:
            t = self._get(f"https://security-tracker.debian.org/tracker/{cve}", timeout=40)
        except Exception as e:
            log(f"Exposición: tracker de Debian sin respuesta para {cve} ({e})")
            return c["d"] if c else None
        d = {}
        # tabla «Package | Type | Release | Fixed Version | ...»: la versión que corrige en cada release
        for fila in re.findall(r"<tr>(.*?)</tr>", t, re.S):
            celdas = [_h.unescape(re.sub(r"<[^>]+>", "", x)).strip() for x in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", fila, re.S)]
            if len(celdas) >= 4 and celdas[1] == "source" and celdas[2] and not celdas[2].startswith("("):
                fix = celdas[3]
                d.setdefault(celdas[0], {})[celdas[2]] = None if fix in ("", "(unfixed)") else ("no-afectado" if fix == "(not affected)" else fix)
        # releases «vulnerable» sin fila de corrección: todavía sin parche en Debian
        paquete = None
        for fila in re.findall(r"<tr>(.*?)</tr>", t, re.S):
            celdas = [_h.unescape(re.sub(r"<[^>]+>", "", x)).strip() for x in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", fila, re.S)]
            if len(celdas) == 4 and celdas[0] and celdas[0] != "Source Package":
                paquete = celdas[0].replace(" (PTS)", "")
            if len(celdas) == 4 and paquete and celdas[3] in ("vulnerable", "fixed", "not affected"):
                rel = celdas[1].replace(" (security)", "")
                d.setdefault(paquete, {}).setdefault(rel, None if celdas[3] == "vulnerable" else "no-afectado")
        self.est["debian"][cve] = {"t": ahora(), "d": d}
        return d

    # ------------------------------------------------------------------ MSRC
    def msrc_mes(self, mes):
        """Resumen de un boletín mensual del MSRC: {cve: [[producto, build, kb, subtipo]]} solo de lo que nos sirve."""
        c = self.msrc.get(mes)
        if c is None:
            try:
                with open(os.path.join(self.dir, f"msrc_{mes}.json"), encoding="utf-8") as fh:
                    c = self.msrc[mes] = json.load(fh)
            except (OSError, ValueError):
                c = None
        if c and (ahora() - c["t"] < 7 * 86400 or c.get("cerrado")):
            return c["d"]
        try:
            doc = self._get(f"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{mes}", json_=True, timeout=180)
        except Exception as e:
            log(f"Exposición: MSRC {mes} sin respuesta ({e})")
            return c["d"] if c else None
        prod = {}

        def rama(b):
            for x in b.get("Branch", []) or []:
                rama(x)
            for p in b.get("FullProductName", []) or []:
                prod[p["ProductID"]] = p["Value"]
        rama(doc.get("ProductTree") or {})
        for p in (doc.get("ProductTree") or {}).get("FullProductName", []) or []:
            prod[p["ProductID"]] = p["Value"]
        util = re.compile(r"Windows (10|11|Server)|\.NET Framework|SQL Server|Office|Microsoft 365 Apps|Exchange Server|SharePoint")
        d, explotadas = {}, []
        for v in doc.get("Vulnerability", []) or []:
            cve = v.get("CVE")
            if any("Exploited:Yes" in str((t.get("Description") or {}).get("Value", "")) for t in v.get("Threats", []) or []):
                explotadas.append(cve)
            filas = set()
            for r in v.get("Remediations", []) or []:
                fb = r.get("FixedBuild")
                kb = str((r.get("Description") or {}).get("Value") or "")
                for pid in r.get("ProductID", []) or []:
                    n = prod.get(pid, "")
                    if not util.search(n) or "ARM64" in n or "32-bit" in n:
                        continue
                    filas.add((n, fb or "", kb if kb.isdigit() else "", str(r.get("SubType") or "")))
            if filas:
                d[cve] = sorted(filas)
        anio, nombre = mes.split("-")
        hoy = time.localtime()
        cerrado = (hoy.tm_year, hoy.tm_mon) > (int(anio), MESES.index(nombre) + 1)
        self.msrc[mes] = {"t": ahora(), "d": d, "explotadas": explotadas, "cerrado": cerrado}
        try:
            with open(os.path.join(self.dir, f"msrc_{mes}.json"), "w", encoding="utf-8") as fh:
                json.dump(self.msrc[mes], fh)
        except OSError:
            pass
        return d

    def msrc_cves(self, cves, ts):
        """Reúne lo del MSRC para los CVE de una alerta: busca en el boletín del mes de la alerta y en el anterior."""
        out, explot = {}, set()
        meses = [mes_msrc(ts or ahora()), mes_msrc((ts or ahora()) - 25 * 86400)]
        for mes in dict.fromkeys(meses):
            d = self.msrc_mes(mes)
            if not d:
                continue
            explot.update(self.msrc[mes].get("explotadas", []))
            for c in cves:
                if c in d:
                    out.setdefault(c, []).extend(d[c])
        return out, explot

    # ------------------------------------------------------------------ inventario Windows
    def _equipos_ad(self):
        inv = self.srv.fichas.get("ad") or {}
        return inv.get("equipos") or [], inv.get("dominio") or ""

    def leer_servidores(self):
        """Build, revisión, .NET, SQL y reinicio pendiente de cada servidor Windows activo (cada 6 h)."""
        import winrm
        eq, dominio = self._equipos_ad()
        dc = (self.srv.cfg.get("fuentes") or {}).get("dc") or {}
        if not dc.get("usuario"):
            return
        u, p = self.srv.secretos.obtener(dc["usuario"]), self.srv.secretos.obtener(dc["clave"])
        # equipos apagados por diseño (config «exposicion.apagados»): no se leen ni se listan como «sin dato»
        apagados = {x.upper() for x in ((self.srv.cfg.get("exposicion") or {}).get("apagados") or [])}
        for n in [n for n in self.est["windows"] if n.upper() in apagados]:
            self.est["windows"].pop(n, None)
        servidores = [e for e in eq if "server" in (e.get("so") or "").lower() and not (int(e.get("uac") or 0) & 2)
                      and ahora() - float(e.get("ultimo") or 0) < 30 * 86400 and e["nombre"].upper() not in apagados]
        for e in servidores:
            n = e["nombre"]
            if ahora() - self.est["rechazos"].get(n, 0) < 86400:
                continue
            destino = f"{n}.{dominio}" if dominio else n
            try:
                socket.getaddrinfo(destino, 5985)
            except OSError:
                destino = n
            try:
                o, err, rc = self.ps(destino, u, p, PS_WIN, 80)
                j = json.loads(o.decode("utf-8-sig", "replace").strip() or "{}")
                j["leido"] = ahora()
                j["so"] = e.get("so")
                self.est["windows"][n] = j
            except Exception as ex:
                m = str(ex)
                if "5985" in m and ("ConnectTimeout" in m or "Max retries" in m or "refused" in m.lower()):
                    m = "No responde por WinRM (puerto 5985): sin lectura del nivel de parche."
                if any(x in m for x in ("credentials were rejected", "Failed to authenticate", "logon failure")):
                    self.est["rechazos"][n] = ahora()
                    m = "credenciales rechazadas (no se reintenta en 24 h)"
                prev = self.est["windows"].get(n) or {}
                prev.update(error=m[:160], so=e.get("so"))
                self.est["windows"][n] = prev
        self.est["win_t"] = ahora()

    def leer_pcs(self):
        """Última versión de Windows que cada equipo informó a Entra ID (Graph /devices, permiso Device.Read.All)."""
        ent = next((f for f in self.srv.fuentes if f.fid == "entra"), None)
        if not ent or not getattr(ent, "tenant", None):
            return
        url = ("https://graph.microsoft.com/v1.0/devices?$top=999&$select=displayName,operatingSystem,operatingSystemVersion,"
               "approximateLastSignInDateTime,trustType,accountEnabled")
        pcs = {}
        while url:
            r = urllib.request.Request(url, headers={"Authorization": "Bearer " + ent.token()})
            with urllib.request.urlopen(r, timeout=60) as x:
                j = json.load(x)
            for d in j.get("value", []):
                n = (d.get("displayName") or "").upper()
                v = d.get("operatingSystemVersion") or ""
                if not n or not v.startswith("10.0.") or not d.get("accountEnabled", True):
                    continue
                if n not in pcs or (d.get("approximateLastSignInDateTime") or "") > pcs[n]["visto"]:
                    pcs[n] = {"v": v, "visto": d.get("approximateLastSignInDateTime") or "", "tipo": d.get("trustType") or ""}
            url = j.get("@odata.nextLink")
        self.est["pcs"] = pcs
        self.est["pcs_t"] = ahora()

    # ------------------------------------------------------------------ evaluación
    def evaluar_linux(self, a):
        """Cada CVE de la alerta contra el tracker de Debian y lo instalado en cada servidor."""
        inv = self.srv.fichas.get("linux_paquetes") or {}
        if not inv:
            return []
        items = []
        for c in [x["id"] for x in (a.get("cves") or [])][:25]:
            d = self.debian(c)
            if not d:
                continue
            for srv, x in inv.items():
                rel = x.get("codename") or ""
                for fuente, rels in d.items():
                    tiene = x.get("kernel_version") if fuente == "linux" else (x.get("src") or {}).get(fuente)
                    if not tiene or rel not in rels:
                        continue
                    fix = rels[rel]
                    comp = "kernel en uso" if fuente == "linux" else fuente
                    externo = re.search(r"\+deb(sury|\w*org)", tiene or "")
                    if externo:
                        # paquete de un repositorio externo (p. ej. Sury para PHP): Debian no lo cubre.
                        # Se compara la versión original del programa con la que la alerta indica como corregida.
                        est, fix, nota = self._externo(a, tiene, fuente)
                        items.append({"grupo": "Servidores Linux", "equipo": srv, "ip": x.get("ip"), "componente": f"{comp} (repositorio externo)",
                                      "cve": c, "tenemos": tiene, "corrige": fix, "estado": est, "nota": nota,
                                      "accion": f"{srv}: actualizar {fuente} desde su repositorio externo a {fix} o superior." if est == "vulnerable" else ""})
                        continue
                    if fix == "no-afectado":
                        est = "protegido"
                        nota = "Debian indica que esta versión no está afectada."
                    elif fix is None:
                        est = "sin_parche"
                        nota = f"Debian {rel} todavía no publica la corrección: SAURON lo revisa cada 12 h."
                    elif cmp_debian(tiene, fix) >= 0:
                        est = "protegido"
                        nota = ""
                    else:
                        est = "vulnerable"
                        nota = ("Hay un kernel más nuevo instalado o disponible: falta actualizar y reiniciar." if fuente == "linux"
                                else "Falta actualizar el paquete.")
                    items.append({"grupo": "Servidores Linux", "equipo": srv, "ip": x.get("ip"), "componente": comp, "cve": c,
                                  "tenemos": tiene, "corrige": fix if fix not in (None, "no-afectado") else "", "estado": est, "nota": nota,
                                  "accion": self._accion_linux(srv, fuente, est, x)})
        return self._fusionar(items)

    @staticmethod
    def _externo(a, tiene, fuente):
        """Versión original (8.2.36) frente a la que la alerta da como corregida para esa rama (8.2.37)."""
        up = re.sub(r"^\d+:", "", tiene).split("-")[0].split("+")[0]
        rama = ".".join(up.split(".")[:2])
        texto = " ".join(f"{p.get('p', '')} {p.get('v', '')}" for p in a.get("productos") or [])
        cand = sorted({v for v in re.findall(r"\b(" + re.escape(rama) + r"\.\d+)\b", texto)}, key=lambda v: [int(n) for n in v.split(".")])
        if not cand:
            return "sin_dato", "", "Viene de un repositorio externo y la alerta no indica la versión corregida de esta rama."
        fix = cand[-1]
        if cmp_puntos(up, fix) >= 0:
            return "protegido", fix, f"Repositorio externo: la versión {up} ya incluye la corrección ({fix})."
        return "vulnerable", fix, f"Repositorio externo: tiene {up} y la alerta indica {fix} como corregida."

    @staticmethod
    def _accion_linux(srv, fuente, est, x):
        if est != "vulnerable":
            return ""
        if fuente == "linux":
            return f"{srv}: sudo apt update && sudo apt full-upgrade (instala el kernel corregido) y reiniciar en una ventana acordada."
        bins = sorted(b for b in (x.get("pk") or {}) if b.startswith(fuente) or b == fuente)[:4]
        return f"{srv}: sudo apt update && sudo apt install --only-upgrade {' '.join(bins) or fuente}."

    @staticmethod
    def _fusionar(items):
        """Un equipo y componente por fila (con todos sus CVE), quedándose con el peor estado y la mayor versión exigida."""
        peor = {"vulnerable": 4, "sin_parche": 3, "reiniciar": 2, "sin_dato": 1, "protegido": 0}
        m = {}
        for i in items:
            k = (i["grupo"], i["equipo"], i["componente"])
            if k not in m:
                m[k] = dict(i, cves=[i["cve"]])
                continue
            x = m[k]
            x["cves"].append(i["cve"])
            if peor[i["estado"]] > peor[x["estado"]]:
                x.update(estado=i["estado"], nota=i["nota"], accion=i["accion"])
            if i.get("corrige"):
                cmpf = cmp_debian if x["grupo"].startswith("Servidores Linux") else cmp_puntos
                if not x.get("corrige") or cmpf(i["corrige"], x["corrige"]) > 0:
                    x["corrige"] = i["corrige"]
        out = list(m.values())
        for x in out:
            x.pop("cve", None)
            x["cves"] = sorted(set(x["cves"]))[:12]
        return out

    def evaluar_windows(self, a):
        cves = [x["id"] for x in (a.get("cves") or [])]
        ms, explot = self.msrc_cves(cves, a.get("ts"))
        if not ms:
            return [], None, set()
        # producto -> (build mínima corregida por CU, KB) | hotpatch
        req, hot, kbs, net_req, sql_req = {}, {}, {}, {}, {}
        presentes = set()
        for c, filas in ms.items():
            for n, fb, kb, st in filas:
                base = re.sub(r" for x64-based Systems| \(Server Core installation\)", "", n).strip()
                presentes.add(base)
                if re.match(r"10\.0\.\d+\.\d+$", fb or ""):
                    if "Hotpatch" in st:
                        hot.setdefault(base, set()).add(fb)
                    elif base not in req or cmp_puntos(fb, req[base]) > 0:
                        req[base], kbs[base] = fb, kb
                elif ".NET Framework" in n and fb:
                    so = re.search(r"on (Windows (?:Server \d{4}(?: R2)?|10 Version \w+|11 [Vv]ersion \w+))", n)
                    v4 = re.findall(r"4\.8\.\d+\.\d+|4\.7\.\d+\.\d+", fb)
                    for v in v4 if so else []:
                        k = (so.group(1), linea_net(v))
                        if k not in net_req or cmp_puntos(v, net_req[k][0]) > 0:
                            net_req[k] = (v, kb)
                elif "SQL Server" in n and re.match(r"\d+\.\d+\.\d+\.\d+$", fb or ""):
                    linea = "CU" if "(CU" in n else "GDR"
                    k = (fb.split(".")[0], linea)
                    if k not in sql_req or cmp_puntos(fb, sql_req[k][0]) > 0:
                        sql_req[k] = (fb, kb)
        windows_en_boletin = any(b.startswith("Windows") for b in presentes)
        items = []
        # servidores (dato real por WinRM)
        for n, w in self.est["windows"].items():
            so = w.get("so") or ""
            b = (w.get("build") or "").split(".")[0]
            prod = PRODUCTO_SERVIDOR.get(b) if "server" in so.lower() else PRODUCTO_CLIENTE.get(b)
            if not w.get("build"):
                items.append({"grupo": "Servidores Windows", "equipo": n, "componente": so, "tenemos": "", "corrige": "", "estado": "sin_dato",
                              "nota": w.get("error") or "Sin lectura del nivel de parche.", "accion": ""})
                continue
            tiene = "10.0." + w["build"]
            reinicio = bool(w.get("reinicio"))
            if windows_en_boletin and prod:
                if prod in req:
                    ok = cmp_puntos(tiene, req[prod]) >= 0 or tiene in hot.get(prod, set())
                    est = "protegido" if ok else "vulnerable"
                    nota = "" if ok else f"Falta la actualización acumulativa (KB{kbs.get(prod)})."
                    if ok and reinicio:
                        est, nota = "reiniciar", "Tiene un reinicio pendiente: hasta reiniciar, parte de los parches no rige."
                    items.append({"grupo": "Servidores Windows", "equipo": n, "componente": prod, "tenemos": tiene, "corrige": req[prod], "estado": est,
                                  "nota": nota, "accion": "" if est == "protegido" else (f"{n}: reiniciar." if est == "reiniciar" else f"{n}: instalar KB{kbs.get(prod)} y reiniciar.")})
                elif prod in FIN_SOPORTE or prod in ("Windows Server 2012", "Windows Server 2012 R2"):
                    items.append({"grupo": "Servidores Windows", "equipo": n, "componente": prod, "tenemos": tiene, "corrige": "", "estado": "sin_parche",
                                  "nota": f"Microsoft ya no publica parches para {prod} (fin de soporte: {FIN_SOPORTE.get(prod, 'vencido')}).",
                                  "accion": f"{n}: migrar a una versión con soporte; mientras tanto, aislarlo y abrir solo los puertos indispensables."})
            # .NET Framework (versión real de mscorlib)
            if net_req and w.get("net"):
                r = net_req.get((prod or "", linea_net(w["net"])))
                if r:
                    ok = cmp_puntos(w["net"], r[0]) >= 0
                    pend = not ok and reinicio
                    items.append({"grupo": "Servidores Windows", "equipo": n, "componente": ".NET Framework", "tenemos": w["net"], "corrige": r[0],
                                  "estado": "protegido" if ok else ("reiniciar" if pend else "vulnerable"),
                                  "nota": "" if ok else ("El parche está instalado pero falta reiniciar." if pend else f"Falta la actualización de .NET (KB{r[1]})."),
                                  "accion": "" if ok else (f"{n}: reiniciar." if pend else f"{n}: instalar KB{r[1]} y reiniciar.")})
                elif prod in ("Windows Server 2012", "Windows Server 2012 R2"):
                    items.append({"grupo": "Servidores Windows", "equipo": n, "componente": ".NET Framework", "tenemos": w["net"], "corrige": "",
                                  "estado": "sin_parche", "nota": f"No hay corrección de .NET para {prod}.", "accion": ""})
            # SQL Server
            if sql_req and w.get("sql"):
                for inst in w.get("sql") or []:
                    ed, ver, nombre = (inst.split("|") + ["", "", ""])[:3]
                    mayor = ver.split(".")[0] if ver else ""
                    if not mayor:
                        continue
                    producto = SQL_MAYOR.get(mayor, f"SQL Server {mayor}")
                    linea = "CU" if len(ver.split(".")) > 2 and int(ver.split(".")[2] or 0) >= 4000 else "GDR"
                    r = sql_req.get((mayor, linea)) or sql_req.get((mayor, "CU")) or sql_req.get((mayor, "GDR"))
                    if r:
                        ok = cmp_puntos(ver, r[0]) >= 0
                        items.append({"grupo": "SQL Server", "equipo": f"{n} · {nombre}", "componente": f"{producto} ({ed})", "tenemos": ver, "corrige": r[0],
                                      "estado": "protegido" if ok else "vulnerable", "nota": "" if ok else f"Falta la actualización de SQL Server (KB{r[1]}).",
                                      "accion": "" if ok else f"{n}: instalar KB{r[1]} en la instancia {nombre} (ventana de mantención)."})
                    elif mayor in ("11", "12", "13"):
                        items.append({"grupo": "SQL Server", "equipo": f"{n} · {nombre}", "componente": f"{producto} ({ed})", "tenemos": ver, "corrige": "",
                                      "estado": "sin_parche", "nota": f"{producto} está fuera de soporte desde el {FIN_SOPORTE.get(producto, '—')}: ya no recibe parches.",
                                      "accion": f"{n}: migrar la instancia {nombre} a una versión con soporte."})
        # PC (última versión informada a Entra ID)
        pcs = None
        if windows_en_boletin and self.est.get("pcs"):
            eq, _ = self._equipos_ad()
            activos = [e for e in eq if "server" not in (e.get("so") or "").lower() and not (int(e.get("uac") or 0) & 2)
                       and ahora() - float(e.get("ultimo") or 0) < 30 * 86400]
            pcs = {"total": len(activos), "al_dia": 0, "atrasados": [], "sin_soporte": [], "sin_dato": 0, "porque": {}}
            for e in activos:
                x = self.est["pcs"].get(e["nombre"].upper())
                m = re.match(r"10\.0\.(\d+)\.(\d+)", (x or {}).get("v", ""))
                if not m:
                    pcs["sin_dato"] += 1
                    continue
                b, r = m.group(1), int(m.group(2))
                prod = PRODUCTO_CLIENTE.get(b)
                txt = f"{e['nombre']} ({x['v']})"
                if b == "19045" and r <= WIN10_ULTIMA_GRATIS:
                    pcs["sin_soporte"].append(txt)
                    pcs["porque"]["Windows 10 sin ESU"] = pcs["porque"].get("Windows 10 sin ESU", 0) + 1
                elif not prod or prod not in req:
                    pcs["sin_soporte"].append(txt)
                    pcs["porque"][prod or f"build {b}"] = pcs["porque"].get(prod or f"build {b}", 0) + 1
                elif cmp_puntos(x["v"], req[prod]) >= 0 or x["v"] in hot.get(prod, set()):
                    pcs["al_dia"] += 1
                else:
                    pcs["atrasados"].append(txt)
            pcs["atrasados"] = sorted(pcs["atrasados"])
            pcs["sin_soporte"] = sorted(pcs["sin_soporte"])
            pcs["requerida"] = {p: f"{req[p]} (KB{kbs.get(p)})" for p in sorted(req) if p.startswith("Windows 1")}
        return items, pcs, explot & set(cves)

    def evaluar(self, a):
        items, pcs, explot = [], None, set()
        linux = any(x.get("nivel") == "instalado" or "linux" in (x.get("tec") or "").lower() for x in a.get("afecta") or [])
        try:
            if linux:
                items += self.evaluar_linux(a)
        except Exception as e:
            log(f"Exposición: Linux en {a['cod']}: {e}")
        try:
            w, pcs, explot = self.evaluar_windows(a)
            items += w
        except Exception as e:
            log(f"Exposición: Windows en {a['cod']}: {e}")
        cuenta = {}
        for i in items:
            cuenta[i["estado"]] = cuenta.get(i["estado"], 0) + 1
        expuestos = cuenta.get("vulnerable", 0) + cuenta.get("sin_parche", 0) + cuenta.get("reiniciar", 0)
        pcs_mal = (len(pcs["atrasados"]) + len(pcs["sin_soporte"])) if pcs else 0
        if not items and not pcs:
            estado = "sin_dato"
        elif expuestos or pcs_mal:
            estado = "expuesto"
        else:
            estado = "protegido"
        acciones = []
        for i in items:
            if i.get("accion") and i["accion"] not in acciones:
                acciones.append(i["accion"])
        if pcs and pcs["atrasados"]:
            acciones.append(f"PC: {len(pcs['atrasados'])} informan una versión anterior a la corregida. Forzar Windows Update (GPO o Intune) y revisar los que no se actualizan.")
        if pcs and pcs["porque"].get("Windows 10 sin ESU"):
            acciones.append(f"Windows 10: {pcs['porque']['Windows 10 sin ESU']} PC no reciben parches desde oct-2025. Comprar ESU o migrar a Windows 11.")
        return {"estado": estado, "cuenta": cuenta, "items": items, "pcs": pcs, "acciones": acciones[:30],
                "explotadas": sorted(explot), "calculado": ahora()}

    # ------------------------------------------------------------------ ciclo
    def ciclo(self):
        if ahora() - self.est.get("win_t", 0) > 6 * 3600:
            try:
                self.leer_servidores()
            except Exception as e:
                log(f"Exposición: servidores Windows: {e}")
        if ahora() - self.est.get("pcs_t", 0) > 6 * 3600:
            try:
                self.leer_pcs()
            except Exception as e:
                log(f"Exposición: PC de Entra ID: {e}")
        cs = self.srv.inventario.get("csirt") or {}
        res = {}
        for a in cs.get("alertas") or []:
            if a.get("tipo") != "Vulnerabilidad" or not a.get("afecta") or ahora() - (a.get("ts") or 0) > 90 * 86400:
                continue
            res[a["cod"]] = self.evaluar(a)
        self.est["res"] = res
        self.est["calculado"] = ahora()
        self.publicar()
        self.guardar()
        log(f"Exposición: {len(res)} alertas evaluadas; expuestas: {sum(1 for r in res.values() if r['estado'] == 'expuesto')}")

    def run(self):
        time.sleep(150)  # con el inventario del AD, los Linux y el CSIRT ya cargados
        cada = float(self.cfg.get("cada_min", 60)) * 60
        ultimo, vistas = 0, None
        while True:
            # recalcula cada hora, o apenas el CSIRT publica una alerta nueva que nos afecta
            cods = tuple(sorted(a["cod"] for a in (self.srv.inventario.get("csirt") or {}).get("alertas") or [] if a.get("afecta")))
            if ahora() - ultimo >= cada or cods != vistas or self.forzar.is_set():
                self.forzar.clear()
                try:
                    self.ciclo()
                except Exception as e:
                    log(f"Exposición: {e}")
                ultimo, vistas = ahora(), cods
            self.forzar.wait(300)
