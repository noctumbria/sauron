"""Puente local de VIGÍA hacia VirusTotal (API v3).

VirusTotal no permite consultas directas desde una página web (no envía cabeceras CORS)
y una API key no debe vivir dentro de una página. Este puente corre SOLO en tu equipo:

  - escucha únicamente en 127.0.0.1 y solo atiende a los orígenes permitidos;
  - guarda la key fuera del repositorio (variable VT_API_KEY o %USERPROFILE%\\.vigia\\virustotal.key);
  - envía a VirusTotal solo indicadores (IP, dominio, hash), nunca registros ni archivos;
  - respeta la cuota (por defecto la gratuita: 4 consultas por minuto y 500 por día);
  - guarda un caché local para no gastar cuota en lo ya consultado;
  - con --vigilar revisa una o más carpetas cada 20 s y consulta el hash de cada archivo nuevo.

Uso:
  python vigia_puente.py                         # pide la key la primera vez
  python vigia_puente.py --vigilar "C:\\Users\\yo\\Downloads"
  python vigia_puente.py --por-minuto 4 --por-dia 500 --puerto 8765

Solo biblioteca estándar de Python 3.8+.
"""
import argparse
import getpass
import hashlib
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "1.0"
CARPETA = os.path.join(os.path.expanduser("~"), ".vigia")
ARCH_KEY = os.path.join(CARPETA, "virustotal.key")
ARCH_CACHE = os.path.join(CARPETA, "cache_virustotal.json")
ORIGENES_BASE = ["https://noctumbria.github.io", "null", "http://127.0.0.1", "http://localhost"]

RE_HASH = re.compile(r"^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$", re.I)
RE_DOM = re.compile(r"^(?=.{3,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$", re.I)
RE_IP = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")


def log(msg):
    print(time.strftime("%H:%M:%S"), msg, flush=True)


# ------------------------------------------------------------------ key
def obtener_key():
    k = os.environ.get("VT_API_KEY", "").strip()
    if k:
        return k, "variable VT_API_KEY"
    if os.path.exists(ARCH_KEY):
        with open(ARCH_KEY, encoding="utf-8") as fh:
            k = fh.read().strip()
        if k:
            return k, ARCH_KEY
    print("No encontré una API key de VirusTotal.")
    print("Créala gratis en https://www.virustotal.com (tu perfil → API key). Usa una key PROPIA.")
    k = getpass.getpass("Pega tu API key (no se mostrará): ").strip()
    if not re.fullmatch(r"[a-f0-9]{64}", k):
        sys.exit("Eso no parece una API key de VirusTotal (64 caracteres hexadecimales).")
    if input(f"¿Guardarla en {ARCH_KEY} para la próxima vez? [s/N] ").strip().lower() == "s":
        os.makedirs(CARPETA, exist_ok=True)
        with open(ARCH_KEY, "w", encoding="utf-8") as fh:
            fh.write(k)
        log("Key guardada fuera del repositorio.")
    return k, "ingresada a mano"


# ------------------------------------------------------------------ cuota
class Cuota:
    def __init__(self, por_minuto, por_dia):
        self.por_minuto, self.por_dia = por_minuto, por_dia
        self.minuto, self.dia, self.dia_fecha = [], 0, time.strftime("%Y-%m-%d")
        self.lock = threading.Lock()

    def esperar_turno(self, max_espera=75):
        """Bloquea hasta que haya un cupo. Devuelve False si no lo hay a tiempo o se agotó el día."""
        fin = time.time() + max_espera
        while True:
            with self.lock:
                hoy = time.strftime("%Y-%m-%d")
                if hoy != self.dia_fecha:
                    self.dia_fecha, self.dia = hoy, 0
                if self.dia >= self.por_dia:
                    return False
                ahora = time.time()
                self.minuto = [t for t in self.minuto if ahora - t < 60]
                if len(self.minuto) < self.por_minuto:
                    self.minuto.append(ahora)
                    self.dia += 1
                    return True
                espera = 60 - (ahora - self.minuto[0]) + 0.2
            if time.time() + espera > fin:
                return False
            time.sleep(min(espera, 5))

    def estado(self):
        with self.lock:
            ahora = time.time()
            return {"por_minuto": self.por_minuto, "por_dia": self.por_dia,
                    "usadas_minuto": len([t for t in self.minuto if ahora - t < 60]), "usadas_dia": self.dia}


# ------------------------------------------------------------------ caché
class Cache:
    def __init__(self, ttl_h):
        self.ttl = ttl_h * 3600
        self.lock = threading.Lock()
        try:
            with open(ARCH_CACHE, encoding="utf-8") as fh:
                self.datos = json.load(fh)
        except (OSError, ValueError):
            self.datos = {}

    def get(self, clave):
        with self.lock:
            r = self.datos.get(clave)
        if r and time.time() - r.get("consultado", 0) < self.ttl:
            return dict(r, desde_cache=True)
        return None

    def put(self, clave, res):
        with self.lock:
            self.datos[clave] = res
            os.makedirs(CARPETA, exist_ok=True)
            tmp = ARCH_CACHE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self.datos, fh)
            os.replace(tmp, ARCH_CACHE)


# ------------------------------------------------------------------ VirusTotal
RUTAS = {"ip": ("ip_addresses", "ip-address"), "dominio": ("domains", "domain"), "hash": ("files", "file")}


def ip_publica(ip):
    m = RE_IP.match(ip)
    if not m:
        return False
    a, b, c, _ = (int(x) for x in m.groups())
    if any(int(x) > 255 for x in m.groups()):
        return False
    privada = (a in (0, 10, 127) or (a == 169 and b == 254) or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)
               or (a == 100 and 64 <= b <= 127) or a >= 224)
    documentacion = (a, b, c) in ((192, 0, 2), (198, 51, 100), (203, 0, 113))
    return not privada and not documentacion


def validar(tipo, valor):
    if tipo == "ip":
        return ip_publica(valor)
    if tipo == "dominio":
        return bool(RE_DOM.match(valor))
    if tipo == "hash":
        return bool(RE_HASH.match(valor))
    return False


def resumir(tipo, valor, cuerpo):
    a = (cuerpo.get("data") or {}).get("attributes") or {}
    st = a.get("last_analysis_stats") or {}
    res = a.get("last_analysis_results") or {}
    motores = sorted(
        [(v.get("engine_name") or k, v.get("result") or v.get("category")) for k, v in res.items() if v.get("category") == "malicious"],
        key=lambda x: x[0].lower())[:10]
    total = sum(int(st.get(k, 0)) for k in ("malicious", "suspicious", "harmless", "undetected"))
    out = {
        "tipo": tipo, "valor": valor, "encontrado": True,
        "malicioso": int(st.get("malicious", 0)), "sospechoso": int(st.get("suspicious", 0)),
        "inofensivo": int(st.get("harmless", 0)), "sin_deteccion": int(st.get("undetected", 0)), "total": total,
        "reputacion": a.get("reputation"), "etiquetas": (a.get("tags") or [])[:8],
        "motores": [f"{m}: {r}" for m, r in motores],
        "ultimo_analisis": a.get("last_analysis_date"),
        "enlace": f"https://www.virustotal.com/gui/{RUTAS[tipo][1]}/{urllib.parse.quote(valor)}",
        "consultado": time.time(),
    }
    if tipo == "ip":
        out.update(pais=a.get("country"), red=a.get("as_owner"), asn=a.get("asn"))
    elif tipo == "dominio":
        cats = a.get("categories") or {}
        out.update(categorias=sorted(set(cats.values()))[:5], registrador=a.get("registrar"), creado=a.get("creation_date"))
    else:
        ptc = a.get("popular_threat_classification") or {}
        out.update(nombre=a.get("meaningful_name") or (a.get("names") or [""])[0], tipo_archivo=a.get("type_description"),
                   tamano=a.get("size"), etiqueta_amenaza=ptc.get("suggested_threat_label"),
                   primera_vez=a.get("first_submission_date"))
    return out


class ClienteVT:
    def __init__(self, key, base, cuota, cache):
        self.key, self.base, self.cuota, self.cache = key, base.rstrip("/"), cuota, cache

    def consultar(self, tipo, valor, fresco=False):
        valor = valor.strip().lower()
        if not validar(tipo, valor):
            return 400, {"error": "indicador no consultable (privado, de documentación o mal formado)", "tipo": tipo, "valor": valor}
        clave = f"{tipo}:{valor}"
        if not fresco:
            c = self.cache.get(clave)
            if c:
                return 200, c
        if not self.cuota.esperar_turno():
            return 429, {"error": "cuota de VirusTotal agotada por ahora; reintenta más tarde", "cuota": self.cuota.estado()}
        url = f"{self.base}/{RUTAS[tipo][0]}/{urllib.parse.quote(valor, safe='')}"
        req = urllib.request.Request(url, headers={"x-apikey": self.key, "accept": "application/json",
                                                   "user-agent": f"vigia-puente/{VERSION}"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                res = resumir(tipo, valor, json.load(r))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                res = {"tipo": tipo, "valor": valor, "encontrado": False, "consultado": time.time(),
                       "enlace": f"https://www.virustotal.com/gui/{RUTAS[tipo][1]}/{urllib.parse.quote(valor)}"}
            elif e.code == 401:
                return 401, {"error": "VirusTotal rechazó la API key (revísala o genera una nueva)"}
            elif e.code == 429:
                return 429, {"error": "VirusTotal dice que se agotó la cuota de la key"}
            else:
                return 502, {"error": f"VirusTotal respondió {e.code}"}
        except (urllib.error.URLError, socket.timeout, OSError) as e:
            return 502, {"error": f"No se pudo llegar a VirusTotal: {e}"}
        self.cache.put(clave, res)
        return 200, dict(res, desde_cache=False)


# ------------------------------------------------------------------ vigilancia de carpetas
class Vigilante(threading.Thread):
    def __init__(self, carpetas, cliente, recursivo):
        super().__init__(daemon=True)
        self.carpetas, self.cliente, self.recursivo = carpetas, cliente, recursivo
        self.vistos, self.resultados, self.lock = {}, [], threading.Lock()

    def archivos(self):
        for c in self.carpetas:
            if self.recursivo:
                for raiz, _, nombres in os.walk(c):
                    for n in nombres:
                        yield os.path.join(raiz, n)
            else:
                for e in os.scandir(c):
                    if e.is_file():
                        yield e.path

    def run(self):
        primera = True
        while True:
            for ruta in self.archivos():
                try:
                    st = os.stat(ruta)
                except OSError:
                    continue
                firma = (st.st_size, int(st.st_mtime))
                if self.vistos.get(ruta) == firma:
                    continue
                self.vistos[ruta] = firma
                if primera:  # lo que ya estaba se registra sin consultar; se vigila lo nuevo
                    continue
                if time.time() - st.st_mtime < 3:  # puede estar copiándose
                    self.vistos.pop(ruta, None)
                    continue
                h = hashlib.sha256()
                try:
                    with open(ruta, "rb") as fh:
                        for bloque in iter(lambda: fh.read(1 << 20), b""):
                            h.update(bloque)
                except OSError:
                    continue
                sha = h.hexdigest()
                codigo, res = self.cliente.consultar("hash", sha)
                item = {"ruta": ruta, "nombre": os.path.basename(ruta), "sha256": sha, "tamano": st.st_size,
                        "detectado": time.time(), "equipo": socket.gethostname(), "resultado": res if codigo == 200 else None,
                        "error": None if codigo == 200 else res.get("error")}
                with self.lock:
                    self.resultados.insert(0, item)
                    del self.resultados[500:]
                mal = (res or {}).get("malicioso", 0) if codigo == 200 else 0
                log(f"{'¡ALERTA! ' if mal else ''}{item['nombre']}: " +
                    (f"{mal}/{res.get('total', 0)} motores lo marcan" if codigo == 200 and res.get("encontrado")
                     else "sin registros en VirusTotal" if codigo == 200 else item["error"]))
            primera = False
            time.sleep(20)

    def lista(self):
        with self.lock:
            return list(self.resultados)


# ------------------------------------------------------------------ HTTP
def crear_manejador(cliente, cuota, vigilante, origenes, inicio):
    class Manejador(BaseHTTPRequestHandler):
        server_version = f"vigia-puente/{VERSION}"

        def log_message(self, *a):  # silencio: nada de URLs ni datos en la consola
            pass

        def _origen_ok(self):
            host = (self.headers.get("Host") or "").split(":")[0]
            if host not in ("127.0.0.1", "localhost"):  # evita DNS rebinding
                return None
            o = self.headers.get("Origin")
            if o is None:
                return "*"  # herramientas locales (curl, scripts)
            base = re.sub(r":\d+$", "", o)
            return o if (o in origenes or base in origenes) else None

        def _cors(self, origen):
            if origen and origen != "*":
                self.send_header("Access-Control-Allow-Origin", origen)
                self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Access-Control-Allow-Private-Network", "true")
            self.send_header("Access-Control-Max-Age", "600")

        def _json(self, codigo, obj, origen):
            datos = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(codigo)
            self._cors(origen)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(datos)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(datos)

        def do_OPTIONS(self):
            origen = self._origen_ok()
            self.send_response(204 if origen else 403)
            if origen:
                self._cors(origen)
            self.end_headers()

        def do_GET(self):
            origen = self._origen_ok()
            if not origen:
                return self._json(403, {"error": "origen no permitido"}, None)
            u = urllib.parse.urlparse(self.path)
            q = urllib.parse.parse_qs(u.query)
            partes = [urllib.parse.unquote(p) for p in u.path.strip("/").split("/")]
            if partes == ["estado"]:
                return self._json(200, {"ok": True, "version": VERSION, "cuota": cuota.estado(), "desde": inicio,
                                        "vigilando": vigilante.carpetas if vigilante else [],
                                        "equipo": socket.gethostname()}, origen)
            if partes == ["vigilancia"]:
                return self._json(200, {"carpetas": vigilante.carpetas if vigilante else [],
                                        "archivos": vigilante.lista() if vigilante else []}, origen)
            if len(partes) == 3 and partes[0] == "vt" and partes[1] in RUTAS:
                codigo, res = cliente.consultar(partes[1], partes[2], fresco=q.get("fresco") == ["1"])
                return self._json(codigo, res, origen)
            return self._json(404, {"error": "ruta desconocida"}, origen)

    return Manejador


def main():
    try:  # acentos legibles aunque la salida vaya a un archivo
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    ap = argparse.ArgumentParser(description="Puente local de VIGÍA hacia VirusTotal")
    ap.add_argument("--puerto", type=int, default=8765)
    ap.add_argument("--por-minuto", type=int, default=4, help="consultas por minuto (API gratuita: 4)")
    ap.add_argument("--por-dia", type=int, default=500, help="consultas por día (API gratuita: 500)")
    ap.add_argument("--cache-horas", type=float, default=24)
    ap.add_argument("--vigilar", action="append", default=[], help="carpeta a vigilar (se puede repetir)")
    ap.add_argument("--recursivo", action="store_true", help="vigilar también las subcarpetas")
    ap.add_argument("--origen", action="append", default=[], help="origen web adicional permitido")
    ap.add_argument("--vt-base", default="https://www.virustotal.com/api/v3", help=argparse.SUPPRESS)  # para pruebas
    a = ap.parse_args()

    key, de_donde = obtener_key()
    cuota = Cuota(a.por_minuto, a.por_dia)
    cliente = ClienteVT(key, a.vt_base, cuota, Cache(a.cache_horas))
    carpetas = [os.path.abspath(c) for c in a.vigilar if os.path.isdir(c)]
    for c in a.vigilar:
        if not os.path.isdir(c):
            log(f"No existe la carpeta {c}; no se vigila.")
    vigilante = Vigilante(carpetas, cliente, a.recursivo) if carpetas else None
    if vigilante:
        vigilante.start()
    origenes = ORIGENES_BASE + a.origen
    srv = ThreadingHTTPServer(("127.0.0.1", a.puerto),
                              crear_manejador(cliente, cuota, vigilante, origenes, time.time()))
    log(f"Puente VIGÍA {VERSION} escuchando en http://127.0.0.1:{a.puerto}  (key: {de_donde})")
    log(f"Cuota: {a.por_minuto}/min, {a.por_dia}/día · caché {a.cache_horas:g} h en {ARCH_CACHE}")
    if carpetas:
        log("Vigilando: " + "; ".join(carpetas))
    log("Deja esta ventana abierta mientras uses VIGÍA. Ctrl+C para cerrar.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        log("Puente cerrado.")


if __name__ == "__main__":
    main()
