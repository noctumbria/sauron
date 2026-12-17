"""SAURON — señuelos (deception), al estilo de TraceBit.

Servicios trampa que ningún usuario ni sistema legítimo usa. Cualquier conexión es reconocimiento o un ataque en
curso, sin falsos positivos: el atacante (persona o agente de IA) se delata apenas toca uno.

- Puertos trampa (FTP, Telnet, SMB, SQL Server, MySQL, RDP, VNC y un panel web) que responden lo justo para
  parecer reales y registran quién se conectó y qué escribió.
- Trampa de tiempo (tarpit): las conexiones quedan abiertas recibiendo bytes muy de a poco, y el panel web ofrece
  un laberinto infinito de páginas lentas. Un agente de IA automatizado se queda «jugando» ahí mientras SAURON
  avisa y la defensa actúa.
- Credenciales trampa: el panel deja ver, a propósito, un archivo de respaldo con cuentas que no existen
  (consola.cuentasTrampa del config). Si después alguien intenta usar una de esas cuentas contra el dominio,
  la VPN o Microsoft 365, el detector de señuelos lo marca como crítico.

Las contraseñas que escribe el atacante no se guardan: solo el usuario y el largo de la clave.
"""
import collections
import html
import random
import socket
import threading
import time

log = print
ahora = time.time

SERVICIOS = {21: "ftp", 23: "telnet", 445: "smb", 1433: "mssql", 3306: "mysql", 3389: "rdp", 5900: "vnc", 8888: "panel"}
BANNER = {
    "ftp": b"220 LIMSRV-RESPALDO FTP server (vsFTPd 3.0.3) ready.\r\n",
    "telnet": b"\r\nUbuntu 20.04.6 LTS\r\nrespaldo01 login: ",
    "mysql": b"J\x00\x00\x00\n5.7.42-log\x00\x08\x00\x00\x00 :3o@xL!\x00\xff\xf7!\x02\x00\x7f\x80\x15\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00 y_#nK4&;x\x00mysql_native_password\x00",
    "vnc": b"RFB 003.008\n",
}


def imprimible(b, n=300):
    return "".join(ch if 32 <= ord(ch) < 127 else "·" for ch in b[:n].decode("latin-1"))


class Senuelos:
    def __init__(self, cfg, cuentas_trampa, desplazamiento=20000):
        self.cfg = cfg or {}
        self.cola = collections.deque(maxlen=20000)
        self.cuentas = list(cuentas_trampa or [])[:4] or ["svc-respaldo", "sql_svc_old"]
        self.desp = int(self.cfg.get("desplazamiento", desplazamiento))  # sin root se escucha en 20000+puerto; Docker publica el puerto real
        self.maximo = int(self.cfg.get("max_conexiones", 150))
        self.ignorar = set(self.cfg.get("ignorar") or [])
        self.activas = 0
        self.lock = threading.Lock()
        self.puertos = {int(p): s for p, s in (self.cfg.get("puertos") or SERVICIOS).items()}
        self.vistos = collections.OrderedDict()  # (ip, puerto) -> último registro: no repetir 1.000 líneas por un barrido

    # ------------------------------------------------------------------ registro
    def registrar(self, ip, puerto, servicio, tipo, usuario="", datos="", extra=None):
        if ip in self.ignorar:
            return
        k = (ip, puerto, tipo, usuario)
        if tipo == "conexion" and k in self.vistos and ahora() - self.vistos[k] < 60:
            return
        self.vistos[k] = ahora()
        while len(self.vistos) > 5000:
            self.vistos.popitem(last=False)
        d = {"ts": ahora(), "srcip": ip, "puerto": puerto, "servicio": servicio, "tipo": tipo, "usuario": usuario[:80], "datos": datos[:400]}
        if extra:
            d.update(extra)
        self.cola.append(d)

    # ------------------------------------------------------------------ servidores TCP
    def iniciar(self):
        for p, s in self.puertos.items():
            threading.Thread(target=self._escuchar, args=(p, s), daemon=True, name=f"senuelo-{s}").start()
        log(f"Señuelos: {', '.join(f'{s}:{p}' for p, s in self.puertos.items())} (escuchando en {self.desp}+puerto)")

    def _escuchar(self, puerto, servicio):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("0.0.0.0", self.desp + puerto))
        except OSError as e:
            log(f"Señuelos: no se pudo abrir {servicio} ({self.desp + puerto}): {e}")
            return
        s.listen(50)
        while True:
            c, (ip, _) = s.accept()
            with self.lock:
                if self.activas >= self.maximo:
                    c.close()
                    continue
                self.activas += 1
            threading.Thread(target=self._atender, args=(c, ip, puerto, servicio), daemon=True).start()

    def _atender(self, c, ip, puerto, servicio):
        try:
            c.settimeout(20)
            self.registrar(ip, puerto, servicio, "conexion")
            if servicio == "panel":
                return self._panel(c, ip, puerto)
            if servicio in BANNER:
                c.sendall(BANNER[servicio])
            if servicio == "ftp":
                self._ftp(c, ip, puerto)
            elif servicio == "telnet":
                self._telnet(c, ip, puerto)
            else:
                d = self._leer(c, 2048)
                if d:
                    self.registrar(ip, puerto, servicio, "datos", datos=imprimible(d))
            if self.cfg.get("tarpit", True):
                self._tarpit(c)
        except (OSError, socket.timeout):
            pass
        finally:
            with self.lock:
                self.activas -= 1
            try:
                c.close()
            except OSError:
                pass

    @staticmethod
    def _leer(c, n=1024):
        try:
            return c.recv(n)
        except (OSError, socket.timeout):
            return b""

    def _tarpit(self, c):
        """Mantiene la conexión viva con un byte cada 10 s, hasta 10 minutos: el escáner o el agente queda esperando."""
        c.settimeout(15)
        fin = ahora() + float(self.cfg.get("tarpit_s", 600))
        while ahora() < fin:
            time.sleep(10)
            c.sendall(bytes([random.randint(33, 126)]))

    def _ftp(self, c, ip, puerto):
        usuario = ""
        for _ in range(6):
            d = self._leer(c)
            if not d:
                return
            l = d.decode("latin-1", "replace").strip()
            if l.upper().startswith("USER "):
                usuario = l[5:].strip()
                c.sendall(b"331 Please specify the password.\r\n")
            elif l.upper().startswith("PASS "):
                self.registrar(ip, puerto, "ftp", "credencial", usuario, extra={"largo_clave": len(l) - 5})
                time.sleep(3)
                c.sendall(b"530 Login incorrect.\r\n")
            else:
                self.registrar(ip, puerto, "ftp", "datos", usuario, imprimible(d))
                c.sendall(b"530 Please login with USER and PASS.\r\n")

    def _telnet(self, c, ip, puerto):
        d = self._leer(c)
        usuario = imprimible(d).strip("·").strip()
        c.sendall(b"Password: ")
        p = self._leer(c)
        self.registrar(ip, puerto, "telnet", "credencial", usuario, extra={"largo_clave": len(p.strip())})
        time.sleep(3)
        c.sendall(b"\r\nLogin incorrect\r\n")

    # ------------------------------------------------------------------ panel web trampa
    def _respuesta(self, c, codigo, cuerpo, tipo="text/html; charset=utf-8"):
        b = cuerpo.encode("utf-8")
        c.sendall(f"HTTP/1.1 {codigo}\r\nServer: Apache/2.4.41 (Ubuntu)\r\nContent-Type: {tipo}\r\nContent-Length: {len(b)}\r\nConnection: close\r\n\r\n".encode() + b)

    def _panel(self, c, ip, puerto):
        req = self._leer(c, 8192)
        if not req:
            return
        txt = req.decode("latin-1", "replace")
        linea = txt.split("\r\n", 1)[0]
        partes = linea.split(" ")
        metodo, ruta = (partes + ["", ""])[:2]
        agente = next((l.split(":", 1)[1].strip() for l in txt.split("\r\n") if l.lower().startswith("user-agent:")), "")
        self.registrar(ip, puerto, "panel", "http", datos=f"{metodo} {ruta}"[:300], extra={"agente": agente[:200]})
        if ruta.startswith("/robots.txt"):
            return self._respuesta(c, "200 OK", "User-agent: *\nDisallow: /respaldos/\nDisallow: /admin/\n", "text/plain")
        if ruta.startswith("/respaldos/.env") or ruta.startswith("/respaldos/config"):
            u1, u2 = (self.cuentas + self.cuentas)[:2]
            falso = (f"# respaldo nocturno - NO COMPARTIR\nDB_HOST=192.168.0.150\nDB_USER={u2}\nDB_PASS=Resp4ldo!2026\n"
                     f"AD_SERVICE_USER=LIMCHILE\\{u1}\nAD_SERVICE_PASS=Backup#Lim2026\n")
            self.registrar(ip, puerto, "panel", "credencial_trampa_vista", datos=ruta, extra={"agente": agente[:200]})
            return self._respuesta(c, "200 OK", falso, "text/plain")
        if ruta.startswith("/respaldos"):
            return self._respuesta(c, "200 OK", "<html><body><h1>Index of /respaldos</h1><a href='.env'>.env</a><br><a href='config.bak'>config.bak</a></body></html>")
        if metodo == "POST":
            cuerpo = txt.split("\r\n\r\n", 1)[-1]
            campos = dict(x.split("=", 1) for x in cuerpo.split("&") if "=" in x)
            usuario = html.unescape(campos.get("usuario", campos.get("username", "")))[:80]
            self.registrar(ip, puerto, "panel", "credencial", usuario, extra={"largo_clave": len(campos.get("clave", campos.get("password", ""))), "agente": agente[:200]})
            time.sleep(4)
            return self._respuesta(c, "200 OK", PANEL.replace("<!--MSG-->", "<p class=e>Usuario o contraseña incorrectos.</p>"))
        if ruta.startswith("/admin") and self.cfg.get("tarpit", True):
            return self._laberinto(c, ruta)
        return self._respuesta(c, "200 OK", PANEL)

    def _laberinto(self, c, ruta):
        """Página que nunca termina de cargar, llena de enlaces a más páginas del laberinto: atrapa a los rastreadores y agentes de IA."""
        c.sendall(b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.41 (Ubuntu)\r\nContent-Type: text/html; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n")
        c.settimeout(15)
        fin = ahora() + float(self.cfg.get("tarpit_s", 600))
        n = 0
        while ahora() < fin:
            n += 1
            trozo = f"<p>Registro {n}: <a href='/admin/{random.randint(1000, 999999)}/'>detalle</a> <a href='/admin/respaldo-{random.randint(1, 9999)}.zip'>descargar</a></p>\n".encode()
            c.sendall(f"{len(trozo):X}\r\n".encode() + trozo + b"\r\n")
            time.sleep(5)


PANEL = """<!doctype html><html lang="es"><head><meta charset="utf-8"><title>Panel de respaldos — LIMSRV-RESPALDO</title>
<style>body{font-family:Segoe UI,Arial;background:#f3f4f6;display:grid;place-items:center;height:100vh;margin:0}
form{background:#fff;padding:28px 32px;border-radius:8px;box-shadow:0 2px 12px #0002;width:300px}h1{font-size:18px}
input{width:100%;padding:8px;margin:6px 0 12px;box-sizing:border-box}button{width:100%;padding:9px;background:#1f4e8c;color:#fff;border:0;border-radius:4px}
.e{color:#b00020;font-size:13px}.p{font-size:11px;color:#888;margin-top:14px}</style></head>
<body><form method="post" action="/login"><h1>Panel de respaldos</h1><!--MSG-->
<label>Usuario</label><input name="usuario" autocomplete="username"><label>Contraseña</label><input name="clave" type="password">
<button>Ingresar</button><div class="p">Sistema de respaldos 12.1 · <a href="/admin/">Administración</a></div></form></body></html>"""
