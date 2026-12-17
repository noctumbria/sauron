"""SAURON — inicio de sesión con Microsoft Entra ID (OpenID Connect) y roles.

Cada persona entra con su propia cuenta de Microsoft (con la MFA y el acceso condicional del tenant) y SAURON le
asigna un rol:
    lector   → ve todo, no ejecuta acciones
    operador → además aprueba, descarta y deshace acciones de defensa, hace triage y bloquea a mano
    admin    → todo (incluidos los ajustes)
El rol sale de los roles de aplicación de Entra («SAURON.Lector», «SAURON.Operador», «SAURON.Admin») y, si no
vienen, de la lista «acceso.usuarios» del config. Sin rol no se entra.

Flujo de código de autorización con PKCE, state y nonce; el id_token se valida con las llaves públicas de Entra
(RS256: emisor, audiencia, tenant, vencimiento y nonce). La sesión es una cookie HttpOnly, Secure y SameSite=Lax;
el servidor guarda solo el hash del identificador.
"""
import base64
import hashlib
import json
import os
import secrets
import threading
import time
import urllib.parse
import urllib.request

log = print
ahora = time.time
ROLES = {"sauron.admin": "admin", "sauron.operador": "operador", "sauron.lector": "lector"}
ORDEN = {"lector": 1, "operador": 2, "admin": 3}


def b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64dec(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class Auth:
    def __init__(self, srv, cfg, casa):
        self.srv, self.cfg = srv, cfg or {}
        self.activo = bool(self.cfg.get("activo"))
        self.archivo = os.path.join(casa, "estado", "sesiones.json")
        self.lock = threading.Lock()
        self.sesiones = {}      # hash(id) -> {correo, nombre, rol, vence, creada}
        self.pendientes = {}    # state -> {verificador, nonce, vuelta, ts}
        self.jwks, self.jwks_t = {}, 0
        self.horas = float(self.cfg.get("horas_sesion", 12))
        if os.path.exists(self.archivo):
            try:
                with open(self.archivo, encoding="utf-8") as fh:
                    self.sesiones = {k: v for k, v in json.load(fh).items() if v.get("vence", 0) > ahora()}
            except (OSError, ValueError):
                pass
        if self.activo:
            s = srv.secretos
            self.tenant = s.obtener(self.cfg["tenant"])
            self.cliente = s.obtener(self.cfg["client_id"])
            self.secreto = s.obtener(self.cfg["secreto"])
            self.redirect = self.cfg.get("redirect", "https://sauron.limchile.cl/auth/callback")
            if not (self.tenant and self.cliente and self.secreto):
                log("Acceso: faltan tenant/client_id/secreto de la app de Entra: el inicio de sesión queda desactivado")
                self.activo = False

    # ------------------------------------------------------------------ sesiones
    def _guardar(self):
        try:
            tmp = self.archivo + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self.sesiones, fh)
            os.replace(tmp, self.archivo)
        except OSError:
            pass

    def sesion(self, cookie_hdr):
        """Usuario de la cookie de sesión, o None."""
        for parte in (cookie_hdr or "").split(";"):
            k, _, v = parte.strip().partition("=")
            if k == "sauron_sesion" and v:
                h = hashlib.sha256(v.encode()).hexdigest()
                with self.lock:
                    u = self.sesiones.get(h)
                    if u and u["vence"] > ahora():
                        return dict(u, _h=h)
                    if u:
                        self.sesiones.pop(h, None)
        return None

    def cerrar(self, cookie_hdr):
        u = self.sesion(cookie_hdr)
        if u:
            with self.lock:
                self.sesiones.pop(u["_h"], None)
                self._guardar()
            log(f"Acceso: {u['correo']} cerró sesión")

    # ------------------------------------------------------------------ OIDC
    def url_login(self, vuelta="/"):
        estado, verificador, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(48), secrets.token_urlsafe(16)
        reto = b64url(hashlib.sha256(verificador.encode()).digest())
        with self.lock:
            for k in [k for k, v in self.pendientes.items() if ahora() - v["ts"] > 900]:
                self.pendientes.pop(k)
            self.pendientes[estado] = {"verificador": verificador, "nonce": nonce, "vuelta": vuelta if vuelta.startswith("/") and not vuelta.startswith("//") else "/", "ts": ahora()}
        q = {"client_id": self.cliente, "response_type": "code", "redirect_uri": self.redirect, "response_mode": "query",
             "scope": "openid profile email", "state": estado, "nonce": nonce, "code_challenge": reto, "code_challenge_method": "S256",
             "prompt": "select_account"}
        return f"https://login.microsoftonline.com/{self.tenant}/oauth2/v2.0/authorize?" + urllib.parse.urlencode(q)

    def _llaves(self):
        if ahora() - self.jwks_t > 6 * 3600 or not self.jwks:
            with urllib.request.urlopen(f"https://login.microsoftonline.com/{self.tenant}/discovery/v2.0/keys", timeout=20) as x:
                self.jwks = {k["kid"]: k for k in json.load(x)["keys"]}
            self.jwks_t = ahora()
        return self.jwks

    def _validar(self, idt, nonce):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
        cab_b, cuerpo_b, firma_b = idt.split(".")
        cab, datos = json.loads(b64dec(cab_b)), json.loads(b64dec(cuerpo_b))
        if cab.get("alg") != "RS256":
            raise ValueError("algoritmo inesperado")
        k = self._llaves().get(cab.get("kid"))
        if not k:
            self.jwks_t = 0
            k = self._llaves().get(cab.get("kid"))
        if not k:
            raise ValueError("llave desconocida")
        pub = rsa.RSAPublicNumbers(int.from_bytes(b64dec(k["e"]), "big"), int.from_bytes(b64dec(k["n"]), "big")).public_key()
        pub.verify(b64dec(firma_b), f"{cab_b}.{cuerpo_b}".encode(), padding.PKCS1v15(), hashes.SHA256())  # lanza si no calza
        if datos.get("aud") != self.cliente or datos.get("tid") != self.tenant:
            raise ValueError("audiencia o tenant inválidos")
        if datos.get("iss") != f"https://login.microsoftonline.com/{self.tenant}/v2.0":
            raise ValueError("emisor inválido")
        if not (datos.get("nbf", 0) - 300 <= ahora() <= datos.get("exp", 0) + 60):
            raise ValueError("token vencido")
        if datos.get("nonce") != nonce:
            raise ValueError("nonce inválido")
        return datos

    def callback(self, query):
        """Canjea el código. Devuelve (cookie, vuelta, usuario) o lanza con un motivo legible."""
        q = urllib.parse.parse_qs(query)
        if q.get("error"):
            raise PermissionError((q.get("error_description") or q["error"])[0][:300])
        estado, codigo = (q.get("state") or [""])[0], (q.get("code") or [""])[0]
        with self.lock:
            p = self.pendientes.pop(estado, None)
        if not p or not codigo:
            raise PermissionError("el inicio de sesión venció o no es válido: vuelve a intentarlo")
        cuerpo = urllib.parse.urlencode({"client_id": self.cliente, "client_secret": self.secreto, "grant_type": "authorization_code",
                                         "code": codigo, "redirect_uri": self.redirect, "code_verifier": p["verificador"],
                                         "scope": "openid profile email"}).encode()
        with urllib.request.urlopen(urllib.request.Request(f"https://login.microsoftonline.com/{self.tenant}/oauth2/v2.0/token", data=cuerpo), timeout=30) as x:
            tok = json.load(x)
        d = self._validar(tok["id_token"], p["nonce"])
        correo = (d.get("preferred_username") or d.get("email") or d.get("upn") or "").lower()
        rol = self.rol_de(correo, d.get("roles") or [])
        if not rol:
            log(f"Acceso: {correo} intentó entrar sin rol asignado")
            raise PermissionError(f"{correo} no tiene acceso a SAURON. Pídelo al administrador.")
        sid = secrets.token_urlsafe(32)
        u = {"correo": correo, "nombre": d.get("name") or correo, "rol": rol, "creada": ahora(), "vence": ahora() + self.horas * 3600, "oid": d.get("oid")}
        with self.lock:
            self.sesiones[hashlib.sha256(sid.encode()).hexdigest()] = u
            self._guardar()
        log(f"Acceso: {correo} entró como {rol}")
        cookie = f"sauron_sesion={sid}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={int(self.horas * 3600)}"
        return cookie, p["vuelta"], u

    def rol_de(self, correo, roles_token):
        mejor = None
        for r in roles_token:
            x = ROLES.get(str(r).lower())
            if x and (not mejor or ORDEN[x] > ORDEN[mejor]):
                mejor = x
        if not mejor:
            for rol, lista in (self.cfg.get("usuarios") or {}).items():
                if correo in [str(x).lower() for x in lista] and rol in ORDEN and (not mejor or ORDEN[rol] > ORDEN[mejor]):
                    mejor = rol
        return mejor

    @staticmethod
    def puede(u, accion):
        """accion: «ver» u «operar»."""
        return bool(u) and (accion == "ver" or ORDEN.get(u.get("rol"), 0) >= ORDEN["operador"])


PAGINA_ERROR = """<!doctype html><html lang="es-CL"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SAURON · acceso</title><style>body{background:#0d0809;color:#f3e9e8;font:15px -apple-system,Segoe UI,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0}
div{max-width:440px;padding:28px;border:1px solid #3a2526;border-radius:14px;background:#18100f;text-align:center}b{letter-spacing:.3em}
a{display:inline-block;margin-top:16px;background:#c93040;color:#fff;padding:10px 16px;border-radius:10px;text-decoration:none}</style></head>
<body><div><b>SAURON</b><p>__MSG__</p><a href="/auth/login">Volver a intentar</a></div></body></html>"""
