"""SAURON — inteligencia de IP, avisos, agentes de ciberdefensa y aprendizaje.

Lo usa sauron_servicio.py. Piezas:

- Inteligencia  nombre del servicio detrás de cada IP externa (lo que vio el FortiGate, DNS inverso y el
                dueño de la red según RDAP) y su reputación en listas públicas de amenazas que se descargan
                al equipo una vez al día (no se envían las IPs a nadie).
- Avisos        mensajes a Teams (flujo de trabajo «webhook») ante incidentes altos y críticos y ante cada
                acción de defensa.
- Defensa       agentes que proponen o ejecutan respuestas (bloquear IP, aislar equipo, deshabilitar cuenta,
                cerrar sesiones), con resguardos: modo simulación por defecto, activos protegidos que nunca se
                tocan, tope de acciones por hora, bloqueos que vencen solos, registro de todo y deshacer.
- Aprendizaje   detecciones suprimidas por falso positivo, memoria de amenazas confirmadas (se vigilan
                siempre) y métricas de calidad.
- Motor 24/7    lanza herramientas/sauron_motor.js (el mismo motor de la consola, en Node) para detectar y
                avisar aunque nadie tenga la consola abierta.
"""
import collections
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

AQUI = os.path.dirname(os.path.abspath(__file__))
CASA = os.path.join(os.path.expanduser("~"), ".sauron")
ESTADO = os.path.join(CASA, "estado")
SIN_VENTANA = 0x08000000 if os.name == "nt" else 0
log = print  # sauron_servicio lo reemplaza por su log


def ahora():
    return time.time()


def _leer(nombre, defecto):
    try:
        with open(os.path.join(ESTADO, nombre), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return defecto


def _guardar(nombre, datos):
    os.makedirs(ESTADO, exist_ok=True)
    tmp = os.path.join(ESTADO, nombre + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(datos, fh, ensure_ascii=False, default=str)
    os.replace(tmp, os.path.join(ESTADO, nombre))


def es_publica(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.version == 4 and a.is_global
    except ValueError:
        return False


def _get(url, timeout=30, cabeceras=None):
    r = urllib.request.Request(url, headers={"User-Agent": "SAURON-SOC (inteligencia de amenazas)", **(cabeceras or {})})
    with urllib.request.urlopen(r, timeout=timeout) as x:
        return x.read().decode("utf-8", "replace")


# ====================================================================== inteligencia de IP
LISTAS_AMENAZAS = [
    ("Feodo Tracker (abuse.ch)", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "servidor de control de botnets", 4),
    ("Spamhaus DROP", "https://www.spamhaus.org/drop/drop_v4.json", "red secuestrada o usada por delincuentes", 4),
    ("Emerging Threats", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "equipo comprometido", 3),
    ("CINS Army", "https://cinsscore.com/list/ci-badguys.txt", "atacante activo en internet", 3),
    ("blocklist.de", "https://lists.blocklist.de/lists/all.txt", "ataques reportados (SSH, correo, web)", 2),
    # la lista oficial (check.torproject.org) suele quedar bloqueada por el filtro web; se usa la réplica que se actualiza cada hora
    ("Tor (nodo de salida)", "https://raw.githubusercontent.com/SecOps-Institute/Tor-IP-Addresses/master/tor-exit-nodes.lst", "anonimización: no es malicioso por sí solo", 1),
]
# marca comercial a partir de dominios, dueño de la red o DNS inverso
MARCAS = [
    (r"tiktok|byteoversea|ibyteimg|musical\.ly|bytedance", "TikTok"), (r"whatsapp", "WhatsApp (Meta)"),
    (r"instagram|cdninstagram", "Instagram (Meta)"), (r"facebook|fbcdn|fbsbx|meta platforms|\bmeta\b", "Meta (Facebook)"),
    (r"youtube|ytimg|googlevideo", "YouTube (Google)"), (r"google|gstatic|1e100\.net|googleapis|gvt\d|doubleclick", "Google"),
    (r"openai|chatgpt|oaistatic", "OpenAI (ChatGPT)"), (r"anthropic|claude\.ai", "Anthropic (Claude)"),
    (r"office|outlook|live\.com|microsoft|msft|msn\.|azure|windows|bing|skype|sharepoint|onedrive|teams", "Microsoft"),
    (r"icloud|apple|mzstatic|aaplimg", "Apple"), (r"amazonaws|amazon|aws|cloudfront|a2z", "Amazon AWS"),
    (r"akamai|akadns|akamaiedge|edgekey|edgesuite", "Akamai (CDN)"), (r"cloudflare", "Cloudflare"), (r"fastly", "Fastly (CDN)"),
    (r"netflix|nflx", "Netflix"), (r"spotify|scdn\.co", "Spotify"), (r"zoom", "Zoom"), (r"dropbox", "Dropbox"),
    (r"bitdefender", "Bitdefender"), (r"fortinet|fortiguard", "Fortinet"), (r"\bsap\b|sapenlanube|hana", "SAP"),
    (r"digitalocean", "DigitalOcean"), (r"ovh", "OVH"), (r"hetzner", "Hetzner"), (r"linode|akamai connected", "Linode (Akamai)"),
    (r"huawei", "Huawei Cloud"), (r"alibaba|aliyun", "Alibaba Cloud"), (r"oracle", "Oracle Cloud"), (r"github", "GitHub"),
    (r"scaleway|online s\.a\.s|poneytelecom", "Scaleway"), (r"entel", "Entel"), (r"movistar|telefonica", "Movistar"), (r"claro|telmex", "Claro"), (r"\bvtr\b", "VTR"), (r"\bgtd\b", "GTD"),
]
GRANDES = {"Microsoft", "Google", "YouTube (Google)", "Amazon AWS", "Akamai (CDN)", "Cloudflare", "Fastly (CDN)", "Meta (Facebook)",
           "Instagram (Meta)", "WhatsApp (Meta)", "Apple", "TikTok", "OpenAI (ChatGPT)", "Netflix", "Oracle Cloud", "Huawei Cloud", "Alibaba Cloud"}


def marca(*textos):
    t = " ".join(x for x in textos if x).lower()
    for pat, nom in MARCAS:
        if re.search(pat, t):
            return nom
    return ""


def dominio_base(d):
    p = (d or "").lower().strip(".").split(".")
    if len(p) >= 3 and p[-2] in ("co", "com", "net", "org", "gob", "gov") and len(p[-1]) == 2:
        return ".".join(p[-3:])
    return ".".join(p[-2:]) if len(p) >= 2 else d


class Inteligencia(threading.Thread):
    def __init__(self, srv):
        super().__init__(daemon=True, name="inteligencia")
        self.srv = srv
        self.cfg = srv.cfg.get("inteligencia") or {}
        self.listas = {}        # nombre -> {"n", "leido", "error", "desc", "peso"}
        self.ips = {}           # ip -> [índices de lista]
        self.redes = []         # (red, índice)
        self.cache_rep = {}
        d = _leer("intel_duenos.json", {})
        self.rangos = d.get("rangos", [])      # [ini, fin, datos] de RDAP
        self.ptr = d.get("ptr", {})
        self.vistos = collections.defaultdict(collections.Counter)  # ip -> {dominio/app: veces} (lo que vio el FortiGate)
        self.hits = {}          # ip maliciosa vista en el tráfico -> datos
        self.pendientes = collections.OrderedDict()
        self.lock = threading.Lock()
        self.ultima_descarga = 0

    # ---------------------------------------------------------------- listas
    def descargar(self):
        nuevos_ips, nuevas_redes = {}, []
        for i, (nom, url, desc, peso) in enumerate(LISTAS_AMENAZAS):
            info = {"nombre": nom, "desc": desc, "peso": peso, "url": url, "n": 0, "leido": None, "error": ""}
            try:
                txt = _get(url, timeout=60)
                n = 0
                if url.endswith(".json"):  # Spamhaus DROP: una red por línea JSON
                    for l in txt.splitlines():
                        try:
                            o = json.loads(l)
                        except ValueError:
                            continue
                        if o.get("cidr"):
                            nuevas_redes.append((ipaddress.ip_network(o["cidr"], strict=False), i)); n += 1
                else:
                    for l in txt.splitlines():
                        l = l.strip()
                        if not l or l[0] in "#;":
                            continue
                        m = re.match(r"(\d{1,3}(?:\.\d{1,3}){3})(/\d{1,2})?", l)
                        if not m:
                            continue
                        if m.group(2) and m.group(2) != "/32":
                            try:
                                nuevas_redes.append((ipaddress.ip_network(m.group(0), strict=False), i)); n += 1
                            except ValueError:
                                pass
                        else:
                            nuevos_ips.setdefault(m.group(1), []).append(i); n += 1
                info.update(n=n, leido=ahora())
            except Exception as e:
                info["error"] = str(e)[:120]
                viejo = self.listas.get(nom)
                if viejo and viejo.get("n"):  # se conserva la lista anterior de esa fuente
                    info.update(n=viejo["n"], leido=viejo["leido"])
                    for ip, idx in self.ips.items():
                        if i in idx:
                            nuevos_ips.setdefault(ip, []).append(i)
                    nuevas_redes += [(r, j) for r, j in self.redes if j == i]
            self.listas[nom] = info
        with self.lock:
            self.ips, self.redes, self.cache_rep = nuevos_ips, nuevas_redes, {}
        self.ultima_descarga = ahora()
        log(f"Inteligencia: {sum(x['n'] for x in self.listas.values())} indicadores en {sum(1 for x in self.listas.values() if x['n'])} listas")

    def reputacion(self, ip):
        """Listas de amenazas que incluyen la IP (vacío = sin reportes, que no es lo mismo que «segura»)."""
        if not es_publica(ip):
            return []
        r = self.cache_rep.get(ip)
        if r is not None:
            return r
        idx = set(self.ips.get(ip, []))
        if self.redes:
            a = ipaddress.ip_address(ip)
            for red, i in self.redes:
                if a in red:
                    idx.add(i)
        r = [{"lista": LISTAS_AMENAZAS[i][0], "desc": LISTAS_AMENAZAS[i][2], "peso": LISTAS_AMENAZAS[i][3]} for i in sorted(idx)]
        if len(self.cache_rep) > 200000:
            self.cache_rep.clear()
        self.cache_rep[ip] = r
        return r

    def veredicto(self, ip, vt=None):
        rep = self.reputacion(ip)
        peso = max([x["peso"] for x in rep] or [0])
        vt_mal = (vt or {}).get("malicioso", 0) if isinstance(vt, dict) else 0
        if peso >= 3 or vt_mal >= 3:
            v, sev = "maliciosa", 4
        elif peso == 2 or vt_mal >= 1:
            v, sev = "sospechosa", 3
        elif peso == 1:
            v, sev = "anonimizador", 2
        else:
            v, sev = "sin reportes", 0
        return {"veredicto": v, "sev": sev, "listas": rep}

    # ---------------------------------------------------------------- lo que ve el FortiGate
    def registrar(self, o):
        """Cada registro del FortiGate: aprende qué servicio hay detrás de cada IP y marca las IPs con mala reputación."""
        dst, src = o.get("dstip") or "", o.get("srcip") or ""
        nom = o.get("hostname") or o.get("qname") or ""
        app = o.get("app") or ""
        if o.get("ipaddr") and o.get("qname"):  # respuesta DNS: esas IPs son de ese dominio
            for ip in re.findall(r"\d{1,3}(?:\.\d{1,3}){3}", str(o["ipaddr"])):
                if es_publica(ip):
                    self.vistos[ip][o["qname"].lower()] += 1
        if es_publica(dst):
            if nom:
                self.vistos[dst][nom.lower()] += 1
            if app and not re.match(r"(?i)^(ssl|tls|https?|quic|dns|tcp|udp)([._/ -]|$)", app):
                self.vistos[dst]["app:" + app] += 1
        for ip, rol in ((dst, "destino"), (src, "origen")):
            if es_publica(ip) and (self.ips or self.redes):
                rep = self.reputacion(ip)
                if rep:
                    h = self.hits.setdefault(ip, {"ip": ip, "listas": rep, "primera": ahora(), "n": 0, "roles": [], "internos": []})
                    h["n"] += 1; h["ultima"] = ahora()
                    if rol not in h["roles"]:
                        h["roles"].append(rol)
                    otro = src if rol == "destino" else dst
                    if otro and not es_publica(otro) and otro not in h["internos"] and len(h["internos"]) < 20:
                        h["internos"].append(otro)
        if len(self.vistos) > 60000:
            for k in list(self.vistos)[:20000]:
                del self.vistos[k]

    # ---------------------------------------------------------------- dueño de la red (RDAP) y DNS inverso
    def _rango(self, ip):
        n = int(ipaddress.ip_address(ip))
        for ini, fin, d in self.rangos:
            if ini <= n <= fin and d.get("v") == 2:
                return d
        return None

    def _rdap(self, ip):
        j = json.loads(_get(f"https://rdap.org/ip/{ip}", timeout=20))
        ents = []  # (roles, tipo, nombre) de todo el árbol; las personas (contactos) nunca se muestran como dueño

        def recorrer(lista):
            for e in lista or []:
                v = (e.get("vcardArray") or [None, []])[1]
                fn = next((c[3] for c in v if c and c[0] == "fn"), "")
                kind = next((c[3] for c in v if c and c[0] == "kind"), "")
                if fn:
                    ents.append((set(e.get("roles") or []), kind, fn))
                recorrer(e.get("entities"))
        recorrer(j.get("entities"))
        org = next((f for r, k, f in ents if k == "org" and "registrant" in r), "") or next((f for r, k, f in ents if "registrant" in r), "") \
            or next((f for r, k, f in ents if k == "org"), "")
        otros = " ".join(f for r, k, f in ents if k in ("org", "group") or "registrant" in r or "abuse" in r)
        d = {"v": 2, "red": j.get("name") or "", "org": org, "otros": otros[:300], "pais": j.get("country") or "", "cidr": "", "consultado": ahora()}
        try:
            ini, fin = j.get("startAddress"), j.get("endAddress")
            d["cidr"] = f"{ini} – {fin}"
            a, b = int(ipaddress.ip_address(ini)), int(ipaddress.ip_address(fin))
            if 0 < b - a < 2 ** 24:  # rangos razonables: no cachear un /8 entero
                self.rangos.append([a, b, d])
        except Exception:
            pass
        return d

    def _ptr(self, ip):
        res = {}

        def f():
            try:
                res["n"] = socket.gethostbyaddr(ip)[0]
            except Exception:
                res["n"] = ""
        th = threading.Thread(target=f, daemon=True); th.start(); th.join(2)
        return res.get("n", "")

    def nombre(self, ip, encolar=True):
        """Qué es esta IP, con lo que se sepa ya (si falta el dueño o el DNS inverso, queda en cola)."""
        if not es_publica(ip):
            return None
        vis = self.vistos.get(ip) or collections.Counter()
        dominios = [k for k, _ in vis.most_common(8) if not k.startswith("app:")][:3]
        apps = [k[4:] for k, _ in vis.most_common(8) if k.startswith("app:")][:2]
        dueno = self._rango(ip)
        ptr = self.ptr.get(ip)
        if encolar and (dueno is None or ptr is None):
            with self.lock:
                self.pendientes[ip] = 1
        du = dueno or {}
        org = du.get("org", "")
        org_limpio = re.sub(r"(?i)[,.]?\s*(incorporated|inc\.?|llc|l\.l\.c\.|ltd\.?|limited|corporation|corp\.?|s\.?a\.?|gmbh|-maint)$", "", org).strip()
        m_srv = marca(*dominios, *apps)
        m_org = marca(org)
        m_red = m_org or marca(du.get("red"), ptr, du.get("otros"))
        if m_srv:
            servicio = m_srv + (f" · {m_red}" if m_red and m_red != m_srv and m_red in GRANDES else "")
        elif org_limpio and not m_org and m_red in GRANDES:
            servicio = f"{org_limpio} · {m_red}"  # un cliente alojado en la nube (p. ej. un SaaS en AWS)
        else:
            servicio = m_red or (dominio_base(dominios[0]) if dominios else "") or org_limpio
        return {"servicio": servicio, "dominios": dominios, "apps": apps, "org": org, "red": du.get("red", ""),
                "pais": du.get("pais", ""), "rango": du.get("cidr", ""), "ptr": ptr or "", "grande": (m_srv or m_red) in GRANDES,
                "completo": dueno is not None and ptr is not None}

    def ficha(self, ip):
        n = self.nombre(ip)
        if n is None:
            return None
        vt = None
        try:
            c = self.srv.vt.cache.get(f"ip/{ip}") if hasattr(self.srv.vt, "cache") else None
            vt = c[1] if c else None
        except Exception:
            vt = None
        n.update(self.veredicto(ip, vt))
        if vt:
            n["vt"] = vt
        return n

    def run(self):
        try:
            d = _leer("intel_listas.json", {})
            if d.get("leido", 0) > ahora() - 86400 and d.get("ips"):
                self.ips = d["ips"]; self.listas = d.get("listas", {})
                self.redes = [(ipaddress.ip_network(r), i) for r, i in d.get("redes", [])]
                self.ultima_descarga = d["leido"]
        except Exception:
            pass
        ultimo_guardado = ahora()
        while True:
            try:
                if ahora() - self.ultima_descarga > float(self.cfg.get("listas_cada_h", 24)) * 3600:
                    self.descargar()
                    _guardar("intel_listas.json", {"leido": self.ultima_descarga, "ips": self.ips, "listas": self.listas,
                                                   "redes": [[str(r), i] for r, i in self.redes]})
                for _ in range(12):  # RDAP y DNS inverso de a poco (un rango sirve para todas sus IPs)
                    with self.lock:
                        ip = next(iter(self.pendientes), None)
                        if ip:
                            self.pendientes.pop(ip)
                    if not ip:
                        break
                    if self._rango(ip) is None and self.cfg.get("rdap", True):
                        try:
                            self._rdap(ip)
                        except Exception:
                            self.rangos.append([int(ipaddress.ip_address(ip))] * 2 + [{"v": 2, "red": "", "org": "", "otros": "", "pais": "", "cidr": "", "consultado": ahora()}])
                    if ip not in self.ptr:
                        self.ptr[ip] = self._ptr(ip)
                    time.sleep(0.4)
                if ahora() - ultimo_guardado > 300:
                    ultimo_guardado = ahora()
                    self.rangos = self.rangos[-20000:]
                    if len(self.ptr) > 30000:
                        self.ptr = dict(list(self.ptr.items())[-20000:])
                    _guardar("intel_duenos.json", {"rangos": self.rangos, "ptr": self.ptr})
            except Exception as e:
                log(f"Inteligencia: {e}")
            time.sleep(3)


# ====================================================================== avisos (Teams)
class Avisos:
    def __init__(self, srv):
        self.srv = srv
        self.cfg = srv.cfg.get("avisos") or {}
        self.envios = collections.deque(maxlen=200)
        self.ultimo_error = ""

    def destinos(self):
        out = []
        t = (self.cfg.get("teams") or {}).get("webhook")
        if t:
            try:
                url = self.srv.secretos.obtener(t)
                if url:
                    out.append(("teams", url))
            except Exception as e:
                self.ultimo_error = f"Teams: {e}"
        return out

    def estado(self):
        c = self.cfg.get("correo") or {}
        return {"teams": bool((self.cfg.get("teams") or {}).get("webhook")), "correo": bool(c.get("host") and c.get("para")), "umbral": int(self.cfg.get("umbral", 3)),
                "enviados": list(self.envios)[-20:], "error": self.ultimo_error}

    def enviar(self, titulo, lineas, sev=3, hechos=None, prueba=False, ancla=None):
        """Tarjeta adaptativa para el flujo de Teams «Publicar en un canal cuando se recibe una solicitud de webhook»."""
        hora_lim = [t for t in self.envios if t.get("ts", 0) > ahora() - 3600]
        if not prueba and len(hora_lim) >= int(self.cfg.get("max_por_hora", 20)):
            return False
        color = {4: "Attention", 3: "Warning"}.get(sev, "Accent")
        cuerpo = [{"type": "TextBlock", "size": "Medium", "weight": "Bolder", "color": color, "wrap": True, "text": titulo}]
        cuerpo += [{"type": "TextBlock", "wrap": True, "spacing": "Small", "text": l} for l in lineas if l]
        if hechos:
            cuerpo.append({"type": "FactSet", "facts": [{"title": k, "value": str(v)} for k, v in hechos if v not in (None, "")]})
        enlace = self.cfg.get("enlace") or f"http://127.0.0.1:{self.srv.cfg.get('puerto', 8765)}/"
        tarjeta = {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": {
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": cuerpo,
            "actions": [{"type": "Action.OpenUrl", "title": "Abrir SAURON OFICIAL", "url": enlace}]
            + ([{"type": "Action.OpenUrl", "title": "Ver en el teléfono", "url": enlace.rstrip("/") + "/movil#" + ancla}] if ancla else [])}}]}
        ok_alguno = False
        for tipo, url in self.destinos():
            try:
                r = urllib.request.Request(url, data=json.dumps(tarjeta).encode(), headers={"Content-Type": "application/json"}, method="POST")
                with urllib.request.urlopen(r, timeout=20) as x:
                    x.read()
                ok_alguno = True
                self.ultimo_error = ""
            except Exception as e:
                self.ultimo_error = f"{tipo}: {str(e)[:150]}"
                log(f"Avisos: no se pudo enviar a {tipo}: {e}")
        c = self.cfg.get("correo") or {}
        if c.get("host") and c.get("para"):
            try:
                self._correo(c, titulo, lineas, hechos, enlace)
                ok_alguno = True
            except Exception as e:
                self.ultimo_error = f"correo: {str(e)[:150]}"
                log(f"Avisos: no se pudo enviar el correo: {e}")
        self.envios.append({"ts": ahora(), "titulo": titulo, "ok": ok_alguno, "sev": sev})
        return ok_alguno

    def _correo(self, c, titulo, lineas, hechos, enlace):
        """Aviso por correo (SMTP): llega al celular con Outlook. Útil mientras no haya webhook de Teams."""
        import smtplib
        from email.message import EmailMessage
        g = self.srv.secretos.obtener
        m = EmailMessage()
        m["Subject"] = re.sub(r"[*_]", "", titulo)
        m["From"] = g(c.get("de")) or g(c.get("usuario"))
        m["To"] = ", ".join(c["para"] if isinstance(c["para"], list) else [c["para"]])
        texto = "\n".join(re.sub(r"[*_]", "", l) for l in lineas if l)
        if hechos:
            texto += "\n\n" + "\n".join(f"{k}: {v}" for k, v in hechos if v not in (None, ""))
        m.set_content(texto + f"\n\nAbrir SAURON OFICIAL: {enlace}\n")
        host, puerto = g(c["host"]), int(g(c.get("puerto")) or 587)
        s = smtplib.SMTP_SSL(host, puerto, timeout=30) if puerto == 465 else smtplib.SMTP(host, puerto, timeout=30)
        try:
            if puerto != 465:
                s.starttls()
            if c.get("usuario"):
                s.login(g(c["usuario"]), g(c["clave"]))
            s.send_message(m)
        finally:
            s.quit()


# ====================================================================== conectores de respuesta (escritura acotada)
class SinConector(Exception):
    pass


def nunca_bloquear(srv, ip):
    """Motivo si la IP está en defensa.nunca_bloquear (IP, red o nombre de equipo, resuelto con el DHCP y el DNS que ve SAURON).
    Las reglas de bloqueo del firewall son any/any: bloquear uno de estos equipos cortaría la red o al propio SAURON."""
    lista = (srv.cfg.get("defensa") or {}).get("nunca_bloquear") or []
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return None
    nombres = set()
    for x in lista:
        x = str(x).split("#")[0].strip()
        if not x:
            continue
        try:
            if a in ipaddress.ip_network(x, strict=False):
                return f"está en la lista de equipos que SAURON nunca bloquea ({x})"
            continue
        except ValueError:
            nombres.add(x.lower())
    if nombres:  # nombres de equipo: notebooks de TI con IP dinámica
        dhcp = srv.fichas.get("dhcp") or {}
        n = ((dhcp.get(str(ip)) or {}).get("n") or "").lower()
        if n and n in nombres:
            return f"es {n.upper()}, que está en la lista de equipos que SAURON nunca bloquea"
    return None


class Conectores:
    """Cada acción usa una credencial de escritura PROPIA y acotada (defensa.* del config), nunca las de lectura."""

    def __init__(self, srv):
        self.srv = srv
        self.cfg = srv.cfg.get("defensa") or {}

    def disponibles(self):
        c = self.cfg
        return {"bloquear_ip": bool((c.get("fortigate") or {}).get("token")), "aislar_equipo": bool((c.get("bitdefender") or {}).get("clave")),
                "deshabilitar_cuenta": bool((c.get("ad") or {}).get("clave")), "revocar_sesiones": bool((c.get("graph") or {}).get("secreto"))}

    # --- FortiGate: la IP entra a un grupo de direcciones que usan reglas de denegación (se crean una vez, a mano)
    def _fg(self, metodo, ruta, cuerpo=None):
        import ssl
        f = self.cfg.get("fortigate") or {}
        if not f.get("token"):
            raise SinConector("falta defensa.fortigate.token (token de API con escritura solo en direcciones)")
        url = (f.get("url") or ((self.srv.cfg.get("fuentes") or {}).get("fortigate") or {}).get("url", "")).rstrip("/")
        tok = self.srv.secretos.obtener(f["token"])
        ctx = ssl.create_default_context() if f.get("verificar_tls") else ssl._create_unverified_context()
        r = urllib.request.Request(url + ruta, data=json.dumps(cuerpo).encode() if cuerpo is not None else None, method=metodo,
                                   headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json"})
        with urllib.request.urlopen(r, context=ctx, timeout=30) as x:
            return json.loads(x.read() or b"{}")

    def bloquear_ip(self, ip, motivo):
        # última barrera, justo antes de tocar el firewall: nunca una IP interna ni una de la lista protegida
        veto = nunca_bloquear(self.srv, ip) or (None if es_publica(ip) else "no es una IP pública")
        if veto:
            raise RuntimeError(f"bloqueo rechazado: {ip} {veto}")
        grupo = (self.cfg.get("fortigate") or {}).get("grupo", "SAURON-BLOQUEO")
        nombre = f"SAURON-{ip}"
        try:
            self._fg("POST", "/api/v2/cmdb/firewall/address", {"name": nombre, "subnet": f"{ip}/32", "comment": f"SAURON: {motivo}"[:255]})
        except urllib.error.HTTPError as e:
            if e.code not in (424, 500):  # ya existe
                raise
        g = self._fg("GET", f"/api/v2/cmdb/firewall/addrgrp/{urllib.parse.quote(grupo)}")
        miembros = [m["name"] for m in (g.get("results") or [{}])[0].get("member", [])]
        if nombre not in miembros:
            self._fg("PUT", f"/api/v2/cmdb/firewall/addrgrp/{urllib.parse.quote(grupo)}", {"member": [{"name": n} for n in miembros + [nombre]]})
        return f"{ip} agregada al grupo {grupo} del FortiGate"

    def desbloquear_ip(self, ip):
        grupo = (self.cfg.get("fortigate") or {}).get("grupo", "SAURON-BLOQUEO")
        nombre = f"SAURON-{ip}"
        g = self._fg("GET", f"/api/v2/cmdb/firewall/addrgrp/{urllib.parse.quote(grupo)}")
        miembros = [m["name"] for m in (g.get("results") or [{}])[0].get("member", []) if m["name"] != nombre]
        if not miembros:
            miembros = ["none"]  # un grupo no puede quedar vacío: «none» es el objeto vacío del FortiGate
        self._fg("PUT", f"/api/v2/cmdb/firewall/addrgrp/{urllib.parse.quote(grupo)}", {"member": [{"name": n} for n in miembros]})
        try:
            self._fg("DELETE", f"/api/v2/cmdb/firewall/address/{urllib.parse.quote(nombre)}")
        except Exception:
            pass
        return f"{ip} quitada del grupo {grupo}"

    # --- Bitdefender: aislar un equipo de la red (sigue hablando solo con GravityZone)
    def _bd(self, metodo, params, api="incidents"):
        """GravityZone: aislar y liberar están en el módulo Incidents (la key de SAURON tiene Network + Incidents)."""
        import sauron_servicio
        b = self.cfg.get("bitdefender") or {}
        if not b.get("clave"):
            raise SinConector("falta defensa.bitdefender.clave (API key con Network e Incidents)")
        url = self.srv.secretos.obtener(b.get("url") or ((self.srv.cfg.get("fuentes") or {}).get("bitdefender") or {}).get("url"))
        return sauron_servicio.gz_rpc(url, self.srv.secretos.obtener(b["clave"]), api, metodo, params, timeout=30)

    def _id_equipo(self, nombre):
        eqs = [e for e in self.srv.fichas.get("bitdefender") or [] if e["nombre"].split(".")[0].lower() == nombre.lower() and e.get("protegido") and e.get("id")]
        if not eqs:
            raise RuntimeError(f"{nombre} no tiene el agente de Bitdefender: no se puede aislar desde GravityZone")
        return eqs[0]["id"]

    def aislar_equipo(self, nombre, motivo):
        self._bd("createIsolateEndpointTask", {"endpointId": self._id_equipo(nombre)})
        return f"{nombre} aislado de la red por Bitdefender"

    def liberar_equipo(self, nombre):
        self._bd("createRestoreEndpointFromIsolationTask", {"endpointId": self._id_equipo(nombre)})
        return f"{nombre} vuelve a la red"

    # --- Active Directory: deshabilitar / rehabilitar una cuenta (LDAP con una cuenta delegada solo para eso)
    def _ad_uac(self, sam, deshabilitar):
        import base64 as b64
        a = self.cfg.get("ad") or {}
        if not a.get("clave"):
            raise SinConector("falta defensa.ad.usuario/clave (cuenta delegada solo para deshabilitar usuarios)")
        srv_ad = a.get("servidor") or ((self.srv.cfg.get("fuentes") or {}).get("ad") or {}).get("servidor")
        if os.name != "nt" or a.get("modo") == "ldap":  # Linux o contenedor: LDAPS con la cuenta delegada
            import sauron_ldap
            c = sauron_ldap.AD(srv_ad, self.srv.secretos.obtener(a["usuario"]), self.srv.secretos.obtener(a["clave"]))
            try:
                c.cambiar_estado_cuenta(re.sub(r"[^\w.-]", "", sam), deshabilitar)
            finally:
                c.cerrar()
            return
        ps = (r"""$ErrorActionPreference='Stop'; $auth=[DirectoryServices.AuthenticationTypes]"Secure, Sealing"
$r=New-Object DirectoryServices.DirectoryEntry("LDAP://__S__/RootDSE",$env:SD_U,$env:SD_P,$auth); $nc=[string]$r.Properties['defaultNamingContext'][0]
$d=New-Object DirectoryServices.DirectoryEntry("LDAP://__S__/$nc",$env:SD_U,$env:SD_P,$auth); $s=New-Object DirectoryServices.DirectorySearcher($d)
$s.Filter="(&(objectCategory=person)(sAMAccountName=__SAM__))"; $u=$s.FindOne(); if(-not $u){throw 'cuenta no encontrada'}
$e=$u.GetDirectoryEntry(); $v=[int]$e.Properties['userAccountControl'][0]; $e.Properties['userAccountControl'][0]=__OP__; $e.CommitChanges(); 'ok'"""
              .replace("__S__", srv_ad).replace("__SAM__", re.sub(r"[^\w.-]", "", sam)).replace("__OP__", "($v -bor 2)" if deshabilitar else "($v -band (-bnot 2))"))
        env = dict(os.environ, SD_U=self.srv.secretos.obtener(a["usuario"]), SD_P=self.srv.secretos.obtener(a["clave"]))
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", b64.b64encode(ps.encode("utf-16-le")).decode()],
                           env=env, capture_output=True, text=True, timeout=60, creationflags=SIN_VENTANA)
        if "ok" not in r.stdout:
            raise RuntimeError((r.stderr or r.stdout).strip()[:200])

    def deshabilitar_cuenta(self, sam, motivo):
        self._ad_uac(sam, True)
        return f"cuenta {sam} deshabilitada en el AD"

    def rehabilitar_cuenta(self, sam):
        self._ad_uac(sam, False)
        return f"cuenta {sam} rehabilitada"

    # --- Microsoft 365: cerrar todas las sesiones de la cuenta
    def revocar_sesiones(self, upn, motivo):
        g = self.cfg.get("graph") or {}
        if not g.get("secreto"):
            raise SinConector("falta defensa.graph (app con User.RevokeSessions.All)")
        cuerpo = urllib.parse.urlencode({"client_id": self.srv.secretos.obtener(g["client_id"]), "client_secret": self.srv.secretos.obtener(g["secreto"]),
                                         "scope": "https://graph.microsoft.com/.default", "grant_type": "client_credentials"}).encode()
        t = json.loads(urllib.request.urlopen(urllib.request.Request(
            f"https://login.microsoftonline.com/{self.srv.secretos.obtener(g['tenant'])}/oauth2/v2.0/token", data=cuerpo), timeout=30).read())["access_token"]
        r = urllib.request.Request(f"https://graph.microsoft.com/v1.0/users/{urllib.parse.quote(upn)}/revokeSignInSessions", data=b"{}", method="POST",
                                   headers={"Authorization": "Bearer " + t, "Content-Type": "application/json"})
        urllib.request.urlopen(r, timeout=30).read()
        return f"sesiones de {upn} cerradas en Microsoft 365"


# ====================================================================== agentes de ciberdefensa
AGENTES = {
    "bloqueo_atacantes": {"nombre": "Bloqueo de atacantes externos", "accion": "bloquear_ip", "auto": True,
                          "que": "Bloquea en el FortiGate la IP de internet que ataca (fuerza bruta, spraying, escaneo, VPN) cuando la certeza es alta.",
                          "deshacer": "desbloquear_ip"},
    "corte_c2": {"nombre": "Corte de comunicaciones maliciosas", "accion": "bloquear_ip", "auto": True,
                 "que": "Corta la salida hacia un servidor malicioso (control de botnet, malware, listas de amenazas, VirusTotal).",
                 "deshacer": "desbloquear_ip"},
    "contencion_equipo": {"nombre": "Contención de equipos", "accion": "aislar_equipo", "auto": False,
                          "que": "Aísla de la red, con Bitdefender, el equipo comprometido de un incidente crítico (malware, control remoto, robo de datos).",
                          "deshacer": "liberar_equipo"},
    "contencion_cuenta": {"nombre": "Contención de cuentas", "accion": "deshabilitar_cuenta", "auto": False,
                          "que": "Deshabilita en el AD la cuenta comprometida (acceso logrado tras un ataque, MFA aprobado a la fuerza) y cierra sus sesiones.",
                          "deshacer": "rehabilitar_cuenta"},
}
ETQ_ACCION = {"bloquear_ip": "Bloquear IP", "aislar_equipo": "Aislar equipo", "deshabilitar_cuenta": "Deshabilitar cuenta", "revocar_sesiones": "Cerrar sesiones"}
# Proveedores de internet de Chile: una IP de ellos puede ser un trabajador desde su casa o su celular
ISP_LOCALES = re.compile(r"claro|entel|movistar|telef[oó]nica|\bvtr\b|\bgtd\b|\bwom\b|mundo pac|telsur|netline|tchile|chile", re.I)
CUENTAS_INTOCABLES = re.compile(r"^(administrador|administrator|admin|krbtgt|invitado|guest|svc[_.-].*|sql.*|backup.*|.*\$)$", re.I)


class Defensa(threading.Thread):
    def __init__(self, srv):
        super().__init__(daemon=True, name="defensa")
        self.srv = srv
        self.cfg = srv.cfg.get("defensa") or {}
        self.modo = "real" if self.cfg.get("modo") == "real" else "simulacion"
        self.avisos = Avisos(srv)
        self.conectores = Conectores(srv)
        self.token = secrets.token_urlsafe(24)
        os.makedirs(ESTADO, exist_ok=True)
        with open(os.path.join(ESTADO, "motor.token"), "w", encoding="utf-8") as fh:
            fh.write(self.token)
        d = _leer("defensa.json", {})
        self.registro = d.get("registro", [])
        self.notificados = d.get("notificados", {})
        # huellas de lo ya avisado: el id de un incidente cambia cuando la ventana de análisis avanza
        # (lleva la hora de su primera detección); la huella no, así el mismo incidente no se avisa 30 veces
        self.huellas = d.get("huellas", {})
        self.aprendizaje = d.get("aprendizaje", {"supresiones": [], "memoria": {}, "triage": {}})
        self.metricas = d.get("metricas", {"incidentes": 0, "avisos": 0})
        self.incidentes = []
        # historial permanente de incidentes (90 días): el motor solo ve la ventana activa
        self.historial = {i["id"]: i for i in _leer("historial.json", {}).get("incidentes", []) if i.get("id")}
        # Conteo mensual de incidentes por gravedad (para el informe mensual: el historial detallado recorta los bajos)
        self.mensual = _leer("mensual.json", {})
        if not self.mensual:  # primera vez: se siembra con el historial que ya existe
            for h in self.historial.values():
                mes = time.strftime("%Y-%m", time.localtime((h.get("ts") or 0) / 1000))
                m = self.mensual.setdefault(mes, {"1": 0, "2": 0, "3": 0, "4": 0})
                m[str(int(h.get("sev") or 1))] = m.get(str(int(h.get("sev") or 1)), 0) + 1
        self._alias_hist = {}  # id nuevo -> id con que quedó en el historial
        # Línea base aprendida: cuenta|origen|equipo -> días en que hubo inicios de sesión (14 días). Lo que se repite
        # en 3 días distintos es rutina (respaldos, monitoreo, integraciones); lo nuevo se sigue viendo como antes.
        self.linea_base = _leer("linea_base.json", {})
        self._lb_guardado = 0
        self._hist_guardado = 0
        self.motor = {"estado": "sin iniciar", "ultimo": None, "eventos": 0, "detecciones": 0, "error": ""}
        self.proc = None
        self.lock = threading.RLock()

    # ---------------------------------------------------------------- persistencia y estado
    def guardar(self):
        with self.lock:
            limite = ahora() - 86400
            self.huellas = {k: v for k, v in self.huellas.items() if v.get("ts", 0) >= limite}
            _guardar("defensa.json", {"registro": self.registro[-2000:], "notificados": dict(list(self.notificados.items())[-3000:]),
                                      "aprendizaje": self.aprendizaje, "metricas": self.metricas, "huellas": self.huellas})

    def agente_cfg(self, aid):
        base = dict(AGENTES[aid])
        base.update((self.cfg.get("agentes") or {}).get(aid) or {})
        base.setdefault("activo", True)
        return base

    def estado(self):
        disp = self.conectores.disponibles()
        tri = self.aprendizaje.get("triage", {})
        fp = sum(1 for v in tri.values() if v.get("estado") == "Falso positivo")
        reales = sum(1 for v in tri.values() if v.get("estado") in ("Escalado", "Contenido", "Cerrado"))
        with self.lock:
            return {"modo": self.modo, "motor": self.motor, "avisos": self.avisos.estado(),
                    "agentes": [{"id": k, **{x: y for x, y in self.agente_cfg(k).items()}, "conector": disp.get(AGENTES[k]["accion"], False),
                                 "acciones": sum(1 for r in self.registro if r["agente"] == k and r["estado"] in ("ejecutada", "simulada"))} for k in AGENTES],
                    "registro": self.registro[-200:][::-1],
                    "propuestas": [r for r in self.registro if r["estado"] == "propuesta"][::-1],
                    "aprendizaje": {"supresiones": self.aprendizaje.get("supresiones", []),
                                    "memoria": sorted(self.aprendizaje.get("memoria", {}).values(), key=lambda x: -x.get("ts", 0))[:300]},
                    "metricas": {**self.metricas, "falsos_positivos": fp, "confirmados": reales,
                                 "precision": round(100 * reales / (reales + fp)) if reales + fp else None},
                    "limites": {"max_acciones_hora": int(self.cfg.get("max_acciones_hora", 5)), "bloqueo_horas": float(self.cfg.get("bloqueo_horas", 24))}}

    def contexto_motor(self):
        """Lo que el motor necesita para analizar igual que la consola: pistas de red, supresiones y memoria de amenazas."""
        intel = getattr(self.srv, "intel", None)
        info = {v: f"memoria de amenazas ({m.get('motivo', 'ataque confirmado')})" for v, m in self.aprendizaje.get("memoria", {}).items()}
        if intel:
            for ip, h in intel.hits.items():
                info[ip] = ", ".join(x["lista"] for x in h["listas"]) + (f" · {info[ip]}" if ip in info else "")
        # Dueño de los rangos de IP ya resueltos por RDAP (IPv4): el motor nombra el destino (Google, Amazon…) en vez de solo la IP
        nubes = []
        if intel:
            for ini, fin, d in list(intel.rangos)[-6000:]:
                org = ((d or {}).get("org") or (d or {}).get("red") or "").strip()
                if org and isinstance(ini, int) and fin < 2 ** 32:
                    nubes.append([ini, fin, org[:48]])
            nubes.sort()
        return {"consola": self.srv.cfg.get("consola", {}), "supresiones": [s["firma"] for s in self.aprendizaje.get("supresiones", [])],
                "ioc": sorted(info), "ioc_info": info, "nubes": nubes,
                "externas": [x for x in self.srv.fichas.get("externas_autorizadas", []) if x[1] < 2 ** 32],
                "rutinas": sorted(k for k, v in self.linea_base.items() if len(v) >= 3),
                "ventana_horas": float((self.srv.cfg.get("motor") or {}).get("ventana_horas", 6))}

    # ---------------------------------------------------------------- resguardos
    def protegido(self, accion, objetivo):
        """Devuelve el motivo si el objetivo NO se puede tocar."""
        prot = [str(x).lower() for x in self.cfg.get("protegidos") or []]
        o = str(objetivo).lower()
        if o in prot:
            return "está en la lista de protegidos"
        veto = nunca_bloquear(self.srv, objetivo)
        if veto:
            return veto
        nb = {str(x).split("#")[0].strip().lower() for x in self.cfg.get("nunca_bloquear") or []}
        if accion == "aislar_equipo" and o in nb:
            return "está en la lista de equipos que SAURON nunca toca"
        if accion == "bloquear_ip":
            if not es_publica(objetivo):
                return "no es una IP pública (nunca se bloquean IPs internas)"
            a = ipaddress.ip_address(objetivo)
            for p in prot + [x.lower() for x in re.split(r"[\s,]+", str((self.srv.cfg.get("consola") or {}).get("destinosConfiables", ""))) if x]:
                try:
                    if "/" in p and a in ipaddress.ip_network(p, strict=False):
                        return f"está dentro de {p} (protegido o destino confiable)"
                except ValueError:
                    pass
            fg = str(((self.srv.cfg.get("fuentes") or {}).get("fortigate") or {}).get("url", ""))
            if objetivo in fg:
                return "es el propio firewall"
        if accion == "aislar_equipo":
            ad = self.srv.fichas.get("ad") or {}
            eq = next((e for e in ad.get("equipos") or [] if e["nombre"].lower() == o), None)
            if eq and (eq.get("dc") or "server" in (eq.get("so") or "").lower()):
                return "es un servidor o controlador de dominio: aislarlo detendría servicios"
            linux = [str(s.get("nombre", "")).lower() for s in ((self.srv.cfg.get("fuentes") or {}).get("linux") or {}).get("servidores") or []]
            if o in linux:
                return "es un servidor Linux vigilado"
        if accion in ("deshabilitar_cuenta", "revocar_sesiones"):
            sam = o.split("@")[0].split("\\")[-1]
            if CUENTAS_INTOCABLES.match(sam):
                return "es una cuenta integrada, de servicio o de equipo"
            ad = self.srv.fichas.get("ad") or {}
            priv = {m.lower() for g in ad.get("grupos") or [] if g.get("privilegiado") for m in g.get("miembros") or []}
            if sam in priv:
                return "es una cuenta con privilegios de dominio: requiere decisión humana"
        return None

    # ---------------------------------------------------------------- acciones
    def _ejecutar(self, r):
        """Ejecuta (o simula) la acción del registro r."""
        if self.modo != "real":
            r.update(estado="simulada", resultado=f"SIMULACIÓN: habría ejecutado «{ETQ_ACCION[r['accion']]}» sobre {r['objetivo']}")
            return
        try:
            fn = getattr(self.conectores, r["accion"])
            r.update(estado="ejecutada", resultado=fn(r["objetivo"], r["motivo"]))
            if r["accion"] == "deshabilitar_cuenta" and self.conectores.disponibles().get("revocar_sesiones") and r.get("upn"):
                try:
                    r["resultado"] += " · " + self.conectores.revocar_sesiones(r["upn"], r["motivo"])
                except Exception as e:
                    r["resultado"] += f" · no se pudieron cerrar las sesiones: {e}"
        except SinConector as e:
            r.update(estado="fallida", resultado=f"No configurado: {e}")
        except Exception as e:
            r.update(estado="fallida", resultado=f"Error: {str(e)[:200]}")

    def proponer(self, agente, accion, objetivo, motivo, incidente, certeza, auto, extra=None):
        with self.lock:
            for r in self.registro:  # una sola acción viva por objetivo (y un descarte por resguardo no se repite en 24 h)
                if r["accion"] == accion and r["objetivo"] == objetivo and r["estado"] in ("propuesta", "ejecutada", "simulada") and (not r.get("vence") or r["vence"] > ahora()):
                    return None
                if r["accion"] == accion and r["objetivo"] == objetivo and r["estado"] == "descartada" and r["ts"] > ahora() - 86400:
                    return None
            bloqueo = self.protegido(accion, objetivo)
            r = {"id": uuid.uuid4().hex[:12], "ts": ahora(), "agente": agente, "accion": accion, "objetivo": objetivo, "motivo": motivo,
                 "incidente": incidente.get("id"), "titulo_inc": incidente.get("titulo"), "sev": incidente.get("sev"), "certeza": certeza,
                 "modo": self.modo, "origen": "auto" if auto else "propuesta", "estado": "propuesta", "resultado": "", **(extra or {})}
            if bloqueo:
                r.update(estado="descartada", resultado=f"Resguardo: no se actúa porque {bloqueo}.")
                self.registro.append(r)
                return r
            hechas = sum(1 for x in self.registro if x["origen"] == "auto" and x["estado"] in ("ejecutada", "simulada") and x["ts"] > ahora() - 3600)
            if auto and hechas >= int(self.cfg.get("max_acciones_hora", 5)):
                r.update(origen="propuesta", resultado="Tope de acciones automáticas por hora alcanzado: queda para aprobación.")
                auto = False
            if auto:
                if accion == "bloquear_ip":
                    r["vence"] = ahora() + float(self.cfg.get("bloqueo_horas", 24)) * 3600
                self._ejecutar(r)
            self.registro.append(r)
        self.guardar()
        self.avisar_accion(r)
        return r

    def operar(self, op, rid=None, datos=None):
        """Acciones desde la consola: aprobar, descartar, deshacer, manual, probar_aviso, modo."""
        datos = datos or {}
        if op == "probar_aviso":
            ok = self.avisos.enviar("SAURON: aviso de prueba", ["Si ves este mensaje, los avisos de SAURON llegan a este canal de Teams."], sev=1, prueba=True)
            return {"ok": ok, "error": self.avisos.ultimo_error}
        if op == "manual":
            acc, obj = datos.get("accion"), str(datos.get("objetivo") or "").strip()
            if acc not in ETQ_ACCION or not obj:
                return {"ok": False, "error": "acción u objetivo inválido"}
            agente = {"bloquear_ip": "bloqueo_atacantes", "aislar_equipo": "contencion_equipo", "deshabilitar_cuenta": "contencion_cuenta",
                      "revocar_sesiones": "contencion_cuenta"}[acc]
            r = self.proponer(agente, acc, obj, datos.get("motivo") or "Acción manual desde la consola", {"id": datos.get("incidente"), "titulo": datos.get("titulo"), "sev": datos.get("sev")},
                              "manual", False, {"upn": datos.get("upn")})
            if r and r["estado"] == "propuesta":
                return self.operar("aprobar", r["id"], {"_por": datos.get("_por")})
            return {"ok": bool(r), "registro": r, "error": "" if r else "ya hay una acción igual activa"}
        with self.lock:
            r = next((x for x in self.registro if x["id"] == rid), None)
            if not r:
                return {"ok": False, "error": "no existe"}
            if datos.get("_por"):
                r["por"] = datos["_por"]
            if op == "aprobar" and r["estado"] == "propuesta":
                if r["accion"] == "bloquear_ip":
                    r["vence"] = ahora() + float(self.cfg.get("bloqueo_horas", 24)) * 3600
                r["origen"] = "usuario"
                self._ejecutar(r)
            elif op == "descartar" and r["estado"] == "propuesta":
                r.update(estado="descartada", resultado="Descartada por el operador")
            elif op == "deshacer" and r["estado"] in ("ejecutada", "simulada"):
                self._deshacer(r, "por el operador")
            else:
                return {"ok": False, "error": f"no se puede «{op}» una acción en estado «{r['estado']}»"}
        self.guardar()
        if op != "descartar":
            self.avisar_accion(r)
        return {"ok": True, "registro": r}

    def _deshacer(self, r, por):
        inv = AGENTES[r["agente"]]["deshacer"]
        if r["estado"] == "simulada" or self.modo != "real":
            r.update(estado="revertida", resultado=r.get("resultado", "") + f" · revertida {por} (simulación)")
            return
        try:
            res = getattr(self.conectores, inv)(r["objetivo"])
            r.update(estado="revertida", resultado=r.get("resultado", "") + f" · revertida {por}: {res}")
        except Exception as e:
            r["resultado"] = r.get("resultado", "") + f" · no se pudo revertir: {str(e)[:150]}"

    # ---------------------------------------------------------------- decisión: qué hacer con cada incidente
    def evaluar(self, inc):
        intel = getattr(self.srv, "intel", None)
        memoria = self.aprendizaje.get("memoria", {})
        sev = inc.get("sev", 1)
        for d in inc.get("detecciones") or []:
            if d.get("sev", 1) <= 1:
                continue  # lo que el firewall ya bloqueó no necesita otra acción
            ents = d.get("entidades") or []
            tit = (d.get("titulo") or "").lower()
            for e in ents:
                if e.get("t") != "ip" or not es_publica(e.get("v", "")):
                    continue
                ip = e["v"]
                rep = intel.veredicto(ip) if intel else {"sev": 0, "listas": []}
                en_memoria = ip in memoria
                info = intel.nombre(ip, encolar=False) if intel else None
                grande = bool(info and info.get("grande"))
                listas = ", ".join(x["lista"] for x in rep["listas"])
                # entrante: atacante
                if e.get("rol") == "origen" and d.get("detector") in ("credenciales", "accesos", "reconocimiento", "inteligencia", "virustotal"):
                    fuerte = d.get("sev", 1) >= 3 and re.search(r"fuerza bruta|spraying|exitoso tras|éxito tras|escaneo", tit)
                    alta = rep["sev"] >= 3 or en_memoria or (fuerte and not grande)
                    # solo actúa sin preguntar si sabe quién es el dueño de la red y no es un proveedor chileno
                    # (salvo que la IP esté en listas de amenazas o en la memoria)
                    local = bool(info and (info.get("pais") == "CL" or ISP_LOCALES.search(f"{info.get('org', '')} {info.get('servicio', '')}")))
                    conocida = bool(info and info.get("completo"))
                    seguro = rep["sev"] >= 3 or en_memoria or (conocida and not local)
                    if alta or d.get("sev", 1) >= 3:
                        motivo = f"{d.get('titulo')}" + (f" · en listas: {listas}" if listas else "") + (" · ya atacó antes (memoria de amenazas)" if en_memoria else "") \
                            + (f" · {info.get('servicio')}" if info and info.get("servicio") else "") + (" · proveedor chileno: puede ser alguien de la empresa" if local else "")
                        ag = self.agente_cfg("bloqueo_atacantes")
                        if ag["activo"]:
                            self.proponer("bloqueo_atacantes", "bloquear_ip", ip, motivo, inc, "alta" if alta else "media", bool(ag["auto"] and alta and not grande and seguro))
                # saliente: destino malicioso
                if e.get("rol") in ("objetivo", "rel") and (d.get("detector") in ("virustotal", "inteligencia") or rep["sev"] >= 3):
                    alta = rep["sev"] >= 3 or en_memoria or d.get("detector") == "virustotal"
                    if info and ISP_LOCALES.search(f"{info.get('org', '')} {info.get('servicio', '')}") and rep["sev"] < 3 and not en_memoria:
                        alta = False  # destino en un proveedor chileno sin reputación mala: decide una persona
                    ag = self.agente_cfg("corte_c2")
                    if ag["activo"] and (alta or d.get("sev", 1) >= 3):
                        motivo = f"{d.get('titulo')}" + (f" · en listas: {listas}" if listas else "")
                        self.proponer("corte_c2", "bloquear_ip", ip, motivo, inc, "alta" if alta else "media", bool(ag["auto"] and alta and not grande))
        tacticas = set(inc.get("tacticas") or [])
        p0 = inc.get("p0") or {}
        if sev >= 4 and p0.get("t") == "host" and tacticas & {"TA0011", "TA0010", "TA0002"}:
            ag = self.agente_cfg("contencion_equipo")
            if ag["activo"]:
                self.proponer("contencion_equipo", "aislar_equipo", p0["v"], f"Incidente crítico: {inc.get('titulo')}", inc, "alta", bool(ag["auto"]))
        cuentas = [d for d in inc.get("detecciones") or [] if re.search(r"exitoso tras|éxito tras|mfa|compromiso de", (d.get("titulo") or "").lower())]
        if cuentas and sev >= 3:
            u = next((e["v"] for d in cuentas for e in d.get("entidades") or [] if e.get("t") == "usuario"), None) or (p0.get("v") if p0.get("t") == "usuario" else None)
            ag = self.agente_cfg("contencion_cuenta")
            if u and ag["activo"]:
                self.proponer("contencion_cuenta", "deshabilitar_cuenta", u.split("\\")[-1].split("@")[0], f"Cuenta comprometida: {cuentas[0].get('titulo')}", inc,
                              "alta" if sev >= 4 else "media", bool(ag["auto"] and sev >= 4), {"upn": u if "@" in u else ""})

    # ---------------------------------------------------------------- avisos
    @staticmethod
    def huellas_de(inc):
        """Rasgos estables de un incidente: su actor principal y sus detecciones más graves (sin horas ni cantidades)."""
        h = set()
        for k in ("p0", "origen"):
            v = (inc.get(k) or {}).get("v")
            if v:
                h.add("ent:" + str(v).lower())
        dets = sorted(inc.get("detecciones") or [], key=lambda d: -(d.get("sev") or 0))
        for d in dets[:3]:
            if d.get("firma"):
                h.add("det:" + d["firma"])
        return h

    def avisar_incidente(self, inc):
        umbral = int((self.srv.cfg.get("avisos") or {}).get("umbral", 3))
        sev = inc.get("sev", 1)
        if sev < umbral or self.notificados.get(inc["id"], 0) >= sev:
            return
        self.notificados[inc["id"]] = sev
        # ¿ya se avisó este mismo incidente (con otro id) en las últimas 12 h, con igual o mayor gravedad?
        hs = self.huellas_de(inc)
        visto = [self.huellas[h] for h in hs if h in self.huellas and self.huellas[h].get("ts", 0) >= ahora() - 12 * 3600]
        for h in hs:
            prev = self.huellas.get(h) or {}
            self.huellas[h] = {"ts": ahora() if not visto else prev.get("ts", ahora()), "sev": max(sev, prev.get("sev", 0))}
        if visto and max(v.get("sev", 0) for v in visto) >= sev:
            return
        etq = {4: "CRÍTICO", 3: "ALTO"}.get(sev, "MEDIO")
        p0, org = inc.get("p0") or {}, inc.get("origen") or {}
        props = [r for r in self.registro if r.get("incidente") == inc["id"] and r["estado"] in ("propuesta", "ejecutada", "simulada")]
        ok = self.avisos.enviar(f"🛑 SAURON · Incidente {etq} ({inc.get('score')}/100)", [
            f"**{inc.get('titulo')}**", inc.get("historia", ""),
            *[f"• {ETQ_ACCION[r['accion']]} {r['objetivo']}: {'ejecutada' if r['estado'] == 'ejecutada' else 'simulada' if r['estado'] == 'simulada' else 'pendiente de tu aprobación en SAURON'}" for r in props][:4]],
            sev=sev, ancla=f"inc={inc['id']}", hechos=[("Inicio", time.strftime("%d-%m %H:%M", time.localtime((inc.get("ts") or 0) / 1000))), ("Paciente cero", p0.get("v")),
                             ("Origen", org.get("v")), ("Fuentes", ", ".join(inc.get("fuentes") or [])), ("Incidente", inc["id"])])
        if ok:
            self.metricas["avisos"] = self.metricas.get("avisos", 0) + 1

    def avisar_accion(self, r):
        if r["estado"] not in ("ejecutada", "simulada", "propuesta", "fallida", "revertida"):
            return
        if r["estado"] == "propuesta" and r.get("sev", 0) < 4:
            return  # las propuestas van en el aviso del incidente; solo las de incidentes críticos se avisan aparte
        verbo = {"ejecutada": "EJECUTÓ", "simulada": "SIMULÓ", "propuesta": "PROPONE", "fallida": "NO PUDO", "revertida": "REVIRTIÓ"}[r["estado"]]
        self.avisos.enviar(f"🛡️ SAURON {verbo}: {ETQ_ACCION[r['accion']]} {r['objetivo']}", [r["motivo"], r.get("resultado", "")],
                           sev=4 if r["estado"] in ("ejecutada", "propuesta") else 3, ancla="defensa",
                           hechos=[("Agente", AGENTES[r["agente"]]["nombre"]), ("Certeza", r.get("certeza")), ("Modo", "real" if self.modo == "real" else "simulación"),
                                   ("Incidente", r.get("incidente")), ("Vence", time.strftime("%d-%m %H:%M", time.localtime(r["vence"])) if r.get("vence") else "")])

    # ---------------------------------------------------------------- entrada del motor
    def recibir(self, datos):
        incs = datos.get("incidentes") or []
        with self.lock:
            self.incidentes = incs
            self.motor.update(estado="ok", ultimo=ahora(), eventos=datos.get("eventos", 0), detecciones=datos.get("detecciones", 0),
                              suprimidas=datos.get("suprimidas", 0), error="")
            vistos = set(self.metricas.get("ids", []))
            nuevos = [i["id"] for i in incs if i["id"] not in vistos]
            self.metricas["incidentes"] = self.metricas.get("incidentes", 0) + len(nuevos)
            self.metricas["ids"] = list(vistos | set(nuevos))[-5000:]
            self.registrar_historial(incs, bool(nuevos))
            self.aprender_accesos(datos.get("accesos") or [])
        for inc in incs:
            try:
                self.evaluar(inc)
                self.avisar_incidente(inc)
            except Exception as e:
                log(f"Defensa: {inc.get('id')}: {e}")
        self.guardar()

    # ---------------------------------------------------------------- historial
    def registrar_historial(self, incs, hay_nuevos):
        t = ahora()
        for i in incs:
            dets = i.get("detecciones") or []
            ents = {}
            for d in dets:
                for e in d.get("entidades") or []:
                    if e.get("t") in ("host", "usuario", "ip") and e.get("v"):
                        k = (e["t"], e["v"])
                        ents[k] = ents.get(k, 0) + 1
            # El id lleva la hora de la primera detección y cambia cuando la ventana avanza: si un incidente reciente
            # (visto en las últimas 2 h) tiene el mismo actor y la misma detección principal, es el mismo y se continúa.
            hs = self.huellas_de(i)
            clave = i["id"]
            if clave not in self.historial:
                clave = self._alias_hist.get(i["id"]) or clave
            if clave not in self.historial and hs:
                ent = {x for x in hs if x.startswith("ent:")}
                det = {x for x in hs if x.startswith("det:")}
                for k, v in sorted(self.historial.items(), key=lambda x: -(x[1].get("ultimo") or 0))[:400]:
                    if (v.get("ultimo") or 0) < t - 7200:
                        break
                    vh = set(v.get("huellas") or [])
                    if (vh & det) and (not ent or vh & ent):
                        clave = k
                        self._alias_hist[i["id"]] = k
                        break
            nuevo = clave not in self.historial
            h = self.historial.get(clave) or {"id": clave, "visto": t}
            sev_antes = int(h.get("sev") or 0)
            h["huellas"] = sorted(hs)
            h.update(titulo=i.get("titulo"), score=max(h.get("score") or 0, i.get("score") or 0), sev=max(h.get("sev") or 0, i.get("sev") or 0),
                     ts=i.get("ts"), tsFin=max(h.get("tsFin") or 0, i.get("tsFin") or 0), fuentes=i.get("fuentes") or [], tacticas=i.get("tacticas") or [],
                     tecnicas=sorted({d.get("tecnica") for d in dets if d.get("tecnica")}), detectores=sorted({d.get("detector") for d in dets if d.get("detector")}),
                     ndet=max(h.get("ndet") or 0, len(dets)), p0=i.get("p0"), origen=i.get("origen"), ultimo=t,
                     entidades=[{"t": k[0], "v": k[1], "n": n} for k, n in sorted(ents.items(), key=lambda x: -x[1])[:10]])
            self.historial[clave] = h
            sev_ahora = int(h.get("sev") or 0)
            if nuevo or sev_ahora > sev_antes:
                mes = time.strftime("%Y-%m", time.localtime((h.get("ts") or t * 1000) / 1000))
                m = self.mensual.setdefault(mes, {"1": 0, "2": 0, "3": 0, "4": 0})
                if not nuevo and sev_antes:
                    m[str(sev_antes)] = max(0, m.get(str(sev_antes), 0) - 1)
                m[str(sev_ahora)] = m.get(str(sev_ahora), 0) + 1
        if len(self._alias_hist) > 20000:
            self._alias_hist = dict(list(self._alias_hist.items())[-10000:])
        if hay_nuevos or t - self._hist_guardado > 300:
            limite = t - 90 * 86400
            self.historial = {k: v for k, v in self.historial.items() if (v.get("ultimo") or 0) >= limite}
            if len(self.historial) > 8000:
                # los medios, altos y críticos se guardan los 90 días completos; el tope recorta solo los bajos más antiguos
                graves = {k: v for k, v in self.historial.items() if int(v.get("sev") or 0) >= 2}
                bajos = sorted(((k, v) for k, v in self.historial.items() if k not in graves), key=lambda x: x[1].get("ultimo") or 0)
                cupo = max(2000, 8000 - len(graves))
                self.historial = {**graves, **dict(bajos[-cupo:])}
            _guardar("historial.json", {"incidentes": list(self.historial.values())})
            _guardar("mensual.json", {k: v for k, v in sorted(self.mensual.items())[-24:]})
            self._hist_guardado = t

    def aprender_accesos(self, accesos):
        hoy = time.strftime("%Y-%m-%d")
        for k, _n in accesos[:5000]:
            dias = self.linea_base.setdefault(str(k)[:200], [])
            if hoy not in dias:
                dias.append(hoy)
        t = ahora()
        if t - self._lb_guardado > 1800:
            limite = time.strftime("%Y-%m-%d", time.localtime(t - 14 * 86400))
            self.linea_base = {k: [d for d in v if d >= limite] for k, v in self.linea_base.items()}
            self.linea_base = {k: v for k, v in self.linea_base.items() if v}
            if len(self.linea_base) > 30000:
                self.linea_base = dict(sorted(self.linea_base.items(), key=lambda x: x[1][-1])[-30000:])
            _guardar("linea_base.json", self.linea_base)
            self._lb_guardado = t

    def historial_publico(self):
        t = ahora()
        with self.lock:
            tri = self.aprendizaje.get("triage", {})
            incs = sorted(self.historial.values(), key=lambda x: -(x.get("ts") or 0))[:4000]
            incs = [{**x, "activo": (x.get("ultimo") or 0) > t - 900, "estado": (tri.get(x["id"]) or {}).get("estado") or "Nuevo"} for x in incs]
            return {"incidentes": incs, "registro": self.registro[-2000:][::-1], "modo": self.modo, "generado": t}

    # ---------------------------------------------------------------- aprendizaje
    def aprender(self, op, datos):
        with self.lock:
            a = self.aprendizaje
            if op == "suprimir":
                if str(datos.get("firma", "")).startswith("senuelos|"):
                    return {"ok": False, "error": "los señuelos no se silencian: tocar una trampa siempre es un ataque (si fue una prueba, ignora el incidente)"}
                if not any(s["firma"] == datos["firma"] for s in a["supresiones"]):
                    a["supresiones"].append({"firma": datos["firma"], "ejemplo": datos.get("ejemplo", "")[:200], "motivo": datos.get("motivo", "Falso positivo"), "ts": ahora()})
            elif op == "quitar":
                a["supresiones"] = [s for s in a["supresiones"] if s["firma"] != datos["firma"]]
            elif op == "confirmar":
                for i in datos.get("iocs") or []:
                    v = str(i.get("v") or "").lower()
                    if v and (i.get("t") != "ip" or es_publica(v)):
                        m = a["memoria"].setdefault(v, {"t": i.get("t"), "v": v, "ts": ahora(), "incidente": datos.get("incidente"), "motivo": datos.get("motivo", "Ataque confirmado")})
                        m["ultimo"] = ahora()
            elif op == "olvidar":
                a["memoria"].pop(str(datos.get("v", "")).lower(), None)
            elif op == "triage":
                a.setdefault("triage", {})[datos["id"]] = {"estado": datos.get("estado"), "ts": ahora()}
            else:
                return {"ok": False, "error": "operación desconocida"}
        self.guardar()
        return {"ok": True}

    # ---------------------------------------------------------------- motor 24/7 y mantención
    def lanzar_motor(self):
        mc = self.srv.cfg.get("motor") or {}
        if mc.get("activo") is False:
            self.motor["estado"] = "apagado"
            return
        node = mc.get("node") or shutil.which("node")
        if not node:
            self.motor.update(estado="error", error="falta Node.js: sin él la detección corre solo con la consola abierta")
            return
        puerto = self.srv.cfg.get("puerto", 8765)
        self.proc = subprocess.Popen([node, os.path.join(AQUI, "sauron_motor.js"), f"http://127.0.0.1:{puerto}", os.path.join(ESTADO, "motor.token")],
                                     stdout=subprocess.DEVNULL, stderr=open(os.path.join(ESTADO, "motor.log"), "a", encoding="utf-8"),
                                     creationflags=SIN_VENTANA, cwd=os.path.dirname(AQUI))
        self.motor.update(estado="iniciando", pid=self.proc.pid)

    def run(self):
        time.sleep(20)  # que el servidor HTTP y las fuentes partan antes
        while True:
            try:
                if self.proc is None or self.proc.poll() is not None:
                    if self.proc is not None:
                        self.motor.update(estado="reiniciando", error=f"el motor terminó (código {self.proc.returncode}); se relanza")
                    self.lanzar_motor()
                with self.lock:
                    cambio = False
                    for r in self.registro:  # bloqueos temporales que vencen
                        if r.get("vence") and r["vence"] < ahora() and r["estado"] in ("ejecutada", "simulada"):
                            self._deshacer(r, "al vencer el plazo")
                            r["estado"] = "vencida" if r["estado"] == "revertida" else r["estado"]
                            cambio = True
                if cambio:
                    self.guardar()
            except Exception as e:
                log(f"Defensa: {e}")
            time.sleep(30)
