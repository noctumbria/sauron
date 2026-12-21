"""Arma las dos ediciones de SAURON, cada una en un solo archivo autocontenido:

- oficial.html  SAURON OFICIAL: solo datos reales, la sirve el servicio en http://127.0.0.1:8765/
                (acceso directo «SAURON OFICIAL»). No trae el escenario ficticio ni la presentación.
- index.html    SAURON BETA: demostración con un ataque simulado y la presentación guiada. Es lo
                que publica GitHub Pages y lo que abre el acceso directo «SAURON BETA»
                (http://127.0.0.1:8765/beta). Nunca se conecta a la red real.

Toma dev.html (la página de desarrollo, que carga css/ y js/ sueltos), incrusta todo y agrega una
Content-Security-Policy que prohíbe toda conexión de red salvo al propio equipo (127.0.0.1).

Uso:  python herramientas/construir.py
"""
import hashlib
import base64
import os
import re

AQUI = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(AQUI)
VERSION = "1.14.0"

CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
       "img-src data: blob:; connect-src 'self' http://127.0.0.1:* http://localhost:*; font-src data:; media-src 'none'; "
       "object-src 'none'; frame-src 'none'; worker-src 'self'; manifest-src 'self'; form-action 'none'; base-uri 'none'")

EDICIONES = {
    "oficial": {"salida": "oficial.html", "titulo": "SAURON OFICIAL · Centro de Operaciones de Seguridad",
                "manifest": "manifest.webmanifest", "tema": "#7d1420", "demo": False, "colores": {}},
    "beta": {"salida": "index.html", "titulo": "SAURON BETA · Demostración con datos ficticios",
             "manifest": "manifest-beta.webmanifest", "tema": "#8a5a00", "demo": True,
             # el ojo del ícono en ámbar: en la barra de tareas se distingue de la oficial
             "colores": {"%23f2777f": "%23ffd27a", "%23d6303f": "%23e09a1a"}},
}


def leer(rel):
    with open(os.path.join(RAIZ, rel), encoding="utf-8") as fh:
        return fh.read()


def incrustar_fuentes(css):
    """Las tipografías van dentro del HTML (la consola no carga nada externo: font-src data:)."""
    def a_data(m):
        with open(os.path.join(RAIZ, m.group(1)), "rb") as fh:
            return "url(data:font/woff2;base64," + base64.b64encode(fh.read()).decode() + ")"
    return re.sub(r"url\((fuentes/[\w.-]+\.woff2)\)", a_data, css)


def centinela_movil():
    """La app móvil lleva el mismo Centinela que la consola (su CSP no permite scripts externos)."""
    p = os.path.join(RAIZ, "movil.html")
    with open(p, encoding="utf-8") as fh:
        html = fh.read()
    nuevo = re.sub(r"(/\*CENTINELA-INI\*/).*?(/\*CENTINELA-FIN\*/)", lambda m: m.group(1) + "\n" + leer("js/centinela.js") + "\n" + m.group(2), html, flags=re.S)
    if nuevo != html:
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(nuevo)


def armar(ed, c):
    html = leer("dev.html")
    html = html.replace("<!--CSP-->", f'<meta http-equiv="Content-Security-Policy" content="{CSP}">')
    html = html.replace("<!--EDICION-->", f'<script>window.SAURON_EDICION = "{ed}"; window.SAURON_VERSION = "{VERSION}";</script>')
    html = re.sub(r"<title>.*?</title>", f"<title>{c['titulo']}</title>", html, count=1)
    html = html.replace('<link rel="manifest" href="manifest.webmanifest">', f'<link rel="manifest" href="{c["manifest"]}">')
    html = re.sub(r'<meta name="theme-color" content="[^"]*">', f'<meta name="theme-color" content="{c["tema"]}">', html, count=1)
    html = html.replace("<body>", f'<body class="ed-{ed}">', 1)
    m = re.search(r'<link rel="icon" href="([^"]+)">', html)
    if m and c["colores"]:
        ico = m.group(1)
        for a, b in c["colores"].items():
            ico = ico.replace(a, b)
        html = html.replace(m.group(1), ico)
    html = re.sub(r'<link rel="stylesheet" href="([^"]+)">', lambda m: f"<style>\n{incrustar_fuentes(leer(m.group(1)))}\n</style>", html)

    def script(m):
        rel = m.group(1)
        if not c["demo"] and "escenario-demo" in rel:
            return ""  # la oficial no lleva datos ficticios
        js = leer(rel).replace("</script", "<\\/script")
        return f"<script>/* {rel} */\n{js}\n</script>"

    html = re.sub(r'<script src="([^"]+)"></script>', script, html)
    assert 'src="' not in re.sub(r"<script>.*?</script>", "", html, flags=re.S), "quedó un recurso externo"
    if not c["demo"]:
        assert "SAURON_DEMO =" not in html, "la edición oficial no puede llevar el escenario ficticio"
    with open(os.path.join(RAIZ, c["salida"]), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(html)
    datos = html.encode("utf-8")
    print(f"{c['salida']:13} {ed:8} {len(datos) / 1024:5.0f} KB  sha256 {hashlib.sha256(datos).hexdigest()}")


centinela_movil()
for ed, c in EDICIONES.items():
    armar(ed, c)
