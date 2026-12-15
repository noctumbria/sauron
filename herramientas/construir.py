"""Arma SAURON en un solo archivo autocontenido: index.html (lo que publica GitHub Pages).

- Toma dev.html (la página de desarrollo, que carga css/ y js/ sueltos) e incrusta todo.
- Agrega una Content-Security-Policy que prohíbe toda conexión de red salvo al puente local
  de VirusTotal en 127.0.0.1 (connect-src solo loopback): la evidencia no puede salir del equipo.

Uso:  python herramientas/construir.py [--sin-demo]
"""
import os
import re
import sys
import hashlib

AQUI = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(AQUI)
SIN_DEMO = "--sin-demo" in sys.argv

CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
       "img-src data: blob:; connect-src 'self' http://127.0.0.1:* http://localhost:*; font-src 'none'; media-src 'none'; "
       "object-src 'none'; frame-src 'none'; worker-src 'self'; manifest-src 'self'; form-action 'none'; base-uri 'none'")


def leer(rel):
    with open(os.path.join(RAIZ, rel), encoding="utf-8") as fh:
        return fh.read()


html = leer("dev.html")
html = html.replace("<!--CSP-->", f'<meta http-equiv="Content-Security-Policy" content="{CSP}">')
html = re.sub(r'<link rel="stylesheet" href="([^"]+)">', lambda m: f"<style>\n{leer(m.group(1))}\n</style>", html)


def script(m):
    rel = m.group(1)
    if SIN_DEMO and "escenario-demo" in rel:
        return ""
    js = leer(rel).replace("</script", "<\\/script")
    return f"<script>/* {rel} */\n{js}\n</script>"


html = re.sub(r'<script src="([^"]+)"></script>', script, html)
assert 'src="' not in re.sub(r"<script>.*?</script>", "", html, flags=re.S), "quedó un recurso externo"

salida = os.path.join(RAIZ, "index.html")
with open(salida, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(html)
datos = html.encode("utf-8")
print(f"index.html  {len(datos) / 1024:.0f} KB  sha256 {hashlib.sha256(datos).hexdigest()}")
