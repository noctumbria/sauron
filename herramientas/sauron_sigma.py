"""SAURON — reglas Sigma (SigmaHQ, https://github.com/SigmaHQ/sigma).

Descarga el paquete oficial de reglas de la comunidad (versión publicada en GitHub), se queda con las que SAURON
puede evaluar con lo que recolecta (registros de seguridad y de sistema de Windows, y Linux) y las sirve ya
convertidas a JSON en /api/sigma. La evaluación la hace el mismo motor JavaScript de la consola y del motor 24/7
(js/sigma.js), así que una regla nueva protege en los dos lados sin tocar código.

Solo lee páginas públicas de GitHub. Las reglas se publican bajo la Detection Rule License (DRL) 1.1: SAURON
muestra autor y enlace de cada regla al usarla.
"""
import io
import json
import os
import re
import threading
import time
import urllib.request
import zipfile

try:
    import yaml  # pip install pyyaml
except ImportError:  # sin PyYAML SAURON funciona igual, solo sin reglas Sigma
    yaml = None

log = print
ahora = time.time

# (product, service, category) que SAURON sabe evaluar -> clave interna del origen del evento
ORIGENES = {
    ("windows", "security", None): "win:security",
    ("windows", "system", None): "win:system",
    ("windows", "windefend", None): "win:windefend",
    ("windows", "powershell", None): "win:powershell",
    ("windows", None, "ps_script"): "win:ps_script",
    ("windows", None, "process_creation"): "win:process_creation",
    ("linux", None, None): "linux",
    ("linux", "auth", None): "linux",
    ("linux", "sshd", None): "linux",
    ("linux", "sudo", None): "linux",
    ("linux", "syslog", None): "linux",
    ("linux", "cron", None): "linux",
    ("linux", "guacamole", None): "linux",
    ("linux", "vsftpd", None): "linux",
    ("linux", "clamav", None): "linux",
}
MODIFICADORES = {"contains", "startswith", "endswith", "all", "re", "windash", "cidr", "exists", "i", "m", "s",
                 "gt", "gte", "lt", "lte", "base64", "base64offset", "wide", "utf16le", "utf16be", "utf16"}
NIVELES = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
REPO = "https://github.com/SigmaHQ/sigma"


def _campos(nodo, out):
    """Nombres de campo que usa una detección (sin modificadores)."""
    if isinstance(nodo, dict):
        for k, v in nodo.items():
            out.add(k.split("|")[0])
            _campos(v, out)
    elif isinstance(nodo, list):
        for x in nodo:
            if isinstance(x, dict):
                _campos(x, out)


def _mods(nodo, out):
    if isinstance(nodo, dict):
        for k, v in nodo.items():
            out.update(k.split("|")[1:])
            _mods(v, out)
    elif isinstance(nodo, list):
        for x in nodo:
            _mods(x, out)


def _ids(det):
    """EventID que exige la regla (si los fija); vacío si puede ser cualquiera."""
    ids = set()
    for k, v in det.items():
        if k == "condition":
            continue
        for m in (v if isinstance(v, list) else [v]):
            if isinstance(m, dict) and "EventID" in m:
                for x in (m["EventID"] if isinstance(m["EventID"], list) else [m["EventID"]]):
                    try:
                        ids.add(int(x))
                    except (TypeError, ValueError):
                        pass
    return ids


def convertir(doc, ruta):
    """Regla YAML -> dict compacto para el motor JS, o (None, motivo) si SAURON no la puede evaluar."""
    if not isinstance(doc, dict) or doc.get("correlation") or doc.get("type") == "correlation":
        return None, "correlación"
    ls = doc.get("logsource") or {}
    clave = ORIGENES.get((ls.get("product"), ls.get("service"), ls.get("category")))
    if not clave:
        return None, "origen"
    det = doc.get("detection") or {}
    cond = det.get("condition")
    if not isinstance(cond, str) or "|" in cond or "near" in cond:
        return None, "condición"
    mods = set()
    _mods({k: v for k, v in det.items() if k != "condition"}, mods)
    if mods - MODIFICADORES or mods & {"base64", "base64offset", "wide", "utf16le", "utf16be", "utf16", "fieldref"}:
        return None, "modificador"
    campos = set()
    for k, v in det.items():  # las claves de primer nivel son nombres de selección; los campos van dentro
        if k not in ("condition", "timeframe"):
            _campos(v, campos)
    tags = [str(t).lower() for t in doc.get("tags") or []]
    return {
        "id": str(doc.get("id") or ruta), "t": str(doc.get("title") or "").strip(), "d": str(doc.get("description") or "").strip()[:600],
        "n": str(doc.get("level") or "medium").lower(), "s": NIVELES.get(str(doc.get("level") or "medium").lower(), 2),
        "st": str(doc.get("status") or "").lower(), "tags": tags, "o": clave,
        "det": {k: v for k, v in det.items() if k not in ("condition", "timeframe")}, "c": cond.strip(),
        "ids": sorted(_ids(det)), "campos": sorted(campos),
        "fp": [str(x)[:160] for x in (doc.get("falsepositives") or [])][:4], "a": str(doc.get("author") or "")[:160],
        "f": str(doc.get("modified") or doc.get("date") or ""), "ref": [str(x) for x in (doc.get("references") or [])][:3],
        "arch": ruta,
    }, None


class ReglasSigma(threading.Thread):
    """Mantiene al día las reglas Sigma: revisa la última versión publicada cada `cada_h` horas."""

    def __init__(self, srv, cfg, casa):
        super().__init__(daemon=True, name="sigma")
        self.srv, self.cfg = srv, cfg or {}
        self.dir = os.path.join(casa, "estado", "sigma")
        os.makedirs(self.dir, exist_ok=True)
        self.archivo = os.path.join(self.dir, "reglas.json")
        self.datos = {"version": "", "leido": 0, "reglas": [], "omitidas": {}, "paquete": ""}
        self.error = ""
        self.lock = threading.Lock()
        if os.path.exists(self.archivo):
            try:
                with open(self.archivo, encoding="utf-8") as fh:
                    self.datos = json.load(fh)
            except (OSError, ValueError):
                pass
        self._filtrar()

    # ------------------------------------------------------------------ filtro configurable
    def _filtrar(self):
        """Aplica nivel mínimo, estados y exclusiones del config sobre el paquete completo."""
        nivel = NIVELES.get(str(self.cfg.get("nivel_minimo", "medium")).lower(), 2)
        estados = set(self.cfg.get("estados") or ["stable", "test"])
        excl = set(self.cfg.get("excluir") or [])
        activas = [r for r in self.datos.get("reglas", []) if r["s"] >= nivel and r["st"] in estados and r["id"] not in excl]
        with self.lock:
            self.activas = activas
            self.firma = f"{self.datos.get('version')}|{len(activas)}|{nivel}|{','.join(sorted(estados))}|{len(excl)}"

    def publico(self):
        with self.lock:
            return {"version": self.datos.get("version"), "leido": self.datos.get("leido"), "paquete": self.datos.get("paquete"),
                    "firma": self.firma, "total": len(self.datos.get("reglas", [])), "omitidas": self.datos.get("omitidas", {}),
                    "error": self.error, "repo": REPO, "licencia": "Detection Rule License (DRL) 1.1", "reglas": self.activas}

    def resumen(self):
        with self.lock:
            por = {}
            for r in self.activas:
                por[r["o"]] = por.get(r["o"], 0) + 1
            return {"version": self.datos.get("version"), "activas": len(self.activas), "por_origen": por, "error": self.error}

    def requisitos_windows(self):
        """EventID y campos que piden las reglas activas de los registros de Windows (para el colector de los DC).
        Los campos van por EventID para no inflar los eventos de mucho volumen (4624) con datos que nadie mira."""
        ids = {"security": set(), "system": set()}
        campos = {}
        ok = lambda c: c and c not in ("EventID", "Channel", "Provider_Name", "Computer") and re.fullmatch(r"[A-Za-z][\w]*", c)
        procesos = False
        with self.lock:
            for r in self.activas:
                if r["o"] in ("win:security", "win:system"):
                    ids[r["o"].split(":")[1]].update(r["ids"])
                    for i in (r["ids"] or ["*"]):
                        campos.setdefault(str(i), set()).update(c for c in r["campos"] if ok(c))
                elif r["o"] == "win:process_creation":
                    procesos = True
        if procesos:  # 4688 trae los procesos con otros nombres de campo; el motor JS los traduce a los de Sysmon
            ids["security"].add(4688)
            campos.setdefault("4688", set()).update({"NewProcessName", "CommandLine", "ParentProcessName", "SubjectDomainName",
                                                     "MandatoryLabel", "NewProcessId", "ProcessId", "TokenElevationType"})
        return {"ids": ids, "campos": {k: sorted(v) for k, v in campos.items()}}

    # ------------------------------------------------------------------ descarga
    def _get(self, url, binario=False):
        r = urllib.request.Request(url, headers={"User-Agent": "SAURON (lector de reglas Sigma publicas)", "Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(r, timeout=90) as x:
            b = x.read()
        return b if binario else b.decode("utf-8", "replace")

    def actualizar(self, forzar=False):
        if yaml is None:
            raise RuntimeError("falta PyYAML (pip install pyyaml)")
        paquete = self.cfg.get("paquete", "sigma_all_rules.zip")
        rel = json.loads(self._get("https://api.github.com/repos/SigmaHQ/sigma/releases/latest"))
        tag = rel.get("tag_name", "")
        if not forzar and tag == self.datos.get("version") and paquete == self.datos.get("paquete"):
            self.datos["leido"] = ahora()
            return False
        url = next((a["browser_download_url"] for a in rel.get("assets", []) if a.get("name") == paquete), None)
        if not url:
            raise RuntimeError(f"la versión {tag} no trae {paquete}")
        zb = self._get(url, binario=True)
        with open(os.path.join(self.dir, "paquete.zip"), "wb") as fh:
            fh.write(zb)
        reglas, omitidas = [], {}
        with zipfile.ZipFile(io.BytesIO(zb)) as z:
            for n in z.namelist():
                if not n.endswith((".yml", ".yaml")):
                    continue
                try:
                    docs = list(yaml.safe_load_all(z.read(n).decode("utf-8", "replace")))
                except yaml.YAMLError:
                    omitidas["yaml"] = omitidas.get("yaml", 0) + 1
                    continue
                for d in docs:
                    r, motivo = convertir(d, n)
                    if r:
                        reglas.append(r)
                    elif motivo:
                        omitidas[motivo] = omitidas.get(motivo, 0) + 1
        self.datos = {"version": tag, "leido": ahora(), "paquete": paquete, "reglas": reglas, "omitidas": omitidas}
        tmp = self.archivo + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.datos, fh, ensure_ascii=False)
        os.replace(tmp, self.archivo)
        self._filtrar()
        log(f"Sigma: versión {tag}, {len(reglas)} reglas evaluables ({len(self.activas)} activas)")
        return True

    def run(self):
        cada = float(self.cfg.get("cada_h", 24)) * 3600
        espera = 20 if not self.datos.get("reglas") else max(60, cada - (ahora() - float(self.datos.get("leido") or 0)))
        while True:
            time.sleep(espera)
            try:
                self.actualizar()
                self.error = ""
                espera = cada
            except Exception as e:  # sin internet se sigue con las reglas ya descargadas
                self.error = str(e)[:200]
                log(f"Sigma: no se pudo actualizar: {self.error}")
                espera = 1800
