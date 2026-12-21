"""SAURON — salud propia y resumen diario.

1. SAURON se vigila a sí mismo: avisa en Teams si una fuente deja de entregar datos, si el motor 24/7 se detiene,
   si un conector de defensa deja de estar disponible o si una acción de defensa falla; y avisa cuando se recupera.
   (Si el servidor completo deja de responder, avisa el vigilante del servidor: docker/vigilante.sh.)
2. Resumen diario: a la hora configurada (08:00 por defecto) publica una tarjeta con las últimas 24 horas.

Configuración (sección «avisos»):
    "salud":   {"activo": true, "gracia_min": 10, "repetir_h": 6}
    "resumen": {"activo": true, "hora": "08:00"}
"""
import json
import os
import re
import threading
import time

log = print
ahora = time.time
PESO_POSTURA = {4: 0.10, 3: 0.06, 2: 0.03, 1: 0.01}  # igual que la consola (notaPostura)


RE_CANTIDAD = re.compile(r"\b\d[\d.,]*\s*(MB|GB|KB|TB|intentos|archivos|equipos|veces|conexiones|IPs?|IP\(s\)|eventos|detecciones|sesiones)\b", re.I)


def incidentes_desde(srv, desde):
    """Incidentes vistos desde `desde` (epoch s), sin repeticiones ni falsos positivos revisados.

    Sale del historial de la defensa (que ya continúa un incidente aunque cambie su id) y además junta los que solo
    cambian en una cantidad («205 MB», «110 intentos») el mismo día. Formato: {"t", "s", "v", "ts", "fin"}."""
    d = srv.defensa
    with d.lock:
        hist = list(d.historial.values())
        tri = dict((d.aprendizaje or {}).get("triage", {}))
    out = {}
    for h in hist:
        fin = max((h.get("tsFin") or 0) / 1000, h.get("ultimo") or 0)
        if fin < desde or (tri.get(h.get("id")) or {}).get("estado") == "Falso positivo":
            continue
        dia = time.strftime("%Y-%m-%d", time.localtime((h.get("ts") or 0) / 1000))
        k = (RE_CANTIDAD.sub(r"# \1", str(h.get("titulo") or ""))[:120], dia)
        x = {"t": str(h.get("titulo") or "")[:160], "s": int(h.get("score") or 0), "v": int(h.get("sev") or 0),
             "ts": (h.get("ts") or 0) / 1000, "fin": fin, "sg": "sigma" in (h.get("detectores") or [])}
        y = out.get(k)
        if not y or (x["v"], x["s"]) > (y["v"], y["s"]):
            out[k] = x
    return list(out.values())


def centinela(srv, inc, caidas):
    """La cara del Centinela (la misma regla que la consola, js/centinela.js), en palabras para Teams."""
    inv = srv.inventario
    hall = (((inv.get("ad") or {}).get("hallazgos")) or []) + (((inv.get("entra") or {}).get("hallazgos")) or []) + (((inv.get("bitdefender") or {}).get("hallazgos")) or [])
    p = nota_postura(hall) if hall else None
    if any(v.get("v") == 4 and ahora() - (v.get("fin") or 0) < 7200 for v in inc):
        return "furioso: hay un incidente crítico activo"
    if caidas:
        return "de reojo: " + ", ".join(caidas) + " con problemas"
    if p is None:
        return "sin datos de postura"
    cara = "en calma" if p >= 90 else "en alerta" if p >= 70 else "golpeado" if p >= 50 else "muy golpeado"
    return f"{cara} (postura total {p}/100)"


def nota_postura(hallazgos):
    n = 1.0
    for h in hallazgos or []:
        n *= 1 - PESO_POSTURA.get(int(h.get("sev") or 0), 0)
    return round(100 * n)


def hhmm(ts):
    return time.strftime("%H:%M", time.localtime(ts)) if ts else "—"


class Salud(threading.Thread):
    def __init__(self, srv, casa):
        super().__init__(daemon=True, name="salud")
        self.srv = srv
        c = srv.cfg.get("avisos") or {}
        self.cfg_salud = dict({"activo": True, "gracia_min": 10, "repetir_h": 6}, **(c.get("salud") or {}))
        self.cfg_res = dict({"activo": True, "hora": "08:00"}, **(c.get("resumen") or {}))
        self.archivo = os.path.join(casa, "estado", "salud.json")
        self.inicio = ahora()
        self.est = {"caidas": {}, "incidentes": {}, "fallidas_vistas": [], "ultimo_resumen": "", "base": {}}
        if os.path.exists(self.archivo):
            try:
                with open(self.archivo, encoding="utf-8") as fh:
                    self.est.update(json.load(fh))
            except (OSError, ValueError):
                pass
        self.conectores_antes = None

    def guardar(self):
        try:
            tmp = self.archivo + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self.est, fh, ensure_ascii=False)
            os.replace(tmp, self.archivo)
        except OSError:
            pass

    def avisar(self, titulo, lineas, sev, hechos=None):
        try:
            # los avisos de salud no cuentan para el tope por hora: son pocos y no se deben perder
            return self.srv.defensa.avisos.enviar(titulo, lineas, sev=sev, hechos=hechos, prueba=True)
        except Exception as e:
            log(f"Salud: no se pudo avisar ({e})")
            return False

    # ------------------------------------------------------------------ salud
    def _problemas(self):
        """{clave: (nombre, detalle)} de lo que hoy está mal."""
        mal = {}
        for f in self.srv.fuentes:
            e = f.estado
            cada = float(getattr(f, "cada", 60) or 60)
            umbral = max(900, 4 * cada)
            ok = e.get("ultimo_ok")
            if e.get("estado") == "error" and (not ok or ahora() - ok > 300):
                mal[f"fuente:{f.fid}"] = (e.get("nombre") or f.fid, e.get("error") or "con error")
            elif ok and ahora() - ok > umbral:
                mal[f"fuente:{f.fid}"] = (e.get("nombre") or f.fid, f"sin datos desde las {hhmm(ok)}")
            elif not ok and ahora() - self.inicio > umbral:
                mal[f"fuente:{f.fid}"] = (e.get("nombre") or f.fid, e.get("error") or "todavía no entrega datos")
        d = getattr(self.srv, "defensa", None)
        if d is not None:
            m = d.motor or {}
            if m.get("estado") in ("error", "apagado") or (m.get("ultimo") and ahora() - m["ultimo"] > 600):
                mal["motor"] = ("Motor 24/7", m.get("error") or f"sin análisis desde las {hhmm(m.get('ultimo'))}")
            try:
                disp = d.conectores.disponibles()
            except Exception as e:
                disp = {}
                mal["conectores"] = ("Conectores de defensa", str(e)[:150])
            if self.conectores_antes is not None:
                for k, v in disp.items():
                    if self.conectores_antes.get(k) and not v:
                        mal[f"conector:{k}"] = (f"Conector «{k.replace('_', ' ')}»", "dejó de estar disponible (credencial ausente o rechazada)")
            for k, v in disp.items():  # sigue caído mientras no vuelva
                if f"conector:{k}" in self.est["caidas"] and not v:
                    mal[f"conector:{k}"] = (f"Conector «{k.replace('_', ' ')}»", "sigue sin estar disponible")
            self.conectores_antes = disp
        return mal

    def revisar(self):
        if not self.cfg_salud.get("activo", True) or ahora() - self.inicio < float(self.cfg_salud["gracia_min"]) * 60:
            return
        mal = self._problemas()
        caidas = self.est["caidas"]
        repetir = float(self.cfg_salud["repetir_h"]) * 3600
        for k, (nombre, detalle) in mal.items():
            c = caidas.get(k)
            if not c:
                caidas[k] = {"desde": ahora(), "avisado": ahora(), "nombre": nombre}
                self.avisar(f"⚠️ SAURON · {nombre}: sin funcionar", [detalle, "SAURON sigue operando con el resto de sus fuentes."], 3,
                            [("Desde", hhmm(ahora())), ("Servidor", self.srv.estado().get("equipo", ""))])
            elif ahora() - c["avisado"] > repetir:
                c["avisado"] = ahora()
                self.avisar(f"⚠️ SAURON · {nombre}: sigue sin funcionar", [detalle], 3, [("Desde", hhmm(c["desde"]))])
        for k in [k for k in caidas if k not in mal]:
            c = caidas.pop(k)
            dur = int((ahora() - c["desde"]) / 60)
            self.avisar(f"✅ SAURON · {c['nombre']}: recuperado", [f"Volvió a funcionar después de {dur} min."], 1)
        # acciones de defensa que fallaron
        d = getattr(self.srv, "defensa", None)
        if d is not None:
            vistas = set(self.est["fallidas_vistas"])
            for r in list(d.registro)[:50]:
                rid = f"{r.get('ts')}|{r.get('objetivo')}"
                if r.get("estado") == "fallida" and rid not in vistas and ahora() - (r.get("ts") or 0) < 3600:
                    vistas.add(rid)
                    self.avisar(f"⚠️ SAURON · falló una acción de defensa: {r.get('accion', '')} sobre {r.get('objetivo', '')}",
                                [str(r.get("resultado") or r.get("error") or "")[:300], str(r.get("motivo") or "")[:300]], 3)
            self.est["fallidas_vistas"] = sorted(vistas)[-200:]

    # ------------------------------------------------------------------ historia de incidentes (el motor ve solo su ventana)
    def acumular(self):
        d = getattr(self.srv, "defensa", None)
        if d is None:
            return
        h = self.est["incidentes"]
        for i in list(d.incidentes or []):
            k = i.get("id")
            if not k:
                continue
            x = h.get(k) or {}
            sigma = any(z.get("detector") == "sigma" for z in i.get("detecciones") or [])
            h[k] = {"t": i.get("titulo", "")[:160], "s": max(int(i.get("score") or 0), x.get("s", 0)), "v": int(i.get("sev") or 0),
                    "ts": x.get("ts") or i.get("ts") or ahora(), "fin": i.get("tsFin") or i.get("ts") or ahora(), "sg": sigma or x.get("sg", False)}
        for k in [k for k, v in h.items() if ahora() - (v.get("fin") or 0) > 3 * 86400]:
            h.pop(k)

    # ------------------------------------------------------------------ resumen diario
    def resumen(self, forzar=False):
        hoy = time.strftime("%Y-%m-%d")
        hh, mm = (self.cfg_res.get("hora") or "08:00").split(":")
        t = time.localtime()
        if not forzar and (not self.cfg_res.get("activo", True) or self.est["ultimo_resumen"] == hoy or (t.tm_hour, t.tm_min) < (int(hh), int(mm))):
            return False
        desde = ahora() - 86400
        inc = incidentes_desde(self.srv, desde)
        por_sev = {s: sum(1 for v in inc if v["v"] == s) for s in (4, 3, 2, 1)}
        top = sorted(inc, key=lambda v: -v["s"])[:5]
        d = self.srv.defensa
        acc = [r for r in d.registro if (r.get("ts") or 0) >= desde]
        ejec = [r for r in acc if r.get("estado") == "ejecutada"]
        prop = [r for r in acc if r.get("estado") in ("propuesta", "pendiente")]
        fall = [r for r in acc if r.get("estado") == "fallida"]
        avisos = [e for e in d.avisos.envios if (e.get("ts") or 0) >= desde and "Resumen" not in e.get("titulo", "")]
        inv = self.srv.inventario
        hall = ((inv.get("ad") or {}).get("hallazgos")) or []
        nota = nota_postura(hall)
        base = self.est.get("base") or {}
        cs = inv.get("csirt") or {}
        nuevas = [a for a in cs.get("alertas") or [] if a.get("afecta") and (a.get("ts") or 0) >= desde]
        expo = (inv.get("exposicion") or {}).get("alertas") or {}
        expuestas = [c for c, x in expo.items() if x.get("estado") == "expuesto"]
        fuentes = self.srv.estado().get("fuentes") or []
        mal = [f["nombre"] for f in fuentes if f.get("estado") not in ("ok", "pendiente")]
        pendientes = [f["nombre"] for f in fuentes if f.get("estado") == "pendiente"]
        seq = self.srv.flujo.seq
        eventos = seq - int(base.get("seq") or seq) if base.get("seq") else None
        lineas = []
        if por_sev[4] or por_sev[3]:
            lineas.append(f"**{por_sev[4]} incidentes críticos y {por_sev[3]} altos** en las últimas 24 h.")
        else:
            lineas.append("Sin incidentes altos ni críticos en las últimas 24 h.")
        for v in top:
            lineas.append(f"• {v['t']} · puntaje {v['s']}{' · Sigma' if v.get('sg') else ''}")
        if ejec:
            lineas.append(f"**Defensa:** {len(ejec)} acción(es) ejecutada(s): " + ", ".join(f"{r.get('accion', '').replace('_', ' ')} {r.get('objetivo', '')}" for r in ejec[:6]))
        if prop:
            lineas.append(f"**{len(prop)} propuesta(s) esperan tu decisión** en la pestaña Defensa.")
        if fall:
            lineas.append(f"⚠️ {len(fall)} acción(es) de defensa fallaron.")
        if nuevas:
            lineas.append(f"**ANCI:** {len(nuevas)} alerta(s) nueva(s) que nos afectan: " + "; ".join(f"{a['cod']} {a['titulo'][:60]}" for a in nuevas[:4]))
        if expuestas:
            lineas.append(f"Alertas de la ANCI con equipos todavía expuestos: {len(expuestas)} (versión instalada frente a la que corrige).")
        ayer = time.strftime("%Y-%m-%d", time.localtime(ahora() - 2 * 86400))
        kev_nuevos = [x for x in cs.get("kev_stack") or [] if (x.get("agregado") or "") >= ayer]
        if kev_nuevos:
            lineas.append(f"**CISA KEV:** {len(kev_nuevos)} vulnerabilidad(es) que ya se explotan y tocan lo que tenemos: "
                          + "; ".join(f"{x['cve']} ({x['producto']})" for x in kev_nuevos[:4]) + ". Detalle en la pestaña Alertas ANCI.")
        cob = ((inv.get("bitdefender") or {}).get("cobertura") or {})
        falta = [x for x in cob.get("equipos") or [] if x.get("estado") in ("desconocido", "sin_agente")]
        nuevos_sin = [x["nombre"] for x in falta if x["nombre"] not in set(base.get("sin_bd") or [])] if base.get("sin_bd") is not None else []
        if falta:
            srvs = [x["nombre"] for x in falta if x.get("tipo") == "servidor"]
            lineas.append(f"**Bitdefender:** {len(falta)} computador(es) activo(s) sin protección" + (f", {len(srvs)} servidor(es): {', '.join(srvs[:5])}" if srvs else "")
                          + (f". Nuevos desde ayer: {', '.join(nuevos_sin[:8])}" if nuevos_sin else "") + ". Detalle en Postura → Cobertura de Bitdefender.")
        lineas.append("Fuentes: todas operando." if not mal else f"⚠️ Fuentes con problemas: {', '.join(mal)}.")
        if pendientes:
            lineas.append(f"Esperando un permiso para empezar: {', '.join(pendientes)}.")
        hechos = [("Incidentes (crít./altos/medios/bajos)", f"{por_sev[4]} / {por_sev[3]} / {por_sev[2]} / {por_sev[1]}"),
                  ("Acciones de defensa", f"{len(ejec)} ejecutadas · {len(prop)} propuestas · {len(fall)} fallidas"),
                  ("Avisos enviados", str(len(avisos))),
                  ("Cobertura de Bitdefender", f"{(cob.get('resumen') or {}).get('porcentaje', '—')}% · {len(falta)} sin protección" if cob else "—"),
                  ("Centinela", centinela(self.srv, inc, mal)),
                  ("Postura del AD", f"{nota}/100" + (f" ({'+' if nota - base['nota'] >= 0 else ''}{nota - base['nota']} vs. ayer)" if base.get("nota") is not None else "")),
                  ("Eventos analizados", f"{eventos:,}".replace(",", ".") if eventos is not None else "—"),
                  ("Reglas Sigma activas", str(((self.srv.sigma.resumen() if getattr(self.srv, "sigma", None) else {}) or {}).get("activas", "—")))]
        ok = self.avisar(f"📋 SAURON · Resumen diario {time.strftime('%d-%m-%Y')}", lineas, 2 if not (por_sev[4] or fall) else 3, hechos)
        if ok or forzar:
            self.est["ultimo_resumen"] = hoy if not forzar else self.est["ultimo_resumen"]
            self.est["base"] = {"seq": seq, "nota": nota, "t": ahora(), "sin_bd": [x["nombre"] for x in falta]}
        return ok

    # ------------------------------------------------------------------ ciclo
    def historial_postura(self):
        """Una foto por día de la postura total (AD + Entra ID + Bitdefender): la consola muestra su evolución."""
        inv = self.srv.inventario
        if not inv.get("ad"):
            return
        ad = (inv.get("ad") or {}).get("hallazgos") or []
        hall = ad + ((inv.get("entra") or {}).get("hallazgos") or []) + ((inv.get("bitdefender") or {}).get("hallazgos") or [])
        hoy = time.strftime("%Y-%m-%d")
        h = [x for x in self.est.get("postura_hist") or [] if x[0] != hoy]
        h.append([hoy, nota_postura(hall), nota_postura(ad), len(hall)])
        self.est["postura_hist"] = h[-180:]
        inv["postura"] = {"hist": self.est["postura_hist"]}

    def run(self):
        while True:
            try:
                self.historial_postura()
                self.acumular()
                self.revisar()
                self.resumen()
                self.guardar()
            except Exception as e:
                log(f"Salud: {e}")
            time.sleep(60)
