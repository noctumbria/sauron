"""SAURON — informe mensual de seguridad (HTML listo para imprimir o guardar como PDF).

Se arma en el servidor con lo que SAURON ya guarda: historial de incidentes (90 días), conteo mensual por gravedad,
registro de defensa, cobertura de Bitdefender, alertas del CSIRT Nacional (ANCI) y catálogo KEV, exposición real,
postura del AD y de Entra ID, y el estado de las fuentes. Sirve como evidencia de monitoreo continuo (ISO/IEC 27001,
controles de registro, monitoreo y gestión de incidentes) y para cuestionarios de terceros.
"""
import collections
import html
import re
import time

MESES = ["enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto", "septiembre", "octubre", "noviembre", "diciembre"]
SEV = {4: "Crítica", 3: "Alta", 2: "Media", 1: "Baja"}
# escala ordinal de un solo tono: más oscuro = más grave (la leyenda y los totales escritos acompañan siempre al color)
COLOR_SEV = {2: "#e88f86", 3: "#d4483b", 4: "#7f1d1a"}
TACTICAS = {"TA0043": "Reconocimiento externo", "TA0001": "Acceso inicial", "TA0002": "Ejecución", "TA0003": "Persistencia", "TA0004": "Escalada de privilegios",
            "TA0005": "Evasión", "TA0006": "Robo de credenciales", "TA0007": "Descubrimiento", "TA0008": "Movimiento lateral", "TA0009": "Recolección",
            "TA0011": "Comando y control", "TA0010": "Exfiltración", "TA0040": "Impacto"}
ACCIONES = {"bloquear_ip": "Bloquear IP en el FortiGate", "aislar_equipo": "Aislar equipo (Bitdefender)", "deshabilitar_cuenta": "Deshabilitar cuenta (AD)",
            "revocar_sesiones": "Cerrar sesiones de Microsoft 365", "cortar_c2": "Cortar comunicación con C2"}
E = html.escape
# cantidades que cambian entre lecturas del mismo incidente («205 MB», «110 intentos»): no lo vuelven otro incidente
RE_CANTIDAD = re.compile(r"\b\d[\d.,]*\s*(MB|GB|KB|TB|intentos|archivos|equipos|veces|conexiones|IPs?|IP\(s\)|eventos|detecciones|sesiones)\b", re.I)


def _rango_mes(mes):
    a, m = (int(x) for x in mes.split("-"))
    ini = time.mktime((a, m, 1, 0, 0, 0, 0, 0, -1))
    a2, m2 = (a + 1, 1) if m == 12 else (a, m + 1)
    fin = time.mktime((a2, m2, 1, 0, 0, 0, 0, 0, -1))
    return ini, fin


def miles(n):
    return f"{int(n):,}".replace(",", ".")


def _fecha(t, hora=False):
    return time.strftime("%d-%m-%Y %H:%M" if hora else "%d-%m-%Y", time.localtime(t)) if t else "—"


def _grafico(por_dia, dias, ini):
    """Barras apiladas por día (media, alta, crítica). SVG estático, pensado para imprimir."""
    ancho, alto, izq, abajo, arriba = 720, 200, 34, 22, 16
    maximo = max([sum(por_dia.get(d, {}).values()) for d in range(dias)] + [1])
    paso = max(1, -(-maximo // 4))
    tope = paso * 4
    bw = (ancho - izq - 6) / dias
    y = lambda v: arriba + (alto - arriba - abajo) * (1 - v / tope)  # noqa: E731
    p = [f'<svg viewBox="0 0 {ancho} {alto}" width="100%" role="img" aria-label="Incidentes por día y gravedad">']
    for k in range(5):
        v = paso * k
        p.append(f'<line x1="{izq}" x2="{ancho}" y1="{y(v):.1f}" y2="{y(v):.1f}" stroke="#e7e2e1" stroke-width="1"/>'
                 f'<text x="{izq - 6}" y="{y(v) + 4:.1f}" text-anchor="end" font-size="10" fill="#6b6261">{v}</text>')
    for d in range(dias):
        x = izq + d * bw + 2
        base = 0
        segs = por_dia.get(d, {})
        tot = sum(segs.values())
        for s in (2, 3, 4):
            n = segs.get(s, 0)
            if not n:
                continue
            y1, y0 = y(base + n), y(base)
            h = max(0.0, y0 - y1 - (2 if base else 0))  # 2 px de separación entre segmentos
            p.append(f'<rect x="{x:.1f}" y="{y1:.1f}" width="{max(1.0, bw - 4):.1f}" height="{h:.1f}" rx="2" fill="{COLOR_SEV[s]}">'
                     f'<title>{E(_fecha(ini + d * 86400))}: {n} {SEV[s].lower()}(s)</title></rect>')
            base += n
        if tot and (tot == maximo or d % 7 == 0):
            p.append(f'<text x="{x + (bw - 4) / 2:.1f}" y="{y(tot) - 4:.1f}" text-anchor="middle" font-size="9.5" fill="#2b2322">{tot}</text>')
        if d % 5 == 0 or d == dias - 1:
            p.append(f'<text x="{x + (bw - 4) / 2:.1f}" y="{alto - 6}" text-anchor="middle" font-size="10" fill="#6b6261">{d + 1}</text>')
    p.append("</svg>")
    ley = " ".join(f'<span class="ley"><i style="background:{COLOR_SEV[s]}"></i>{SEV[s]}</span>' for s in (4, 3, 2))
    return "".join(p) + f'<div class="leyenda">{ley}<span class="dim">· día del mes · los de gravedad baja se cuentan aparte</span></div>'


def generar(srv, mes=None, version=""):
    t = time.time()
    mes = mes or time.strftime("%Y-%m")
    ini, fin = _rango_mes(mes)
    a, m = (int(x) for x in mes.split("-"))
    dias = int(round((fin - ini) / 86400))
    nombre_mes = f"{MESES[m - 1]} de {a}"
    en_curso = ini <= t < fin
    d = srv.defensa
    with d.lock:
        hist = list(d.historial.values())
        reg = list(d.registro)
        tri = dict((d.aprendizaje or {}).get("triage", {}))
        modo = d.modo
    inv = srv.inventario
    # Un mismo patrón puede quedar varias veces en el historial (p. ej. antes de la 1.12.1 el id cambiaba con la ventana):
    # se cuenta un incidente por título y día, con la gravedad y el puntaje más altos que alcanzó
    unicos = {}
    for h in hist:
        if not ini * 1000 <= (h.get("ts") or 0) < fin * 1000:
            continue
        k = (RE_CANTIDAD.sub(r"# \1", str(h.get("titulo") or ""))[:120], time.strftime("%Y-%m-%d", time.localtime((h.get("ts") or 0) / 1000)))
        x = unicos.get(k)
        if not x or (int(h.get("sev") or 0), int(h.get("score") or 0)) > (int(x.get("sev") or 0), int(x.get("score") or 0)):
            unicos[k] = h
    todos = list(unicos.values())
    es_fp = lambda h: (tri.get(h["id"]) or {}).get("estado") == "Falso positivo"  # noqa: E731
    descartados = [h for h in todos if es_fp(h) and int(h.get("sev") or 0) >= 2]
    incs = [h for h in todos if not es_fp(h)]
    graves = [h for h in incs if int(h.get("sev") or 0) >= 2]
    conteo = {s: sum(1 for h in incs if int(h.get("sev") or 0) == s) for s in (1, 2, 3, 4)}
    por_dia = collections.defaultdict(lambda: collections.Counter())
    for h in graves:
        k = int(((h.get("ts") or 0) / 1000 - ini) // 86400)
        if 0 <= k < dias:
            por_dia[k][int(h["sev"])] += 1
    tacticas = collections.Counter(tc for h in graves for tc in h.get("tacticas") or [])
    entidades = collections.Counter()
    for h in graves:
        for e in (h.get("entidades") or [])[:3]:
            entidades[(e.get("t"), e.get("v"))] += 1
    top = sorted((h for h in incs if int(h.get("sev") or 0) >= 3), key=lambda h: (-int(h.get("score") or 0), -(h.get("ts") or 0)))[:20]
    estados_tri = collections.Counter((tri.get(h["id"]) or {}).get("estado") or "Nuevo" for h in graves)

    acc = [r for r in reg if ini <= (r.get("ts") or 0) < fin]
    por_estado = collections.Counter(r.get("estado") for r in acc)
    ejec = [r for r in acc if r.get("estado") == "ejecutada"]

    cob = ((inv.get("bitdefender") or {}).get("cobertura") or {})
    cr = cob.get("resumen") or {}
    sin_bd = [x for x in cob.get("equipos") or [] if x.get("estado") in ("desconocido", "sin_agente")]
    cs = inv.get("csirt") or {}
    anci_mes = [x for x in cs.get("alertas") or [] if ini <= (x.get("ts") or 0) < fin and x.get("tipo") == "Vulnerabilidad"]
    anci_nos = [x for x in anci_mes if x.get("afecta")]
    expo = (inv.get("exposicion") or {}).get("alertas") or {}
    expuestas = {c: x for c, x in expo.items() if x.get("estado") == "expuesto"}
    kev = [x for x in cs.get("kev_stack") or [] if time.strftime("%Y-%m-%d", time.localtime(ini)) <= (x.get("agregado") or "") < time.strftime("%Y-%m-%d", time.localtime(fin))]
    ad = inv.get("ad") or {}
    hall = [dict(h, _o="Active Directory") for h in ad.get("hallazgos") or []] + [dict(h, _o="Entra ID") for h in (inv.get("entra") or {}).get("hallazgos") or []]
    hall.sort(key=lambda h: -int(h.get("sev") or 0))
    try:
        import sauron_salud
        nota = sauron_salud.nota_postura(ad.get("hallazgos") or [])
    except Exception:
        nota = None
    fuentes = srv.estado().get("fuentes") or []
    dominio = (ad.get("resumen") or {}).get("dominio") or ""
    graves_total = conteo[3] + conteo[4]

    # ---------------------------------------------------------------- resumen ejecutivo (texto)
    frases = []
    if graves_total:
        frases.append(f"En {nombre_mes} SAURON registró <b>{conteo[4]} incidente(s) crítico(s) y {conteo[3]} alto(s)</b>, además de {conteo[2]} medio(s) y {miles(conteo[1])} de gravedad baja.")
    else:
        frases.append(f"En {nombre_mes} no hubo incidentes altos ni críticos. SAURON registró {conteo[2]} incidente(s) medio(s) y {miles(conteo[1])} de gravedad baja.")
    if descartados:
        frases.append(f"Además, {len(descartados)} incidente(s) medio(s) o más se revisaron y descartaron como falso positivo; no se cuentan en las cifras.")
    if ejec:
        frases.append(f"La defensa ejecutó <b>{len(ejec)} acción(es)</b> ({', '.join(f'{n} {ACCIONES.get(k, k).lower()}' for k, n in collections.Counter(r.get('accion') for r in ejec).most_common(3))}).")
    if por_estado.get("propuesta") or por_estado.get("pendiente"):
        frases.append(f"Quedan {por_estado.get('propuesta', 0) + por_estado.get('pendiente', 0)} propuesta(s) de defensa sin decisión.")
    if cr:
        frases.append(f"Bitdefender protege el <b>{cr.get('porcentaje', '—')} %</b> de los {cr.get('activos', '—')} computadores activos; faltan {cr.get('sin_bitdefender', len(sin_bd))}.")
    if anci_nos or kev:
        frases.append(f"El CSIRT Nacional publicó {len(anci_mes)} alerta(s) de vulnerabilidades, {len(anci_nos)} sobre tecnología que usamos"
                      + (f"; CISA agregó {len(kev)} vulnerabilidad(es) que ya se explotan y tocan nuestro stack" if kev else "") + ".")
    if expuestas:
        frases.append(f"Al cierre hay <b>{len(expuestas)} alerta(s) con equipos todavía expuestos</b> (versión instalada menor que la corregida).")
    if nota is not None:
        frases.append(f"La postura del Active Directory está en <b>{nota}/100</b>.")

    def kpi(v, l, cl=""):
        return f'<div class="kpi {cl}"><b>{v}</b><span>{l}</span></div>'

    filas_top = "".join(
        f"<tr><td class='mono'>{E(_fecha((h.get('ts') or 0) / 1000, True))}</td><td><span class='sev s{int(h.get('sev') or 0)}'>{SEV.get(int(h.get('sev') or 0), '')}</span></td>"
        f"<td><b>{E(str(h.get('titulo') or ''))}</b><div class='dim'>{E(', '.join(TACTICAS.get(x, x) for x in (h.get('tacticas') or [])[:3]))}"
        f"{' · ' + E(', '.join((h.get('tecnicas') or [])[:4])) if h.get('tecnicas') else ''}</div></td><td class='num'>{int(h.get('score') or 0)}</td>"
        f"<td>{E((tri.get(h['id']) or {}).get('estado') or 'Nuevo')}</td></tr>" for h in top) or "<tr><td colspan='5' class='dim'>Sin incidentes altos ni críticos en el período.</td></tr>"
    filas_acc = "".join(
        f"<tr><td class='mono'>{E(_fecha(r.get('ts'), True))}</td><td>{E(ACCIONES.get(r.get('accion'), str(r.get('accion') or '')))}</td><td class='mono'>{E(str(r.get('objetivo') or ''))}</td>"
        f"<td>{E(str(r.get('estado') or ''))}</td><td>{E(str(r.get('por') or ('SAURON (automática)' if r.get('origen') != 'propuesta' else '—')))}</td>"
        f"<td class='dim'>{E(str(r.get('motivo') or '')[:110])}</td></tr>" for r in sorted(acc, key=lambda r: r.get("ts") or 0)[-60:]) \
        or "<tr><td colspan='6' class='dim'>Sin acciones de defensa en el período.</td></tr>"
    filas_tac = "".join(f"<tr><td>{E(TACTICAS.get(k, k))}</td><td class='num'>{n}</td></tr>" for k, n in tacticas.most_common(8)) \
        or "<tr><td colspan='2' class='dim'>—</td></tr>"
    filas_ent = "".join(f"<tr><td>{E({'usuario': 'Cuenta', 'host': 'Equipo', 'ip': 'IP'}.get(k[0], k[0]))}</td><td class='mono'>{E(str(k[1]))}</td><td class='num'>{n}</td></tr>"
                        for k, n in entidades.most_common(10)) or "<tr><td colspan='3' class='dim'>—</td></tr>"
    filas_anci = "".join(
        f"<tr><td class='mono'>{E(x['cod'])}</td><td>{E(x.get('titulo') or '')}<div class='dim'>{E(', '.join(z['tec'] for z in x['afecta']))}</div></td>"
        f"<td class='num'>{x.get('cvss') or '—'}</td><td>{'Sí' if x.get('kev') else 'No'}</td>"
        f"<td>{E({'expuesto': 'Expuesto', 'corregido': 'Corregido', 'no_afecta': 'No afecta'}.get((expo.get(x['cod']) or {}).get('estado'), (expo.get(x['cod']) or {}).get('estado') or 'Sin cálculo'))}</td></tr>"
        for x in anci_nos[:40]) or "<tr><td colspan='5' class='dim'>Ninguna alerta del período toca la tecnología que usamos.</td></tr>"
    filas_kev = "".join(f"<tr><td class='mono'>{E(x['cve'])}</td><td>{E(x['producto'])}<div class='dim'>{E(x.get('nombre') or '')}</div></td><td>{E(x['agregado'])}</td>"
                        f"<td>{E(x.get('vence') or '')}</td><td>{'Sí' if x.get('ransomware') else 'No'}</td></tr>" for x in kev[:30])
    filas_hall = "".join(f"<tr><td><span class='sev s{int(h.get('sev') or 0)}'>{SEV.get(int(h.get('sev') or 0), '')}</span></td><td>{E(h['_o'])}</td>"
                         f"<td><b>{E(h.get('titulo') or '')}</b><div class='dim'>{E(h.get('accion') or '')}</div></td></tr>" for h in hall if int(h.get("sev") or 0) >= 2) \
        or "<tr><td colspan='3' class='dim'>Sin hallazgos de gravedad media o mayor.</td></tr>"
    rutas = cr.get("rutas") or {}
    nom_ruta = {"dominio": "Equipos del dominio (GPO)", "entra": "Solo en Entra ID (Intune o manual)", "servidor": "Servidores (ventana coordinada)",
                "red": "Vistos solo en la red (identificar dueño)", "macos": "macOS"}
    filas_bd = "".join(f"<tr><td>{E(nom_ruta.get(k, k))}</td><td class='num'>{n}</td></tr>" for k, n in sorted(rutas.items(), key=lambda x: -x[1]))
    filas_fu = "".join(f"<tr><td>{E(f.get('nombre') or f.get('id'))}</td><td>{E({'ok': 'Operando', 'pendiente': 'Esperando permiso', 'error': 'Con error', 'iniciando': 'Arrancando'}.get(f.get('estado'), str(f.get('estado'))))}</td>"
                       f"<td class='dim'>{E(str(f.get('error') or f.get('detalle') or '')[:140])}</td></tr>" for f in fuentes)

    estilo = """
    @page { size: A4; margin: 16mm 14mm; }
    * { box-sizing: border-box; }
    body { font: 13px/1.5 "Segoe UI", system-ui, sans-serif; color: #2b2322; margin: 0; background: #f4f1f0; }
    .hoja { max-width: 900px; margin: 0 auto; background: #fff; padding: 36px 44px; }
    .cab { display: flex; align-items: center; gap: 16px; border-bottom: 3px solid #7f1d1a; padding-bottom: 14px; }
    .cab img { width: 54px; height: 54px; }
    .cab h1 { margin: 0; font-size: 22px; letter-spacing: .02em; color: #7f1d1a; }
    .cab .sub { color: #6b6261; font-size: 12.5px; }
    h2 { font-size: 15.5px; color: #7f1d1a; margin: 26px 0 8px; border-bottom: 1px solid #eadad8; padding-bottom: 4px; break-after: avoid; }
    .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 14px 0 6px; }
    .kpi { border: 1px solid #eadad8; border-radius: 8px; padding: 10px 12px; }
    .kpi b { display: block; font-size: 22px; color: #2b2322; }
    .kpi span { font-size: 11.5px; color: #6b6261; }
    .kpi.alerta { border-color: #d4483b; background: #fdf3f2; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; break-inside: auto; }
    th { text-align: left; font-weight: 600; color: #6b6261; border-bottom: 1px solid #d9cfcd; padding: 5px 6px; }
    td { border-bottom: 1px solid #f0e9e8; padding: 5px 6px; vertical-align: top; }
    tr { break-inside: avoid; }
    .num { text-align: right; font-variant-numeric: tabular-nums; }
    .mono { font-family: Consolas, monospace; font-size: 11.5px; white-space: nowrap; }
    .dim { color: #857b7a; font-size: 11.5px; }
    .sev { display: inline-block; padding: 0 7px; border-radius: 9px; font-size: 11px; font-weight: 600; color: #fff; }
    .sev.s4 { background: #7f1d1a; } .sev.s3 { background: #d4483b; } .sev.s2 { background: #c98a2b; } .sev.s1 { background: #8b8584; }
    .dos { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }
    .leyenda { display: flex; gap: 14px; align-items: center; font-size: 11.5px; margin-top: 4px; }
    .ley i { display: inline-block; width: 11px; height: 11px; border-radius: 2px; margin-right: 5px; vertical-align: -1px; }
    .resumen p { margin: 6px 0; }
    .nota { background: #faf6f5; border-left: 3px solid #d4483b; padding: 8px 12px; font-size: 12px; color: #4a4140; }
    .barra { position: sticky; top: 0; background: #2b2322; color: #fff; padding: 8px 14px; display: flex; gap: 12px; align-items: center; font-size: 13px; }
    .barra button, .barra select { font: inherit; padding: 4px 12px; border-radius: 6px; border: 0; cursor: pointer; }
    .barra button { background: #d4483b; color: #fff; }
    .pie { margin-top: 28px; font-size: 11px; color: #857b7a; border-top: 1px solid #eadad8; padding-top: 8px; }
    @media print { body { background: #fff; } .hoja { padding: 0; max-width: none; } .barra { display: none; } h2 { break-after: avoid; } .salto { break-before: page; } }
    """
    meses_opc = []
    for k in range(12):
        mm, aa = m - k, a
        while mm <= 0:
            mm += 12
            aa -= 1
        v = f"{aa}-{mm:02d}"
        meses_opc.append(f"<option value='{v}' {'selected' if v == mes else ''}>{MESES[mm - 1].capitalize()} {aa}</option>")
    return f"""<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>SAURON · Informe de seguridad · {E(nombre_mes)}</title>
<meta name="viewport" content="width=device-width, initial-scale=1"><style>{estilo}</style></head><body>
<div class="barra"><b>SAURON · Informe mensual</b><select onchange="location.search='?mes='+this.value">{''.join(meses_opc)}</select>
<span style="flex:1"></span><button onclick="window.print()">Imprimir o guardar como PDF</button></div>
<div class="hoja">
  <div class="cab"><img src="/icono.svg" alt=""><div><h1>Informe mensual de seguridad · {E(nombre_mes.capitalize())}</h1>
    <div class="sub">{E(dominio)} · Centro de operaciones de seguridad SAURON {E(version)} · generado el {E(_fecha(t, True))}{' · <b>mes en curso: datos parciales</b>' if en_curso else ''}</div></div></div>

  <h2>1. Resumen ejecutivo</h2>
  <div class="kpis">
    {kpi(conteo[4], "incidentes críticos", "alerta" if conteo[4] else "")}{kpi(conteo[3], "incidentes altos", "alerta" if conteo[3] else "")}
    {kpi(len(ejec), "acciones de defensa ejecutadas")}{kpi(f"{cr['porcentaje']} %" if cr.get('porcentaje') is not None else "…", "equipos con Bitdefender" if cr else "Bitdefender: calculando, recarga en unos minutos", "alerta" if (cr.get('porcentaje') or 100) < 95 else "")}
    {kpi(conteo[2], "incidentes medios")}{kpi(f"{conteo[1]:,}".replace(",", "."), "eventos de gravedad baja")}
    {kpi(len(expuestas), "alertas ANCI con equipos expuestos", "alerta" if expuestas else "")}{kpi(f"{nota}/100" if nota is not None else "—", "postura del Active Directory")}
  </div>
  <div class="resumen">{''.join(f'<p>{x}</p>' for x in frases)}</div>

  <h2>2. Incidentes por día</h2>
  {_grafico(por_dia, dias, ini)}
  <table style="margin-top:8px;width:auto"><tr><th>Gravedad</th>{''.join(f'<th class="num">{SEV[s]}</th>' for s in (4, 3, 2, 1))}<th>Estado de revisión (medios o más)</th></tr>
    <tr><td>Incidentes</td>{''.join(f'<td class="num">{conteo[s]:,}</td>'.replace(",", ".") for s in (4, 3, 2, 1))}<td>{E(', '.join(f'{k}: {n}' for k, n in estados_tri.most_common()))}</td></tr></table>

  <h2>3. Incidentes altos y críticos</h2>
  <table><tr><th>Fecha</th><th>Gravedad</th><th>Incidente</th><th class="num">Puntaje</th><th>Estado</th></tr>{filas_top}</table>

  <div class="dos">
    <div><h2>4. Etapas de ataque observadas</h2><table><tr><th>Táctica MITRE ATT&amp;CK</th><th class="num">Incidentes</th></tr>{filas_tac}</table></div>
    <div><h2>5. Lo que más aparece</h2><table><tr><th>Tipo</th><th>Entidad</th><th class="num">Incidentes</th></tr>{filas_ent}</table></div>
  </div>

  <h2 class="salto">6. Defensa</h2>
  <p>Modo de la defensa: <b>{E(str(modo))}</b>. En el período: {', '.join(f'{n} {k}' for k, n in por_estado.most_common()) or 'sin acciones'}.
     Cada acción queda registrada con su motivo y con quién la aprobó; las automáticas solo se ejecutan con alta certeza, nunca sobre la lista protegida, y vencen a las 24 horas.</p>
  <table><tr><th>Fecha</th><th>Acción</th><th>Objetivo</th><th>Estado</th><th>Quién</th><th>Motivo</th></tr>{filas_acc}</table>

  <h2>7. Vulnerabilidades: CSIRT Nacional (ANCI) y CISA KEV</h2>
  <p>{len(anci_mes)} alerta(s) de vulnerabilidades publicadas en el período, {len(anci_nos)} sobre tecnología que usamos. El estado de exposición compara la versión instalada en cada equipo con la que corrige.</p>
  <table><tr><th>Código</th><th>Alerta y tecnología afectada</th><th class="num">CVSS</th><th>Explotada</th><th>Exposición</th></tr>{filas_anci}</table>
  {f'<p style="margin-top:12px">Vulnerabilidades que CISA confirmó como explotadas en el período y que tocan nuestro stack:</p><table><tr><th>CVE</th><th>Producto</th><th>Agregada</th><th>Plazo CISA</th><th>Ransomware</th></tr>{filas_kev}</table>' if filas_kev else ''}

  <h2>8. Postura: Active Directory y Entra ID</h2>
  <table><tr><th>Gravedad</th><th>Origen</th><th>Hallazgo y acción recomendada</th></tr>{filas_hall}</table>

  <div class="dos">
    <div><h2>9. Cobertura de Bitdefender</h2>
      <p>{cr.get('protegidos', '—')} de {cr.get('activos', '—')} computadores activos protegidos ({cr.get('porcentaje', '—')} %). Sin agente: {cr.get('sin_bitdefender', len(sin_bd))}, por vía de instalación:</p>
      <table><tr><th>Vía</th><th class="num">Equipos</th></tr>{filas_bd or "<tr><td colspan='2' class='dim'>—</td></tr>"}</table></div>
    <div><h2>10. Fuentes de datos</h2><table><tr><th>Fuente</th><th>Estado</th><th>Detalle</th></tr>{filas_fu}</table></div>
  </div>

  <h2>Alcance y método</h2>
  <div class="nota">SAURON correlaciona en tiempo real los registros del FortiGate, los controladores de dominio, el Active Directory, los servidores Linux, Bitdefender GravityZone,
  Entra ID{', Microsoft 365' if any(f.get('id') == 'm365' and f.get('estado') == 'ok' for f in fuentes) else ''}, las alertas del CSIRT Nacional y sus señuelos, con detectores propios y reglas Sigma mapeadas a MITRE ATT&amp;CK.
  Un incidente que se repite con el mismo título el mismo día se cuenta una vez. Los de gravedad baja se informan como conteo y el historial conserva los más recientes. Las cifras de cobertura, exposición, postura y fuentes corresponden al momento en que se generó el informe.
  {'Los datos del mes en curso son parciales.' if en_curso else ''}</div>
  <div class="pie">SAURON · informe generado automáticamente el {E(_fecha(t, True))} · uso interno.</div>
</div></body></html>"""
