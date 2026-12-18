/* SAURON — correlación: detecciones -> incidentes con puntaje, paciente cero e historia. */
(function (g) {
  "use strict";
  const V = g.SAURON;

  const PESO = { 1: 0.1, 2: 0.25, 3: 0.45, 4: 0.7 };
  const ETQ_TIPO = { ip: "IP", usuario: "Cuenta", host: "Equipo", dominio: "Dominio", hash: "Hash" };

  const CUENTAS_GENERICAS = /^(root|administrador|administrator|admin|system|sistema|ubuntu|debian|www-data|nt authority\\system)$/i;
  function banda(score) {
    if (score >= 80) return { sev: 4, nombre: "Crítica" };
    if (score >= 55) return { sev: 3, nombre: "Alta" };
    if (score >= 30) return { sev: 2, nombre: "Media" };
    return { sev: 1, nombre: "Baja" };
  }

  /**
   * @param detecciones salida de SAURON.detectar
   * @param ctx { cfg (preparada), ipHost }
   */
  function correlacionar(detecciones, ctx) {
    const c = ctx.cfg;
    const ipHost = ctx.ipHost || {};
    // ----- entidades canónicas (IP interna con nombre conocido -> equipo)
    const etiquetas = {}; // clave -> {t, v, alias:Set}
    function canon(x) {
      let t = x.t, v = x.v;
      if (t === "ip" && c.interno(v) && ipHost[v]) { t = "host"; v = ipHost[v]; }
      const k = t + ":" + v;
      if (!etiquetas[k]) etiquetas[k] = { t, v, alias: new Set() };
      if (x.t === "ip" && t === "host") etiquetas[k].alias.add(x.v);
      return k;
    }
    for (const d of detecciones) d._claves = d.entidades.map((x) => ({ k: canon(x), rol: x.rol }));
    // Una IP externa que es DESTINO de muchos equipos internos es un servicio compartido (Microsoft 365, DNS, nube):
    // no sirve para enlazar incidentes. Si es ORIGEN (un atacante que toca varios equipos), sí enlaza.
    const destinoDe = {};
    for (const d of detecciones) for (const { k, rol } of d._claves) {
      const e = etiquetas[k];
      if (e.t !== "ip" || c.interno(e.v) || rol !== "objetivo") continue;
      for (const o of d._claves) if (o.k !== k && (etiquetas[o.k].t === "host" || (etiquetas[o.k].t === "ip" && c.interno(etiquetas[o.k].v)))) (destinoDe[k] = destinoDe[k] || new Set()).add(o.k);
    }
    const compartido = new Set(Object.keys(destinoDe).filter((k) => destinoDe[k].size >= 4));

    // ----- unión por entidades compartidas dentro de la ventana de tiempo
    const padre = detecciones.map((_, i) => i);
    const raiz = (i) => (padre[i] === i ? i : (padre[i] = raiz(padre[i])));
    const unir = (a, b) => { a = raiz(a); b = raiz(b); if (a !== b) padre[Math.max(a, b)] = Math.min(a, b); };
    const ultimo = {}; // clave -> {i, fin}
    const ventana = c.ventanaCorrelacionH * 3600e3;
    detecciones.forEach((d, i) => {
      for (const { k } of d._claves) {
        const valor = k.slice(k.indexOf(":") + 1);
        if (compartido.has(k) || c._noEnlazar.has(valor) || [...(etiquetas[k].alias)].some((a) => c._noEnlazar.has(a))) continue;
        // Cuentas genéricas (root, Administrador…): las usan muchas personas y procesos a la vez; enlazar por ellas
        // junta en un solo «incidente» todo lo que pasa en todos los servidores.
        if (k.startsWith("usuario:") && CUENTAS_GENERICAS.test(valor)) continue;
        const u = ultimo[k];
        if (u && d.ts - u.fin <= ventana) unir(i, u.i);
        if (!u || d.tsFin >= u.fin) ultimo[k] = { i, fin: Math.max(d.tsFin, u ? u.fin : 0) };
      }
    });
    const grupos = new Map();
    detecciones.forEach((d, i) => {
      const r = raiz(i);
      if (!grupos.has(r)) grupos.set(r, []);
      grupos.get(r).push(d);
    });

    // ----- construir incidentes
    const incidentes = [];
    for (const dets of grupos.values()) {
      dets.sort((a, b) => a.ts - b.ts);
      // entidades
      const ents = {};
      for (const d of dets) for (const { k, rol } of d._claves) {
        const e = (ents[k] = ents[k] || { k, t: etiquetas[k].t, v: etiquetas[k].v, alias: [...etiquetas[k].alias], roles: new Set(), primera: d.ts, n: 0, interno: false });
        e.roles.add(rol); e.n++; e.primera = Math.min(e.primera, d.ts);
        e.interno = e.t === "usuario" || e.t === "host" || (e.t === "ip" && c.interno(e.v));
      }
      // aristas
      const aristas = [];
      for (const d of dets) {
        const o = d._claves.filter((x) => x.rol === "origen").map((x) => x.k);
        const t = d._claves.filter((x) => x.rol === "objetivo").map((x) => x.k);
        const r = d._claves.filter((x) => x.rol === "rel").map((x) => x.k);
        const add = (a, b) => { if (a !== b) aristas.push({ a, b, ts: d.ts, det: d.id, sev: d.sev }); };
        if (o.length && t.length) o.forEach((a) => t.forEach((b) => add(a, b)));
        if (o.length && r.length) o.forEach((a) => r.forEach((b) => add(a, b)));
        if (!o.length && t.length > 1) t.slice(1).forEach((b) => add(t[0], b));
        if (!o.length && r.length) (t.length ? t : r.slice(0, 1)).forEach((a) => r.forEach((b) => add(a, b)));
      }
      // puntaje
      const prob = 1 - dets.reduce((a, d) => a * (1 - PESO[d.sev]), 1);
      const tacticas = [...new Set(dets.map((d) => d.tactica).filter(Boolean))].sort((a, b) => V.TACTICAS[a].o - V.TACTICAS[b].o);
      const fuentes = [...new Set(dets.flatMap((d) => d.eventos.map((e) => e.fuente)))];
      const comp = dets.some((d) => d.compromiso);
      const partes = [
        { n: "Severidad acumulada de las detecciones", v: Math.round(prob * 70) },
        { n: `Etapas distintas de la cadena de ataque (${tacticas.length})`, v: Math.min(25, 5 * Math.max(0, tacticas.length - 1)) },
        { n: `Fuentes independientes que coinciden (${fuentes.length})`, v: Math.min(12, 3 * Math.max(0, fuentes.length - 1)) },
        { n: "Hay evidencia de compromiso (acceso logrado)", v: comp ? 8 : 0 },
      ];
      // un señuelo no tiene falsos positivos: tocarlo o usar una credencial trampa es un ataque confirmado
      if (dets.some((d) => d.detector === "senuelos")) partes.push({ n: "Tocó un señuelo o usó una credencial trampa (sin falsos positivos)", v: 30 });
      const score = Math.min(100, partes.reduce((a, p) => a + p.v, 0));
      // paciente cero
      let p0 = null, p0motivo = "";
      const dComp = dets.find((d) => d.compromiso);
      const objetivoInterno = (d) => {
        const obj = d._claves.filter((x) => x.rol === "objetivo").map((x) => ents[x.k]).filter((e) => e && e.interno);
        return obj.find((e) => e.t === "usuario") || obj.find((e) => e.t === "host") || obj[0];
      };
      if (dComp) { p0 = objetivoInterno(dComp); p0motivo = `Primera identidad interna comprometida: «${dComp.titulo}» a las ${V.fmtHora(dComp.ts)}.`; }
      if (!p0) for (const d of dets) { p0 = objetivoInterno(d); if (p0) { p0motivo = `Primer activo interno afectado: «${d.titulo}».`; break; } }
      if (!p0) { p0 = Object.values(ents).filter((e) => e.interno).sort((a, b) => a.primera - b.primera)[0] || null; if (p0) p0motivo = "Primera entidad interna que aparece en el incidente."; }
      // origen externo
      const origen = Object.values(ents).filter((e) => e.roles.has("origen") && e.t === "ip" && !c.interno(e.v)).sort((a, b) => a.primera - b.primera)[0] || null;
      const propias = dets.filter((d) => d.detector !== "virustotal"); // el título lo da lo observado, no la reputación
      const top = [...(propias.length ? propias : dets)].sort((a, b) => b.sev - a.sev || a.ts - b.ts)[0];
      // «Paciente cero» y «Compromiso» solo si hay evidencia de acceso logrado; si no, se habla del activo más afectado
      const principal = p0;
      if (!comp) { p0 = null; p0motivo = ""; }
      const titulo = tacticas.length >= 3
        ? `${comp && p0 ? `Compromiso de ${p0.v}` : principal ? `Actividad encadenada en ${principal.v}` : "Cadena de actividad"}: ${(tacticas.length > 4 ? [tacticas[0], tacticas[1], null, tacticas[tacticas.length - 1]] : tacticas).map((t) => (t ? V.TACTICAS[t].n : "…")).join(" → ")}`
        : top.titulo;
      const ts = dets[0].ts, tsFin = V.rango(dets, (d) => d.tsFin).max;
      const nEventos = new Set(dets.flatMap((d) => d.eventos)).size;
      incidentes.push({
        id: "", titulo, score, banda: banda(score), partes, tacticas, fuentes, compromiso: comp, ts, tsFin,
        detecciones: dets, entidades: Object.values(ents).map((e) => Object.assign(e, { roles: [...e.roles] })),
        aristas, p0, p0motivo, principal, origen, nEventos,
        detectores: [...new Set(dets.map((d) => d.detector))],
      });
    }
    incidentes.sort((a, b) => b.score - a.score || a.ts - b.ts);
    // id estable: fecha + primera entidad clave
    incidentes.forEach((inc, i) => {
      const base = new Date(inc.ts);
      inc.num = i + 1;
      inc.id = `INC-${base.getFullYear()}${V.pad(base.getMonth() + 1)}${V.pad(base.getDate())}-${V.pad(base.getHours())}${V.pad(base.getMinutes())}-${(inc.p0 || inc.origen || inc.entidades[0] || { v: "x" }).v.replace(/[^\w.-]/g, "").slice(0, 18)}`;
    });
    return incidentes;
  }

  /** Relato en lenguaje natural, paso a paso. */
  function historia(inc) {
    const pasos = inc.detecciones.map((d, i) => ({
      n: i + 1, hora: V.fmtHora(d.ts), titulo: d.titulo, resumen: d.resumen,
      tactica: d.tactica ? V.TACTICAS[d.tactica].n : "", tecnica: d.tecnica,
    }));
    const lineas = [];
    const dur = V.fmtDur(inc.tsFin - inc.ts);
    lineas.push(`Entre las ${V.fmtHora(inc.ts)} y las ${V.fmtHora(inc.tsFin)} del ${V.fmtFecha(inc.ts).slice(0, 10)} (${dur}) se correlacionaron ${inc.detecciones.length} detecciones de ${inc.fuentes.join(", ")} sobre ${inc.nEventos} eventos.`);
    if (inc.origen) lineas.push(`El origen externo más temprano es ${inc.origen.v}.`);
    if (inc.p0) lineas.push(`Paciente cero: ${ETQ_TIPO[inc.p0.t].toLowerCase()} ${inc.p0.v}. ${inc.p0motivo}`);
    if (inc.tacticas.length) lineas.push(`Etapas observadas: ${inc.tacticas.map((t) => V.TACTICAS[t].n).join(" → ")}.`);
    return { intro: lineas, pasos };
  }

  Object.assign(V, { correlacionar, historia, banda, ETQ_TIPO });
})(typeof window !== "undefined" ? window : globalThis);
