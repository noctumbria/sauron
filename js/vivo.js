/* SAURON — conexión en tiempo real con el servicio colector (herramientas/sauron_servicio.py).
 * Trae los registros nuevos cada pocos segundos, los pasa por los mismos lectores que los archivos
 * y avisa a la aplicación. También trae el inventario (AD, Entra ID, Bitdefender) con su postura.
 */
(function (g) {
  "use strict";
  const V = g.SAURON;
  const NOMBRES = { fortigate: "FortiGate", dc: "Controladores de dominio", ad: "Active Directory", linux: "Servidores Linux",
    bitdefender: "Bitdefender", entra: "Entra ID", syslog: "Syslog", csirt: "CSIRT Nacional (ANCI)", senuelos: "Señuelos" };
  const vivo = (V.vivo = {
    url: "", conectado: false, estado: null, seq: 0, inventario: null, nombres: null, error: "", activo: false,
    ultimoSondeo: 0, ultimosRegistros: 0, NOMBRES,
    onEventos: () => {}, onEstado: () => {}, onInventario: () => {}, onNombres: () => {}, onDefensa: () => {}, contexto: null, defensa: null, intel: null,
  });

  function urlBase(cfg) {
    // la consola servida por el propio servicio (en este equipo o detrás del proxy HTTPS del servidor) habla con su origen
    const local = /^https?:$/.test(location.protocol) && !/github\.io$/.test(location.hostname) && (location.port || location.protocol === "https:");
    return local ? location.origin : (cfg && cfg.servicio) || "http://127.0.0.1:8765";
  }
  // Última respuesta por ruta con su ETag: si el servidor contesta 304 (nada cambió), no se vuelve a descargar.
  const memo = new Map();
  async function pedir(ruta, ms) {
    const ctl = new AbortController();
    const tm = setTimeout(() => ctl.abort(), ms);
    const cachea = !ruta.startsWith("/api/vivo");
    const prev = cachea ? memo.get(ruta) : null;
    try {
      const r = await fetch(vivo.url + ruta, { signal: ctl.signal, cache: "no-store", headers: prev ? { "If-None-Match": prev.etag } : {} });
      if (r.status === 304 && prev) { vivo.sinCambios = (vivo.sinCambios || 0) + 1; return prev.datos; }
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const j = await r.json();
      const et = cachea && r.headers.get("ETag");
      if (et) memo.set(ruta, { etag: et, datos: j }); else memo.delete(ruta);
      return j;
    } finally { clearTimeout(tm); }
  }

  /** Intenta conectar. Devuelve true si el servicio responde. */
  async function conectar(cfg) {
    vivo.url = urlBase(cfg);
    vivo.intentando = true;
    try {
      const j = await pedir("/api/estado", 3000);
      if (!j || !j.ok || !Array.isArray(j.fuentes)) throw new Error("respuesta inesperada");
      vivo.estado = j; vivo.conectado = true; vivo.error = "";
    } catch (e) {
      vivo.conectado = false;
      vivo.error = "No se encontró el servicio SAURON en este equipo.";
    }
    vivo.intentando = false; vivo.intentado = true;
    vivo.onEstado();
    return vivo.conectado;
  }

  /** Convierte un lote de registros del servicio en eventos normalizados, agrupados por fuente. */
  function procesar(registros) {
    const grupos = new Map();
    for (const r of registros) {
      const k = r.f + "|" + r.fmt;
      if (!grupos.has(k)) grupos.set(k, { f: r.f, fmt: r.fmt, datos: [], seqs: [] });
      const g0 = grupos.get(k);
      g0.datos.push(r.d); g0.seqs.push(r.s);
    }
    const out = [];
    for (const g0 of grupos.values()) {
      const lector = V.LECTOR_POR_ID[g0.fmt];
      if (!lector) continue;
      const nombre = `En vivo · ${NOMBRES[g0.f] || g0.f}`;
      const texto = ["windows", "inventario", "senuelo", "m365"].includes(g0.fmt) ? JSON.stringify(g0.datos) : g0.datos.join("\n");
      let evs = [];
      try { evs = lector.leer(texto, nombre, { anio: new Date().getFullYear() }); } catch (e) { console.error("lector", g0.fmt, e); }
      for (const e of evs) { const s = g0.seqs[e.linea - 1]; if (s) e.linea = s; }
      out.push({ fid: g0.f, fmt: g0.fmt, nombre, evs });
    }
    return out;
  }

  let tmSondeo = null, tmInv = null, ocupado = false;
  async function sondear() {
    if (!vivo.activo || ocupado) return;
    ocupado = true;
    try {
      let vueltas = 0, j;
      do { // si hay mucho acumulado (al conectar), se trae en tandas
        j = await pedir(`/api/vivo?desde=${vivo.seq}&max=20000`, 30000);
        vivo.seq = j.seq;
        if (j.registros.length) { vivo.ultimosRegistros = j.registros.length; vivo.onEventos(procesar(j.registros)); }
        vueltas++;
      } while (j.registros.length >= 20000 && vueltas < 30);
      vivo.ultimoSondeo = Date.now();
      if (!vivo.conectado) { vivo.conectado = true; vivo.error = ""; }
    } catch (e) {
      vivo.conectado = false;
      vivo.error = "Se perdió la conexión con el servicio SAURON.";
    } finally { ocupado = false; }
  }
  async function estadoEInventario() {
    if (!vivo.activo) return;
    try { vivo.estado = await pedir("/api/estado", 5000); vivo.conectado = true; } catch (e) { vivo.conectado = false; }
    vivo.onEstado();
    try { vivo.inventario = await pedir("/api/inventario", 15000); vivo.onInventario(); } catch (e) { /* sin inventario aún */ }
    try { vivo.contexto = await pedir("/api/motor/contexto", 10000); } catch (e) { /* servicio antiguo */ }
    try { // reglas Sigma de la comunidad: solo se descargan cuando cambian
      const sg = await pedir("/api/sigma?firma=" + encodeURIComponent(V.sigma ? V.sigma.firma : ""), 30000);
      vivo.sigma = sg;
      if (sg && !sg.igual && sg.reglas && V.sigma) { V.sigma.cargar(sg); if (vivo.onSigma) vivo.onSigma(); }
    } catch (e) { /* servicio antiguo */ }
    try { vivo.defensa = await pedir("/api/defensa", 10000); vivo.intel = await pedir("/api/intel", 10000); vivo.onDefensa(); } catch (e) { /* servicio antiguo */ }
    try { // IP -> nombre del equipo (DHCP del FortiGate, DNS del AD, Linux, Bitdefender)
      const j = await pedir("/api/nombres", 10000);
      const antes = JSON.stringify(vivo.nombres || {}), ahora = JSON.stringify(j.ips || {});
      vivo.nombres = j.ips || {};
      if (antes !== ahora) vivo.onNombres();
    } catch (e) { /* servicio antiguo o sin datos */ }
  }
  /** Búsqueda en el directorio (AD, Entra ID, Bitdefender, IPs con nombre) del servicio. */
  async function buscar(q, senal) {
    const r = await fetch(`${vivo.url}/api/buscar?q=${encodeURIComponent(q)}`, { cache: "no-store", signal: senal });
    if (!r.ok) throw new Error("HTTP " + r.status);
    return (await r.json()).resultados || [];
  }
  function iniciar() {
    vivo.activo = true;
    clearInterval(tmSondeo); clearInterval(tmInv);
    sondear(); estadoEInventario();
    tmSondeo = setInterval(sondear, 4000);
    tmInv = setInterval(estadoEInventario, 20000);
  }
  function detener() { vivo.activo = false; clearInterval(tmSondeo); clearInterval(tmInv); }
  /** Vuelve a pedir todo el búfer del servicio (al volver de la demo). */
  function reiniciar() { vivo.seq = 0; iniciar(); }

  async function refrescarDefensa() { try { vivo.defensa = await pedir("/api/defensa", 10000); vivo.onDefensa(); } catch (e) { /* sin servicio */ } }
  Object.assign(vivo, { conectar, iniciar, detener, reiniciar, procesar, buscar, refrescarDefensa, pedir });
})(typeof window !== "undefined" ? window : globalThis);
