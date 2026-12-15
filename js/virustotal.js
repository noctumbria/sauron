/* SAURON — inteligencia de VirusTotal en análisis continuo.
 *
 * La página nunca habla directo con VirusTotal ni guarda una API key: consulta al puente local
 * (herramientas/sauron_servicio.py) en 127.0.0.1, que tiene la key, respeta la cuota y solo envía
 * indicadores (IP, dominio, hash). En la demostración usa resultados simulados y marcados.
 */
(function (g) {
  "use strict";
  const V = g.SAURON;
  const LS = "sauron.vt.cache.v1";
  const RE_HASH = /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i;
  const RE_DOM = /^(?=.{3,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$/i;

  const vt = (V.vt = {
    estado: "apagado", // apagado | buscando | conectado | sin-puente | error | simulado
    info: null, error: "", resultados: new Map(), cola: [], enCurso: null, pausado: false,
    vigilancia: [], consultadasSesion: 0, demo: null, onCambio: () => {},
  });
  const clave = (t, v) => `${t}:${String(v).toLowerCase()}`;
  const espera = (ms) => new Promise((r) => setTimeout(r, ms));

  // ------------------------------------------------------------------ caché local (solo resultados, nunca la key)
  try {
    const c = JSON.parse(localStorage.getItem(LS) || "{}");
    for (const [k, r] of Object.entries(c)) vt.resultados.set(k, r);
  } catch (e) { /* sin almacenamiento */ }
  let tmGuardar;
  function guardar() {
    clearTimeout(tmGuardar);
    tmGuardar = setTimeout(() => {
      try {
        const o = {};
        for (const [k, r] of vt.resultados) if (!r.simulado && !r.error) o[k] = r;
        localStorage.setItem(LS, JSON.stringify(o));
      } catch (e) { /* lleno o bloqueado */ }
    }, 800);
  }

  // ------------------------------------------------------------------ qué se puede consultar
  function ipPublica(ip) {
    const n = V.ipNum(ip);
    if (n === null) return false;
    const [a, b, c] = ip.split(".").map(Number);
    if (a === 0 || a === 10 || a === 127 || a >= 224 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127)) return false;
    return !((a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113));
  }
  function consultable(t, v) {
    if (t === "ip") return ipPublica(v);
    if (t === "dominio") return RE_DOM.test(v) && !/\.(local|lan|internal|corp|home)$/i.test(v);
    if (t === "hash") return RE_HASH.test(v);
    return false;
  }
  const indicadoresEvento = (e, cfg) => V.indicadoresEvento(e, cfg);

  // ------------------------------------------------------------------ planificación (prioriza lo grave)
  function fresco(r, ttlH) { return r && !r.error && Date.now() / 1000 - (r.consultado || 0) < ttlH * 3600; }
  /**
   * @param est { eventos, incidentes, archivos, esDemo }
   * @param cfg configuración preparada (vtActivo, vtMax, vtTTLh, interno())
   */
  function planificar(est, cfg) {
    const demo = est.esDemo && g.SAURON_DEMO && g.SAURON_DEMO.vt;
    vt.demo = demo || null;
    if (!cfg.vtActivo && !demo) { vt.cola = []; vt.estado = "apagado"; vt.onCambio(); return; }
    const pts = new Map();
    const sumar = (t, v, p) => { const k = clave(t, v); const x = pts.get(k) || { t, v: String(v).toLowerCase(), p: 0 }; x.p += p; pts.set(k, x); };
    for (const inc of est.incidentes) for (const e of inc.entidades) {
      if (e.t === "ip" && !cfg.interno(e.v)) sumar("ip", e.v, 1000 + inc.score * 10);
      if (e.t === "dominio") sumar("dominio", e.v, 1000 + inc.score * 10);
      if (e.t === "hash") sumar("hash", e.v, 1000 + inc.score * 10);
    }
    for (const e of est.eventos) for (const [t, v] of indicadoresEvento(e, cfg)) sumar(t, v, 1);
    for (const a of est.archivos) if (a.lector === "archivo") sumar("hash", a.sha256, 5000);
    const lista = [...pts.values()]
      .filter((x) => (demo ? demo[clave(x.t, x.v)] : consultable(x.t, x.v)))
      .filter((x) => !fresco(vt.resultados.get(clave(x.t, x.v)), cfg.vtTTLh))
      .sort((a, b) => b.p - a.p)
      .slice(0, demo ? 100 : cfg.vtMax);
    const enCola = new Set(vt.cola.map((x) => clave(x.t, x.v)));
    for (const x of lista) if (!enCola.has(clave(x.t, x.v))) vt.cola.push({ t: x.t, v: x.v, fresco: !!vt.resultados.get(clave(x.t, x.v)) });
    vt.cola.sort((a, b) => (pts.get(clave(b.t, b.v)) || { p: 0 }).p - (pts.get(clave(a.t, a.v)) || { p: 0 }).p);
    vt.onCambio();
    bucle(cfg);
  }

  // ------------------------------------------------------------------ comunicación con el puente
  async function pedir(ruta, ms) {
    const ctl = new AbortController();
    const tm = setTimeout(() => ctl.abort(), ms);
    try {
      const r = await fetch(vt.puente + ruta, { signal: ctl.signal, cache: "no-store" });
      const j = await r.json().catch(() => ({}));
      return { codigo: r.status, j };
    } finally { clearTimeout(tm); }
  }
  async function conectar(cfg) {
    vt.puente = (cfg.vtPuente || "http://127.0.0.1:8765").replace(/\/+$/, "");
    if (!cfg.vtActivo) { if (!vt.demo) vt.estado = "apagado"; return false; }
    try {
      const { codigo, j } = await pedir("/estado", 3500);
      if (codigo === 200 && j.ok) { vt.info = j; vt.estado = "conectado"; vt.error = ""; return true; }
      vt.estado = "error"; vt.error = j.error || `El puente respondió ${codigo}`;
    } catch (e) {
      vt.estado = "sin-puente";
      vt.error = "No se encontró el puente local. Ejecuta herramientas/sauron_servicio.py en este equipo.";
    }
    return false;
  }
  async function vigilancia() {
    if (vt.estado !== "conectado") return;
    try {
      const { codigo, j } = await pedir("/vigilancia", 5000);
      if (codigo === 200) {
        const antes = vt.vigilancia.length;
        vt.vigilancia = j.archivos || [];
        if (vt.vigilancia.length !== antes) vt.onCambio(true);
      }
    } catch (e) { /* puente caído: lo detecta el sondeo */ }
  }

  let corriendo = false;
  async function bucle(cfg) {
    if (corriendo) return;
    corriendo = true;
    try {
      while (vt.cola.length && !vt.pausado) {
        const it = vt.cola[0];
        const k = clave(it.t, it.v);
        if (vt.demo && vt.demo[k]) { // demostración: simulado, sin red
          vt.estado = "simulado";
          vt.enCurso = it; vt.onCambio();
          await espera(120);
          vt.cola.shift();
          vt.resultados.set(k, Object.assign({}, vt.demo[k], { consultado: Date.now() / 1000, simulado: true }));
          vt.enCurso = null; vt.consultadasSesion++; vt.onCambio(true);
          continue;
        }
        if (vt.estado !== "conectado" && !(await conectar(cfg))) break;
        vt.enCurso = it; vt.onCambio();
        let resp;
        try { resp = await pedir(`/vt/${it.t}/${encodeURIComponent(it.v)}${it.fresco ? "?fresco=1" : ""}`, 95000); }
        catch (e) { vt.estado = "sin-puente"; vt.error = "Se perdió la conexión con el puente local."; vt.enCurso = null; break; }
        vt.enCurso = null;
        if (resp.codigo === 200) {
          vt.cola.shift();
          vt.resultados.set(k, resp.j); vt.consultadasSesion++; guardar(); vt.onCambio(true);
        } else if (resp.codigo === 429) {
          vt.error = resp.j.error || "Cuota agotada; se reintenta en un minuto."; vt.onCambio();
          await espera(60000);
        } else if (resp.codigo === 401) {
          vt.estado = "error"; vt.error = resp.j.error || "VirusTotal rechazó la key."; vt.pausado = true; vt.onCambio(); break;
        } else {
          vt.cola.shift();
          vt.resultados.set(k, { tipo: it.t, valor: it.v, error: resp.j.error || `Error ${resp.codigo}`, consultado: Date.now() / 1000 });
          vt.onCambio();
        }
      }
    } finally { corriendo = false; vt.onCambio(); }
  }

  // ------------------------------------------------------------------ sondeo continuo
  let tmSondeo = null, ultimoPlan = 0;
  /** Mantiene vivo el análisis: revisa el puente, la carpeta vigilada y re-consulta lo vencido. */
  function sondear(obtenerEstado) {
    clearInterval(tmSondeo);
    tmSondeo = setInterval(async () => {
      const { est, cfg } = obtenerEstado();
      if (!cfg.vtActivo) return;
      const antes = vt.estado;
      if (vt.estado !== "simulado") await conectar(cfg);
      if (antes !== vt.estado) vt.onCambio();
      await vigilancia();
      if (Date.now() - ultimoPlan > 10 * 60e3) { ultimoPlan = Date.now(); planificar(est, cfg); }
      else if (vt.cola.length && !corriendo) bucle(cfg);
    }, 20000);
  }

  function veredicto(r) {
    if (!r) return { n: "pendiente", c: "pend" };
    if (r.error) return { n: "error", c: "err" };
    if (r.encontrado === false) return { n: "sin registros", c: "nada" };
    if (r.malicioso >= 3) return { n: "malicioso", c: "mal" };
    if (r.malicioso >= 1 || r.sospechoso >= 2) return { n: "sospechoso", c: "sosp" };
    return { n: "limpio", c: "ok" };
  }
  function insignia(t, v) {
    const r = vt.resultados.get(clave(t, v));
    if (!r || r.error || r.encontrado === false) return "";
    const ve = veredicto(r);
    return `<span class="vtb ${ve.c}" title="VirusTotal${r.simulado ? " (simulado)" : ""}: ${r.malicioso} de ${r.total} motores lo marcan como malicioso">VT ${r.malicioso}/${r.total}</span>`;
  }

  Object.assign(vt, { clave, consultable, indicadoresEvento, planificar, conectar, bucle, sondear, veredicto, insignia, guardar,
    pausar(p) { vt.pausado = p; vt.onCambio(); },
    limpiarCache() { vt.resultados.clear(); try { localStorage.removeItem(LS); } catch (e) { /* nada */ } vt.onCambio(true); } });
})(typeof window !== "undefined" ? window : globalThis);
