/* SAURON — aplicación: carga de evidencia, análisis, pestañas, reproducción, triage e informes. */
(function () {
  "use strict";
  const V = window.SAURON;
  const { fmtFecha, fmtHora, fmtDur, fmtBytes } = V;
  // Edición: «oficial» (solo datos reales), «beta» (demostración con datos ficticios) o «dev» (dev.html, todo)
  const ED = window.SAURON_EDICION || "dev", OFICIAL = ED === "oficial", BETA = ED === "beta";
  const VERSION_APP = window.SAURON_VERSION || "dev";
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];

  // ------------------------------------------------------------------ privacidad: ocultar datos personales al proyectar
  const priv = { activo: false, re: null };
  const GENERICAS = /^(administrador|administrator|admin|root|krbtgt|invitado|guest|system|sistema|svc[_.-].*|sql.*|backup.*|scan.*|www-data|nobody|operador|debian|.*\$)$/i;
  function construirMascara() {
    const nombres = new Set();
    const add = (u) => { u = String(u || "").toLowerCase().trim(); if (u.length >= 4 && /[a-z]/.test(u) && !GENERICAS.test(u) && !/^\d/.test(u)) nombres.add(u); };
    for (const e of est.eventos) { add(e.usuario); add(e.actor); }
    const inv = V.vivo.inventario || {};
    ((inv.ad || {}).grupos || []).forEach((g) => (g.miembros || []).forEach(add));
    ((inv.ad || {}).hallazgos || []).filter((h) => h.tipo !== "equipos").forEach((h) => (h.objetos || []).forEach((o) => add(String(o).split(" ")[0])));
    const equipos = new Set(((inv.ad || {}).hallazgos || []).filter((h) => h.tipo === "equipos").flatMap((h) => (h.objetos || []).map((o) => String(o).split(" ")[0].toLowerCase())));
    for (const e of est.eventos) { if (e.host) equipos.add(e.host); if (e.srcHost) equipos.add(e.srcHost); }
    for (const q of equipos) nombres.delete(q);
    ((inv.entra || {}).roles || []).forEach((r) => (r.miembros || []).forEach((m) => add(String(m).split("@")[0])));
    ((inv.entra || {}).hallazgos || []).forEach((h) => (h.objetos || []).forEach((o) => add(String(o).split("@")[0].split("#")[0])));
    const lista = [...nombres].sort((a, b) => b.length - a.length).map((x) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
    const dom = String(((inv.ad || {}).resumen || {}).dominio || "").split(".")[0].toLowerCase();
    const finales = lista.filter((x) => x !== dom);
    // Solo palabras completas: oculta «jperez» y «jperez-nb», pero no «empresa» dentro de «dc01empresa»
    priv.re = finales.length ? new RegExp(`(?<![\\w])(${finales.join("|")})(?![\\w])`, "gi") : null;
  }
  const tapar = (m) => (m.length <= 3 ? "•••" : m[0] + "•".repeat(Math.min(6, m.length - 2)) + m[m.length - 1]);
  V.enmascarar = (s) => {
    if (!priv.activo || s == null) return s;
    let t = String(s).replace(/[\w.+-]+@((?:[\w-]+\.)+[\w-]+)/g, (m, dom) => tapar(m.split("@")[0]) + "@" + dom);
    if (priv.re) t = t.replace(priv.re, tapar);
    return t;
  };
  const esc = (s) => V.esc(V.enmascarar(s == null ? "" : s));
  const privNombre = (s) => (priv.activo && s ? String(s).split(/\s+/).map(tapar).join(" ") : s);

  // ------------------------------------------------------------------ nombre del equipo que tiene cada IP (DHCP del FortiGate, DNS del AD, Linux, Bitdefender)
  const esIP = (x) => /^\d{1,3}(\.\d{1,3}){3}$/.test(String(x || ""));
  function infoIP(ip) {
    if (!ip) return null;
    const m = est.modo === "vivo" && V.vivo.nombres;
    if (m && m[ip]) return m[ip];
    const h = est.ipHost && est.ipHost[ip];
    return h ? { n: h, f: ["registros del dominio"], ad: false } : null;
  }
  /** Nombre para mostrar. Con ◐ Privacidad se tapan los dispositivos personales fuera del dominio («iPhone-de-…»). */
  function nombreEquipo(info) {
    if (!info || !info.n) return "";
    const personal = !info.ad && !(info.f || []).some((f) => /SAURON|estático|registros/.test(f));
    return priv.activo && personal ? tapar(info.n) : info.n;
  }
  /** Equipo por nombre: sus IP actuales y su ficha de red. */
  function infoHost(h) {
    h = String(h || "").toLowerCase();
    const m = (est.modo === "vivo" && V.vivo.nombres) || {};
    const ips = Object.keys(m).filter((ip) => V.normHost(m[ip].n) === h);
    for (const [ip, x] of Object.entries(est.ipHost || {})) if (x === h && !ips.includes(ip)) ips.push(ip);
    return { ips, info: ips.length && m[ips[0]] ? m[ips[0]] : null };
  }
  /** Lo que muestra el grafo (y los chips) en vez del valor: el PC de una IP, o un dispositivo personal tapado. */
  V.etiquetaNodo = (n) => {
    if (n.t === "ip") { const i = infoIP(n.v); if (i) return nombreEquipo(i); const x = V.ipInfo && V.ipInfo[n.v]; return x && x.servicio ? x.servicio : null; }
    if (n.t === "host") { const h = infoHost(n.v); if (h.info && V.normHost(h.info.n) === n.v) return nombreEquipo(h.info); }
    return null;
  };
  const etqEnt = (e) => (V.etiquetaNodo(e) || e.v);

  const LS_CFG = "sauron.cfg.v1", LS_TRI = "sauron.triage.v1";
  const leerLS = (k) => { try { return JSON.parse(localStorage.getItem(k) || "null"); } catch (e) { return null; } };
  const guardarLS = (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { /* almacenamiento lleno o bloqueado */ } };

  const est = { archivos: [], eventos: [], detecciones: [], incidentes: [], porDetector: {}, cfg: V.prepararCfg({}), ipHost: {}, sel: null, tab: "evidencias", filtroFuentes: new Set(), modo: "archivos" };
  let cfgUsuario = leerLS(LS_CFG) || {};
  const triage = leerLS(LS_TRI) || {};
  const ESTADOS = ["Nuevo", "En análisis", "Escalado", "Contenido", "Cerrado", "Falso positivo"];

  function toast(msg, ms = 2600) {
    const t = document.createElement("div");
    t.className = "toast"; t.textContent = msg;
    document.body.appendChild(t);
    setTimeout(() => t.remove(), ms);
  }
  function descargar(nombre, contenido, tipo = "text/plain;charset=utf-8") {
    const url = URL.createObjectURL(new Blob([contenido], { type: tipo }));
    const a = document.createElement("a");
    a.href = url; a.download = nombre; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }
  const sello = () => { const d = new Date(); return `${d.getFullYear()}${V.pad(d.getMonth() + 1)}${V.pad(d.getDate())}-${V.pad(d.getHours())}${V.pad(d.getMinutes())}`; };

  // ================================================================== carga
  function decodificar(b) {
    if (b[0] === 0xff && b[1] === 0xfe) return new TextDecoder("utf-16le").decode(b);
    if (b[0] === 0xfe && b[1] === 0xff) return new TextDecoder("utf-16be").decode(b);
    const t = new TextDecoder("utf-8").decode(b);
    return (t.slice(0, 200000).match(/�/g) || []).length > 5 ? new TextDecoder("windows-1252").decode(b) : t;
  }
  function anioReferencia() {
    const ys = est.eventos.map((e) => new Date(e.ts).getFullYear()).filter(isFinite).sort();
    return ys.length ? ys[Math.floor(ys.length / 2)] : new Date().getFullYear();
  }
  async function agregar(nombre, bytes, tam) {
    const sha256 = await V.sha256(bytes);
    if (est.archivos.some((a) => a.sha256 === sha256)) { toast(`«${nombre}» ya estaba cargado (mismo SHA-256)`); return null; }
    const reg = { nombre, tam: tam || bytes.length, sha256, formato: "", lector: "", evs: [], desde: NaN, hasta: NaN, error: "", ioc: [], cargado: Date.now() };
    const binario = bytes.subarray(0, 8000).includes(0) && !(bytes[0] === 0xff && bytes[1] === 0xfe) && !(bytes[0] === 0xfe && bytes[1] === 0xff);
    const texto = binario ? "" : decodificar(bytes);
    const comoArchivo = () => { reg.formato = "Archivo (se revisa su hash en VirusTotal)"; reg.lector = "archivo"; };
    if (binario) comoArchivo();
    else if (V.esIOC(texto)) { reg.formato = "Lista de IOC"; reg.lector = "ioc"; reg.ioc = V.leerIOC(texto); }
    else {
      const f = V.detectarFormato(texto);
      if (!f) comoArchivo();
      else {
        reg.formato = f.lector.nombre; reg.lector = f.lector.id;
        try { reg.evs = f.lector.leer(texto, nombre, { anio: anioReferencia() }); }
        catch (e) { reg.error = "Error al leer: " + e.message; console.error(e); }
        if (!reg.evs.length && !reg.error) reg.error = "Se reconoció el formato, pero no hay eventos útiles";
        const ts = reg.evs.map((e) => e.ts).filter(isFinite);
        const rg = V.rango(ts); reg.desde = rg.min; reg.hasta = rg.max;
      }
    }
    est.archivos.push(reg);
    est.eventos = est.archivos.flatMap((a) => a.evs);
    return reg;
  }
  async function cargarArchivos(lista) {
    const fs = [...lista];
    if (!fs.length) return;
    // primero los que traen año completo, después syslog/CEF (que lo heredan)
    const orden = (f) => (/\.log$|\.txt$/i.test(f.name) ? 1 : 0);
    fs.sort((a, b) => orden(a) - orden(b));
    toast(`Leyendo ${fs.length} archivo(s)…`, 1500);
    for (const f of fs) {
      const buf = new Uint8Array(await f.arrayBuffer());
      await agregar(f.name, buf, f.size);
    }
    analizar();
  }
  async function cargarDemo() {
    if (!window.SAURON_DEMO) { toast("No está el escenario de demostración en esta copia"); return; }
    if (est.modo === "vivo") { V.vivo.detener(); est.modoPrevio = "vivo"; }
    est.modo = "demo";
    limpiar(false);
    const enc = new TextEncoder();
    for (const a of window.SAURON_DEMO.archivos) await agregar(a.nombre, enc.encode(a.contenido));
    await agregar("ioc-demo.txt", enc.encode(window.SAURON_DEMO.ioc));
    est.esDemo = true;
    analizar();
    toast("Escenario ficticio cargado: usuarios, IPs y dominios son de demostración");
  }
  function limpiar(rerender = true) {
    est.archivos = est.modo === "vivo" && rerender ? est.archivos.filter((x) => x.vivo) : []; est.eventos = []; est.detecciones = []; est.incidentes = []; est.sel = null; est.porDetector = {}; est.esDemo = false;
    V.vt.cola = []; V.vt.demo = null;
    if (est.modo === "vivo" && rerender) { analizar(); irTab(est.tab); return; }
    if (rerender) { if (est.modo === "demo") est.modo = "archivos"; renderTodo(); irTab(est.modo === "vivo" ? "vivo" : "evidencias"); }
  }


  // ================================================================== análisis de archivos (laboratorio)
  const lab = { items: [], trabajando: 0 };
  const csvLab = (filas) => filas.map((f) => f.map((x) => `"${String(x == null ? "" : x).replace(/"/g, '""')}"`).join(";")).join("\r\n");
  function vistosEnRed() {
    const s = new Set();
    for (const e of est.eventos) {
      if (e.srcip) s.add(e.srcip); if (e.dstip) s.add(e.dstip);
      if (e.dominio) s.add(String(e.dominio).toLowerCase());
    }
    return s;
  }
  async function analizarLab(lista) {
    const fs = [...lista];
    if (!fs.length) return;
    irTab("lab");
    lab.trabajando += fs.length; renderLab();
    const ctx = { decodificar, cfg: Object.assign({}, cfgUsuario), vistos: vistosEnRed() };
    for (const f of fs) {
      try {
        const bytes = new Uint8Array(await f.arrayBuffer());
        if (lab.items.some((x) => x.tam === bytes.length && x.nombre === f.name)) { toast(`«${f.name}» ya está analizado`); continue; }
        const r = await V.laboratorio.analizar(f.name, bytes, ctx);
        if (r.clase === "registro" || r.clase === "ioc") r._bytes = bytes;
        lab.items.unshift(r);
        renderLab();
        if (OFICIAL && r.clase !== "registro" && r.clase !== "ioc") consultarVTLab(r);
      } catch (e) {
        lab.items.unshift({ nombre: f.name, tam: f.size, error: "No se pudo analizar: " + e.message, hallazgos: [], cargado: Date.now() });
      } finally { lab.trabajando--; renderLab(); }
    }
    pintarBadgeLab();
  }
  async function consultarVTLab(r) {
    r.vtEstado = "consultando"; renderLab();
    try {
      const resp = await fetch(`/api/vt/hash/${r.sha256}`, { credentials: "same-origin", cache: "no-store" });
      const j = await resp.json().catch(() => ({}));
      if (resp.ok) { r.vt = j; r.vtEstado = "ok"; } else { r.vtEstado = "error"; r.vtError = j.error || `respondió ${resp.status}`; }
    } catch (e) { r.vtEstado = "error"; r.vtError = "no se pudo consultar: " + e.message; }
    renderLab(); pintarBadgeLab();
  }
  function pintarBadgeLab() {
    const b = $("#nLab");
    if (!b) return;
    const malos = lab.items.filter((r) => ["s4", "s3"].includes(V.laboratorio.veredicto(r)[0])).length;
    b.textContent = lab.items.length; b.classList.toggle("alerta", malos > 0);
  }
  function tarjetaLab(r, i) {
    if (r.error && !r.sha256) return `<div class="panel lab-c"><h3>${esc(r.nombre)}</h3><div class="err" style="padding:0 16px 14px">${esc(r.error)}</div></div>`;
    const [cls, txt] = V.laboratorio.veredicto(r);
    const fila = (k, v) => v === "" || v == null ? "" : `<dt>${k}</dt><dd>${v}</dd>`;
    const vt = r.vt;
    const bloqueVT = r.clase === "registro" || r.clase === "ioc" ? "" : !OFICIAL ? `<div class="muted">VirusTotal se consulta en SAURON OFICIAL.</div>`
      : r.vtEstado === "consultando" ? `<div class="muted">Consultando su huella en VirusTotal…</div>`
      : r.vtEstado === "error" ? `<div class="muted">${/no está activado/.test(r.vtError) ? "VirusTotal todavía no está activado en el servidor de SAURON: falta su clave." : "VirusTotal: " + esc(r.vtError)} <button class="btn peq" data-lab-vt="${i}">Reintentar</button></div>`
      : vt && vt.encontrado ? `<div><b style="font:400 30px/1 var(--digitos);color:${vt.malicioso ? "#ff6b75" : "#8cc7a8"}">${vt.malicioso}/${vt.total}</b> motores lo marcan como malicioso${vt.sospechoso ? ` · ${vt.sospechoso} sospechoso` : ""}
          ${(vt.motores || []).length ? `<div class="muted" style="font-size:12px">${esc(vt.motores.slice(0, 6).map((m) => `${m[0]}: ${m[1]}`).join(" · "))}</div>` : ""}
          ${vt.enlace ? `<a href="${esc(vt.enlace)}" target="_blank" rel="noopener noreferrer" style="font-size:12.5px">Ver en VirusTotal</a>` : ""}</div>`
      : vt ? `<div class="muted">VirusTotal no conoce esta huella: el archivo nunca fue analizado allí. No significa que sea seguro${vt.enlace ? ` · <a href="${esc(vt.enlace)}" target="_blank" rel="noopener noreferrer">buscarlo</a>` : ""}.</div>` : "";
    const hall = r.hallazgos.length ? `<ul class="lab-h">${r.hallazgos.map(([s, t]) => `<li><span class="chip s${s}">${V.laboratorio.SEV[s]}</span> ${esc(t)}</li>`).join("")}</ul>`
      : r.clase === "registro" ? "" : `<div class="muted">Sin señales de peligro en su contenido.</div>`;
    const ind = r.indicadores && (r.indicadores.urls.length || r.indicadores.ips.length) ? `<details><summary>Direcciones que contiene (${r.indicadores.urls.length} URL, ${r.indicadores.ips.length} IP)</summary><div class="objs">
      ${[...r.indicadores.urls, ...r.indicadores.ips].slice(0, 40).map((x) => `<span class="mono ${r.indicadores.enRed.some((y) => x.toLowerCase().includes(y)) ? "chip s4" : ""}">${esc(x)}</span>`).join("")}</div></details>` : "";
    let reg = "";
    if (r.clase === "registro") {
      const incs = (r.incidentes || []).slice(0, 8);
      reg = `<div class="muted" style="margin:4px 0 8px">${esc(r.formato)} · ${fmtNum(r.evs.length)} eventos${isFinite(r.desde) ? ` · ${fmtFecha(r.desde)} a ${fmtFecha(r.hasta)}` : ""} · ${(r.detecciones || []).length} detecciones · ${(r.incidentes || []).length} incidentes</div>
        ${incs.length ? `<div>${incs.map((x) => `<div class="inc-mini">${V.anillo(x.score, x.banda.sev, 38)}<div><b>${esc(x.titulo)}</b><div class="muted" style="font-size:12px">${fmtFecha(x.ts)} · ${x.partes ? x.partes.length : ""} detección(es)</div></div></div>`).join("")}</div>`
          : `<div class="muted">Los detectores no encontraron nada en este registro.</div>`}
        ${(r.detecciones || []).length ? `<details><summary>Ver las ${r.detecciones.length} detecciones</summary><table class="t"><tbody>${r.detecciones.slice(0, 200).map((d) => `<tr><td class="mono" style="white-space:nowrap">${fmtFecha(d.ts)}</td><td><span class="chip s${d.sev}">${V.SEV[d.sev]}</span></td><td>${esc(d.titulo)}</td></tr>`).join("")}</tbody></table></details>` : ""}`;
    }
    if (r.clase === "ioc") reg = `<div class="muted" style="margin:4px 0 8px">Lista de ${r.ioc.length} indicadores · ${r.ioc_vistos.length ? `<b style="color:#ff6b75">${r.ioc_vistos.length} aparecieron en la red</b>: ${esc(r.ioc_vistos.slice(0, 8).join(", "))}` : "ninguno apareció en la red en la ventana en vivo"}</div>`;
    return `<div class="panel lab-c"><h3><span class="chip ${cls}">${txt}</span> ${esc(r.nombre)} <span style="flex:1"></span>
        ${r._bytes ? `<button class="btn peq" data-lab-sumar="${i}" title="Suma este archivo al análisis en vivo (aparece en Incidentes junto a los datos reales)">＋ Sumar al análisis en vivo</button>` : ""}
        <button class="btn peq" data-lab-quitar="${i}">Quitar</button></h3>
      <div class="lab-cuerpo"><dl class="lab-dl">${fila("Tipo real", esc(r.tipoNombre))}${fila("Tamaño", fmtBytes(r.tam))}${fila("SHA-256", `<span class="mono" style="word-break:break-all">${esc(r.sha256)}</span>`)}
          ${r.pe ? fila("Ejecutable", esc(`${r.pe.tipo}, ${r.pe.arquitectura}, compilado ${r.pe.compilado}, ${r.pe.firmado ? "con firma digital" : "SIN firma digital"}`)) : ""}
          ${r.contenido ? fila("Contiene", esc(r.contenido.slice(0, 12).join(", ") + (r.contenido.length > 12 ? ` y ${r.contenido.length - 12} más` : ""))) : ""}
          ${fila("Analizado", fmtFecha(r.cargado))}</dl>
        <div class="lab-res">${reg}${hall}${bloqueVT}${ind}${r.error ? `<div class="err">${esc(r.error)}</div>` : ""}</div></div></div>`;
  }
  function renderLab() {
    const s = $("#t-lab");
    if (!s) return;
    s.innerHTML = `
      <div class="panel lab-zona" id="labZona"><div>
        <h2 style="margin:0 0 6px">Análisis de archivos</h2>
        <div class="muted" style="max-width:820px">Arrastra aquí un archivo, o varios. Se analizan <b>en este navegador</b>, sin mezclarse con los datos en vivo y sin subirse a ninguna parte.
          <b>Registros</b> (FortiGate, Windows, Linux, Entra ID, Microsoft 365, CEF) pasan por los detectores de SAURON. <b>Listas de IOC</b> se cruzan con la red.
          <b>Cualquier otro archivo</b> (adjunto sospechoso, ejecutable, Office, PDF, comprimido, script) se revisa por dentro y se consulta su huella en VirusTotal.</div></div>
        <div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn pri" id="labElegir">⤓ Elegir archivos</button>${lab.items.length ? `<button class="btn" id="labCsv">⬇ Resultados (CSV)</button><button class="btn" id="labLimpiar">Vaciar</button>` : ""}</div>
      </div>
      ${lab.trabajando ? `<div class="muted" style="margin:12px 2px">Analizando ${lab.trabajando} archivo(s)…</div>` : ""}
      ${lab.items.length ? lab.items.map(tarjetaLab).join("") : `<div class="vacio">Todavía no analizas archivos en esta sesión.</div>`}`;
    $("#labElegir").onclick = () => $("#archivoLab").click();
    const z = $("#labZona");
    z.ondragover = (e) => { e.preventDefault(); z.classList.add("encima"); };
    z.ondragleave = () => z.classList.remove("encima");
    z.ondrop = (e) => { e.preventDefault(); z.classList.remove("encima"); analizarLab(e.dataTransfer.files); };
    const lim = $("#labLimpiar"); if (lim) lim.onclick = () => { lab.items = []; renderLab(); pintarBadgeLab(); };
    const cs = $("#labCsv"); if (cs) cs.onclick = () => descargar(`SAURON-analisis-archivos-${diaDe(Date.now())}.csv`, "\ufeff" + csvLab([["Archivo", "Veredicto", "Tipo real", "Tamaño", "SHA-256", "VirusTotal", "Hallazgos"],
      ...lab.items.filter((r) => r.sha256).map((r) => [r.nombre, V.laboratorio.veredicto(r)[1], r.tipoNombre, r.tam, r.sha256,
        r.vt ? (r.vt.encontrado ? `${r.vt.malicioso}/${r.vt.total}` : "desconocido") : "", r.hallazgos.map((h) => `${V.laboratorio.SEV[h[0]]}: ${h[1]}`).join(" | ")])]));
    $$("[data-lab-quitar]", s).forEach((b) => (b.onclick = () => { lab.items.splice(+b.dataset.labQuitar, 1); renderLab(); pintarBadgeLab(); }));
    $$("[data-lab-vt]", s).forEach((b) => (b.onclick = () => consultarVTLab(lab.items[+b.dataset.labVt])));
    $$("[data-lab-sumar]", s).forEach((b) => (b.onclick = async () => {
      const r = lab.items[+b.dataset.labSumar];
      const reg = await agregar(r.nombre, r._bytes);
      if (reg) { analizar(); toast(`«${r.nombre}» se sumó al análisis en vivo: revisa Incidentes`); }
    }));
  }

  // ================================================================== análisis
  function analizar(opc) {
    est.eventos = est.archivos.flatMap((a) => a.evs).sort((a, b) => a.ts - b.ts);
    const enr = V.enriquecer(est.eventos);
    est.ipHost = enr.ipHost;
    if (est.modo === "vivo" && V.vivo.nombres) { // con el servicio: cada IP interna pasa a ser su equipo (el grafo muestra el PC y no solo la IP)
      const m = {};
      for (const [ip, d] of Object.entries(V.vivo.nombres)) { const h = V.normHost(d.n); if (h) m[ip] = h; }
      est.ipHost = Object.assign(m, enr.ipHost);
    }
    est.ver = (est.ver || 0) + 1;
    const ioc = [cfgUsuario.ioc || "", ...est.archivos.filter((a) => a.lector === "ioc").map((a) => a.ioc.join("\n"))].join("\n");
    const pistas = (est.modo === "vivo" && V.vivo.estado && V.vivo.estado.consola) || {};
    const juntar = (a, b) => [a || "", ...(b || [])].join("\n");
    const ctxS = (est.modo === "vivo" && V.vivo.contexto) || {};
    const r = V.detectar(est.eventos, Object.assign({}, cfgUsuario, {
      iocInfo: ctxS.ioc_info || {}, nubes: ctxS.nubes || [], externas: ctxS.externas || [], rutinas: ctxS.rutinas || [],
      noEnlazar: juntar(cfgUsuario.noEnlazar, pistas.noEnlazar), dnsInternos: juntar(cfgUsuario.dnsInternos, pistas.dnsInternos),
      destinosConfiables: juntar(cfgUsuario.destinosConfiables, pistas.destinosConfiables),
      cuentasTrampa: juntar(cfgUsuario.cuentasTrampa, pistas.cuentasTrampa), equiposAdmin: juntar(cfgUsuario.equiposAdmin, pistas.equiposAdmin),
      ioc: [ioc, ...(ctxS.ioc || [])].join("\n"), vtResultados: V.vt.resultados, vtVigilancia: V.vt.vigilancia,
      vtArchivos: est.archivos.filter((a) => a.lector === "archivo").map((a) => ({ nombre: a.nombre, sha256: a.sha256, ts: a.cargado })),
    }));
    if ((ctxS.supresiones || []).length) { const sup = new Set(ctxS.supresiones); r.detecciones = r.detecciones.filter((d) => !sup.has(firmaDet(d))); }
    est.detecciones = r.detecciones; est.porDetector = r.porDetector; est.cfg = r.cfg;
    est.incidentes = V.correlacionar(r.detecciones, { cfg: r.cfg, ipHost: est.ipHost });
    if (!est.incidentes.find((i) => est.sel && i.id === est.sel)) est.sel = est.incidentes[0] ? est.incidentes[0].id : null;
    if (priv.activo) construirMascara();
    renderTodo(opc);
    V.vt.planificar(est, est.cfg);
    pedirInfoIPs();
  }
  // Re-análisis continuo cuando llegan resultados de VirusTotal (sin cortar una reproducción en curso)
  let tmVT, vtPendiente = false, tmPintarVT;
  function alCambiarVT(nuevo) {
    clearTimeout(tmPintarVT);
    tmPintarVT = setTimeout(() => { pintarEstadoVT(); if (est.tab === "vt") renderVT(); }, 150);
    if (!nuevo) return;
    clearTimeout(tmVT);
    tmVT = setTimeout(() => {
      if (rep.timer) { vtPendiente = true; return; }
      if (est.archivos.length || V.vt.vigilancia.length) analizar();
    }, 1500);
  }

  // ================================================================== pestañas
  function irTab(t) {
    est.tab = t;
    $$("#tabs button").forEach((b) => b.classList.toggle("on", b.dataset.tab === t));
    $$("main > section").forEach((s) => s.classList.toggle("oculto", s.id !== "t-" + t));
    if (t === "flujo") renderFlujo();
    if (t === "incidentes") renderIncidentes();
    if (t === "vt") renderVT();
    if (t === "vivo") renderVivo();
    if (t === "postura") renderPostura();
    if (t === "anci") renderAnci();
    if (t === "defensa") renderDefensa();
    if (t === "historial") renderHistorial();
    if (t === "cobertura") V.cobertura.render($("#t-cobertura"), est, esc);
    if (t === "lab") renderLab();
    if (t === "eventos") renderEventos();
    $("#novedades").classList.add("oculto");
    window.scrollTo(0, 0);
  }
  function renderTodo(opc) {
    const enVivo = opc && opc.vivo;
    $("#nArch").textContent = est.archivos.length;
    $("#nEv").textContent = est.eventos.length.toLocaleString("es-CL");
    const altos = est.incidentes.filter((i) => i.banda.sev >= 3).length;
    const nInc = $("#nInc");
    nInc.textContent = est.incidentes.length;
    nInc.classList.toggle("alerta", altos > 0);
    pintarHUD();
    renderEvidencias();
    let leyendo = (est.tab === "incidentes" && $("#detalle .det-cab")) || (est.tab === "eventos" && ($("#fTexto") || {}).value) || est.tab === "vt";
    if (enVivo && est.tab === "incidentes" && $("#detalle .det-cab")) {
      // tiempo real: la lista de la izquierda siempre al día; el incidente abierto se redibuja solo si cambió,
      // salvo que estés repasando pasos o reproduciendo (ahí aparece el aviso para no moverte la vista)
      renderLista();
      const inc = est.incidentes.find((i) => i.id === est.sel);
      if (firmaInc(inc) === rep.firma) leyendo = false;
      else if (rep.vivo && !rep.timer && rep.i == null) { renderDetalle(); leyendo = false; }
      if (!leyendo) { pintarBadgeAnci(); pintarVivo(); pintarEstadoVT(); if (tourI >= 0) reaplicarFoco(); if (est.tab === "vivo") renderVivo(); return; }
    }
    if (enVivo && leyendo) { $("#novedades").classList.remove("oculto"); }
    else {
      if (est.tab === "eventos" || !enVivo) renderEventos();
      if (est.tab === "flujo") renderFlujo();
      if (est.tab === "incidentes") renderIncidentes();
      if (est.tab === "vt") renderVT();
    }
    if (est.tab === "vivo") renderVivo();
    if (est.tab === "postura") renderPostura();
    if (est.tab === "anci" && !enVivo) renderAnci();
    if (est.tab === "cobertura" && !enVivo) V.cobertura.render($("#t-cobertura"), est, esc);
    pintarBadgeAnci();
    pintarVivo();
    pintarEstadoVT();
    if (tourI >= 0) reaplicarFoco();
  }

  // ================================================================== evidencias
  const FORMATOS = ["FortiGate", "Windows (DC y servidores)", "Linux auth.log", "Entra ID", "M365 auditoría", "Bitdefender CEF", "JSON", "Listas de IOC"];
  function zonaCarga(grande) {
    return `<div class="zona" id="zona" style="${grande ? "" : "padding:20px"}">
      ${grande ? `<svg width="64" height="64" viewBox="0 0 32 32"><path d="M1.5 16 C7.5 6.5, 24.5 6.5, 30.5 16 C24.5 25.5, 7.5 25.5, 1.5 16 Z" fill="none" stroke="#f2777f" stroke-width="1.6"/><circle cx="16" cy="16" r="6.2" fill="#d6303f"/><ellipse cx="16" cy="16" rx="1.3" ry="5.4" fill="#0d0809"/></svg>
      <h2>Arrastra aquí los registros</h2>
      <p>SAURON reconoce el formato, calcula el SHA-256 de cada archivo, normaliza los eventos, los pasa por 10 agentes de detección y los correlaciona en incidentes con su historia de ataque.</p>
      <p><b>Todo ocurre en este equipo.</b> La página no tiene permiso para conectarse a internet y nunca escribe sobre los archivos originales.</p>
      <div class="formatos">${FORMATOS.map((f) => `<span class="chip">${f}</span>`).join("")}</div>
      <button class="btn pri" data-accion="cargar">＋ Elegir archivos</button> &nbsp; <button class="btn" data-accion="demo">▶ Ver el escenario de demostración</button>`
      : `<b>Arrastra más archivos aquí</b> <span class="muted">o</span> <button class="btn peq" data-accion="cargar">elige archivos</button> <span class="muted">· se agregan a la misma investigación</span>`}
    </div>`;
  }
  function comoExportar() {
    return `<div class="panel" style="margin-top:16px"><h3>¿Cómo saco cada registro?</h3>
      <table class="t"><tbody>
      <tr><td><b>FortiGate</b></td><td>Log &amp; Report → Forward Traffic, System Events, VPN Events, Security Events → <i>Download raw log</i>. También sirve el archivo del servidor syslog.</td></tr>
      <tr><td><b>Windows</b></td><td>En el controlador de dominio o servidor, como administrador: <span class="mono">herramientas\\exportar_eventos_windows.ps1 -Horas 48</span>. Deja un CSV con los campos que SAURON necesita (4624, 4625, 4720, 4728/4732/4756, 4740, 7045, 4698, 1102, 4719).</td></tr>
      <tr><td><b>Linux</b></td><td><span class="mono">/var/log/auth.log</span> (Debian) o <span class="mono">/var/log/secure</span>. Copia el archivo; no hace falta tocar el servidor.</td></tr>
      <tr><td><b>Entra ID</b></td><td>Centro de administración de Entra → Supervisión → Registros de inicio de sesión → Descargar → CSV (o JSON).</td></tr>
      <tr><td><b>M365</b></td><td>Purview → Auditoría → buscar → Exportar, o <span class="mono">Search-UnifiedAuditLog … | Export-Csv</span>.</td></tr>
      <tr><td><b>Bitdefender</b></td><td>GravityZone → Integraciones → Syslog en formato CEF; carga el archivo que recibe el servidor syslog.</td></tr>
      <tr><td><b>IOC</b></td><td>Un .txt con una IP, dominio o hash por línea (por ejemplo, los indicadores de una alerta del CSIRT).</td></tr>
      </tbody></table></div>`;
  }
  function renderEvidencias() {
    const s = $("#t-evidencias");
    if (!est.archivos.length) { s.innerHTML = zonaCarga(true) + comoExportar(); enlazarZona(); return; }
    const ts = est.eventos.map((e) => e.ts).filter(isFinite);
    const { min: desde, max: hasta } = V.rango(ts);
    const altos = est.incidentes.filter((i) => i.banda.sev >= 3).length;
    s.innerHTML = `
      <div class="kpis">
        <div class="kpi"><div class="v">${est.archivos.length}</div><div class="l">archivos de evidencia</div></div>
        <div class="kpi"><div class="v">${est.eventos.length.toLocaleString("es-CL")}</div><div class="l">eventos normalizados</div></div>
        <div class="kpi"><div class="v" style="font-size:17px;padding-top:7px">${fmtFecha(desde).slice(0, 16)}<br>${fmtFecha(hasta).slice(0, 16)}</div><div class="l">ventana analizada (${fmtDur(hasta - desde)})</div></div>
        <div class="kpi"><div class="v">${est.detecciones.length}</div><div class="l">detecciones de los agentes</div></div>
        <div class="kpi ${altos ? "alerta" : ""}"><div class="v">${altos} <span style="font-size:15px;color:var(--muted)">/ ${est.incidentes.length}</span></div><div class="l">incidentes altos o críticos</div></div>
      </div>
      <div class="panel">
        <h3>Cadena de custodia <span class="esp" style="flex:1"></span>
          <button class="btn peq" data-accion="manifiesto">⬇ Manifiesto SHA-256</button> <button class="btn peq" data-accion="limpiar" title="Quita los archivos cargados">Quitar archivos</button></h3>
        <div style="overflow:auto"><table class="t"><thead><tr><th>Archivo</th><th>Formato detectado</th><th>Eventos</th><th>Desde</th><th>Hasta</th><th>Tamaño</th><th>SHA-256 (clic para copiar)</th><th>VirusTotal</th></tr></thead><tbody>
        ${est.archivos.map((a) => a.vivo ? `<tr><td><b><span class="punto-vivo"></span>${esc(a.nombre)}</b></td><td><span class="chip s4">Flujo en vivo</span></td><td>${a.evs.length.toLocaleString("es-CL")}</td>
          <td class="mono">${isFinite(a.desde) ? fmtFecha(a.desde) : "—"}</td><td class="mono">${isFinite(a.hasta) ? fmtFecha(a.hasta) : "—"}</td><td>—</td><td class="dim">sin archivo: llega del servicio</td><td class="dim">—</td></tr>` : `<tr><td><b>${esc(a.nombre)}</b>${a.error ? `<div class="err">${esc(a.error)}</div>` : ""}</td>
          <td>${a.formato ? `<span class="chip">${esc(a.formato)}</span>` : "—"}</td>
          <td>${a.lector === "ioc" ? `${a.ioc.length} indicadores` : a.lector === "archivo" ? "—" : a.evs.length.toLocaleString("es-CL")}</td>
          <td class="mono">${isFinite(a.desde) ? fmtFecha(a.desde) : "—"}</td><td class="mono">${isFinite(a.hasta) ? fmtFecha(a.hasta) : "—"}</td>
          <td>${fmtBytes(a.tam)}</td><td><span class="hash" data-hash="${a.sha256}" title="${a.sha256}">${a.sha256.slice(0, 16)}…${a.sha256.slice(-8)}</span></td><td>${a.lector === "archivo" ? celdaVT("hash", a.sha256) : '<span class="dim">—</span>'}</td></tr>`).join("")}
        </tbody></table></div>
        <div class="nota-forense">🔒 <div>Los archivos se leen en memoria y <b>nunca se modifican</b>. El SHA-256 se calcula sobre los bytes originales: para comprobar que la evidencia no cambió, compara con <span class="mono">Get-FileHash -Algorithm SHA256 archivo</span> o <span class="mono">sha256sum archivo</span>. Esta página no puede conectarse a internet: la política del documento solo permite hablar con el puente local de VirusTotal en <span class="mono">127.0.0.1</span>, y únicamente si lo activas.</div></div>
      </div>
      <div style="margin-top:16px">${zonaCarga(false)}</div>`;
    enlazarZona();
    $$(".hash", s).forEach((h) => h.addEventListener("click", () => { navigator.clipboard && navigator.clipboard.writeText(h.dataset.hash); toast("SHA-256 copiado"); }));
  }
  function enlazarZona() {
    $$("[data-accion=cargar]").forEach((b) => (b.onclick = () => $("#archivo").click()));
    $$("[data-accion=demo]").forEach((b) => (b.onclick = cargarDemo));
    $$("[data-accion=manifiesto]").forEach((b) => (b.onclick = exportarManifiesto));
    $$("[data-accion=limpiar]").forEach((b) => (b.onclick = () => limpiar(true)));
  }
  function exportarManifiesto() {
    const lineas = [
      `# Manifiesto de evidencia — SAURON`, `# Generado: ${fmtFecha(Date.now())}`, `# Algoritmo: SHA-256 sobre los bytes originales`,
      `# Verificar en Windows: Get-FileHash -Algorithm SHA256 <archivo>`, `# Verificar en Linux:   sha256sum -c <este archivo sin las líneas #>`, "",
      ...est.archivos.filter((a) => !a.vivo).map((a) => `${a.sha256}  ${a.nombre}`), "",
      ...est.archivos.filter((a) => !a.vivo).map((a) => `# ${a.nombre}: ${fmtBytes(a.tam)}, ${a.formato || "sin formato"}, ${a.lector === "ioc" ? a.ioc.length + " IOC" : a.evs.length + " eventos"}${isFinite(a.desde) ? `, ${fmtFecha(a.desde)} a ${fmtFecha(a.hasta)}` : ""}`),
    ];
    descargar(`MANIFIESTO_SAURON_${sello()}.txt`, lineas.join("\n") + "\n");
  }

  // ================================================================== flujo / mapa de agentes
  function renderFlujo() {
    const s = $("#t-flujo");
    if (!est.eventos.length) { s.innerHTML = `<div class="vacio">Carga evidencia para ver el recorrido de los registros a los agentes y los incidentes.</div>`; return; }
    const porTac = {};
    est.detecciones.forEach((d) => { if (d.tactica) (porTac[d.tactica] = porTac[d.tactica] || []).push(d); });
    const maxT = Math.max(1, ...Object.values(porTac).map((l) => l.length));
    const tacs = Object.entries(V.TACTICAS).sort((a, b) => a[1].o - b[1].o);
    s.innerHTML = `
      <div class="panel"><h3>Recorrido de la evidencia <span class="muted" style="text-transform:none;letter-spacing:0;font-weight:400">· pasa el mouse por un nodo para ver sus conexiones; haz clic en un incidente para abrirlo</span></h3>
        <div style="padding:0 12px 12px"><svg id="sankey"></svg></div></div>
      <div class="panel" style="margin-top:16px"><h3>Cobertura MITRE ATT&amp;CK de esta investigación</h3>
        <div class="mitre">${tacs.map(([id, t]) => {
          const l = porTac[id] || [];
          const a = l.length / maxT;
          const tecs = [...new Set(l.map((d) => d.tecnica).filter(Boolean))];
          return `<div class="c" style="background:${l.length ? `rgba(255,77,109,${0.12 + a * 0.45})` : ""};border-color:${l.length ? "#7a2840" : ""}" title="${esc(tecs.map((x) => x + " " + (V.TECNICAS[x] || "")).join("\n"))}">
            <b>${l.length || "·"}</b><span>${t.n}</span><small>${id}</small></div>`;
        }).join("")}</div></div>
      <div class="panel" style="margin-top:16px"><h3>Agentes de detección</h3>
        <div class="agentes">${V.DETECTORES.map((d) => `<div class="agente ${est.porDetector[d.id] ? "" : "cero"}"><div class="ico">${V.iconoSVG(d.icono, 22)}</div><div><b>${d.nombre}</b><p>${d.descripcion}</p></div><div class="cnt">${est.porDetector[d.id] || 0}</div></div>`).join("")}</div></div>`;
    dibujarSankey();
  }
  function dibujarSankey() {
    if ($("#sankey")) V.sankey($("#sankey"), est, (n) => { if (n.inc) { est.sel = n.inc.id; irTab("incidentes"); } });
  }

  // ================================================================== incidentes
  let rep = { i: null, timer: null, vel: 1, graf: null, ficha: null, fichaInc: null, vivo: true, firma: "" };
  const firmaInc = (i) => i ? `${i.id}|${i.detecciones.length}|${i.tsFin}|${i.score}` : "";
  function detener() {
    if (rep.timer) clearInterval(rep.timer);
    rep.timer = null;
    const b = $("#bPlay"); if (b) b.textContent = "▶ Reproducir";
    if (vtPendiente) { vtPendiente = false; setTimeout(analizar, 0); }
  }
  function tri(id) { return (triage[id] = triage[id] || { estado: "Nuevo", responsable: "", notas: "", dpo: "" }); }

  function renderIncidentes() {
    detener();
    const s = $("#t-incidentes");
    if (!est.incidentes.length) { s.innerHTML = `<div class="vacio">${est.eventos.length ? "Los agentes no encontraron nada que correlacionar en esta evidencia. 🎉" : "Carga evidencia o abre el escenario de demostración."}</div>`; return; }
    s.innerHTML = `<div class="inc-layout"><div class="inc-lista" id="lista"></div><div id="detalle"></div></div>`;
    renderLista();
    renderDetalle();
  }
  function renderLista() {
    const l = $("#lista"); if (!l) return;
    const top = l.scrollTop;
    l.innerHTML = est.incidentes.map((i) => `
      <div class="inc-card ${i.id === est.sel ? "on" : ""}" data-id="${esc(i.id)}">
        <div>${V.anillo(i.score, i.banda.sev, 50)}</div>
        <div><div class="t">${esc(i.titulo)}</div>
          <div class="m"><span class="chip s${i.banda.sev}">${i.banda.nombre}</span>${i.p0 ? `<span class="chip p0">P0</span> ${esc(i.p0.v)}` : i.principal ? `<span class="dim">${esc(i.principal.v)}</span>` : ""}</div>
          <div class="m">${fmtFecha(i.ts).slice(0, 16)} · ${i.detecciones.length} det. · ${esc(tri(i.id).estado)}</div></div>
      </div>`).join("");
    l.scrollTop = top;
    $$("#lista .inc-card").forEach((c) => c.addEventListener("click", () => { est.sel = c.dataset.id; renderIncidentes(); }));
  }

  function renderDetalle() {
    const inc = est.incidentes.find((i) => i.id === est.sel);
    const d = $("#detalle");
    if (!inc) { d.innerHTML = ""; rep.firma = ""; return; }
    rep.firma = firmaInc(inc);
    const t = tri(inc.id);
    const h = V.historia(inc);
    const n = inc.detecciones.length;
    const sc = { 1: "var(--s1)", 2: "var(--s2)", 3: "var(--s3)", 4: "var(--s4)" };
    d.innerHTML = `
    <div class="panel">
      <div class="det-cab">
        <div>
          <div class="meta"><span class="mono">${esc(inc.id)}</span> · ${fmtFecha(inc.ts)} → ${fmtHora(inc.tsFin)} · ${fmtDur(inc.tsFin - inc.ts)}</div>
          <h2>${esc(inc.titulo)}</h2>
          <div class="meta">
            <span class="chip s${inc.banda.sev}">${inc.banda.nombre}</span>
            ${inc.p0 ? `<span class="chip p0">P0</span><span title="${esc(inc.p0motivo)}">${esc(V.ETQ_TIPO[inc.p0.t])} <b style="color:var(--text)">${esc(inc.p0.v)}</b></span>` : inc.principal ? `<span>Activo más afectado: <b style="color:var(--text)">${esc(inc.principal.v)}</b></span>` : ""}
            ${inc.origen ? `<span>· Origen <b class="mono" style="color:var(--ext)">${esc(inc.origen.v)}</b></span>` : ""}
            <span>· Fuentes: ${inc.fuentes.map((f) => `<span class="chip">${esc(f)}</span>`).join(" ")}</span>
          </div>
        </div>
        <div class="puntaje">
          ${V.anillo(inc.score, inc.banda.sev, 78)}
          <div class="desglose"><div style="margin-bottom:4px;color:var(--text)">¿Por qué ${inc.score}?</div>
            ${inc.partes.map((p) => `<div class="f"><div>${esc(p.n)}<div class="bar"><i style="width:${Math.min(100, (p.v / 70) * 100)}%"></i></div></div><b>+${p.v}</b></div>`).join("")}
          </div>
        </div>
      </div>
      <div class="acciones" style="padding:0 18px 14px">
        <label class="muted">Estado</label>
        <select class="sel" id="selEstado">${ESTADOS.map((e) => `<option ${e === t.estado ? "selected" : ""}>${e}</option>`).join("")}</select>
        <div class="esp" style="flex:1"></div>
        <button class="btn peq" id="bInforme">⬇ Informe del incidente</button>
      </div>
      <div class="repro">
        <div class="lienzo"><svg id="grafo"></svg>
          <div class="reloj" id="reloj">${fmtFecha(inc.ts)}</div>
          <div class="leyenda"><span><i style="background:var(--ext)"></i>IP externa</span><span><i style="background:var(--int)"></i>IP interna</span><span><i style="background:var(--usr)"></i>Cuenta</span><span><i style="background:var(--host)"></i>Equipo</span><span><i style="background:var(--dom)"></i>Dominio</span><span class="dim">· clic en un nodo o flecha para ver todo · arrastra para mover</span></div>
        </div>
        <div class="paso" id="paso"></div>
      </div>
      <div class="repro-ayuda">
        <b>▶ Repetición del ataque</b>
        <span>Cada marca de la barra es <b>una detección</b>, ordenada por hora y pintada según su gravedad. <b>Reproducir</b> la muestra paso a paso en el grafo, como una película; <b>Ver todo</b> muestra el ataque completo. Con <b>Seguir en vivo</b> encendido, lo nuevo aparece solo.</span>
        <span class="hist-ley"><span><i style="background:var(--s1)"></i>Baja</span><span><i style="background:var(--s2)"></i>Media</span><span><i style="background:var(--s3)"></i>Alta</span><span><i style="background:var(--s4)"></i>Crítica</span></span>
      </div>
      <div class="controles">
        <button class="btn" id="bIni" title="Al inicio">⏮</button>
        <button class="btn" id="bAnt" title="Paso anterior">◀</button>
        <button class="btn pri" id="bPlay">▶ Reproducir</button>
        <button class="btn" id="bSig" title="Paso siguiente">▶︎|</button>
        <button class="btn" id="bTodo" title="Ver todo">Ver todo</button>
        <select class="sel" id="selVel" title="Velocidad de la repetición"><option value="0.5">0,5×</option><option value="1" selected>1×</option><option value="2">2×</option><option value="4">4×</option></select>
        <button class="btn ${rep.vivo ? "vivo-on" : ""}" id="bVivo" title="Encendido: el incidente se actualiza solo cuando llegan detecciones nuevas">${rep.vivo ? "● Siguiendo en vivo" : "○ Seguir en vivo"}</button>
        <div class="pista" id="pista"><div class="riel"></div><div class="avance" id="avance" style="width:0"></div>
          ${inc.detecciones.map((x, i) => `<div class="tick" style="left:${n === 1 ? 50 : (i / (n - 1)) * 100}%;background:${sc[x.sev]}" title="Paso ${i + 1} · ${fmtHora(x.ts)} · ${V.SEV[x.sev]}: ${esc(x.titulo)}"></div>`).join("")}</div>
        <span class="muted mono" id="contador">${n} pasos</span>
      </div>
    </div>
    <div class="dos">
      <div class="panel"><h3>Línea de tiempo del ataque</h3><div class="tl" id="tl">
        ${inc.detecciones.map((x, i) => `<div class="tl-item" data-i="${i}">
          <div class="h">${fmtHora(x.ts)}</div><div class="dot" style="background:${sc[x.sev]}"></div>
          <div><div class="ti">${esc(x.titulo)}</div><div class="rs">${esc(x.resumen)}</div>
            <div class="cs"><span class="chip s${x.sev}">${V.SEV[x.sev]}</span>${x.tactica ? `<span class="chip tac">${esc(V.TACTICAS[x.tactica].n)}</span>` : ""}${x.tecnica ? `<span class="chip tec" title="${esc(V.TECNICAS[x.tecnica] || "")}">${x.tecnica} · ${esc(V.TECNICAS[x.tecnica] || "")}</span>` : ""}<span class="chip">${x.eventos.length} evento(s)</span></div>
            <div class="evid oculto"></div></div></div>`).join("")}
      </div></div>
      <div>
        <div class="panel"><h3>Historia del ataque</h3><div class="historia">${h.intro.map((l) => `<p>${esc(l)}</p>`).join("")}</div>
          <h3>Entidades involucradas</h3>
          <div class="ents" id="entsInc">${inc.entidades.sort((a, b) => a.primera - b.primera).map((e) => `<span class="chip ent-link" data-k="${esc(e.k)}" style="border-color:${V.colorEntidad(e, est.cfg)}55;cursor:pointer" title="${esc(V.ETQ_TIPO[e.t])} · ${e.roles.join(", ")} · clic para ver su ficha">${V.iconoEntidad(e, est.cfg)} ${esc(e.t === "hash" ? e.v.slice(0, 16) + "…" : etqEnt(e))}${e.alias.length || V.etiquetaNodo(e) && e.t === "ip" ? ` <span class="dim">${esc([...(e.t === "ip" && V.etiquetaNodo(e) ? [e.v] : []), ...e.alias].join(", "))}</span>` : ""}${V.vt.insignia(e.t, e.v)}</span>`).join("")}</div>
        </div>
        <div class="panel" style="margin-top:16px"><h3>Triage</h3>
          <div class="triage">
            <div><label>Responsable</label><input id="tResp" value="${esc(t.responsable)}" placeholder="Quién lleva el caso"></div>
            <div><label>Notas de la investigación</label><textarea id="tNotas" placeholder="Qué se revisó, qué se decidió, qué falta…">${esc(t.notas)}</textarea></div>
            <div class="dpo"><b>Protección de datos personales</b>
              <div class="muted" style="font-size:12.5px;margin-top:4px">¿El incidente pudo afectar datos personales (de trabajadores, clientes o postulantes)?</div>
              <div class="seg" id="segDpo">${["Sí", "No", "Por determinar"].map((o) => `<button class="${t.dpo === o ? "on" : ""}">${o}</button>`).join("")}</div>
              <ul id="dpoGuia" class="${t.dpo === "Sí" || t.dpo === "Por determinar" ? "" : "oculto"}">
                <li>Registrar el incidente como posible vulneración de seguridad de datos personales.</li>
                <li>Evaluar con el DPO si corresponde notificar a la Agencia de Protección de Datos Personales y a los titulares, según la Ley 21.719 (verificar en BCN el plazo y las condiciones vigentes).</li>
                <li>Identificar qué categorías de datos y cuántos titulares; si hay datos sensibles, tratarlo como prioritario.</li>
                <li>Conservar el manifiesto SHA-256 y el informe como evidencia.</li>
              </ul></div>
          </div></div>
      </div>
    </div>`;

    // ----- grafo y reproducción
    const fichaPrev = rep.fichaInc === inc.id ? rep.ficha : null;
    dibujarGrafo(inc);
    rep.i = null;
    pintarPaso(inc);
    $("#paso").addEventListener("click", (ev) => clicEnPanel(inc, ev));
    $("#entsInc").addEventListener("click", (ev) => {
      const c = ev.target.closest("[data-k]"); if (!c) return;
      abrirFicha(inc, c.dataset.k); $(".repro").scrollIntoView({ behavior: "smooth", block: "center" });
    });
    if (fichaPrev && fichaPrev.nodo && inc.entidades.some((x) => x.k === fichaPrev.nodo)) abrirFicha(inc, fichaPrev.nodo);
    else if (fichaPrev && fichaPrev.arista) { const a = rep.graf.aristas.find((x) => x.k === fichaPrev.arista); if (a) abrirArista(inc, a); }
    $("#bPlay").onclick = () => (rep.timer ? detener() : reproducir(inc));
    $("#bIni").onclick = () => { detener(); irPaso(inc, 0); };
    $("#bAnt").onclick = () => { detener(); irPaso(inc, Math.max(0, (rep.i == null ? n : rep.i) - 1)); };
    $("#bSig").onclick = () => { detener(); irPaso(inc, Math.min(n - 1, rep.i == null ? 0 : rep.i + 1)); };
    $("#bTodo").onclick = () => { detener(); rep.i = null; rep.graf.hasta(null); pintarPaso(inc); };
    $("#bVivo").onclick = (e) => { rep.vivo = !rep.vivo; e.currentTarget.classList.toggle("vivo-on", rep.vivo); e.currentTarget.textContent = rep.vivo ? "● Siguiendo en vivo" : "○ Seguir en vivo"; if (rep.vivo && rep.firma !== firmaInc(est.incidentes.find((i) => i.id === est.sel))) renderDetalle(); };
    $("#selVel").onchange = (e) => { rep.vel = Number(e.target.value); if (rep.timer) { detener(); reproducir(inc, true); } };
    $("#pista").onclick = (e) => {
      const r = e.currentTarget.getBoundingClientRect();
      detener(); irPaso(inc, Math.round(((e.clientX - r.left) / r.width) * (n - 1)));
    };
    $$("#tl .tl-item").forEach((it) => it.addEventListener("click", (e) => {
      const i = Number(it.dataset.i);
      detener(); irPaso(inc, i, false);
      const ev = $(".evid", it);
      if (!ev.dataset.ok) {
        const x = inc.detecciones[i];
        ev.innerHTML = x.eventos.slice(0, 60).map((e) => `<div><span>${esc(e.archivo)}:${e.linea}</span>${esc(e.raw)}</div>`).join("") + (x.eventos.length > 60 ? `<div class="dim">… y ${x.eventos.length - 60} eventos más</div>` : "");
        ev.dataset.ok = 1;
      }
      if (e.target.closest(".evid")) return;
      ev.classList.toggle("oculto");
    }));
    // ----- triage
    const guardar = () => { guardarLS(LS_TRI, triage); };
    $("#selEstado").onchange = (e) => { t.estado = e.target.value; guardar(); aprenderDeTriage(inc, t.estado); $$(`#lista .inc-card[data-id="${CSS.escape(inc.id)}"] .m`)[1].innerHTML = `${fmtFecha(inc.ts).slice(0, 16)} · ${inc.detecciones.length} det. · ${esc(t.estado)}`; };
    $("#tResp").oninput = (e) => { t.responsable = e.target.value; guardar(); };
    $("#tNotas").oninput = (e) => { t.notas = e.target.value; guardar(); };
    $$("#segDpo button").forEach((b) => (b.onclick = () => {
      t.dpo = b.textContent; guardar();
      $$("#segDpo button").forEach((x) => x.classList.toggle("on", x === b));
      $("#dpoGuia").classList.toggle("oculto", t.dpo === "No");
    }));
    $("#bInforme").onclick = () => exportarInforme(inc);
  }

  function irPaso(inc, i, desplazar = true) {
    rep.i = i;
    rep.graf.hasta(i);
    pintarPaso(inc);
    $$("#tl .tl-item").forEach((x) => x.classList.toggle("on", Number(x.dataset.i) === i));
    if (desplazar && rep.timer && tourI < 0) { const it = $(`#tl .tl-item[data-i="${i}"]`); if (it) it.scrollIntoView({ block: "nearest", behavior: "smooth" }); }
  }
  function reproducir(inc, seguir) {
    const n = inc.detecciones.length;
    if (!seguir && (rep.i == null || rep.i >= n - 1)) irPaso(inc, 0);
    $("#bPlay").textContent = "⏸ Pausa";
    rep.timer = setInterval(() => {
      if (rep.i >= n - 1) { detener(); return; }
      irPaso(inc, rep.i + 1);
    }, 1700 / rep.vel);
  }
  function pintarPaso(inc) {
    const n = inc.detecciones.length;
    const p = $("#paso");
    p.classList.remove("ficha");
    if (rep.ficha) { rep.ficha = null; if (rep.graf) rep.graf.seleccionar(null); }
    $("#avance").style.width = rep.i == null ? "100%" : `${n === 1 ? 100 : (rep.i / (n - 1)) * 100}%`;
    $("#contador").textContent = rep.i == null ? `${n} pasos` : `paso ${rep.i + 1} de ${n}`;
    if (rep.i == null) {
      $("#reloj").textContent = `${fmtHora(inc.ts)} → ${fmtHora(inc.tsFin)}`;
      p.innerHTML = `<div class="num">Vista completa</div><h4>${inc.detecciones.length} detecciones, ${inc.entidades.length} entidades</h4>
        <p>Presiona <b>▶ Reproducir</b> para ver cómo avanzó el ataque, paso a paso y en orden cronológico. Las flechas muestran quién actuó sobre quién; el nodo <b style="color:var(--s4)">P0</b> es el paciente cero.</p>
        <p class="muted" style="font-size:12.5px"><b style="color:var(--text)">Clic en cualquier nodo</b> para ver su ficha completa (directorio, antivirus, eventos, relaciones y otros incidentes) o <b style="color:var(--text)">en una flecha</b> para ver qué pasó entre esos dos.</p>
        ${inc.p0 ? `<p class="muted">${esc(inc.p0motivo)}</p>` : ""}
        <p style="color:#f0c2c8;font-size:12.5px">${inc.tacticas.map((x) => V.TACTICAS[x].n).join(" → ") || "sin táctica asignada"}</p>`;
      return;
    }
    const d = inc.detecciones[rep.i];
    $("#reloj").textContent = fmtFecha(d.ts);
    p.innerHTML = `<div class="num">Paso ${rep.i + 1} de ${n} · ${fmtHora(d.ts)}${d.tsFin > d.ts ? " – " + fmtHora(d.tsFin) : ""}</div>
      <h4>${esc(d.titulo)}</h4>
      <div class="cs" style="display:flex;gap:5px;flex-wrap:wrap"><span class="chip s${d.sev}">${V.SEV[d.sev]}</span>${d.tactica ? `<span class="chip tac">${esc(V.TACTICAS[d.tactica].n)}</span>` : ""}${d.tecnica ? `<span class="chip tec">${d.tecnica}</span>` : ""}${d.compromiso ? `<span class="chip s4">Compromiso</span>` : ""}</div>
      <p>${esc(d.resumen)}</p>
      <div class="muted" style="font-size:12px">${d.eventos.length} evento(s) · ${[...new Set(d.eventos.map((e) => e.fuente))].join(", ")} · agente: ${esc((V.DETECTORES.find((x) => x.id === d.detector) || {}).nombre || d.detector)}</div>
      ${d.sigma ? htmlSigma(d.sigma) : ""}
      <div style="display:flex;flex-wrap:wrap;gap:5px">${d.entidades.map((e, j) => `<span class="chip ent-link" data-k="${esc(d._claves[j].k)}" title="${e.rol} · clic para ver su ficha">${V.iconoEntidad(e, est.cfg)} ${esc(e.t === "hash" ? e.v.slice(0, 16) + "…" : e.v)}${V.vt.insignia(e.t, e.v)}</span>`).join("")}</div>`;
  }


  // ================================================================== ficha de entidad (clic en un nodo o una flecha del grafo)
  function dibujarGrafo(inc) {
    rep.graf = V.grafo($("#grafo"), inc, est.cfg, {
      nodo: (n) => abrirFicha(inc, n.k),
      arista: (a) => abrirArista(inc, a),
      fondo: () => { if (rep.ficha) cerrarFicha(inc); },
    });
  }
  function cerrarFicha(inc) {
    rep.ficha = null; rep.fichaInc = null;
    if (rep.graf) rep.graf.seleccionar(null);
    pintarPaso(inc);
  }
  const ROL = { origen: "Origen (actuó)", objetivo: "Objetivo (recibió la acción)", rel: "Relacionado" };
  const sinDominio = (x) => String(x || "").toLowerCase().trim().replace(/^.*\\/, "");
  const reLit = (x) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  function valoresEnt(e) {
    const vs = new Set([e.v, ...(e.alias || [])].map((x) => String(x).toLowerCase().trim()));
    if (e.t === "usuario") for (const x of [...vs]) { const s0 = sinDominio(x); vs.add(s0); vs.add(s0.split("@")[0]); }
    if (e.t === "host") for (const x of [...vs]) if (!/^\d+\.\d+\.\d+\.\d+$/.test(x)) vs.add(x.split(".")[0]);
    vs.delete("");
    return vs;
  }
  /** ¿El evento menciona a la entidad? Usa los campos normalizados (no busca texto suelto, salvo IP, dominio y hash). */
  function eventoDeEntidad(ev, e, vs, re) {
    const chk = (x) => {
      if (!x) return false;
      x = String(x).toLowerCase().trim();
      if (vs.has(x)) return true;
      if (e.t === "usuario") { const s0 = sinDominio(x); return vs.has(s0) || vs.has(s0.split("@")[0]); }
      if (e.t === "host" && !/^\d+\.\d+\.\d+\.\d+$/.test(x)) return vs.has(x.split(".")[0]);
      return false;
    };
    switch (e.t) {
      case "usuario": return chk(ev.usuario) || chk(ev.actor);
      case "host": return chk(ev.host) || chk(ev.srcHost) || chk(ev.srcip) || chk(ev.dstip);
      case "ip": return chk(ev.srcip) || chk(ev.dstip) || (!!re && re.test(ev.raw || ""));
      case "dominio": { const d = String(ev.dominio || "").toLowerCase(); return (!!d && [...vs].some((v) => d === v || d.endsWith("." + v))) || (!!re && re.test(ev.raw || "")); }
      default: return !!re && re.test(ev.raw || "");
    }
  }
  function hallazgosDe(e, vs) {
    if (est.esDemo || !V.vivo.inventario) return [];
    const out = [];
    for (const x of Object.values(V.vivo.inventario)) for (const h of (x && x.hallazgos) || []) {
      const toca = (h.objetos || []).some((o) => {
        o = String(o).toLowerCase(); const t0 = o.split(" ")[0];
        return vs.has(o) || vs.has(t0) || (e.t === "usuario" && vs.has(t0.split("@")[0])) || (e.t === "host" && vs.has(t0.split(".")[0]));
      });
      if (toca) out.push(h);
    }
    return out.sort((a, b) => b.sev - a.sev);
  }
  const top = (arr, n = 6) => { const c = new Map(); for (const x of arr) if (x) c.set(x, (c.get(x) || 0) + 1); return [...c.entries()].sort((a, b) => b[1] - a[1]).slice(0, n); };
  const fmtNum = (x) => Number(x || 0).toLocaleString("es-CL");
  const listaTop = (pares) => pares.length ? pares.map(([k, n]) => `<span class="chip">${esc(k)} <span class="dim">×${fmtNum(n)}</span></span>`).join(" ") : `<span class="dim">—</span>`;
  const lineaEv = (ev) => `<div><span>${fmtFecha(ev.ts).slice(0, 5)} ${fmtHora(ev.ts)} · ${esc(ev.fuente)}</span> ${esc(ev.raw || ev.detalle || "").slice(0, 420)}</div>`;

  function abrirFicha(inc, k) {
    const e = inc.entidades.find((x) => x.k === k);
    if (!e) return;
    detener();
    rep.ficha = { nodo: k }; rep.fichaInc = inc.id;
    if (rep.graf) rep.graf.seleccionar(rep.ficha);
    const vs = valoresEnt(e);
    const re = e.t === "usuario" || e.t === "host" ? null : new RegExp(`(?<![\\w.])${reLit(e.v)}(?![\\w.])`, "i");
    const dets = inc.detecciones.map((d, i) => ({ d, i })).filter(({ d }) => d._claves.some((x) => x.k === k));
    const evDet = [...new Set(dets.flatMap(({ d }) => d.eventos))];
    let evInc = evDet.filter((ev) => eventoDeEntidad(ev, e, vs, re));
    if (!evInc.length) evInc = evDet;
    evInc.sort((a, b) => a.ts - b.ts);
    const evTodos = est.eventos.filter((ev) => eventoDeEntidad(ev, e, vs, re));
    const tsTodos = evTodos.map((x) => x.ts).filter(isFinite);
    const primeraVez = tsTodos.length ? Math.min(tsTodos[0], e.primera) : e.primera;
    const ultimaVez = tsTodos.length ? tsTodos[tsTodos.length - 1] : (evInc.length ? evInc[evInc.length - 1].ts : e.primera);
    // relaciones dentro del incidente
    const entK = Object.fromEntries(inc.entidades.map((x) => [x.k, x]));
    const detId = Object.fromEntries(inc.detecciones.map((d, i) => [d.id, { d, i }]));
    const sale = new Map(), llega = new Map();
    for (const a of inc.aristas) {
      if (a.a === k) (sale.get(a.b) || sale.set(a.b, new Set()).get(a.b)).add(a.det);
      if (a.b === k) (llega.get(a.a) || llega.set(a.a, new Set()).get(a.a)).add(a.det);
    }
    const filaRel = ([k2, ids], flecha) => {
      const o = entK[k2]; if (!o) return "";
      const tits = [...ids].map((id) => detId[id]).filter(Boolean).sort((x, y) => x.i - y.i).map((x) => x.d.titulo);
      return `<div class="f-fila" data-k="${esc(k2)}" title="Ver la ficha de ${esc(o.v)}"><span class="h">${flecha}</span><span class="x">${V.iconoEntidad(o, est.cfg)} <b>${esc(o.v)}</b><br><span class="muted" style="font-size:11.5px">${tits.map(esc).join(" · ")}</span></span></div>`;
    };
    const aristaK = (a, b) => (rep.graf ? rep.graf.aristas.find((x) => x.a === a && x.b === b) : null);
    const otros = est.incidentes.filter((i) => i !== inc && i.entidades.some((x) => x.k === k));
    const hall = hallazgosDe(e, vs);
    // con quién se relaciona en toda la ventana
    const propio = (x) => x && vs.has(String(x).toLowerCase());
    const cuentas = top(evTodos.map((x) => x.usuario).filter((x) => x && !propio(x)));
    const origenes = top(evTodos.map((x) => x.srcip || x.srcHost).filter((x) => x && !propio(x)));
    const destinos = top(evTodos.map((x) => (x.dstip ? x.dstip + (x.dport ? ":" + x.dport : "") : x.dominio || x.host)).filter((x) => x && !propio(String(x).split(":")[0])));
    const acciones = top(evTodos.map((x) => [x.tipo, x.accion].filter(Boolean).join(" · ")), 8);
    const fuentes = top(evTodos.map((x) => x.fuente), 8);
    const badge = inc.p0 && inc.p0.k === k ? `<span class="chip p0">P0 · paciente cero</span>` : inc.origen && inc.origen.k === k ? `<span class="chip s4">Origen externo</span>` : "";
    const conInventario = V.vivo.conectado && V.vivo.url && !est.esDemo && ["usuario", "host", "ip"].includes(e.t);
    const p = $("#paso");
    p.classList.add("ficha");
    p.innerHTML = `
      <div class="f-cab">
        <div class="f-ic" style="color:${V.colorEntidad(e, est.cfg)}">${V.iconoEntidad(e, est.cfg)}</div>
        <div class="f-tit"><div class="num">${esc(V.ETQ_TIPO[e.t])}${e.interno ? " interna" : e.t === "ip" ? " externa" : ""}</div><h4>${esc(e.t === "host" ? etqEnt(e) : e.v)}</h4>
          ${e.alias.length ? `<div class="muted mono" style="font-size:11.5px">también: ${esc(e.alias.join(", "))}</div>` : ""}</div>
        <button class="btn f-cerrar" data-acc="cerrar" title="Volver a la vista completa (o clic en el fondo del grafo)">✕</button>
      </div>
      ${lineaEquipo(e, conInventario, "fEqU")}
      ${e.t === "ip" && !e.interno && conServicio() ? `<div class="f-sec"><h5>Servicio y reputación</h5><div id="fRep">${htmlIPInfo(V.ipInfo[e.v])}</div></div>` : ""}
      <div style="display:flex;flex-wrap:wrap;gap:5px">${badge}${e.roles.map((r) => `<span class="chip">${esc(ROL[r] || r)}</span>`).join("")}${V.vt.insignia(e.t, e.v)}</div>
      <div class="f-kpis">
        <div><b>${dets.length}</b><span>detección(es) en este incidente</span></div>
        <div><b>${fmtNum(evTodos.length)}</b><span>eventos en la ventana</span></div>
        <div><b>${fmtHora(primeraVez)}</b><span>primera vez visto · ${fmtFecha(primeraVez).slice(0, 10)}</span></div>
        <div><b>${fmtHora(ultimaVez)}</b><span>última actividad · ${fmtFecha(ultimaVez).slice(0, 10)}</span></div>
      </div>
      <div class="f-acc">
        <button class="btn" data-acc="eventos" title="Abre la pestaña Eventos filtrada por esta entidad">🔎 Ver sus eventos</button>
        <button class="btn" data-acc="copiar">⧉ Copiar</button>
        ${dets.length ? `<button class="btn" data-paso="${dets[0].i}">▶ Ir a su primer paso</button>` : ""}
        ${botonesRespuesta(e, inc)}
      </div>
      ${conInventario ? `<div class="f-sec"><h5>Directorio, nube y antivirus</h5><div id="fInv"><div class="cargando">Consultando el AD, Entra ID y Bitdefender…</div></div></div>`
        : est.esDemo && ["usuario", "host", "ip"].includes(e.t) ? `<div class="f-sec"><h5>Directorio, nube y antivirus</h5><div class="cargando">Con el servicio en vivo aquí aparece su ficha del AD, Entra ID y Bitdefender (en la demo los datos son ficticios).</div></div>` : ""}
      ${hall.length ? `<div class="f-sec"><h5>Postura: hallazgos que la incluyen (${hall.length})</h5>${hall.map((h) => `<div class="f-hall s${h.sev}"><b>${esc(h.titulo)}</b><div class="muted">${esc(h.accion || h.detalle || "")}</div></div>`).join("")}</div>` : ""}
      <div class="f-sec"><h5>Detecciones en este incidente (${dets.length})</h5>
        ${dets.map(({ d, i }) => `<div class="f-fila" data-paso="${i}" title="Ir a este paso del ataque"><span class="h">${fmtHora(d.ts)}</span><span class="x"><span class="chip s${d.sev}" style="font-size:10.5px;padding:0 6px">${V.SEV[d.sev]}</span> ${esc(d.titulo)}${d.tactica ? `<br><span class="muted" style="font-size:11.5px">${esc(V.TACTICAS[d.tactica].n)}${d.tecnica ? " · " + d.tecnica : ""} · rol: ${esc(ROL[(d._claves.find((x) => x.k === k) || {}).rol] || "")}</span>` : ""}</span></div>`).join("") || `<span class="dim">—</span>`}
      </div>
      ${sale.size || llega.size ? `<div class="f-sec"><h5>Relaciones en el ataque</h5><div class="f-rel">
        ${[...sale.entries()].map((x) => filaRel(x, "actuó sobre →")).join("")}
        ${[...llega.entries()].map((x) => filaRel(x, "← recibió de")).join("")}
      </div></div>` : ""}
      <div class="f-sec"><h5>Actividad en toda la ventana</h5>
        <dl>
          <dt>Fuentes</dt><dd>${listaTop(fuentes)}</dd>
          <dt>Qué hizo</dt><dd>${listaTop(acciones)}</dd>
          ${e.t !== "usuario" ? `<dt>Cuentas</dt><dd>${listaTop(cuentas)}</dd>` : `<dt>Sesiones en</dt><dd>${listaEquipos(equiposDeSesion(evTodos))}</dd>`}
          <dt>Desde</dt><dd>${listaTop(origenes)}</dd>
          <dt>Hacia</dt><dd>${listaTop(destinos)}</dd>
        </dl>
      </div>
      <div class="f-sec"><h5>Evidencia de este incidente (${fmtNum(evInc.length)} evento(s))</h5>
        <div class="f-ev" id="fEv">${evInc.slice(-25).reverse().map(lineaEv).join("") || `<span class="dim">Sin eventos.</span>`}</div>
        ${evInc.length > 25 ? `<button class="btn peq" data-acc="mas">Mostrar los ${fmtNum(evInc.length)}</button>` : ""}
      </div>
      ${otros.length ? `<div class="f-sec"><h5>Aparece también en ${otros.length} incidente(s)</h5>${otros.map((o) => `<div class="f-fila" data-inc="${esc(o.id)}" title="Abrir ese incidente"><span class="h"><span class="chip s${o.banda.sev}" style="font-size:10.5px;padding:0 6px">${o.score}</span></span><span class="x">${esc(o.titulo)}<br><span class="muted" style="font-size:11.5px">${fmtFecha(o.ts).slice(0, 16)} · ${o.detecciones.length} det.</span></span></div>`).join("")}</div>` : ""}`;
    p.scrollTop = 0;
    rep.fichaEv = evInc;
    rep.fichaEnt = e;
    if (e.t === "ip" && !e.interno && conServicio()) cargarIPInfo(e.v, "fRep");
    if (conInventario) {
      const url = `${V.vivo.url}/api/entidad?t=${encodeURIComponent(e.t)}&v=${encodeURIComponent(e.v)}&alias=${encodeURIComponent((e.alias || []).join(","))}`;
      fetch(url, { cache: "no-store" })
        .then((r) => (r.ok ? r.json() : Promise.reject(new Error(r.status === 404 ? "el servicio es antiguo; reinícialo" : "HTTP " + r.status))))
        .then((j) => { if (rep.ficha && rep.ficha.nodo === k && $("#fInv")) { $("#fInv").innerHTML = htmlInventario(j, e); if ($("#fEqU")) $("#fEqU").innerHTML = htmlEquipoCab(j, e); } })
        .catch((err) => { if ($("#fInv")) $("#fInv").innerHTML = `<div class="cargando">No se pudo consultar el inventario: ${esc(err.message)}.</div>`; });
    }
  }

  const icoPC = () => V.iconoEntidad({ t: "host" }, est.cfg);
  const fgAttr = (t, v) => `data-fg-t="${esc(t)}" data-fg-v="${V.esc(String(v))}"`;
  const enAD = (i) => (i.ad ? '<span class="ok">en el AD</span>' : '<span class="ojo">fuera del dominio</span>');
  /** Línea bajo el título de la ficha: qué PC es esa IP / qué IP tiene ese PC / qué PC usa esa cuenta. */
  function lineaEquipo(e, conInv, id) {
    if (e.t === "ip") {
      const i = infoIP(e.v);
      if (!i) return "";
      return `<div class="f-eq">${icoPC()} <span>Equipo <b class="mono fg-link" ${fgAttr("host", V.normHost(i.n) || i.n)}>${esc(nombreEquipo(i))}</b>${i.so ? ` · ${esc(i.so)}` : ""} · ${enAD(i)}<br><span class="dim">según ${esc((i.f || []).join(", "))}</span></span></div>`;
    }
    if (e.t === "host") {
      const h = infoHost(e.v);
      const ips = [...new Set([...(e.alias || []).filter(esIP), ...h.ips])];
      if (!h.info && !ips.length) return "";
      return `<div class="f-eq">${icoPC()} <span>${h.info ? `<b class="mono">${esc(nombreEquipo(h.info))}</b> · ` : ""}${ips.length ? `IP <span class="mono">${ips.slice(0, 3).map((ip) => `<span class="fg-link" ${fgAttr("ip", ip)}>${esc(ip)}</span>`).join(", ")}</span>` : ""}${h.info ? ` · ${enAD(h.info)}${h.info.so ? ` · ${esc(h.info.so)}` : ""}${h.info.mac ? `<br><span class="dim mono">MAC ${esc(h.info.mac)}</span>` : ""}` : ""}</span></div>`;
    }
    if (e.t === "usuario" && conInv) return `<div class="f-eq" id="${id}">${icoPC()} <span class="dim">Buscando su equipo en el AD…</span></div>`;
    return "";
  }
  function htmlEquipoCab(j, e) {
    const eq = (j.ad && j.ad.equipos) || [];
    if (!j.ad) return `${icoPC()} <span class="dim">Cuenta fuera del AD: sin equipo asignado.</span>`;
    if (!eq.length) return `${icoPC()} <span class="dim">Sin equipo asignado reconocible en el AD.</span>`;
    return `${icoPC()} <span>${eq.slice(0, 3).map((q) => `<b class="mono fg-link" ${fgAttr("host", q.nombre.toLowerCase())}>${esc(q.ad ? q.nombre : nombreEquipo({ n: q.nombre, f: [] }))}</b>${q.ips.length ? ` <span class="mono muted">${esc(q.ips.join(", "))}</span>` : ""}`).join(" · ")}${eq.length > 3 ? ` <span class="dim">+${eq.length - 3}</span>` : ""}<br><span class="dim">equipo asignado según ${esc(eq[0].por)}</span></span>`;
  }
  /** Dónde inició sesión una cuenta: estación de trabajo de los eventos (o el PC que tiene la IP de origen). */
  function equiposDeSesion(evs) {
    return top(evs.filter((x) => x.tipo === "auth" && x.accion === "ok").map((x) => {
      if (x.srcHost) return String(x.srcHost).toLowerCase();
      if (x.srcip && est.cfg.interno && est.cfg.interno(x.srcip)) { const i = infoIP(x.srcip); return i ? String(i.n).toLowerCase() : x.srcip; }
      return null;
    }), 6);
  }
  const listaEquipos = (pares) => pares.length ? pares.map(([k, n]) => `<span class="chip fg-link" ${fgAttr(esIP(k) ? "ip" : "host", k)}>${esc(esIP(k) ? k : V.etiquetaNodo({ t: "host", v: k }) || k)} <span class="dim">×${fmtNum(n)}</span></span>`).join(" ") : `<span class="dim">—</span>`;
  const fSeg = (t) => (t == null || t === "" ? "—" : fmtFecha(typeof t === "number" ? t * 1000 : Date.parse(t)));
  const haceDias = (t) => {
    if (t == null || t === "") return "";
    const ms = typeof t === "number" ? t * 1000 : Date.parse(t);
    const d = Math.floor((Date.now() - ms) / 864e5);
    return ` <span class="muted">(${d <= 0 ? "hoy" : d === 1 ? "hace 1 día" : `hace ${fmtNum(d)} días`})</span>`;
  };
  const sino = (b, si, no, malSi) => `<span class="${b ? (malSi ? "mal" : "ok") : malSi ? "ok" : "mal"}">${b ? si : no}</span>`;
  function htmlInventario(j, e) {
    const out = [];
    const dom = j.dominio ? esc(j.dominio) : "el dominio";
    const red = Object.entries(j.red || {});
    if (red.length) out.push(`<div><b>Identificación en la red</b></div>${red.map(([ip, d]) => `<dl>
        <dt>IP</dt><dd class="mono">${esc(ip)}</dd>
        <dt>Equipo</dt><dd><b class="mono">${esc(nombreEquipo(d))}</b> · ${enAD(d)}${d.so ? `<br>${esc(d.so)}` : ""}</dd>
        <dt>Según</dt><dd>${(d.f || []).map((f) => `<span class="chip">${esc(f)}</span>`).join(" ")}</dd>
        ${d.mac ? `<dt>MAC</dt><dd class="mono">${esc(d.mac)}</dd>` : ""}
        ${d.red ? `<dt>Red</dt><dd>interfaz <span class="mono">${esc(d.red)}</span> del FortiGate</dd>` : ""}
        ${d.otros ? `<dt>Otros nombres</dt><dd class="muted">${d.otros.map((x) => esc(nombreEquipo({ n: x, f: [] }))).join(", ")} <span class="dim">(registros antiguos o de otra red)</span></dd>` : ""}
      </dl>`).join("")}`);
    if (Object.keys(j.dns || {}).length) out.push(`<dl><dt>DNS inverso</dt><dd class="mono">${Object.entries(j.dns).map(([ip, n]) => `${esc(ip)} → ${n ? esc(n) : '<span class="dim">sin nombre</span>'}`).join("<br>")}</dd></dl>`);
    const a = j.ad;
    if (a && a.tipo === "cuenta") {
      const diasClave = a.clave ? Math.floor((Date.now() / 1000 - a.clave) / 86400) : null;
      out.push(`<div><b>Active Directory</b> <span class="muted">· ${dom}</span></div><dl>
        ${a.nombre ? `<dt>Nombre</dt><dd>${esc(privNombre(a.nombre))}</dd>` : ""}
        ${a.cargo || a.depto ? `<dt>Cargo</dt><dd>${esc([a.cargo, a.depto].filter(Boolean).join(" · "))}</dd>` : ""}
        <dt>Cuenta</dt><dd class="mono">${esc(a.sam)}${a.upn ? `<br>${esc(a.upn)}` : ""}${a.correo && a.correo.toLowerCase() !== (a.upn || "").toLowerCase() ? `<br>${esc(a.correo)}` : ""}</dd>
        <dt>Equipos</dt><dd>${(a.equipos || []).length ? a.equipos.map((q) => `<div class="f-fila" ${fgAttr("host", q.nombre.toLowerCase())} title="Ver la ficha de este equipo"><span class="h">${icoPC()}</span><span class="x"><b class="mono">${esc(q.ad ? q.nombre : nombreEquipo({ n: q.nombre, f: [] }))}</b>${q.ips.length ? ` <span class="mono muted">${esc(q.ips.join(", "))}</span>` : ""}<br><span class="muted" style="font-size:11.5px">${esc([q.so, "según " + q.por, q.habilitado ? "" : "deshabilitado"].filter(Boolean).join(" · "))}</span></span></div>`).join("") : '<span class="dim">Ninguno reconocible: el AD no tiene «Administrado por», y ningún equipo lleva la cuenta en su nombre ni en su descripción.</span>'}</dd>
        ${a.desc ? `<dt>Descripción</dt><dd>${esc(a.desc)}</dd>` : ""}
        <dt>Estado</dt><dd>${sino(a.habilitada, "Habilitada", "Deshabilitada")}${a.bloqueo ? ` · <span class="ojo">bloqueo registrado ${fSeg(a.bloqueo)}</span>` : ""}</dd>
        <dt>Último inicio</dt><dd>${a.ultimo ? fSeg(a.ultimo) + haceDias(a.ultimo) : '<span class="ojo">nunca</span>'}<br><span class="dim" style="font-size:11px">lastLogonTimestamp: se replica con hasta 14 días de atraso</span></dd>
        <dt>Contraseña</dt><dd>cambiada ${fSeg(a.clave)}${haceDias(a.clave)}${a.clave_no_vence ? '<br><span class="mal">nunca vence</span>' : ""}${diasClave != null && diasClave > 365 ? ' <span class="ojo">· más de un año</span>' : ""}${a.sin_clave ? '<br><span class="mal">puede quedar vacía (PASSWD_NOTREQD)</span>' : ""}${a.sin_preaut ? '<br><span class="mal">sin preautenticación Kerberos</span>' : ""}</dd>
        <dt>Creada</dt><dd>${fSeg(a.creado)}${haceDias(a.creado)}</dd>
        <dt>Privilegios</dt><dd>${a.grupos_priv.length ? a.grupos_priv.map((g) => `<span class="chip s3">${esc(g)}</span>`).join(" ") : '<span class="ok">sin grupos privilegiados</span>'}${a.admincount && !a.grupos_priv.length ? '<br><span class="ojo">adminCount=1 residual</span>' : ""}</dd>
        ${a.grupos.length > a.grupos_priv.length ? `<dt>Otros grupos</dt><dd>${a.grupos.filter((g) => !a.grupos_priv.includes(g)).map((g) => `<span class="chip">${esc(g)}</span>`).join(" ")}</dd>` : ""}
        ${a.spn ? `<dt>SPN</dt><dd><span class="ojo">${a.spn} SPN · expuesta a kerberoasting</span></dd>` : ""}
        ${a.rid ? `<dt>RID</dt><dd class="mono">${a.rid}${a.rid === 500 ? ' <span class="ojo">· administrador integrado</span>' : ""}</dd>` : ""}
      </dl>`);
    } else if (a && a.tipo === "equipo") {
      out.push(`<div><b>Active Directory</b> <span class="muted">· equipo de ${dom}</span></div><dl>
        <dt>Nombre</dt><dd class="mono">${esc(a.nombre)}</dd>
        ${a.desc ? `<dt>Descripción</dt><dd>${esc(a.desc)}</dd>` : ""}
        ${a.resp ? `<dt>Responsable</dt><dd><span class="fg-link mono" ${fgAttr("usuario", a.resp.toLowerCase())}>${esc(a.resp)}</span>${a.resp_nombre ? ` · ${esc(privNombre(a.resp_nombre))}` : ""}</dd>` : ""}
        ${a.ubic ? `<dt>Ubicación</dt><dd>${esc(a.ubic)}</dd>` : ""}
        <dt>Sistema</dt><dd>${esc(a.so || "—")} <span class="muted">${esc(a.version || "")}</span></dd>
        <dt>Rol</dt><dd>${a.dc ? '<span class="chip s3">Controlador de dominio</span>' : "Miembro del dominio"}</dd>
        <dt>Estado</dt><dd>${sino(a.habilitada, "Habilitado", "Deshabilitado")}</dd>
        <dt>Último contacto</dt><dd>${a.ultimo ? fSeg(a.ultimo) + haceDias(a.ultimo) : "—"}</dd>
        <dt>Unido al dominio</dt><dd>${fSeg(a.creado)}</dd>
      </dl>`);
    } else if (e.t === "usuario") {
      out.push(`<div class="cargando">No existe en el AD de ${dom}. ${/^(root|admin|debian|ubuntu|www-data|postgres|mysql|oracle|pi|user|test|guest)$/i.test(sinDominio(e.v)) ? "Es una cuenta local típica de Linux o de un equipo; revisa en qué servidor se usa (sección Actividad)." : "Puede ser una cuenta local, de una aplicación o un nombre que un atacante está probando."}</div>`);
    }
    const en = j.entra;
    if (en) out.push(`<div><b>Entra ID</b> <span class="muted">· Microsoft 365</span></div><dl>
        <dt>Cuenta</dt><dd class="mono">${esc(en.upn)}</dd>
        <dt>Estado</dt><dd>${sino(en.habilitada, "Habilitada", "Deshabilitada")} · ${en.tipo === "Guest" ? '<span class="ojo">invitado externo</span>' : "miembro"}</dd>
        <dt>Creada</dt><dd>${fSeg(en.creado)}</dd>
        <dt>Roles</dt><dd>${en.roles.length ? en.roles.map((r) => `<span class="chip s3">${esc(r)}</span>`).join(" ") : '<span class="ok">sin roles administrativos</span>'}</dd>
      </dl>`);
    const nBd = (j.bitdefender || []).length, conAgente = (j.bitdefender || []).filter((b) => b.protegido).length;
    if (nBd) out.push(`<div><b>Bitdefender GravityZone</b>${nBd > 1 ? ` <span class="ojo">· ${nBd} registros con este nombre</span>` : ""}</div>
      ${nBd > 1 && conAgente && conAgente < nBd ? `<div class="muted" style="font-size:12px">GravityZone tiene registros con y sin agente para este nombre: puede ser el mismo equipo visto por distintas tarjetas de red o dos equipos con el mismo nombre. Compara la MAC con la del equipo.</div>` : ""}
      ${j.bitdefender.map((b) => `<dl>
        <dt>Equipo</dt><dd class="mono">${esc(b.nombre)}${b.fqdn && b.fqdn !== b.nombre ? `<br>${esc(b.fqdn)}` : ""}</dd>
        <dt>Agente</dt><dd>${b.protegido ? sino(true, "Instalado y administrado", "") : `<span class="mal">Sin agente: no está protegido</span><br><span class="muted" style="font-size:11.5px">GravityZone lo vio en la red (registro «no administrado»), pero no tiene el agente instalado ni le reporta.</span>`}</dd>
        ${b.visto ? `<dt>Visto desde</dt><dd>${fSeg(b.visto)}${haceDias(b.visto)}</dd>` : ""}
        ${b.ip ? `<dt>IP</dt><dd class="mono">${esc(b.ip)}${b.ip_publica ? ` <span class="muted">· pública ${esc(b.ip_publica)}</span>` : ""}</dd>` : ""}
        ${b.so ? `<dt>Sistema</dt><dd>${esc(b.so)}</dd>` : ""}
        ${b.politica ? `<dt>Política</dt><dd>${esc(b.politica)}${b.aplicada === false ? ' <span class="ojo">· asignada pero no aplicada (no hay agente que la reciba)</span>' : ""}</dd>` : ""}
        ${b.tipo ? `<dt>Tipo</dt><dd>${esc(b.tipo)}</dd>` : ""}
        ${b.macs && b.macs.length ? `<dt>MAC</dt><dd class="mono">${b.macs.slice(0, 3).map(esc).join("<br>")}</dd>` : ""}
      </dl>`).join("")}`);
    else if (e.t !== "usuario" && !a) out.push(`<div class="cargando">${(j.vigilado || []).length ? '<span class="ojo">No está unido al dominio ni tiene el agente de Bitdefender</span>: su único control es el registro que lee SAURON.' : `No figura en el AD ni en Bitdefender: ${e.interno ? "equipo no administrado (servidor Linux, dispositivo de red, impresora o equipo personal)" : "dirección fuera de la red"}.`}</div>`);
    if ((j.vigilado || []).length) out.push(`<dl><dt>SAURON</dt><dd>${j.vigilado.map(esc).join("<br>")}</dd></dl>`);
    const l = j.leido || {};
    out.push(`<div class="dim" style="font-size:11px">Inventario leído: AD ${l.ad ? fSeg(l.ad).slice(11, 16) : "—"} · Entra ${l.entra ? fSeg(l.entra).slice(11, 16) : "—"} · Bitdefender ${l.bitdefender ? fSeg(l.bitdefender).slice(11, 16) : "—"}</div>`);
    return out.join("");
  }

  function abrirArista(inc, ar) {
    detener();
    rep.ficha = { arista: ar.k }; rep.fichaInc = inc.id;
    if (rep.graf) rep.graf.seleccionar(rep.ficha);
    const entK = Object.fromEntries(inc.entidades.map((x) => [x.k, x]));
    const A = entK[ar.a], B = entK[ar.b];
    const pasos = [...ar.pasos].sort((x, y) => x - y);
    const sc = { 1: "var(--s1)", 2: "var(--s2)", 3: "var(--s3)", 4: "var(--s4)" };
    const nEv = new Set(pasos.flatMap((i) => inc.detecciones[i].eventos)).size;
    const p = $("#paso");
    p.classList.add("ficha");
    p.innerHTML = `
      <div class="f-cab"><div class="f-tit"><div class="num">Relación en el ataque</div>
        <h4 style="font-family:var(--sans)">${esc(A.v)} → ${esc(B.v)}</h4></div>
        <button class="btn f-cerrar" data-acc="cerrar" title="Volver a la vista completa">✕</button></div>
      <div class="f-rel">
        <div class="f-fila" data-k="${esc(A.k)}"><span class="h">origen</span><span class="x">${V.iconoEntidad(A, est.cfg)} <b>${esc(A.v)}</b> <span class="muted">${esc(V.ETQ_TIPO[A.t])}</span></span></div>
        <div class="f-fila" data-k="${esc(B.k)}"><span class="h">destino</span><span class="x">${V.iconoEntidad(B, est.cfg)} <b>${esc(B.v)}</b> <span class="muted">${esc(V.ETQ_TIPO[B.t])}</span></span></div>
      </div>
      <div class="f-kpis"><div><b>${pasos.length}</b><span>detección(es)</span></div><div><b>${fmtNum(nEv)}</b><span>eventos de respaldo</span></div></div>
      ${pasos.map((i) => { const d = inc.detecciones[i]; return `<div class="f-sec">
        <div class="f-fila" data-paso="${i}" title="Ir a este paso"><span class="h">${fmtHora(d.ts)}</span><span class="x"><b>${esc(d.titulo)}</b></span></div>
        <div style="display:flex;gap:5px;flex-wrap:wrap"><span class="chip s${d.sev}" style="border-color:${sc[d.sev]}">${V.SEV[d.sev]}</span>${d.tactica ? `<span class="chip tac">${esc(V.TACTICAS[d.tactica].n)}</span>` : ""}${d.tecnica ? `<span class="chip tec" title="${esc(V.TECNICAS[d.tecnica] || "")}">${d.tecnica}</span>` : ""}</div>
        <p>${esc(d.resumen)}</p>
        <div class="f-ev">${d.eventos.slice(0, 12).map(lineaEv).join("")}${d.eventos.length > 12 ? `<div class="dim">… y ${fmtNum(d.eventos.length - 12)} eventos más (en la línea de tiempo)</div>` : ""}</div>
      </div>`; }).join("")}`;
    p.scrollTop = 0;
  }

  function clicEnPanel(inc, ev) {
    const t = ev.target.closest("[data-k],[data-paso],[data-inc],[data-acc]");
    if (!t || !$("#paso").contains(t)) return;
    if (t.dataset.k) return abrirFicha(inc, t.dataset.k);
    if (t.dataset.paso != null && t.dataset.paso !== "") { detener(); return irPaso(inc, Number(t.dataset.paso)); }
    if (t.dataset.inc) {
      const k = rep.ficha && rep.ficha.nodo;
      est.sel = t.dataset.inc; rep.fichaInc = t.dataset.inc; rep.ficha = k ? { nodo: k } : null;
      renderIncidentes();
      const c = $(`#lista .inc-card[data-id="${CSS.escape(t.dataset.inc)}"]`); if (c) c.scrollIntoView({ block: "nearest" });
      return;
    }
    const acc = t.dataset.acc, e = rep.fichaEnt;
    if (acc === "cerrar") return cerrarFicha(inc);
    if (acc === "mas" && rep.fichaEv) { $("#fEv").innerHTML = rep.fichaEv.slice().reverse().map(lineaEv).join(""); t.remove(); return; }
    if (acc === "copiar" && e) { navigator.clipboard.writeText(e.v).then(() => toast(`Copiado: ${V.enmascarar(e.v)}`), () => toast("No se pudo copiar")); return; }
    if (acc === "eventos" && e) verEventosDe(e);
  }



  // ================================================================== alertas del CSIRT Nacional (ANCI) cruzadas con el inventario
  const LS_ANCI = "sauron.anci.v1";
  const anciEstado = leerLS(LS_ANCI) || { estados: {}, vistas: {} };
  const ESTADOS_ANCI = ["Pendiente", "En revisión", "Parchado", "No aplica"];
  const anciFiltro = { soloNos: true, tipo: "vul" };
  const estAnci = (cod) => anciEstado.estados[cod] || "Pendiente";
  const anci = () => (V.vivo.inventario || {}).csirt || null;
  const anciPendientes = (c) => (c ? c.alertas.filter((a) => a.afecta.length && a.tipo === "Vulnerabilidad" && Date.now() / 1000 - a.ts < 30 * 86400 && !["Parchado", "No aplica"].includes(estAnci(a.cod)))
    .sort((a, b) => ((b.kev || []).length > 0) - ((a.kev || []).length > 0) || b.ts - a.ts) : []);
  function pintarBadgeAnci() {
    const c = anci(), b = $("#nAnci");
    if (!b) return;
    const n = anciPendientes(c).length;
    b.textContent = c ? n : "–";
    b.classList.toggle("alerta", n > 0);
  }
  /** Avisa una sola vez por cada alerta nueva que nos afecta. */
  function avisarAnciNuevas() {
    const c = anci();
    if (!c) return;
    const primeraVez = !Object.keys(anciEstado.vistas).length;
    const nuevas = c.alertas.filter((a) => a.afecta.length && a.tipo === "Vulnerabilidad" && !anciEstado.vistas[a.cod]);
    for (const a of c.alertas) anciEstado.vistas[a.cod] = 1;
    guardarLS(LS_ANCI, anciEstado);
    if (primeraVez || !nuevas.length) return;
    const a = nuevas[0];
    toast(`Nueva alerta de la ANCI que nos afecta: ${a.cod} · ${a.titulo}${nuevas.length > 1 ? ` (+${nuevas.length - 1})` : ""}`, 9000);
  }
  const fechaCorta = (ts) => fmtFecha(ts * 1000).slice(0, 10);
  const chipCVSS = (v) => (v == null ? "" : `<span class="chip s${v >= 9 ? 4 : v >= 7 ? 3 : v >= 4 ? 2 : 1}">CVSS ${v.toFixed(1)}</span>`);
  // ------------------------------------------------------------------ exposición real (versión instalada vs. versión que corrige)
  const EXP_EST = {
    vulnerable: ["s4", "Vulnerable"], sin_parche: ["s4", "Sin parche posible"], reiniciar: ["s3", "Falta reiniciar"],
    sin_dato: ["", "Sin dato"], protegido: ["ok", "Protegido"],
  };
  const exposicion = (cod) => { const x = V.vivo.inventario && V.vivo.inventario.exposicion; return x && x.alertas ? x.alertas[cod] : null; };
  /** Resumen de una línea: cuántos equipos están realmente expuestos con la versión que tienen. */
  function resumenExposicion(x) {
    if (!x) return "";
    const c = x.cuenta || {}, p = x.pcs;
    const partes = [];
    if (c.vulnerable) partes.push(`<span class="chip s4">${c.vulnerable} vulnerable${c.vulnerable === 1 ? "" : "s"}</span>`);
    if (c.sin_parche) partes.push(`<span class="chip s4">${c.sin_parche} sin parche posible</span>`);
    if (c.reiniciar) partes.push(`<span class="chip s3">${c.reiniciar} por reiniciar</span>`);
    if (c.protegido) partes.push(`<span class="chip ok">${c.protegido} protegido${c.protegido === 1 ? "" : "s"}</span>`);
    if (p && p.atrasados.length) partes.push(`<span class="chip s3" title="Según la última versión que cada PC informó a Entra ID (puede ir unos días atrasada)">PC: ${p.atrasados.length} atrasados</span>`);
    if (p && p.sin_soporte.length) partes.push(`<span class="chip s4" title="Versiones de Windows que ya no reciben parches">PC: ${p.sin_soporte.length} sin soporte</span>`);
    if (!partes.length) partes.push(`<span class="chip">sin datos de versión para comparar</span>`);
    const estado = x.estado === "expuesto" ? `<b style="color:#ff9fa8">Expuestos</b>` : x.estado === "protegido" ? `<b style="color:#8fd19e">Protegidos</b>` : `<b class="muted">Sin dato</b>`;
    return `<div class="aa-exp"><b>Exposición real:</b> ${estado} ${partes.join(" ")}</div>`;
  }
  /** Detalle: equipo por equipo, qué versión tenemos, cuál corrige y qué hacer. */
  function htmlExposicion(x) {
    if (!x) return "";
    const ocultar = (n) => (priv.activo && /-(NB|NT|PC)\b|^DESKTOP-/i.test(n) ? "•••" : esc(n));
    const orden = { vulnerable: 0, sin_parche: 1, reiniciar: 2, sin_dato: 3, protegido: 4 };
    const items = [...(x.items || [])].sort((a, b) => orden[a.estado] - orden[b.estado] || a.equipo.localeCompare(b.equipo));
    const p = x.pcs;
    const lista = (arr) => (priv.activo ? `<span class="dim">${arr.length} equipo(s) · nombres ocultos por la privacidad</span>` : arr.slice(0, 60).map((n) => `<span>${esc(n)}</span>`).join("") + (arr.length > 60 ? `<span class="dim">… y ${arr.length - 60} más</span>` : ""));
    return `<div class="aa-sec"><h5>¿Estamos expuestos? · versión instalada frente a la versión que corrige</h5>
      ${items.length ? `<table class="t exp-t"><thead><tr><th>Equipo</th><th>Componente</th><th>Tenemos</th><th>Corrige</th><th>Estado</th></tr></thead><tbody>
        ${items.map((i) => { const [cl, tx] = EXP_EST[i.estado] || ["", i.estado]; return `<tr><td><b>${ocultar(i.equipo)}</b>${i.cves && i.cves.length ? `<div class="dim mono" style="font-size:11px">${esc(i.cves.slice(0, 3).join(" "))}${i.cves.length > 3 ? " …" : ""}</div>` : ""}</td><td>${esc(i.componente)}</td><td class="mono">${esc(i.tenemos || "—")}</td><td class="mono">${esc(i.corrige || "—")}</td><td><span class="chip ${cl}">${tx}</span>${i.nota ? `<div class="muted" style="font-size:11.5px;margin-top:3px">${esc(i.nota)}</div>` : ""}</td></tr>`; }).join("")}</tbody></table>` : ""}
      ${p ? `<div class="exp-pcs"><b>PC del dominio (${fmtNum(p.total)} activos en 30 días)</b> <span class="muted">· última versión que cada uno informó a Entra ID; puede ir unos días atrasada</span>
        <div class="exp-pcs-n"><span class="chip ok">${fmtNum(p.al_dia)} al día</span><span class="chip s3">${fmtNum(p.atrasados.length)} atrasados</span><span class="chip s4">${fmtNum(p.sin_soporte.length)} sin soporte</span><span class="chip">${fmtNum(p.sin_dato)} sin dato en Entra</span></div>
        ${Object.keys(p.porque || {}).length ? `<div class="muted" style="font-size:12px">Sin soporte: ${esc(Object.entries(p.porque).map(([k, n]) => `${k} (${n})`).join(", "))}</div>` : ""}
        ${p.requerida && Object.keys(p.requerida).length ? `<details><summary class="muted">Versión que corrige, por versión de Windows</summary><table class="t"><tbody>${Object.entries(p.requerida).map(([k, v]) => `<tr><td>${esc(k)}</td><td class="mono">${esc(v)}</td></tr>`).join("")}</tbody></table></details>` : ""}
        ${p.sin_soporte.length ? `<details><summary class="muted">Ver los ${p.sin_soporte.length} sin soporte</summary><div class="objs">${lista(p.sin_soporte)}</div></details>` : ""}
        ${p.atrasados.length ? `<details><summary class="muted">Ver los ${p.atrasados.length} atrasados</summary><div class="objs">${lista(p.atrasados)}</div></details>` : ""}</div>` : ""}
      ${(x.acciones || []).length ? `<div class="exp-acc"><h5>Qué hacer</h5><ol>${x.acciones.map((t) => `<li>${priv.activo ? esc(t).replace(/\b[A-Z0-9]+-(NB|NT|PC)\b/g, "•••") : esc(t)}</li>`).join("")}</ol></div>` : ""}
      <div class="dim" style="font-size:11.5px">Fuentes: tracker de seguridad de Debian (Linux) · boletín CVRF del MSRC de Microsoft (Windows, .NET y SQL Server) · lectura por WinRM de cada servidor · Entra ID (PC). Calculado ${x.calculado ? hace(x.calculado * 1000) : "—"}.</div></div>`;
  }
  function htmlAlerta(a, abierta) {
    const est0 = estAnci(a.cod);
    const ex = exposicion(a.cod);
    const activos = (x) => priv.activo ? `<span class="dim">${fmtNum(x.n)} activo(s) · nombres ocultos por la privacidad</span>` : x.activos.map((n) => /^[A-Za-z0-9][\w.-]*$/.test(n) ? `<span class="fg-link" ${fgAttr("host", n.toLowerCase())}>${esc(n)}</span>` : `<span>${esc(n)}</span>`).join("") + (x.n > x.activos.length ? `<span class="dim">… y ${fmtNum(x.n - x.activos.length)} más</span>` : "");
    return `<div class="alerta-anci ${a.afecta.length ? "nos" : ""} ${["Parchado", "No aplica"].includes(est0) ? "cerrada" : ""}" data-cod="${esc(a.cod)}">
      <div class="aa-cab">
        <span class="mono aa-cod">${esc(a.cod)}</span><span class="muted">${fechaCorta(a.ts)}</span>${chipCVSS(a.cvss)}
        ${a.tipo !== "Vulnerabilidad" ? `<span class="chip">${esc(a.tipo)}</span>` : ""}
        ${(a.kev || []).length ? `<span class="chip s4" title="CVE de esta alerta en el catálogo KEV de CISA: se están explotando de verdad">Explotada activamente${a.ransomware ? " · ransomware" : ""}</span>` : ""}
        <b class="aa-tit">${esc(a.titulo)}</b>
        ${a.tipo === "Vulnerabilidad" ? `<select class="aa-est" data-cod="${esc(a.cod)}" title="Estado de esta alerta en la organización (se guarda en este equipo)">${ESTADOS_ANCI.map((x) => `<option ${x === est0 ? "selected" : ""}>${x}</option>`).join("")}</select>` : ""}
      </div>
      ${a.afecta.length ? `<div class="aa-nos"><b>Nos afecta:</b> ${a.afecta.map((x) => `<span class="chip s3" title="${esc(x.nivel === "instalado" ? "Instalado en el servidor (versión real)" : x.nivel === "específico" ? "Versión exacta del sistema operativo en el AD" : x.nivel === "declarado" ? "Declarada en la configuración" : "Familia de producto que usamos")}">${esc(x.tec)} · ${fmtNum(x.n)}</span>`).join(" ")}</div>`
        : a.tipo === "Vulnerabilidad" ? `<div class="aa-nos dim">No calza con nada del inventario (sistemas del AD, FortiGate, software de los Linux, Bitdefender, Microsoft 365 ni lo declarado).</div>` : ""}
      ${a.afecta.length ? resumenExposicion(ex) : ""}
      ${ex && ex.estado === "expuesto" && ["Parchado", "No aplica"].includes(est0) ? `<div class="aa-aviso">Está marcada como «${esc(est0)}», pero SAURON ve equipos todavía expuestos con la versión que tienen. Revisa el detalle.</div>` : ""}
      ${(a.resumen || "").replace(/^[\]>\s]+|[\s\]>]+$/g, "") ? `<div class="aa-res muted">${esc(a.resumen.replace(/^[\]>\s]+|[\s\]>]+$/g, ""))}</div>` : ""}
      <details ${abierta ? "open" : ""}><summary>Detalle${a.n_cves ? ` · ${fmtNum(a.n_cves)} CVE` : ""}${(a.productos || []).length ? ` · ${(a.productos || []).length} producto(s)` : ""}</summary>
        ${a.afecta.length ? htmlExposicion(ex) : ""}
        ${a.afecta.length ? `<div class="aa-sec"><h5>Nuestros activos afectados</h5>${a.afecta.map((x) => `<div class="aa-act"><b>${esc(x.tec)}</b><div class="objs">${activos(x)}</div></div>`).join("")}
          ${a.afecta.some((x) => /forti/i.test(x.tec)) && anci().fortios ? `<div class="muted" style="font-size:12px">Nuestro FortiGate tiene FortiOS <b>${esc(anci().fortios)}</b>: compárala con las versiones afectadas.</div>` : ""}</div>` : ""}
        ${(a.productos || []).length ? `<div class="aa-sec"><h5>Productos y versiones afectadas</h5><table class="t"><tbody>${a.productos.slice(0, 40).map((p) => `<tr><td>${esc(p.p)}</td><td class="muted" style="font-size:12px">${esc(p.v || "")}</td></tr>`).join("")}</tbody></table>${a.productos.length > 40 ? `<div class="dim" style="font-size:12px;padding:4px 10px">… y ${a.productos.length - 40} más en la alerta original</div>` : ""}</div>` : ""}
        ${(a.cves || []).length ? `<div class="aa-sec"><h5>CVE (los más graves primero)</h5><div class="objs">${a.cves.slice(0, 40).map((c) => `<span class="mono" ${(a.kev || []).includes(c.id) ? 'style="border-color:var(--s4);color:#ff9fa8" title="En el catálogo KEV de CISA: explotada activamente"' : ""}>${esc(c.id)}${c.cvss != null ? ` · ${c.cvss}` : ""}${(a.kev || []).includes(c.id) ? " · KEV" : ""}</span>`).join("")}${a.n_cves > 40 ? `<span class="dim">… y ${fmtNum(a.n_cves - 40)} más</span>` : ""}</div></div>` : ""}
        <div class="aa-sec"><a class="btn peq" href="${esc(a.link)}" target="_blank" rel="noopener noreferrer">Ver la alerta original en csirt.gob.cl ↗</a></div>
      </details></div>`;
  }
  function renderAnci() {
    const s = $("#t-anci"), c = anci();
    if (!c) {
      s.innerHTML = `<div class="vacio">${est.modo === "vivo" || V.vivo.conectado ? "Leyendo las alertas del CSIRT Nacional… (la primera lectura trae el historial y toma un par de minutos)" : "Con el servicio SAURON en vivo, esta pestaña trae cada alerta de vulnerabilidad del CSIRT Nacional (ANCI) apenas se publica y la cruza con lo que tenemos: sistemas operativos del AD, FortiGate, software real de los servidores Linux, Bitdefender y Microsoft 365."}</div>`;
      return;
    }
    const r = c.resumen;
    const lista = c.alertas.filter((a) => (anciFiltro.tipo === "vul" ? a.tipo === "Vulnerabilidad" : anciFiltro.tipo === "fraude" ? a.tipo !== "Vulnerabilidad" : true) && (!anciFiltro.soloNos || anciFiltro.tipo === "fraude" || a.afecta.length));
    const pend = anciPendientes(c);
    const prev = $$("#t-anci .alerta-anci");
    const abiertas = new Set($$("#t-anci .alerta-anci details[open]").map((d) => d.closest(".alerta-anci").dataset.cod));
    const kpi = (v, l, cls = "") => `<div class="kpi ${cls}"><div class="v">${v}</div><div class="l">${l}</div></div>`;
    const grupos = { "Sistemas operativos (AD)": c.tecnologias.filter((t) => t.nivel === "específico"), "Software instalado en los Linux": c.tecnologias.filter((t) => t.nivel === "instalado"),
      "Plataformas": c.tecnologias.filter((t) => t.nivel === "familia"), "Declarado en la configuración": c.tecnologias.filter((t) => t.nivel === "declarado") };
    s.innerHTML = `
      <div class="panel anci-cab"><div><h2 style="margin:0 0 6px">Alertas del CSIRT Nacional (ANCI), cruzadas con lo que tenemos</h2>
        <div class="muted">SAURON revisa el canal público de alertas del CSIRT Nacional cada 30 minutos. Cada vulnerabilidad nueva se compara con el inventario real: sistemas operativos del Active Directory, la versión del FortiGate, el software instalado en los servidores Linux, Bitdefender, Microsoft 365 y lo declarado en la configuración.</div>
        <div class="muted" style="font-size:12px;margin-top:6px">Última lectura ${hace(c.leido * 1000)} · fuente: <a href="https://www.csirt.gob.cl/alertas/" target="_blank" rel="noopener noreferrer">csirt.gob.cl/alertas</a>${r.kev_leido ? ` · explotación activa según el catálogo <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noopener noreferrer">KEV de CISA</a> (leído ${hace(r.kev_leido * 1000)})` : ""}</div></div></div>
      <div class="kpis" style="margin-top:16px">
        ${kpi(pend.length, "alertas que nos afectan sin cerrar (30 días)", pend.length ? "alerta" : "")}
        ${kpi(r.criticas_30d, "críticas (CVSS 9 o más) que nos afectan · 30 días", r.criticas_30d ? "alerta" : "")}
        ${kpi(r.explotadas_30d ?? "—", "que nos afectan y ya se explotan activamente (CISA KEV)", r.explotadas_30d ? "alerta" : "")}
        ${kpi(r.kev_stack_30d ?? "—", "explotadas activamente (KEV) que tocan nuestro stack · 30 días", r.kev_stack_sin_anci ? "alerta" : "")}
        ${kpi(r.recientes_30d, "vulnerabilidades publicadas · 30 días")}
        ${kpi(r.campanas_30d, "campañas fraudulentas y de phishing · 30 días")}
      </div>
      ${(c.kev_stack || []).length ? `<div class="panel" style="margin-top:16px"><h3>Explotadas activamente que tocan lo que tenemos <span class="muted" style="font-weight:400;font-size:12.5px">· catálogo KEV de CISA, últimos 30 días${r.kev_stack_sin_anci ? ` · ${r.kev_stack_sin_anci} sin alerta de la ANCI todavía` : ""}</span></h3>
        <table class="t"><thead><tr><th>CVE</th><th>Producto</th><th>Nos toca</th><th>Agregada</th><th>Plazo CISA</th></tr></thead><tbody>
        ${c.kev_stack.slice(0, 30).map((x) => `<tr><td class="mono" style="white-space:nowrap"><a href="https://nvd.nist.gov/vuln/detail/${esc(x.cve)}" target="_blank" rel="noopener noreferrer">${esc(x.cve)}</a>${x.ransomware ? ' <span class="chip s4">ransomware</span>' : ""}${x.en_anci ? "" : ' <span class="chip s3" title="La ANCI todavía no publicó una alerta con este CVE">sin alerta ANCI</span>'}</td>
          <td><b>${esc(x.producto)}</b><div class="muted" style="font-size:12px">${esc(x.nombre)}</div>${x.accion && !/^apply mitigations/i.test(x.accion) ? `<div class="muted" style="font-size:11.5px;margin-top:2px">Qué hacer: ${esc(x.accion)}</div>` : ""}</td>
          <td style="font-size:12px">${x.afecta.map((z) => `${esc(z.tec)} <span class="dim">(${z.n})</span>`).join(", ")}</td><td class="mono">${esc(x.agregado || "")}</td><td class="mono">${esc(x.vence || "")}</td></tr>`).join("")}
        </tbody></table>
        <div class="muted" style="font-size:12px;margin-top:6px">CISA agrega a este catálogo solo lo que se está explotando de verdad y fija un plazo para parchar: es una buena vara para priorizar. «Nos toca» se calcula por producto; confirmar la versión en cada equipo.</div></div>` : ""}
      <div class="dos anci-cuerpo" style="margin-top:16px">
        <div class="panel"><h3>Alertas <span style="flex:1"></span>
          <span class="seg">${[["vul", "Vulnerabilidades"], ["fraude", "Campañas"], ["todas", "Todas"]].map(([k, l]) => `<button class="${anciFiltro.tipo === k ? "on" : ""}" data-at="${k}">${l}</button>`).join("")}</span>
          <label class="muted" style="font-size:12.5px;margin-left:10px"><input type="checkbox" id="aSoloNos" ${anciFiltro.soloNos ? "checked" : ""}> solo las que nos afectan</label></h3>
          <div class="anci-lista">${lista.map((a, i) => htmlAlerta(a, prev.length ? abiertas.has(a.cod) : i === 0 && a.afecta.length > 0)).join("") || `<div class="vacio" style="padding:30px">Nada con este filtro.</div>`}</div></div>
        <div class="panel"><h3>Lo que tenemos (inventario usado para el cruce)</h3><div class="anci-tec">
          ${Object.entries(grupos).filter(([, v]) => v.length).map(([k, v]) => `<h5>${esc(k)}</h5><div class="objs">${v.map((t) => `<span>${esc(t.tec)} <b>${fmtNum(t.n)}</b></span>`).join("")}</div>`).join("")}
          ${c.fortios ? `<h5>FortiGate</h5><div class="objs"><span>FortiOS <b>${esc(c.fortios)}</b></span></div>` : ""}
          <div class="muted" style="font-size:12px;margin-top:10px">Para sumar lo que SAURON no ve solo (SQL Server, SAP, navegadores, Office, VMware…), decláralo en <span class="mono">fuentes.csirt.tecnologias</span> del config.</div>
        </div></div>
      </div>`;
    $$(".seg [data-at]", s).forEach((b) => (b.onclick = () => { anciFiltro.tipo = b.dataset.at; renderAnci(); }));
    $("#aSoloNos").onchange = (e) => { anciFiltro.soloNos = e.target.checked; renderAnci(); };
    $$(".aa-est", s).forEach((sel) => (sel.onchange = () => { anciEstado.estados[sel.dataset.cod] = sel.value; guardarLS(LS_ANCI, anciEstado); pintarBadgeAnci(); renderAnci(); toast(`${sel.dataset.cod}: ${sel.value}`); }));
  }
  function irAlertaAnci(cod) {
    anciFiltro.tipo = "todas"; anciFiltro.soloNos = false;
    irTab("anci");
    const el = $(`#t-anci .alerta-anci[data-cod="${CSS.escape(cod)}"]`);
    if (el) { const d = $("details", el); if (d) d.open = true; el.scrollIntoView({ block: "center" }); el.classList.add("destello"); setTimeout(() => el.classList.remove("destello"), 2200); }
  }


  // ================================================================== defensa, inteligencia de IP y aprendizaje (con el servicio)
  const conServicio = () => V.vivo.conectado && V.vivo.url && !est.esDemo && !BETA;
  const firmaDet = (d) => `${d.detector}|${String(d.titulo || "").toLowerCase().replace(/\d+([.,]\d+)?/g, "#")}`;
  async function postServicio(ruta, datos) {
    const r = await fetch(V.vivo.url + ruta, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(datos) });
    if (!r.ok) throw new Error("HTTP " + r.status);
    return r.json();
  }
  V.ipInfo = V.ipInfo || {};
  /** Nombre del servicio y reputación de las IP externas que aparecen en los incidentes. */
  function pedirInfoIPs() {
    if (!conServicio()) return;
    const ips = [...new Set(est.incidentes.flatMap((i) => i.entidades.filter((e) => e.t === "ip" && !e.interno).map((e) => e.v)))].slice(0, 300);
    if (!ips.length) return;
    fetch(`${V.vivo.url}/api/ip?ips=${ips.join(",")}`, { cache: "no-store" }).then((r) => r.json()).then((j) => {
      let cambio = false;
      for (const [ip, d] of Object.entries(j)) if (d) { if (JSON.stringify(V.ipInfo[ip]) !== JSON.stringify(d)) cambio = true; V.ipInfo[ip] = d; }
      if (cambio && est.tab === "incidentes" && !rep.timer && $("#grafo")) {
        const inc = est.incidentes.find((i) => i.id === est.sel);
        if (inc) { dibujarGrafo(inc); rep.graf.hasta(rep.i); if (rep.ficha) rep.graf.seleccionar(rep.ficha); }
      }
    }).catch(() => {});
  }
  function htmlIPInfo(d) {
    if (!d) return `<div class="cargando">Consultando…</div>`;
    const nListas = ((V.vivo.intel || {}).listas || []).filter((l) => l.n).length;
    const cls = { maliciosa: "mal", sospechosa: "ojo", anonimizador: "ojo" }[d.veredicto] || "ok";
    return `<dl>
      <dt>Servicio</dt><dd><b>${esc(d.servicio || "desconocido")}</b>${d.grande ? '<br><span class="muted" style="font-size:11.5px">Proveedor grande: sus IP las comparten muchos servicios legítimos; bloquearla puede cortar otros.</span>' : ""}</dd>
      ${d.dominios.length ? `<dt>Vista como</dt><dd class="mono">${d.dominios.map(esc).join("<br>")}</dd>` : ""}
      ${d.apps.length ? `<dt>Aplicación</dt><dd>${d.apps.map(esc).join(", ")}</dd>` : ""}
      ${d.org || d.red ? `<dt>Dueño de la red</dt><dd>${esc(d.org || "—")}${d.red ? ` <span class="muted mono">${esc(d.red)}</span>` : ""}${d.pais ? ` · ${esc(d.pais)}` : ""}${d.rango ? `<br><span class="dim mono" style="font-size:11px">${esc(d.rango)}</span>` : ""}</dd>` : ""}
      ${d.ptr ? `<dt>DNS inverso</dt><dd class="mono">${esc(d.ptr)}</dd>` : ""}
      <dt>Reputación</dt><dd>${d.listas.length ? `<span class="${cls}"><b>${esc(d.veredicto.toUpperCase())}</b></span><br>${d.listas.map((l) => `<span class="chip s${l.peso >= 3 ? 4 : l.peso >= 2 ? 3 : 2}">${esc(l.lista)}</span> <span class="muted" style="font-size:11.5px">${esc(l.desc)}</span>`).join("<br>")}`
        : `<span class="ok">Sin reportes</span> <span class="muted" style="font-size:11.5px">en ${nListas || "las"} listas de amenazas${d.vt ? "" : "; VirusTotal apagado"}. No garantiza que sea segura.</span>`}</dd>
      ${d.vt ? `<dt>VirusTotal</dt><dd>${esc(d.vt.malicioso || 0)} de ${esc(d.vt.total || 0)} motores la marcan</dd>` : ""}
      ${!d.completo ? `<dt></dt><dd class="dim" style="font-size:11px">Consultando el dueño de la red y el DNS inverso; se completa en unos segundos.</dd>` : ""}
    </dl>`;
  }
  function cargarIPInfo(ip, id) {
    fetch(`${V.vivo.url}/api/ip?ips=${encodeURIComponent(ip)}`, { cache: "no-store" }).then((r) => r.json()).then((j) => {
      if (j[ip]) V.ipInfo[ip] = j[ip];
      const el = $("#" + id); if (el) el.innerHTML = htmlIPInfo(j[ip]);
      if (j[ip] && !j[ip].completo) setTimeout(() => { if ($("#" + id)) cargarIPInfo(ip, id); }, 6000);
    }).catch(() => { const el = $("#" + id); if (el) el.innerHTML = `<div class="cargando">No se pudo consultar.</div>`; });
  }
  const ACC = { bloquear_ip: "⛔ Bloquear IP en el FortiGate", aislar_equipo: "🧱 Aislar equipo (Bitdefender)", deshabilitar_cuenta: "🔒 Deshabilitar cuenta en el AD" };
  /** Botones de respuesta para una entidad (solo SAURON OFICIAL con servicio). */
  function botonesRespuesta(e, inc) {
    if (!conServicio()) return "";
    const acc = e.t === "ip" && !e.interno ? "bloquear_ip" : e.t === "host" ? "aislar_equipo" : e.t === "usuario" ? "deshabilitar_cuenta" : null;
    return acc ? `<button class="btn defensa" data-resp="${acc}" data-obj="${esc(e.t === "usuario" ? sinDominio(e.v).split("@")[0] : e.v)}" data-inc="${esc(inc ? inc.id : "")}">${ACC[acc]}</button>` : "";
  }
  async function accionManual(accion, objetivo, inc) {
    const d = V.vivo.defensa || {};
    const sim = d.modo !== "real";
    const texto = `${ACC[accion]}: ${objetivo}\n\n${sim ? "SAURON está en MODO SIMULACIÓN: se registra lo que haría, sin tocar nada." : "MODO REAL: la acción se ejecuta ahora en el sistema."}\n\nQueda en el registro y se puede deshacer desde la pestaña Defensa. ¿Continuar?`;
    if (!confirm(texto)) return;
    try {
      const r = await postServicio("/api/defensa", { op: "manual", accion, objetivo, incidente: inc && inc.id, titulo: inc && inc.titulo, sev: inc && inc.banda && inc.banda.sev, motivo: inc ? `Respuesta manual al incidente «${inc.titulo}»` : "Respuesta manual" });
      const reg = r.registro || {};
      toast(r.ok ? (reg.estado === "descartada" ? reg.resultado : reg.resultado || "Hecho") : `No se pudo: ${r.error || reg.resultado}`, 7000);
      V.vivo.refrescarDefensa();
    } catch (err) { toast("No se pudo: " + err.message); }
  }
  document.addEventListener("click", (ev) => {
    const b = ev.target.closest("[data-resp]");
    if (!b) return;
    ev.stopPropagation();
    accionManual(b.dataset.resp, b.dataset.obj, est.incidentes.find((i) => i.id === b.dataset.inc));
  });
  /** El triage enseña: falso positivo = no volver a alertar lo mismo; ataque real = vigilar sus indicadores siempre. */
  async function aprenderDeTriage(inc, estado) {
    if (!conServicio()) return;
    postServicio("/api/aprendizaje", { op: "triage", id: inc.id, estado }).catch(() => {});
    if (estado === "Falso positivo" && confirm(`¿SAURON debe aprender que esto es un falso positivo y no volver a alertar detecciones iguales?\n\n${inc.detecciones.map((d) => "• " + d.titulo).slice(0, 6).join("\n")}\n\nSe puede deshacer en la pestaña Defensa → Aprendizaje.`)) {
      for (const d of inc.detecciones) await postServicio("/api/aprendizaje", { op: "suprimir", firma: firmaDet(d), ejemplo: d.titulo, motivo: `Falso positivo (incidente ${inc.id})` }).catch(() => {});
      toast("Aprendido: esas detecciones ya no generarán incidentes", 6000);
    }
    if (["Escalado", "Contenido"].includes(estado)) {
      const iocs = inc.entidades.filter((e) => (e.t === "ip" && !e.interno) || e.t === "dominio" || e.t === "hash").map((e) => ({ t: e.t, v: e.v }));
      if (iocs.length && confirm(`¿Guardar en la memoria de amenazas los indicadores de este ataque para vigilarlos siempre?\n\n${iocs.slice(0, 10).map((x) => "• " + x.v).join("\n")}`)) {
        await postServicio("/api/aprendizaje", { op: "confirmar", iocs, incidente: inc.id, motivo: inc.titulo }).catch(() => {});
        toast(`${iocs.length} indicador(es) en la memoria de amenazas: si vuelven, SAURON alerta de inmediato`, 6000);
      }
    }
    V.vivo.refrescarDefensa();
  }

  // ------------------------------------------------------------------ pestaña Defensa
  const ESTADO_ACC = { propuesta: ["Pendiente", "s2"], ejecutada: ["Ejecutada", "s4"], simulada: ["Simulada", "s2"], fallida: ["Falló", "s3"],
    descartada: ["Descartada", "s1"], revertida: ["Revertida", "s1"], vencida: ["Vencida", "s1"] };
  function pintarBadgeDefensa() {
    const b = $("#nDef"); if (!b) return;
    const n = ((V.vivo.defensa || {}).propuestas || []).length;
    b.textContent = V.vivo.defensa ? n : "–"; b.classList.toggle("alerta", n > 0);
  }
  // ================================================================== historial (90 días, se refresca solo)
  const hist = { datos: null, dias: 30, q: "", filtroDef: "todas", verInc: 150, cargando: false, t: 0 };
  async function cargarHistorial(forzar) {
    if (!conServicio() || hist.cargando || (!forzar && Date.now() - hist.t < 15000)) return;
    hist.cargando = true;
    try { hist.datos = await V.vivo.pedir("/api/historial", 20000); hist.t = Date.now(); }
    catch (e) { /* sin servicio */ }
    hist.cargando = false;
    if (est.tab === "historial") renderHistorial();
  }
  const diaDe = (ms) => { const d = new Date(ms); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`; };
  const diaCorto = (k) => `${k.slice(8, 10)}-${k.slice(5, 7)}`;
  function svgActividad(dias, porDia, defPorDia) {
    const W = 1000, H = 220, M = { l: 34, r: 12, t: 14, b: 26 };
    const max = Math.max(4, ...dias.map((k) => [1, 2, 3, 4].reduce((s, v) => s + ((porDia[k] || {})[v] || 0), 0)), ...dias.map((k) => defPorDia[k] || 0));
    const bw = (W - M.l - M.r) / dias.length, y = (v) => H - M.b - (v / max) * (H - M.t - M.b);
    const col = { 1: "var(--s1)", 2: "var(--s2)", 3: "var(--s3)", 4: "var(--s4)" };
    let barras = "", ejes = "", linea = [];
    for (let g = 0; g <= 4; g++) { const v = Math.round((max * g) / 4); ejes += `<line x1="${M.l}" x2="${W - M.r}" y1="${y(v)}" y2="${y(v)}" stroke="var(--line)" stroke-width="1"/><text x="${M.l - 6}" y="${y(v) + 4}" text-anchor="end" class="ax">${v}</text>`; }
    dias.forEach((k, i) => {
      const x = M.l + i * bw + bw * 0.15, w = bw * 0.7;
      let acum = 0;
      for (const s of [1, 2, 3, 4]) {
        const n = (porDia[k] || {})[s] || 0; if (!n) continue;
        barras += `<rect x="${x}" y="${y(acum + n)}" width="${w}" height="${y(acum) - y(acum + n)}" fill="${col[s]}" rx="2"><title>${diaCorto(k)} · ${n} incidente(s) ${V.SEV[s].toLowerCase()}</title></rect>`;
        acum += n;
      }
      const nd = defPorDia[k] || 0;
      linea.push([x + w / 2, y(nd), nd, k]);
      if (dias.length <= 31 || i % Math.ceil(dias.length / 30) === 0) ejes += `<text x="${x + w / 2}" y="${H - 8}" text-anchor="middle" class="ax">${diaCorto(k)}</text>`;
    });
    const path = linea.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join(" ");
    const puntos = linea.filter((p) => p[2]).map((p) => `<circle cx="${p[0]}" cy="${p[1]}" r="4" fill="#fff" stroke="var(--acento, #e8324a)" stroke-width="2"><title>${diaCorto(p[3])} · ${p[2]} acción(es) de defensa</title></circle>`).join("");
    return `<svg viewBox="0 0 ${W} ${H}" class="hist-svg" preserveAspectRatio="none">${ejes}${barras}<path d="${path}" fill="none" stroke="#fff" stroke-opacity=".55" stroke-width="1.5" stroke-dasharray="4 3"/>${puntos}</svg>`;
  }
  function renderHistorial() {
    const s = $("#t-historial");
    if (!conServicio()) { s.innerHTML = `<div class="vacio">El historial vive en el servicio SAURON: se ve en SAURON OFICIAL conectado al servidor.</div>`; return; }
    if (!hist.datos) { s.innerHTML = `<div class="vacio">Leyendo el historial del servidor…</div>`; cargarHistorial(true); return; }
    const ahoraMs = Date.now(), desde = ahoraMs - hist.dias * 86400e3, q = hist.q.trim().toLowerCase();
    const coincide = (txt) => !q || txt.toLowerCase().includes(q);
    const incs = hist.datos.incidentes.filter((i) => (i.tsFin || i.ts) >= desde && coincide([i.id, i.titulo, ...(i.entidades || []).map((e) => e.v), ...(i.fuentes || [])].join(" ")));
    const reg = hist.datos.registro.filter((r) => r.ts * 1000 >= desde && coincide([r.objetivo, r.motivo, r.titulo_inc, r.accion, r.resultado, r.por].join(" ")));
    const ejecutadas = reg.filter((r) => r.estado === "ejecutada" || (r.estado === "revertida" && !/simulaci/.test(r.resultado || "")) || r.estado === "vencida");
    // días del periodo
    const dias = []; for (let t = desde; t <= ahoraMs + 1; t += 86400e3) dias.push(diaDe(t));
    const diasU = [...new Set(dias)];
    const porDia = {}, defPorDia = {};
    for (const i of incs) { const k = diaDe(i.ts); (porDia[k] = porDia[k] || {})[i.sev] = ((porDia[k] || {})[i.sev] || 0) + 1; }
    for (const r of ejecutadas) { const k = diaDe(r.ts * 1000); defPorDia[k] = (defPorDia[k] || 0) + 1; }
    // matriz táctica × día (últimos 14 días del periodo)
    const diasM = diasU.slice(-14);
    const tacs = Object.entries(V.TACTICAS).sort((a, b) => a[1].o - b[1].o);
    const mat = {}; let maxM = 1;
    for (const i of incs) { const k = diaDe(i.ts); if (!diasM.includes(k)) continue; for (const t of i.tacticas || []) { const c = (mat[t + k] = (mat[t + k] || 0) + 1); maxM = Math.max(maxM, c); } }
    const filasM = tacs.filter(([t]) => diasM.some((k) => mat[t + k]));
    // lo que más aparece
    const top = {};
    for (const i of incs) for (const e of i.entidades || []) { const k = e.t + "|" + e.v; top[k] = top[k] || { t: e.t, v: e.v, n: 0, inc: 0 }; top[k].n += e.n; top[k].inc++; }
    const topL = Object.values(top).sort((a, b) => b.inc - a.inc || b.n - a.n).slice(0, 10);
    const maxTop = Math.max(1, ...topL.map((x) => x.inc));
    const det = {}; for (const i of incs) for (const d of i.detectores || []) det[d] = (det[d] || 0) + 1;
    const nomDet = (id) => ((V.DETECTORES || []).find((d) => d.id === id) || {}).nombre || id;
    const altos = incs.filter((i) => i.sev >= 3).length;
    const ips = new Set(ejecutadas.filter((r) => r.accion === "bloquear_ip").map((r) => r.objetivo));
    const cont = new Set(ejecutadas.filter((r) => r.accion !== "bloquear_ip").map((r) => r.objetivo));
    const fp = incs.filter((i) => i.estado === "Falso positivo").length;
    const filtros = { todas: () => true, ejecutadas: (r) => ejecutadas.includes(r), pendientes: (r) => r.estado === "propuesta", descartadas: (r) => r.estado === "descartada", revertidas: (r) => r.estado === "revertida" || r.estado === "vencida", fallidas: (r) => r.estado === "fallida" };
    const regF = reg.filter(filtros[hist.filtroDef] || filtros.todas);
    const kpi = (v, l, cls = "") => `<div class="kpi ${cls}"><div class="v">${v}</div><div class="l">${l}</div></div>`;
    s.innerHTML = `
      <div class="panel hist-barra">
        <b>Historial de SAURON</b>
        <select class="sel" id="hDias">${[[1, "Últimas 24 h"], [7, "Últimos 7 días"], [30, "Últimos 30 días"], [90, "Últimos 90 días"]].map(([v, l]) => `<option value="${v}" ${v === hist.dias ? "selected" : ""}>${l}</option>`).join("")}</select>
        <input class="inp" id="hQ" placeholder="Buscar equipo, cuenta, IP, incidente…" value="${esc(hist.q)}" style="flex:1;min-width:220px">
<a class="btn peq" href="/informe" target="_blank" rel="noopener" title="Informe mensual para gerencia y auditoría: se imprime o se guarda como PDF">📄 Informe mensual</a>        <button class="btn peq" id="hCsvInc">⬇ Incidentes (CSV)</button><button class="btn peq" id="hCsvDef">⬇ Defensa (CSV)</button>
        <span class="muted vivo-pulso" title="Se actualiza solo cada 20 segundos">● en vivo · ${hace(hist.t)}</span>
      </div>
      <div class="kpis hist-kpis">
        ${kpi(fmtNum(incs.length), "incidentes en el periodo")}${kpi(fmtNum(altos), "altos y críticos", altos ? "alerta" : "")}${kpi(fmtNum(ejecutadas.length), "defensas ejecutadas")}
        ${kpi(fmtNum(ips.size), "IPs bloqueadas en el FortiGate")}${kpi(fmtNum(cont.size), "equipos y cuentas contenidos")}${kpi(fmtNum(fp), "falsos positivos aprendidos")}
      </div>
      <div class="panel"><h3>Actividad diaria <span class="muted" style="font-weight:400;font-size:12.5px">· barras: incidentes por gravedad · línea punteada: defensas ejecutadas</span></h3>
        <div style="padding:0 16px 6px">${svgActividad(diasU, porDia, defPorDia)}</div>
        <div class="hist-ley"><span><i style="background:var(--s1)"></i>Baja</span><span><i style="background:var(--s2)"></i>Media</span><span><i style="background:var(--s3)"></i>Alta</span><span><i style="background:var(--s4)"></i>Crítica</span><span><i class="pt"></i>Defensa ejecutada</span></div>
      </div>
      <div class="dos" style="margin-top:16px">
        <div class="panel"><h3>Matriz ATT&amp;CK · tácticas por día <span class="muted" style="font-weight:400;font-size:12.5px">(últimos ${diasM.length} días)</span></h3>
          <div class="hist-mat-wrap">${filasM.length ? `<table class="hist-mat"><thead><tr><th></th>${diasM.map((k) => `<th>${diaCorto(k)}</th>`).join("")}</tr></thead><tbody>
            ${filasM.map(([t, d]) => `<tr><td class="tac">${esc(d.n)}</td>${diasM.map((k) => { const n = mat[t + k] || 0; return `<td title="${esc(d.n)} · ${diaCorto(k)}: ${n} incidente(s)" style="background:${n ? `rgba(232,50,74,${(0.18 + 0.82 * n / maxM).toFixed(2)})` : "transparent"}">${n || ""}</td>`; }).join("")}</tr>`).join("")}
          </tbody></table>` : `<div class="vacio" style="padding:20px">Sin tácticas en el periodo.</div>`}</div>
          <div class="muted" style="padding:0 16px 14px;font-size:12px">Cada celda cuenta los incidentes que mostraron esa táctica ese día. Más rojo = más actividad. Leer de arriba hacia abajo es leer el avance típico de un ataque.</div>
        </div>
        <div class="panel"><h3>Lo que más aparece</h3><div style="padding:0 16px 14px">
          ${topL.map((x) => `<div class="hist-top fg-link" ${fgAttr(x.t, x.v)}><span class="x">${{ host: "🖥", usuario: "👤", ip: "🌐" }[x.t] || ""} <span class="mono">${esc(x.v)}</span></span><span class="b"><i style="width:${(x.inc / maxTop) * 100}%"></i></span><b>${x.inc}</b></div>`).join("") || `<div class="muted">Sin datos.</div>`}
          <h5 class="muted" style="margin:14px 0 6px">Por agente detector</h5>
          ${Object.entries(det).sort((a, b) => b[1] - a[1]).map(([d, n]) => `<span class="chip" style="margin:0 6px 6px 0">${esc(nomDet(d))} · ${n}</span>`).join("") || `<span class="muted">—</span>`}
        </div></div>
      </div>
      <div class="panel" style="margin-top:16px"><h3>Registro de defensa <span class="muted" style="font-weight:400;font-size:12.5px">· todo lo que SAURON hizo o propuso, con quién lo aprobó</span></h3>
        <div class="hist-filtros">${[["todas", "Todas"], ["ejecutadas", "Ejecutadas"], ["pendientes", "Pendientes"], ["descartadas", "Descartadas"], ["revertidas", "Revertidas o vencidas"], ["fallidas", "Fallidas"]].map(([k, l]) => `<button class="btn peq ${hist.filtroDef === k ? "pri" : ""}" data-fdef="${k}">${l} · ${reg.filter(filtros[k]).length}</button>`).join("")}</div>
        <div class="hist-tabla"><table class="t"><thead><tr><th>Fecha</th><th>Estado</th><th>Acción</th><th>Por qué</th><th>Quién</th></tr></thead><tbody>
          ${regF.slice(0, 400).map((r) => { const [et, sv] = ESTADO_ACC[r.estado] || [r.estado, "s1"]; return `<tr><td class="mono" style="white-space:nowrap">${fmtFecha(r.ts * 1000).slice(0, 16)}</td><td><span class="chip ${sv}">${et}</span>${r.modo === "simulacion" ? ' <span class="chip">simulación</span>' : ""}</td>
            <td><b>${esc(ACC[r.accion] || r.accion)}</b><br><span class="mono fg-link" ${fgAttr(r.accion === "bloquear_ip" ? "ip" : r.accion === "aislar_equipo" ? "host" : "usuario", r.objetivo)}>${esc(r.objetivo)}</span></td>
            <td style="font-size:12.5px">${esc(r.motivo || "")}${r.titulo_inc ? `<br><span class="muted">Incidente: ${esc(r.titulo_inc)}</span>` : ""}${r.resultado ? `<br><span class="muted">${esc(r.resultado)}</span>` : ""}</td>
            <td style="font-size:12.5px">${r.origen === "auto" ? "🤖 automática" : r.por ? `👤 ${esc(r.por)}` : r.estado === "propuesta" ? "espera decisión" : "—"}</td></tr>`; }).join("") || `<tr><td colspan="5" class="muted">Sin acciones en el periodo.</td></tr>`}
        </tbody></table></div>
      </div>
      <div class="panel" style="margin-top:16px"><h3>Historial de incidentes <span class="muted" style="font-weight:400;font-size:12.5px">· ${fmtNum(incs.length)} en el periodo · ● = sigue activo (clic para abrirlo)</span></h3>
        <div class="hist-tabla"><table class="t"><thead><tr><th>Inicio</th><th>Puntaje</th><th>Incidente</th><th>Equipos y cuentas</th><th>Tácticas</th><th>Estado</th></tr></thead><tbody>
          ${incs.slice(0, hist.verInc).map((i) => `<tr class="${i.activo ? "hist-activo" : ""}" ${i.activo ? `data-abrir="${esc(i.id)}"` : ""}><td class="mono" style="white-space:nowrap">${i.activo ? '<span class="punto-vivo"></span>' : ""}${fmtFecha(i.ts).slice(0, 16)}</td>
            <td><span class="chip s${i.sev}">${i.score} · ${V.SEV[i.sev]}</span></td><td><b>${esc(i.titulo)}</b><br><span class="muted mono" style="font-size:11.5px">${esc(i.id)} · ${i.ndet} det. · ${esc((i.fuentes || []).join(", "))}</span></td>
            <td style="font-size:12.5px">${(i.entidades || []).filter((e) => e.t !== "ip").slice(0, 3).map((e) => esc(e.v)).join(", ") || (i.entidades || []).slice(0, 2).map((e) => esc(e.v)).join(", ")}</td>
            <td style="font-size:12px">${(i.tacticas || []).map((t) => esc((V.TACTICAS[t] || {}).n || t)).join(" → ")}</td><td>${esc(i.estado)}</td></tr>`).join("") || `<tr><td colspan="6" class="muted">Sin incidentes en el periodo.</td></tr>`}
        </tbody></table>${incs.length > hist.verInc ? `<div style="padding:10px 16px"><button class="btn peq" id="hMas">Mostrar ${Math.min(150, incs.length - hist.verInc)} más</button></div>` : ""}</div>
      </div>`;
    $("#hDias").onchange = (e) => { hist.dias = Number(e.target.value); renderHistorial(); };
    let tq; $("#hQ").oninput = (e) => { clearTimeout(tq); tq = setTimeout(() => { hist.q = e.target.value; const pos = e.target.selectionStart; renderHistorial(); const n = $("#hQ"); n.focus(); n.setSelectionRange(pos, pos); }, 250); };
    $$("[data-fdef]").forEach((b) => (b.onclick = () => { hist.filtroDef = b.dataset.fdef; renderHistorial(); }));
    const m = $("#hMas"); if (m) m.onclick = () => { hist.verInc += 150; renderHistorial(); };
    $$("#t-historial [data-abrir]").forEach((tr) => (tr.onclick = () => {
      const id = tr.dataset.abrir;
      if (est.incidentes.some((x) => x.id === id)) { est.sel = id; irTab("incidentes"); } else toast("Ese incidente ya no está en la ventana activa de la consola.", 4000);
    }));
    const csv = (filas) => filas.map((f) => f.map((x) => `"${String(x == null ? "" : x).replace(/"/g, '""')}"`).join(";")).join("\r\n");
    $("#hCsvInc").onclick = () => descargar(`SAURON-incidentes-${diaDe(ahoraMs)}.csv`, "\ufeff" + csv([["Inicio", "Fin", "Id", "Puntaje", "Gravedad", "Título", "Detecciones", "Fuentes", "Tácticas", "Técnicas", "Entidades", "Estado"],
      ...incs.map((i) => [fmtFecha(i.ts), fmtFecha(i.tsFin), i.id, i.score, V.SEV[i.sev], i.titulo, i.ndet, (i.fuentes || []).join(", "), (i.tacticas || []).map((t) => (V.TACTICAS[t] || {}).n || t).join(" > "), (i.tecnicas || []).join(", "), (i.entidades || []).map((e) => e.v).join(", "), i.estado])]), "text/csv;charset=utf-8");
    $("#hCsvDef").onclick = () => descargar(`SAURON-defensa-${diaDe(ahoraMs)}.csv`, "\ufeff" + csv([["Fecha", "Estado", "Acción", "Objetivo", "Motivo", "Incidente", "Origen", "Aprobó", "Modo", "Resultado"],
      ...reg.map((r) => [fmtFecha(r.ts * 1000), (ESTADO_ACC[r.estado] || [r.estado])[0], ACC[r.accion] || r.accion, r.objetivo, r.motivo, r.titulo_inc, r.origen, r.por, r.modo, r.resultado])]), "text/csv;charset=utf-8");
  }

  function renderDefensa() {
    const s = $("#t-defensa"), d = V.vivo.defensa;
    if (!d) { s.innerHTML = `<div class="vacio">${V.vivo.conectado ? "Leyendo el estado de la defensa…" : "La defensa funciona con el servicio SAURON en este equipo."}</div>`; return; }
    const m = d.metricas || {}, mo = d.motor || {}, av = d.avisos || {}, intel = V.vivo.intel || {};
    const fila = (r) => {
      const [et, sv] = ESTADO_ACC[r.estado] || [r.estado, "s1"];
      return `<tr><td class="mono" style="white-space:nowrap">${fmtFecha(r.ts * 1000).slice(0, 16)}</td><td><span class="chip ${sv}">${et}</span>${r.origen === "auto" ? ' <span class="chip">automática</span>' : ""}</td>
        <td><b>${esc(ACC[r.accion] || r.accion)}</b><br><span class="mono">${esc(r.objetivo)}</span></td><td style="font-size:12.5px">${esc(r.motivo)}<br><span class="muted">${esc(r.resultado || "")}</span>${r.vence && ["ejecutada", "simulada"].includes(r.estado) ? `<br><span class="dim">vence ${fmtFecha(r.vence * 1000).slice(0, 16)}</span>` : ""}</td>
        <td>${r.estado === "propuesta" ? `<button class="btn peq pri" data-op="aprobar" data-id="${r.id}">Ejecutar</button> <button class="btn peq" data-op="descartar" data-id="${r.id}">Descartar</button>` : ["ejecutada", "simulada"].includes(r.estado) ? `<button class="btn peq" data-op="deshacer" data-id="${r.id}">Deshacer</button>` : ""}</td></tr>`;
    };
    s.innerHTML = `
      <div class="panel def-cab">
        <div class="def-modo ${d.modo === "real" ? "real" : "sim"}">${d.modo === "real" ? "DEFENSA ACTIVA" : "MODO SIMULACIÓN"}</div>
        <div style="flex:1;min-width:300px"><b>Agentes de ciberdefensa</b><div class="muted" style="font-size:12.5px">${d.modo === "real" ? "Las acciones automáticas y aprobadas se ejecutan en el FortiGate, Bitdefender, el AD y Microsoft 365." : "Los agentes deciden y registran lo que harían, pero no tocan nada. Se pasa a defensa activa en el config (defensa.modo = \"real\") cuando existan las credenciales de escritura acotadas."}
          Motor 24/7: <b class="${mo.estado === "ok" ? "ok" : "ojo"}">${esc(mo.estado || "—")}</b>${mo.ultimo ? ` · último análisis ${hace(mo.ultimo * 1000)} · ${fmtNum(mo.eventos)} eventos` : ""}${mo.error ? ` · <span class="ojo">${esc(mo.error)}</span>` : ""}
          · tope ${d.limites.max_acciones_hora} acciones automáticas por hora · bloqueos de ${d.limites.bloqueo_horas} h</div></div>
        <div><b>Avisos</b><div class="muted" style="font-size:12.5px">${av.correo ? "correo activo · " : ""}${av.teams || av.correo ? `${av.teams ? "Teams activo" : "Teams sin configurar"} · desde nivel ${["", "bajo", "medio", "alto", "crítico"][av.umbral] || av.umbral}${av.error ? ` · <span class="ojo">${esc(av.error)}</span>` : ""}` : '<span class="ojo">sin configurar</span> (falta el webhook de Teams o un buzón de correo)'}</div>
          <button class="btn peq" id="bProbarAviso" ${av.teams || av.correo ? "" : "disabled"}>Enviar aviso de prueba</button></div>
      </div>
      ${d.propuestas.length ? `<div class="panel" style="margin-top:16px"><h3>Esperan tu decisión (${d.propuestas.length})</h3>${d.propuestas.map((r) => `<div class="prop-def"><div class="x"><b>${esc(ACC[r.accion] || r.accion)}: <span class="mono">${esc(r.objetivo)}</span></b> <span class="chip">${esc(r.certeza)} certeza</span><div class="muted" style="font-size:12.5px">${esc(r.motivo)}${r.resultado ? ` · ${esc(r.resultado)}` : ""}</div></div>
        <button class="btn pri" data-op="aprobar" data-id="${r.id}">Ejecutar</button><button class="btn" data-op="descartar" data-id="${r.id}">Descartar</button></div>`).join("")}</div>` : ""}
      <div class="panel" style="margin-top:16px"><h3>Agentes</h3><div class="agentes-def">${d.agentes.map((a) => `<div class="agente-def"><h4>${a.activo ? "🛡️" : "⏸"} ${esc(a.nombre)}</h4><div class="muted">${esc(a.que)}</div>
        <div class="pie"><span class="chip ${a.auto ? "s3" : ""}">${a.auto ? "actúa solo con certeza alta" : "propone; decide una persona"}</span><span class="chip ${a.conector ? "" : "s2"}">${a.conector ? "conector listo" : "sin credencial de escritura"}</span><span class="chip">${a.acciones} acción(es)</span></div></div>`).join("")}</div>
        <div class="muted" style="padding:0 16px 14px;font-size:12px">Resguardos fijos: nunca bloquea IPs internas, del propio firewall ni destinos confiables; no bloquea solo a proveedores grandes (Microsoft, Google, AWS…); no aísla servidores ni controladores de dominio; no deshabilita cuentas integradas, de servicio ni con privilegios de dominio; los bloqueos vencen solos.</div></div>
      <div class="dos" style="margin-top:16px">
        <div class="panel"><h3>Aprendizaje</h3><div style="padding:0 16px 16px">
          <div class="kpis" style="margin:0 0 12px">${[[m.incidentes || 0, "incidentes analizados"], [m.confirmados || 0, "ataques confirmados"], [m.falsos_positivos || 0, "falsos positivos"], [m.precision == null ? "—" : m.precision + "%", "precisión (según tu triage)"]].map(([v, l]) => `<div class="kpi"><div class="v">${v}</div><div class="l">${l}</div></div>`).join("")}</div>
          <h5 class="muted" style="margin:8px 0">Suprimido por falso positivo (${d.aprendizaje.supresiones.length})</h5>
          ${d.aprendizaje.supresiones.map((x) => `<div class="f-fila"><span class="x">${esc(x.ejemplo)}<br><span class="muted" style="font-size:11.5px">${esc(x.motivo)} · ${fmtFecha(x.ts * 1000).slice(0, 10)}</span></span><button class="btn peq" data-apr="quitar" data-firma="${esc(x.firma)}">Volver a alertar</button></div>`).join("") || '<div class="dim" style="font-size:12.5px">Nada todavía. Al marcar un incidente como «Falso positivo», SAURON ofrece aprenderlo.</div>'}
          <h5 class="muted" style="margin:14px 0 8px">Memoria de amenazas (${d.aprendizaje.memoria.length}) · se vigilan siempre</h5>
          ${d.aprendizaje.memoria.slice(0, 40).map((x) => `<div class="f-fila"><span class="x"><span class="mono">${esc(x.v)}</span><br><span class="muted" style="font-size:11.5px">${esc(x.motivo || "")} · ${fmtFecha(x.ts * 1000).slice(0, 10)}</span></span><button class="btn peq" data-apr="olvidar" data-v="${esc(x.v)}">Olvidar</button></div>`).join("") || '<div class="dim" style="font-size:12.5px">Vacía. Al marcar un incidente como «Escalado» o «Contenido», SAURON guarda sus IP, dominios y hashes.</div>'}
        </div></div>
        <div class="panel"><h3>Inteligencia de amenazas</h3><div style="padding:0 16px 16px">
          <div class="muted" style="font-size:12.5px;margin-bottom:8px">Listas públicas descargadas a este equipo una vez al día: cada IP del tráfico se compara localmente, sin enviarla a nadie.</div>
          <table class="t"><tbody>${(intel.listas || []).map((l) => `<tr><td>${esc(l.nombre)}<br><span class="muted" style="font-size:11.5px">${esc(l.desc)}</span></td><td class="mono">${fmtNum(l.n)}</td><td>${l.error ? `<span class="ojo" style="font-size:11.5px">${esc(l.error.slice(0, 60))}</span>` : l.leido ? `<span class="ok">al día</span>` : ""}</td></tr>`).join("")}</tbody></table>
          <h5 class="muted" style="margin:14px 0 8px">IPs de mala reputación vistas en el tráfico (${(intel.hits || []).length})</h5>
          ${(intel.hits || []).slice(0, 25).map((h) => `<div class="f-fila fg-link" ${fgAttr("ip", h.ip)}><span class="x"><span class="mono">${esc(h.ip)}</span> · ${esc(h.roles.join(" y "))}${h.internos.length ? ` · con ${esc(h.internos.slice(0, 3).join(", "))}` : ""}<br><span class="muted" style="font-size:11.5px">${esc(h.listas.map((l) => l.lista).join(", "))} · ${fmtNum(h.n)} vez(es)</span></span></div>`).join("") || '<div class="dim" style="font-size:12.5px">Ninguna por ahora.</div>'}
        </div></div>
      </div>
      <div class="panel" style="margin-top:16px"><h3>Registro de acciones</h3>
        ${d.registro.length ? `<div style="overflow:auto"><table class="t"><thead><tr><th>Cuándo</th><th>Estado</th><th>Acción</th><th>Motivo y resultado</th><th></th></tr></thead><tbody>${d.registro.slice(0, 100).map(fila).join("")}</tbody></table></div>` : `<div class="vacio" style="padding:30px">Sin acciones todavía. Cuando un agente actúe o proponga algo, queda aquí.</div>`}</div>`;
    $$("[data-op]", s).forEach((b) => (b.onclick = async () => {
      if (b.dataset.op === "aprobar" && !confirm(`¿Ejecutar esta acción?${d.modo === "real" ? " Se aplica de verdad." : " (modo simulación: solo se registra)"}`)) return;
      try { const r = await postServicio("/api/defensa", { op: b.dataset.op, id: b.dataset.id }); toast(r.ok ? (r.registro.resultado || "Hecho") : r.error, 6000); } catch (e) { toast("No se pudo: " + e.message); }
      V.vivo.refrescarDefensa();
    }));
    $$("[data-apr]", s).forEach((b) => (b.onclick = async () => {
      await postServicio("/api/aprendizaje", { op: b.dataset.apr, firma: b.dataset.firma, v: b.dataset.v }).catch(() => {});
      toast(b.dataset.apr === "quitar" ? "Esas detecciones vuelven a alertar" : "Indicador olvidado"); V.vivo.refrescarDefensa();
    }));
    const bp = $("#bProbarAviso");
    if (bp) bp.onclick = async () => { const r = await postServicio("/api/defensa", { op: "probar_aviso" }).catch((e) => ({ error: e.message })); toast(r.ok ? "Aviso enviado a Teams" : `No llegó: ${r.error || "revisa el webhook"}`, 7000); };
  }

  // ================================================================== ficha de cualquier entidad (buscador, equipos, postura, eventos)
  const fg = { e: null, ev: [] };
  function entidadDe(t, v) {
    v = String(v || "").trim();
    if (t !== "hash") v = v.toLowerCase();
    if (t === "usuario") v = sinDominio(v);
    const e = { t, v, alias: [], roles: [], interno: t === "usuario" || t === "host" || (t === "ip" && !!(est.cfg.interno && est.cfg.interno(v))) };
    if (t === "host") e.alias = infoHost(v).ips;
    return e;
  }
  function incidentesDe(e, vs) {
    const out = [];
    for (const i of est.incidentes) {
      const x = i.entidades.find((x) => (x.t === e.t && vs.has(String(x.v).toLowerCase())) || (x.alias || []).some((a) => vs.has(String(a).toLowerCase())));
      if (x) out.push({ i, k: x.k });
    }
    return out.sort((a, b) => b.i.score - a.i.score);
  }
  function abrirFichaGlobal(t, v) {
    cerrarBusqueda();
    const e = entidadDe(t, v);
    if (!e.v) return;
    const vs = valoresEnt(e);
    const re = e.t === "usuario" || e.t === "host" ? null : new RegExp(`(?<![\\w.])${reLit(e.v)}(?![\\w.])`, "i");
    const evTodos = est.eventos.filter((ev) => eventoDeEntidad(ev, e, vs, re));
    const incs = incidentesDe(e, vs);
    const hall = hallazgosDe(e, vs);
    const rg = evTodos.length ? V.rango(evTodos, (x) => x.ts) : null;
    const propio = (x) => x && vs.has(String(x).toLowerCase());
    const cuentas = top(evTodos.map((x) => x.usuario).filter((x) => x && !propio(x)));
    const origenes = top(evTodos.map((x) => x.srcip || x.srcHost).filter((x) => x && !propio(x)));
    const destinos = top(evTodos.map((x) => (x.dstip ? x.dstip + (x.dport ? ":" + x.dport : "") : x.dominio || x.host)).filter((x) => x && !propio(String(x).split(":")[0])));
    const acciones = top(evTodos.map((x) => [x.tipo, x.accion].filter(Boolean).join(" · ")), 8);
    const fuentes = top(evTodos.map((x) => x.fuente), 8);
    const conInv = V.vivo.conectado && V.vivo.url && !est.esDemo && ["usuario", "host", "ip"].includes(e.t);
    const titulo = e.t === "host" ? (infoHost(e.v).info ? nombreEquipo(infoHost(e.v).info) : V.etiquetaNodo(e) || e.v) : e.v;
    fg.e = e; fg.ev = evTodos.slice().sort((a, b) => a.ts - b.ts);
    $("#fgIn").innerHTML = `
      <div class="f-cab">
        <div class="f-ic" style="color:${V.colorEntidad(e, est.cfg)}">${V.iconoEntidad(e, est.cfg)}</div>
        <div class="f-tit"><div class="num">${esc(V.ETQ_TIPO[e.t])}${e.t === "ip" ? (e.interno ? " interna" : " externa") : ""}</div><h4>${esc(titulo)}</h4></div>
        <button class="btn f-cerrar" data-fga="cerrar" title="Cerrar (Esc)">✕</button>
      </div>
      ${lineaEquipo(e, conInv, "fgEqU")}
      ${e.t === "ip" && !e.interno && conServicio() ? `<div class="f-sec"><h5>Servicio y reputación</h5><div id="fgRep">${htmlIPInfo(V.ipInfo[e.v])}</div></div>` : ""}
      <div style="display:flex;flex-wrap:wrap;gap:5px">${V.vt.insignia(e.t, e.v)}${incs.length ? `<span class="chip s${incs[0].i.banda.sev}">En ${incs.length} incidente(s)</span>` : `<span class="chip">Sin incidentes en la ventana</span>`}${hall.length ? `<span class="chip s${hall[0].sev}">${hall.length} hallazgo(s) de postura</span>` : ""}</div>
      <div class="f-kpis">
        <div><b>${fmtNum(evTodos.length)}</b><span>eventos en la ventana</span></div>
        <div><b>${incs.length}</b><span>incidente(s)</span></div>
        <div><b>${rg ? fmtHora(rg.min) : "—"}</b><span>primera vez visto${rg ? " · " + fmtFecha(rg.min).slice(0, 10) : ""}</span></div>
        <div><b>${rg ? fmtHora(rg.max) : "—"}</b><span>última actividad${rg ? " · " + fmtFecha(rg.max).slice(0, 10) : ""}</span></div>
      </div>
      <div class="f-acc">
        <button class="btn" data-fga="eventos" title="Abre la pestaña Eventos filtrada">🔎 Ver sus eventos</button>
        <button class="btn" data-fga="copiar">⧉ Copiar</button>
        ${incs.length ? `<button class="btn" data-fgi="${esc(incs[0].i.id)}" data-fgk="${esc(incs[0].k)}">▶ Ver en el incidente más grave</button>` : ""}
        ${botonesRespuesta(e, incs.length ? incs[0].i : null)}
      </div>
      ${conInv ? `<div class="f-sec"><h5>Directorio, red, nube y antivirus</h5><div id="fgInv"><div class="cargando">Consultando el AD, el DHCP, Entra ID y Bitdefender…</div></div></div>` : ""}
      ${incs.length ? `<div class="f-sec"><h5>Incidentes donde aparece (${incs.length})</h5>${incs.map(({ i, k }) => `<div class="f-fila" data-fgi="${esc(i.id)}" data-fgk="${esc(k)}" title="Abrir el incidente con esta entidad seleccionada en el grafo"><span class="h"><span class="chip s${i.banda.sev}" style="font-size:10.5px;padding:0 6px">${i.score}</span></span><span class="x">${esc(i.titulo)}<br><span class="muted" style="font-size:11.5px">${fmtFecha(i.ts).slice(0, 16)} · ${i.detecciones.length} det. · ${esc(tri(i.id).estado)}</span></span></div>`).join("")}</div>` : ""}
      ${hall.length ? `<div class="f-sec"><h5>Postura: hallazgos que la incluyen (${hall.length})</h5>${hall.map((h) => `<div class="f-hall s${h.sev}"><b>${esc(h.titulo)}</b><div class="muted">${esc(h.accion || h.detalle || "")}</div></div>`).join("")}</div>` : ""}
      ${evTodos.length ? `<div class="f-sec"><h5>Actividad en toda la ventana</h5><dl>
          <dt>Fuentes</dt><dd>${listaTop(fuentes)}</dd>
          <dt>Qué hizo</dt><dd>${listaTop(acciones)}</dd>
          ${e.t !== "usuario" ? `<dt>Cuentas</dt><dd>${listaTop(cuentas)}</dd>` : `<dt>Sesiones en</dt><dd>${listaEquipos(equiposDeSesion(evTodos))}</dd>`}
          <dt>Desde</dt><dd>${listaTop(origenes)}</dd>
          <dt>Hacia</dt><dd>${listaTop(destinos)}</dd>
        </dl></div>
      <div class="f-sec"><h5>Últimos eventos (${fmtNum(evTodos.length)})</h5>
        <div class="f-ev" id="fgEv">${fg.ev.slice(-25).reverse().map(lineaEv).join("")}</div>
        ${evTodos.length > 25 ? `<button class="btn peq" data-fga="mas">Mostrar los últimos ${fmtNum(Math.min(500, evTodos.length))}</button>` : ""}</div>`
      : `<div class="f-sec"><div class="cargando">No hay eventos de ${esc(titulo)} en la ventana actual${est.modo === "vivo" ? ` (${ventanaVivo()} h)` : ""}.${conInv ? " Su ficha del directorio está arriba." : ""}</div></div>`}`;
    $("#fichaG").classList.remove("oculto"); $("#fgVelo").classList.remove("oculto");
    $("#fichaG").scrollTop = 0;
    $("#fichaG").focus({ preventScroll: true });
    if (e.t === "ip" && !e.interno && conServicio()) cargarIPInfo(e.v, "fgRep");
    if (conInv) {
      const url = `${V.vivo.url}/api/entidad?t=${encodeURIComponent(e.t)}&v=${encodeURIComponent(e.v)}&alias=${encodeURIComponent((e.alias || []).join(","))}`;
      fetch(url, { cache: "no-store" })
        .then((r) => (r.ok ? r.json() : Promise.reject(new Error(r.status === 404 ? "el servicio es antiguo; reinícialo" : "HTTP " + r.status))))
        .then((j) => { if (fg.e === e && $("#fgInv")) { $("#fgInv").innerHTML = htmlInventario(j, e); if ($("#fgEqU")) $("#fgEqU").innerHTML = htmlEquipoCab(j, e); } })
        .catch((err) => { if (fg.e === e && $("#fgInv")) $("#fgInv").innerHTML = `<div class="cargando">No se pudo consultar el inventario: ${esc(err.message)}.</div>`; });
    }
  }
  function cerrarFichaGlobal() { $("#fichaG").classList.add("oculto"); $("#fgVelo").classList.add("oculto"); fg.e = null; }
  function verEventosDe(e) {
    irTab("eventos");
    const f = $("#fTexto");
    if (f) { f.value = e.t === "usuario" ? sinDominio(e.v).split("@")[0] : e.v; filtrarEventos(); f.focus(); }
  }
  function abrirIncidenteCon(id, k) {
    cerrarFichaGlobal();
    est.sel = id; rep.fichaInc = id; rep.ficha = k ? { nodo: k } : null;
    irTab("incidentes");
    const c = $(`#lista .inc-card[data-id="${CSS.escape(id)}"]`); if (c) c.scrollIntoView({ block: "nearest" });
    if (k) { const r = $(".repro"); if (r) r.scrollIntoView({ block: "center" }); }
  }
  function clicFichaGlobal(ev) {
    const t = ev.target.closest("[data-fga],[data-fgi]");
    if (!t || !$("#fichaG").contains(t)) return;
    if (t.dataset.fgi) return abrirIncidenteCon(t.dataset.fgi, t.dataset.fgk);
    const a = t.dataset.fga, e = fg.e;
    if (a === "cerrar") return cerrarFichaGlobal();
    if (!e) return;
    if (a === "mas") { $("#fgEv").innerHTML = fg.ev.slice(-500).reverse().map(lineaEv).join(""); t.remove(); return; }
    if (a === "copiar") { navigator.clipboard.writeText(e.v).then(() => toast(`Copiado: ${V.enmascarar(e.v)}`), () => toast("No se pudo copiar")); return; }
    if (a === "eventos") { cerrarFichaGlobal(); verEventosDe(e); }
  }

  // ================================================================== buscador global (Ctrl+K o /)
  const busq = { ver: -1, idx: null, ctl: null, tm: null, items: [], sel: 0, q: "", dir: [] };
  /** Índice de todo lo que aparece en los eventos: cuentas, equipos, IPs y dominios, con cuántas veces. */
  function indiceLocal() {
    if (busq.ver === est.ver && busq.idx) return busq.idx;
    const m = new Map();
    const add = (t, v) => {
      if (!v) return;
      v = String(v).toLowerCase().trim();
      if (!v || v === "-") return;
      if (t === "usuario") { v = sinDominio(v); if (!v || v.endsWith("$")) return; }
      const k = t + "|" + v;
      const x = m.get(k);
      if (x) x.n++; else m.set(k, { t, v, n: 1 });
    };
    for (const e of est.eventos) {
      add("usuario", e.usuario); if (e.actor && e.actor !== e.usuario) add("usuario", e.actor);
      add("host", e.host); add("host", e.srcHost);
      add("ip", e.srcip); add("ip", e.dstip);
      if (e.dominio) add("dominio", e.dominio);
    }
    busq.idx = [...m.values()]; busq.ver = est.ver;
    return busq.idx;
  }
  const PUNT = (v, q) => (v === q ? 0 : v.startsWith(q) ? 1 : 2);
  function buscarLocal(q) {
    const r = { ent: [], inc: [], hall: [], nEv: 0 };
    const nombres = (est.modo === "vivo" && V.vivo.nombres) || {};
    const ipsPorNombre = new Set(Object.entries(nombres).filter(([, d]) => String(d.n).toLowerCase().includes(q)).map(([ip]) => ip));
    for (const x of indiceLocal()) {
      const nom = x.t === "ip" ? infoIP(x.v) : null;
      if (x.v.includes(q) || (nom && String(nom.n).toLowerCase().includes(q))) r.ent.push({ ...x, p: PUNT(x.v, q) + (x.t === "dominio" ? 1 : 0), nom });
    }
    r.ent.sort((a, b) => a.p - b.p || b.n - a.n);
    for (const i of est.incidentes) {
      const hay = [i.titulo, i.id, ...i.entidades.flatMap((x) => [x.v, ...(x.alias || [])])].join(" ").toLowerCase();
      if (hay.includes(q) || i.entidades.some((x) => [x.v, ...(x.alias || [])].some((a) => ipsPorNombre.has(a)))) r.inc.push(i);
    }
    r.inc.sort((a, b) => b.score - a.score);
    const inv = V.vivo.inventario || {};
    for (const o of Object.values(inv)) for (const h of (o && o.hallazgos) || []) {
      if ([h.titulo, h.detalle, ...(h.objetos || [])].join(" ").toLowerCase().includes(q)) r.hall.push(h);
    }
    r.hall.sort((a, b) => b.sev - a.sev);
    r.anci = ((anci() || {}).alertas || []).filter((a) => [a.cod, a.titulo, ...(a.cves || []).map((c) => c.id), ...(a.productos || []).map((p) => p.p), ...(a.etiquetas || [])].join(" ").toLowerCase().includes(q))
      .sort((a, b) => (b.afecta.length > 0) - (a.afecta.length > 0) || b.ts - a.ts);
    let n = 0;
    for (const e of est.eventos) if ((e.raw || "").toLowerCase().includes(q) || ipsPorNombre.has(e.srcip) || ipsPorNombre.has(e.dstip)) n++;
    r.nEv = n;
    return r;
  }
  function pintarBusqueda() {
    const q = busq.q, caja = $("#qRes");
    if (!q) { caja.classList.add("oculto"); return; }
    const L = buscarLocal(q);
    // cuentas y equipos: lo visto en los eventos + el directorio del servicio (AD, Entra ID, DHCP, Bitdefender)
    const porClave = new Map();
    for (const x of L.ent) porClave.set(x.t + "|" + x.v, { t: x.t, v: x.v, etq: x.v, sub: "", n: x.n, p: x.p, nom: x.nom });
    for (const d of busq.dir) {
      const k = d.t + "|" + String(d.v).toLowerCase();
      const y = porClave.get(k);
      if (y) { y.sub = d.sub; y.etq = d.etq; y.cat = d.cat; y.p = Math.min(y.p, d.r); }
      else porClave.set(k, { t: d.t, v: String(d.v).toLowerCase(), etq: d.etq, sub: d.sub, n: 0, p: d.r, cat: d.cat, hab: d.hab });
    }
    // un equipo suma los eventos de sus IP actuales (los registros del firewall solo traen la IP)
    const cuenta = new Map(indiceLocal().map((x) => [x.t + "|" + x.v, x.n]));
    for (const x of porClave.values()) if (x.t === "host") for (const ip of infoHost(x.v).ips) x.n += cuenta.get("ip|" + ip) || 0;
    const todos = [...porClave.values()].sort((a, b) => a.p - b.p || b.n - a.n);
    const grupo = (t) => todos.filter((x) => (Array.isArray(t) ? t.includes(x.t) : x.t === t));
    const items = [];
    const sec = (titulo, arr, max, fila) => { if (!arr.length) return ""; const h = arr.slice(0, max).map((x) => { items.push(x); return fila(x, items.length - 1); }).join(""); return `<div class="q-sec">${titulo}${arr.length > max ? ` <span class="dim">· ${arr.length} en total, afina la búsqueda</span>` : ""}</div>${h}`; };
    const filaEnt = (x, i) => {
      const nom = x.t === "ip" ? infoIP(x.v) : null;
      const etq = x.t === "ip" ? x.v : x.t === "host" ? (x.etq && x.etq.toLowerCase() === x.v ? x.etq : etqEnt({ t: "host", v: x.v })) : x.etq || x.v;
      const sub = [nom && !x.sub ? `equipo ${nombreEquipo(nom)}` : "", x.t === "usuario" && x.sub ? privNombre(x.sub.split(" · ")[0]) + (x.sub.includes(" · ") ? " · " + x.sub.split(" · ").slice(1).join(" · ") : "") : x.t !== "usuario" ? x.sub : "",
        x.n ? `${fmtNum(x.n)} evento(s)` : "sin eventos en la ventana", x.cat || ""].filter(Boolean).join(" · ");
      x.tipo = "ent";
      return `<div class="q-it" data-qi="${i}" role="option"><span class="q-ic">${V.iconoEntidad({ t: x.t, v: x.v, interno: x.t !== "ip" || (est.cfg.interno && est.cfg.interno(x.v)) }, est.cfg)}</span><span class="q-tx"><b>${esc(etq)}</b>${x.hab === false ? ' <span class="chip">deshabilitada</span>' : ""}<span class="q-sub">${esc(sub)}</span></span><span class="q-tipo">${esc(V.ETQ_TIPO[x.t])}</span></div>`;
    };
    let html = "";
    html += sec("Cuentas", grupo("usuario"), 6, filaEnt);
    html += sec("Equipos y direcciones IP", grupo(["host", "ip"]), 8, filaEnt);
    html += sec("Incidentes", L.inc.map((inc) => ({ tipo: "inc", id: inc.id, inc })), 5, ({ inc }, i) => { return `<div class="q-it" data-qi="${i}" role="option"><span class="q-ic"><span class="chip s${inc.banda.sev}" style="font-size:10.5px;padding:0 6px">${inc.score}</span></span><span class="q-tx"><b>${esc(inc.titulo)}</b><span class="q-sub">${fmtFecha(inc.ts).slice(0, 16)} · ${inc.detecciones.length} det. · ${esc(tri(inc.id).estado)}</span></span><span class="q-tipo">Incidente</span></div>`; });
    html += sec("Postura", L.hall.map((h) => ({ tipo: "hall", h })), 4, ({ h }, i) => { return `<div class="q-it" data-qi="${i}" role="option"><span class="q-ic"><span class="chip s${h.sev}" style="font-size:10.5px;padding:0 6px">${V.SEV[h.sev]}</span></span><span class="q-tx"><b>${esc(h.titulo)}</b><span class="q-sub">${esc(h.origen)}</span></span><span class="q-tipo">Hallazgo</span></div>`; });
    html += sec("Alertas de la ANCI", (L.anci || []).map((a) => ({ tipo: "anci", a })), 4, ({ a }, i) => `<div class="q-it" data-qi="${i}" role="option"><span class="q-ic">${a.cvss != null ? `<span class="chip s${a.cvss >= 9 ? 4 : 3}" style="font-size:10.5px;padding:0 6px">${a.cvss}</span>` : "📣"}</span><span class="q-tx"><b>${esc(a.cod)} · ${esc(a.titulo)}</b><span class="q-sub">${fechaCorta(a.ts)} · ${a.afecta.length ? "nos afecta: " + esc(a.afecta.map((x) => x.tec).join(", ")) : "no calza con el inventario"} · ${esc(estAnci(a.cod))}</span></span><span class="q-tipo">ANCI</span></div>`);
    html += sec("Dominios", grupo("dominio"), 4, filaEnt);
    items.push({ tipo: "ev" });
    html += `<div class="q-sec">Eventos</div><div class="q-it" data-qi="${items.length - 1}" role="option"><span class="q-ic">🔎</span><span class="q-tx"><b>Buscar «${esc(q)}» en los eventos</b><span class="q-sub">${fmtNum(L.nEv)} coincidencia(s) en ${fmtNum(est.eventos.length)} eventos</span></span><span class="q-tipo">↵</span></div>`;
    if (busq.cargando) html += `<div class="q-pie dim">Buscando en el AD, el DHCP, Entra ID y Bitdefender…</div>`;
    else if (!V.vivo.conectado || est.esDemo) html += `<div class="q-pie dim">Con el servicio en vivo también busca en el AD, el DHCP, Entra ID y Bitdefender.</div>`;
    busq.items = items;
    busq.sel = Math.min(busq.sel, items.length - 1);
    caja.innerHTML = html;
    caja.classList.remove("oculto");
    marcarSel();
  }
  function marcarSel() {
    $$("#qRes .q-it").forEach((x) => x.classList.toggle("on", Number(x.dataset.qi) === busq.sel));
    const s = $(`#qRes .q-it[data-qi="${busq.sel}"]`); if (s) s.scrollIntoView({ block: "nearest" });
  }
  function elegirResultado(i) {
    const x = busq.items[i];
    if (!x) return;
    const q = busq.q;
    cerrarBusqueda(true);
    if (x.tipo === "ent") return abrirFichaGlobal(x.t, x.v);
    if (x.tipo === "inc") return abrirIncidenteCon(x.id);
    if (x.tipo === "hall") {
      irTab("postura");
      const el = $$("#t-postura .hallazgo").find((d) => d.textContent.includes(x.h.titulo));
      if (el) { el.scrollIntoView({ block: "center" }); el.classList.add("destello"); const d = $("details", el); if (d) d.open = true; setTimeout(() => el.classList.remove("destello"), 2200); }
      return;
    }
    if (x.tipo === "anci") return irAlertaAnci(x.a.cod);
    if (x.tipo === "ev") { irTab("eventos"); const f = $("#fTexto"); if (f) { f.value = q; filtrarEventos(); f.focus(); } }
  }
  function alEscribir() {
    const q = $("#qG").value.toLowerCase().trim();
    busq.q = q; busq.sel = 0;
    clearTimeout(busq.tm);
    if (busq.ctl) busq.ctl.abort();
    busq.dir = [];
    if (!q) { cerrarBusqueda(); return; }
    busq.tm = setTimeout(() => {
      const conDir = V.vivo.conectado && V.vivo.url && !est.esDemo && q.length >= 2;
      busq.cargando = conDir;
      pintarBusqueda();
      if (!conDir) return;
      const ctl = (busq.ctl = new AbortController());
      V.vivo.buscar(q, ctl.signal).then((r) => { if (busq.q === q) { busq.dir = r; busq.cargando = false; pintarBusqueda(); } })
        .catch(() => { if (busq.q === q) { busq.cargando = false; pintarBusqueda(); } });
    }, 140);
  }
  function cerrarBusqueda(limpiar) {
    const c = $("#qRes"); if (c) c.classList.add("oculto");
    if (limpiar) { $("#qG").value = ""; busq.q = ""; $("#qG").blur(); }
  }

  // ================================================================== informe
  function exportarInforme(inc) {
    const t = tri(inc.id);
    const h = V.historia(inc);
    if (rep.graf) { rep.graf.hasta(null); rep.graf.seleccionar(null); }
    const svg = $("#grafo").cloneNode(true);
    $$(".arista-hit", svg).forEach((x) => x.remove());
    if (rep.graf && rep.ficha) rep.graf.seleccionar(rep.ficha);
    svg.setAttribute("xmlns", "http://www.w3.org/2000/svg");
    svg.setAttribute("width", "100%");
    const estilo = document.createElementNS("http://www.w3.org/2000/svg", "style");
    estilo.textContent = `.arista{fill:none;stroke-width:1.8}.lb{font:11px sans-serif;fill:#1b2333;text-anchor:middle}.al{font:10px monospace;fill:#5b6780;text-anchor:middle}.ic{font-size:15px;text-anchor:middle;dominant-baseline:central}.badge text{font:bold 10px sans-serif;fill:#fff;text-anchor:middle;dominant-baseline:central}.halo{display:none}`;
    svg.insertBefore(estilo, svg.firstChild);
    $$("circle.base", svg).forEach((c) => c.setAttribute("fill", "#ffffff"));
    if (rep.i != null) rep.graf.hasta(rep.i);
    const archivosInc = [...new Set(inc.detecciones.flatMap((d) => d.eventos.map((e) => e.archivo)))];
    const html = `<!DOCTYPE html><html lang="es-CL"><head><meta charset="utf-8"><title>${esc(inc.id)} — Informe de incidente</title>
<style>body{font:14px/1.5 "Segoe UI",system-ui,sans-serif;color:#1b2333;max-width:1000px;margin:30px auto;padding:0 24px}
h1{font-size:22px;margin:4px 0 6px}h2{font-size:15px;text-transform:uppercase;letter-spacing:.6px;color:#4a5670;border-bottom:2px solid #e3e8f2;padding-bottom:6px;margin-top:28px}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{border-bottom:1px solid #e3e8f2;padding:6px 8px;text-align:left;vertical-align:top}th{color:#4a5670;font-size:12px;text-transform:uppercase}
.k{display:inline-block;padding:1px 8px;border-radius:99px;font-size:12px;border:1px solid #cfd6e4;margin-right:4px}.s4{background:#ffe3e9;border-color:#ff9fb2}.s3{background:#ffeedd;border-color:#ffc08f}.s2{background:#fff6d9;border-color:#f2d27a}.s1{background:#e3eeff;border-color:#9cc0ff}
.mono{font-family:Consolas,monospace;font-size:12px}.muted{color:#5b6780}.caja{border:1px solid #e3e8f2;border-radius:10px;padding:12px 14px;background:#f8fafd}
.score{font-size:40px;font-weight:800}@media print{h2{break-after:avoid}tr{break-inside:avoid}}</style></head><body>
<div class="muted mono">${esc(inc.id)} · Informe generado por SAURON el ${fmtFecha(Date.now())}</div>
<h1>${esc(inc.titulo)}</h1>
<table><tr><td style="width:120px"><div class="score">${inc.score}</div><span class="k s${inc.banda.sev}">${inc.banda.nombre}</span></td>
<td><b>Período:</b> ${fmtFecha(inc.ts)} → ${fmtFecha(inc.tsFin)} (${fmtDur(inc.tsFin - inc.ts)})<br>
<b>Paciente cero:</b> ${inc.p0 ? `${esc(V.ETQ_TIPO[inc.p0.t])} ${esc(inc.p0.v)} — ${esc(inc.p0motivo)}` : "no determinado"}<br>
<b>Origen externo:</b> ${inc.origen ? esc(inc.origen.v) : "no determinado"}<br>
<b>Fuentes:</b> ${inc.fuentes.map(esc).join(", ")} · <b>Estado:</b> ${esc(t.estado)}${t.responsable ? ` · <b>Responsable:</b> ${esc(t.responsable)}` : ""}</td></tr></table>
<h2>Puntaje</h2><table>${inc.partes.map((p) => `<tr><td>${esc(p.n)}</td><td style="width:60px;text-align:right"><b>+${p.v}</b></td></tr>`).join("")}<tr><td><b>Total (máximo 100)</b></td><td style="text-align:right"><b>${inc.score}</b></td></tr></table>
<h2>Historia del ataque</h2>${h.intro.map((l) => `<p>${esc(l)}</p>`).join("")}
<h2>Grafo de entidades</h2><div class="caja">${svg.outerHTML}</div>
<h2>Línea de tiempo</h2><table><tr><th>Hora</th><th>Severidad</th><th>MITRE ATT&amp;CK</th><th>Detección</th></tr>
${inc.detecciones.map((d) => `<tr><td class="mono">${fmtHora(d.ts)}</td><td><span class="k s${d.sev}">${V.SEV[d.sev]}</span></td><td>${d.tactica ? esc(V.TACTICAS[d.tactica].n) : "—"}${d.tecnica ? `<br><span class="mono">${d.tecnica}</span> ${esc(V.TECNICAS[d.tecnica] || "")}` : ""}</td><td><b>${esc(d.titulo)}</b><br><span class="muted">${esc(d.resumen)}</span></td></tr>`).join("")}</table>
<h2>Entidades</h2><table><tr><th>Tipo</th><th>Valor</th><th>Alias</th><th>Roles</th><th>Primera aparición</th></tr>
${inc.entidades.map((e) => `<tr><td>${esc(V.ETQ_TIPO[e.t])}</td><td class="mono">${esc(e.v)}</td><td class="mono">${esc(e.alias.join(", "))}</td><td>${esc(e.roles.join(", "))}</td><td class="mono">${fmtFecha(e.primera)}</td></tr>`).join("")}</table>
<h2>Evidencia de respaldo (cadena de custodia)</h2><table><tr><th>Archivo</th><th>SHA-256</th><th>Tamaño</th></tr>
${est.archivos.filter((a) => archivosInc.includes(a.nombre)).map((a) => `<tr><td>${esc(a.nombre)}</td><td class="mono">${a.sha256}</td><td>${fmtBytes(a.tam)}</td></tr>`).join("")}</table>
<h2>Eventos de respaldo (muestra)</h2><table>${inc.detecciones.map((d) => `<tr><td colspan="2"><b>${esc(d.titulo)}</b></td></tr>${d.eventos.slice(0, 5).map((e) => `<tr><td class="mono" style="width:190px">${esc(e.archivo)}:${e.linea}</td><td class="mono">${esc(e.raw).slice(0, 400)}</td></tr>`).join("")}`).join("")}</table>
<h2>Triage y protección de datos</h2><div class="caja"><b>Notas:</b><br>${t.notas ? esc(t.notas).replace(/\n/g, "<br>") : "<span class=muted>Sin notas.</span>"}<br><br>
<b>¿Pudo afectar datos personales?</b> ${esc(t.dpo || "Sin evaluar")}${t.dpo === "Sí" || t.dpo === "Por determinar" ? "<br><span class=muted>Evaluar con el DPO la notificación a la Agencia y a los titulares según la Ley 21.719 (verificar plazo y condiciones vigentes en BCN).</span>" : ""}</div>
<p class="muted" style="margin-top:30px;font-size:12px">Las detecciones son automáticas y orientan la investigación; confirmar cada hallazgo contra la evidencia original antes de concluir.</p>
</body></html>`;
    descargar(`SAURON_${inc.id}.html`, html, "text/html;charset=utf-8");
  }

  // ================================================================== eventos
  function renderEventos() {
    const s = $("#t-eventos");
    if (!est.eventos.length) { s.innerHTML = `<div class="vacio">Sin eventos cargados.</div>`; return; }
    const fuentes = [...new Set(est.eventos.map((e) => e.fuente))];
    s.innerHTML = `<div class="panel"><div class="filtros"><input id="fTexto" placeholder="Buscar en todos los eventos: IP, cuenta, equipo, texto del registro…  (ej.: 10.10.0.50  o  svc_backup)">
      ${fuentes.map((f) => `<span class="chip ${est.filtroFuentes.has(f) ? "off" : ""}" data-f="${esc(f)}">${esc(f)}</span>`).join("")}
      <label class="muted" style="font-size:12.5px"><input type="checkbox" id="fSoloDet"> solo eventos con detección</label></div>
      <div class="tabla-ev"><table class="t"><thead><tr><th>Fecha</th><th>Fuente</th><th>Tipo</th><th>Acción</th><th>Cuenta</th><th>Origen</th><th>Destino</th><th>Detalle</th></tr></thead><tbody id="tbEv"></tbody></table></div>
      <div class="muted" id="pieEv" style="padding:10px 16px;font-size:12.5px"></div></div>`;
    let tm;
    $("#fTexto").oninput = () => { clearTimeout(tm); tm = setTimeout(filtrarEventos, 180); };
    $("#fSoloDet").onchange = filtrarEventos;
    $$(".filtros .chip[data-f]", s).forEach((c) => c.addEventListener("click", () => {
      const f = c.dataset.f;
      est.filtroFuentes.has(f) ? est.filtroFuentes.delete(f) : est.filtroFuentes.add(f);
      c.classList.toggle("off"); filtrarEventos();
    }));
    filtrarEventos();
  }
  const conNombre = (ip) => { const i = ip && infoIP(ip); return i ? `<br><span class="dim" style="font-size:11px">${esc(nombreEquipo(i))}</span>` : ""; };
  function filtrarEventos() {
    const q = ($("#fTexto").value || "").toLowerCase().trim();
    const soloDet = $("#fSoloDet").checked;
    const nombres = (est.modo === "vivo" && V.vivo.nombres) || {};
    const ipsNom = q ? new Set(Object.entries(nombres).filter(([, d]) => String(d.n).toLowerCase().includes(q)).map(([ip]) => ip)) : null;
    const conDet = soloDet ? new Set(est.detecciones.flatMap((d) => d.eventos)) : null;
    const res = [];
    let total = 0;
    for (const e of est.eventos) {
      if (est.filtroFuentes.has(e.fuente)) continue;
      if (conDet && !conDet.has(e)) continue;
      if (q && !(e.raw || "").toLowerCase().includes(q) && !(e.usuario || "").includes(q) && !(e.host || "").includes(q) && !ipsNom.has(e.srcip) && !ipsNom.has(e.dstip)) continue;
      total++;
      if (res.length < 400) res.push(e);
    }
    $("#tbEv").innerHTML = res.map((e, i) => `<tr data-i="${i}"><td class="mono">${fmtFecha(e.ts)}</td><td>${esc(e.fuente)}</td><td>${esc(e.tipo)}</td><td>${esc(e.accion)}</td><td>${esc(e.usuario)}</td><td class="mono">${esc(e.srcip || e.srcHost)}${conNombre(e.srcip)}</td><td class="mono">${esc(e.dstip ? e.dstip + (e.dport ? ":" + e.dport : "") : e.dominio || e.host)}${conNombre(e.dstip)}</td><td>${esc(e.detalle).slice(0, 140)}</td></tr>`).join("");
    $$("#tbEv tr").forEach((tr) => tr.addEventListener("click", () => {
      const sig = tr.nextElementSibling;
      if (sig && sig.classList.contains("rawrow")) { sig.remove(); return; }
      const e = res[Number(tr.dataset.i)];
      tr.insertAdjacentHTML("afterend", `<tr class="rawrow"><td colspan="8" class="raw">${esc(e.archivo)}:${e.linea} — ${esc(e.raw)}</td></tr>`);
    }));
    $("#pieEv").textContent = `${total.toLocaleString("es-CL")} evento(s) coinciden${total > 400 ? " · se muestran los primeros 400; afina la búsqueda" : ""}. Clic en una fila para ver el registro original.`;
  }

  // ================================================================== ajustes
  const NUMS = [["horaDesde", "Horario laboral: desde (h)"], ["horaHasta", "Horario laboral: hasta (h)"], ["fbIntentos", "Fuerza bruta: fallas mínimas"], ["fbVentanaMin", "Fuerza bruta: ventana (min)"],
    ["sprayUsuarios", "Spraying: cuentas distintas"], ["mfaFallas", "Bombardeo MFA: rechazos"], ["exitoTrasMin", "Éxito tras ataque: hasta (min)"], ["escaneoPuertos", "Escaneo: puertos distintos"],
    ["escaneoHosts", "Escaneo: equipos distintos"], ["lateralEquipos", "Mov. lateral: equipos"], ["exfilMB", "Exfiltración: MB por hora"], ["beaconMin", "Beaconing: conexiones mínimas"],
    ["ventanaCorrelacionH", "Correlación: ventana (h)"]];
  function abrirAjustes() {
    const c = Object.assign({}, V.CFG_BASE, cfgUsuario);
    $("#formAjustes").innerHTML = `
      <div><label>Redes internas (CIDR, una por línea)</label><textarea id="aj-redes">${esc(c.redes)}</textarea></div>
      <div><label>Países habituales (código o nombre; separados por coma)</label><input id="aj-paisBase" value="${esc(c.paisBase)}">
        <label style="margin-top:10px">Dominios de correo propios (vacío: se deducen de las cuentas)</label><input id="aj-dominiosPropios" value="${esc(c.dominiosPropios)}" placeholder="empresa.cl, …"></div>
      <div class="full"><label>Umbrales</label><div class="nums">${NUMS.map(([k, l]) => `<div><label style="font-size:11.5px">${l}</label><input type="number" id="aj-${k}" value="${esc(c[k])}"></div>`).join("")}</div></div>
      <div><label>Indicadores de compromiso (IP, dominio o hash; uno por línea)</label><textarea id="aj-ioc" placeholder="198.51.100.23&#10;dominio-malo.example">${esc(c.ioc)}</textarea></div>
      <div><label>Entidades confiables: no generan detecciones (p. ej. el escáner de vulnerabilidades)</label><textarea id="aj-confiables" placeholder="10.10.0.250">${esc(c.confiables)}</textarea>
        <label style="margin-top:10px">Estaciones de administración de TI (IP o nombre): su trabajo remoto no se toma como movimiento lateral</label><textarea id="aj-equiposAdmin" style="min-height:50px" placeholder="10.10.0.222">${esc(c.equiposAdmin || "")}</textarea>
        <label style="margin-top:10px">No usar para enlazar incidentes (NAT, proxies, servidores DNS)</label><textarea id="aj-noEnlazar" style="min-height:60px">${esc(c.noEnlazar)}</textarea></div>
      <div><label>Servidores DNS internos (reenvían consultas de toda la red)</label><textarea id="aj-dnsInternos" style="min-height:60px">${esc(c.dnsInternos)}</textarea></div>
      <div><label>Destinos confiables (CIDR): no cuentan como salida de datos</label><textarea id="aj-destinosConfiables" style="min-height:60px" placeholder="198.41.192.0/20">${esc(c.destinosConfiables)}</textarea></div>
      <div class="full"><label>Reglas propias — una por línea: <span class="mono">severidad | título | condición</span>. Operadores: <span class="mono">=  !=  ~ (contiene)  &gt;  &lt;  en (redes)</span>; une condiciones con <span class="mono">y</span>. Campos: tipo, accion, usuario, srcip, dstip, dport, dominio, pais, detalle, fuente, codigo, host, bytesOut, extra.grupo…</label>
        <textarea id="aj-reglas" style="min-height:110px" placeholder="alta | Acceso con la cuenta administrador | tipo=auth y accion=ok y usuario=administrador&#10;media | RDP desde fuera de la oficina | dport=3389 y accion=permitido y srcip en 0.0.0.0/0&#10;critica | Cuenta de servicio en la VPN | tipo=auth y extra.canal~VPN y usuario~svc_">${esc(c.reglas)}</textarea></div>
      <div class="grupo">VirusTotal · análisis continuo</div>
      <div><label class="chk"><input type="checkbox" id="aj-vtActivo" ${c.vtActivo ? "checked" : ""}> Consultar VirusTotal a través del puente local</label>
        <label style="margin-top:10px">Dirección del puente (corre en este equipo)</label><input id="aj-vtPuente" value="${esc(c.vtPuente)}"></div>
      <div class="nums" style="grid-template-columns:repeat(3,1fr)">${VTNUMS.map(([k, l]) => `<div><label style="font-size:11.5px">${l}</label><input type="number" id="aj-${k}" value="${esc(c[k])}"></div>`).join("")}</div>
      <div class="full muted" style="font-size:12.5px">La API key nunca se escribe aquí: vive en el puente (<span class="mono">herramientas/sauron_servicio.py</span>). A VirusTotal solo salen IP, dominios y hashes, nunca los registros.</div>`;
    $("#errAjustes").textContent = "";
    $("#dlgAjustes").showModal();
  }
  const VTNUMS = [["vtTTLh", "Re-consultar cada (horas)"], ["vtMax", "Máximo de consultas por análisis"], ["vtUmbral", "Motores para «malicioso»"]];
  function guardarAjustes() {
    const n = {};
    n.vtActivo = $("#aj-vtActivo").checked;
    n.vtPuente = $("#aj-vtPuente").value.trim() || V.CFG_BASE.vtPuente;
    VTNUMS.forEach(([k]) => (n[k] = Number($("#aj-" + k).value) || V.CFG_BASE[k]));
    if (!/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(n.vtPuente)) { $("#errAjustes").textContent = "El puente debe estar en este equipo: http://127.0.0.1:puerto"; return; }
    ["redes", "paisBase", "dominiosPropios", "ioc", "confiables", "equiposAdmin", "noEnlazar", "dnsInternos", "destinosConfiables", "reglas"].forEach((k) => (n[k] = $("#aj-" + k).value));
    NUMS.forEach(([k]) => (n[k] = Number($("#aj-" + k).value) || V.CFG_BASE[k]));
    const { errores } = V.compilarReglas(n.reglas);
    if (errores.length) { $("#errAjustes").textContent = errores.join(" · "); return; }
    cfgUsuario = n;
    guardarLS(LS_CFG, cfgUsuario);
    $("#dlgAjustes").close();
    V.vt.pausado = false;
    V.vt.conectar(V.prepararCfg(cfgUsuario)).then(() => { pintarEstadoVT(); if (est.tab === "vt") renderVT(); });
    if (est.eventos.length) { analizar(); toast("Ajustes guardados y evidencia re-analizada"); } else toast("Ajustes guardados");
  }


  // ================================================================== VirusTotal
  const fechaVT = (seg) => (seg ? fmtFecha(seg * 1000).slice(0, 16) : "—");
  function celdaVT(t, v) {
    const r = V.vt.resultados.get(V.vt.clave(t, v));
    const enCola = V.vt.cola.some((x) => x.t === t && x.v === String(v).toLowerCase());
    if (!r) return `<span class="dim">${enCola ? "en cola…" : V.vt.estado === "apagado" ? "apagado" : "pendiente"}</span>`;
    const ve = V.vt.veredicto(r);
    return `<span class="vtb ${ve.c}">${r.encontrado === false ? "sin registros" : r.error ? "error" : `${r.malicioso}/${r.total} · ${ve.n}`}</span>`;
  }
  function pintarEstadoVT() {
    const vt = V.vt, b = $("#bVT"), cfg = est.cfg;
    const trabajando = !!vt.enCurso || (vt.cola.length && !vt.pausado && vt.estado !== "sin-puente");
    const txt = {
      apagado: "VirusTotal apagado",
      buscando: "VirusTotal: buscando puente…",
      conectado: `VirusTotal conectado${vt.cola.length ? ` · ${vt.cola.length} en cola` : ""}`,
      simulado: `VirusTotal (simulado)${vt.cola.length ? ` · ${vt.cola.length} en cola` : ""}`,
      "sin-puente": "VirusTotal: falta el puente",
      error: "VirusTotal: error",
    }[vt.estado] || "VirusTotal";
    b.className = `vt-chip ${vt.estado}${trabajando ? " trabajando" : ""}`;
    const vtVisible = !OFICIAL || vt.estado !== "apagado" || !!(V.vivo.estado || {}).virustotal;
    b.classList.toggle("oculto", !vtVisible);
    $("#tabs [data-tab=vt]").classList.toggle("oculto", !vtVisible);
    $("#vtTxt").textContent = vt.pausado && vt.estado !== "apagado" ? "VirusTotal en pausa" : txt;
    const malos = [...vt.resultados.values()].filter((r) => V.vt.veredicto(r).c === "mal").length;
    const n = $("#nVT");
    n.textContent = vt.resultados.size;
    n.classList.toggle("alerta", malos > 0);
    const red = cfg && cfg.vtActivo && vt.estado === "conectado";
    $("#sello").classList.toggle("red", !!red);
    $("#selloTxt").textContent = est.modo === "vivo" ? "Solo lectura · datos en este equipo" : red ? "Sin red · solo VirusTotal vía puente local" : "Sin conexión · evidencia intacta";
  }
  let filtroVT = "todos";
  function renderVT() {
    const s = $("#t-vt"), vt = V.vt, cfg = est.cfg || V.prepararCfg(cfgUsuario);
    const todos = [...vt.resultados.values()].filter((r) => r && r.valor);
    const cuenta = (c) => todos.filter((r) => V.vt.veredicto(r).c === c).length;
    const eta = vt.estado === "conectado" && vt.info ? Math.ceil(vt.cola.length / Math.max(1, vt.info.cuota.por_minuto)) : 0;
    const orden = { mal: 0, sosp: 1, err: 2, ok: 3, nada: 4, pend: 5 };
    const filas = todos.filter((r) => filtroVT === "todos" || V.vt.veredicto(r).c === filtroVT)
      .sort((a, b) => orden[V.vt.veredicto(a).c] - orden[V.vt.veredicto(b).c] || (b.malicioso || 0) - (a.malicioso || 0));
    const estado = {
      apagado: `<div class="txt">El análisis con VirusTotal está apagado. Actívalo en <b>⚙ Ajustes</b> después de iniciar el puente local (instrucciones abajo).</div><button class="btn pri" id="vtAjustes">⚙ Activar</button>`,
      simulado: `<div class="txt"><b>Modo demostración:</b> los resultados de este escenario son <b>simulados</b> y no se consultó internet. Con tus registros, SAURON consulta VirusTotal de verdad a través del puente local.</div>`,
      conectado: `<div class="txt">Puente conectado en <b>${esc(vt.info ? vt.info.equipo : "")}</b> · cuota ${vt.info ? `${vt.info.cuota.usadas_minuto}/${vt.info.cuota.por_minuto} este minuto, ${vt.info.cuota.usadas_dia}/${vt.info.cuota.por_dia} hoy` : ""}${vt.enCurso ? ` · consultando <span class="mono">${esc(vt.enCurso.v)}</span>` : ""}${vt.cola.length ? ` · ${vt.cola.length} en cola (~${eta} min)` : " · al día"}${vt.error ? `<br><span class="err">${esc(vt.error)}</span>` : ""}</div>`,
      "sin-puente": `<div class="txt"><span class="err">${esc(vt.error)}</span></div>`,
      error: `<div class="txt"><span class="err">${esc(vt.error)}</span></div>`,
    }[vt.estado] || "";
    s.innerHTML = `
      <div class="kpis">
        <div class="kpi"><div class="v">${todos.length}</div><div class="l">indicadores revisados</div></div>
        <div class="kpi ${cuenta("mal") ? "alerta" : ""}"><div class="v">${cuenta("mal")}</div><div class="l">maliciosos (${cfg.vtUmbral}+ motores)</div></div>
        <div class="kpi"><div class="v" style="color:var(--s2)">${cuenta("sosp")}</div><div class="l">sospechosos</div></div>
        <div class="kpi"><div class="v" style="color:#8be8c4">${cuenta("ok")}</div><div class="l">limpios</div></div>
        <div class="kpi"><div class="v">${vt.cola.length}</div><div class="l">en cola${vt.enCurso ? " · consultando" : ""}</div></div>
      </div>
      <div class="panel"><h3>Análisis continuo</h3>
        <div class="vt-est">${estado}
          ${vt.estado !== "apagado" ? `<button class="btn" id="vtPausa">${vt.pausado ? "▶ Reanudar" : "⏸ Pausar"}</button>
          <button class="btn" id="vtAhora" title="Vuelve a revisar la evidencia y encola lo que falte o esté vencido">↻ Revisar ahora</button>
          <button class="btn" id="vtBorrar" title="Olvida los resultados guardados en este navegador">Borrar caché</button>` : ""}</div>
        <div class="muted" style="padding:0 16px 14px;font-size:12.5px">SAURON prioriza los indicadores de los incidentes más graves, recalcula los incidentes con cada resultado y vuelve a consultar lo que tenga más de ${cfg.vtTTLh} h. A VirusTotal solo salen IP, dominios y hashes; nunca los registros ni los archivos.</div>
      </div>
      <div class="panel" style="margin-top:16px"><h3>Resultados <span style="flex:1"></span>
        ${[["todos", "Todos"], ["mal", "Maliciosos"], ["sosp", "Sospechosos"], ["ok", "Limpios"], ["nada", "Sin registros"]].map(([k, n]) => `<span class="chip ${filtroVT === k ? "s1" : ""}" data-fvt="${k}" style="cursor:pointer;text-transform:none;letter-spacing:0">${n}</span>`).join("")}</h3>
        <div style="overflow:auto"><table class="t"><thead><tr><th>Veredicto</th><th>Tipo</th><th>Indicador</th><th>Motores</th><th>Contexto</th><th>Consultado</th><th></th></tr></thead><tbody>
        ${filas.length ? filas.map((r) => {
          const ve = V.vt.veredicto(r), tot = Math.max(1, r.total || 1);
          const ctx = r.error ? esc(r.error) : r.encontrado === false ? "VirusTotal no tiene registros de este indicador" :
            esc([r.etiqueta_amenaza, r.nombre, r.red && `${r.red}${r.pais ? " (" + r.pais + ")" : ""}`, (r.categorias || []).join(", "), (r.etiquetas || []).join(", ")].filter(Boolean).join(" · ") || "—");
          return `<tr><td><span class="vtb ${ve.c}">${ve.n}</span>${r.simulado ? '<div class="dim" style="font-size:11px">simulado</div>' : ""}</td>
            <td>${{ ip: "IP", dominio: "Dominio", hash: "Archivo" }[r.tipo] || r.tipo}</td>
            <td class="mono" style="word-break:break-all">${esc(r.tipo === "hash" ? r.valor.slice(0, 24) + "…" : r.valor)}</td>
            <td>${r.encontrado === false || r.error ? "—" : `<div class="vtbar" title="${r.malicioso} maliciosos · ${r.sospechoso} sospechosos · ${r.total} motores"><i style="width:${(r.malicioso / tot) * 100}%;background:var(--s4)"></i><i style="width:${(r.sospechoso / tot) * 100}%;background:var(--s2)"></i></div><span class="mono" style="font-size:11.5px">${r.malicioso}/${r.total}</span>`}</td>
            <td style="font-size:12.5px">${ctx}${r.motores && r.motores.length ? `<div class="dim" style="font-size:11.5px">${esc(r.motores.slice(0, 3).join(" · "))}</div>` : ""}</td>
            <td class="mono" style="font-size:12px">${fechaVT(r.consultado)}${r.desde_cache ? '<div class="dim">caché</div>' : ""}</td>
            <td>${r.enlace && !r.simulado ? `<a href="${esc(r.enlace)}" target="_blank" rel="noopener">Ver ↗</a>` : ""}</td></tr>`;
        }).join("") : `<tr><td colspan="7" class="muted" style="padding:18px">${vt.estado === "apagado" ? "Sin resultados todavía." : "Todavía no hay resultados con este filtro."}</td></tr>`}
        </tbody></table></div></div>
      <div class="panel" style="margin-top:16px"><h3>Vigilancia de carpetas</h3>
        ${vt.vigilancia.length ? `<div style="overflow:auto"><table class="t"><thead><tr><th>Detectado</th><th>Archivo</th><th>Veredicto</th><th>Ruta</th></tr></thead><tbody>
          ${vt.vigilancia.slice(0, 100).map((w) => `<tr><td class="mono">${fechaVT(w.detectado)}</td><td><b>${esc(w.nombre)}</b></td><td>${w.resultado ? `<span class="vtb ${V.vt.veredicto(w.resultado).c}">${w.resultado.encontrado === false ? "sin registros" : `${w.resultado.malicioso}/${w.resultado.total}`}</span>` : `<span class="err">${esc(w.error || "")}</span>`}</td><td class="mono" style="font-size:12px;word-break:break-all">${esc(w.ruta)}</td></tr>`).join("")}
          </tbody></table></div>`
        : `<div class="pasos-vt">${vt.estado === "conectado" && vt.info && vt.info.vigilando.length ? `Vigilando ${vt.info.vigilando.map((c) => `<code>${esc(c)}</code>`).join(", ")}. Aún no aparecen archivos nuevos.` : "El puente puede revisar en forma continua una carpeta (descargas, adjuntos, archivos subidos): cada archivo nuevo se identifica por su hash y se consulta en VirusTotal. Inícialo con <code>--vigilar \"C:\\ruta\\a\\la\\carpeta\"</code>."}</div>`}
      </div>
      <div class="panel" style="margin-top:16px"><h3>Cómo conectarlo (una vez)</h3><div class="pasos-vt"><ol>
        <li>Crea una cuenta gratuita en virustotal.com y copia <b>tu propia</b> API key (perfil → API key).</li>
        <li>Descarga <code>sauron_servicio.py</code> de la carpeta <code>herramientas</code> del repositorio y ejecútalo: <code>python sauron_servicio.py</code>. La primera vez pide la key y puede guardarla en <code>%USERPROFILE%\\.sauron</code>, fuera del repositorio.</li>
        <li>Opcional: <code>python sauron_servicio.py --vigilar "C:\\Users\\tu_usuario\\Downloads"</code> para revisar cada archivo nuevo.</li>
        <li>En SAURON: <b>⚙ Ajustes → Consultar VirusTotal</b>. Deja la ventana del puente abierta mientras trabajas.</li>
        </ol><p class="muted" style="font-size:12.5px">La API gratuita permite 4 consultas por minuto y 500 al día, y su uso está limitado a fines no comerciales; el puente respeta esa cuota y guarda un caché para no repetir consultas.</p></div></div>`;
    const a = $("#vtAjustes"); if (a) a.onclick = abrirAjustes;
    const pz = $("#vtPausa"); if (pz) pz.onclick = () => { V.vt.pausar(!V.vt.pausado); if (!V.vt.pausado) V.vt.bucle(est.cfg); renderVT(); };
    const ah = $("#vtAhora"); if (ah) ah.onclick = () => { V.vt.pausado = false; V.vt.conectar(est.cfg).then(() => V.vt.planificar(est, est.cfg)); };
    const bo = $("#vtBorrar"); if (bo) bo.onclick = () => { V.vt.limpiarCache(); toast("Caché de VirusTotal borrada"); };
    $$("[data-fvt]", s).forEach((c) => (c.onclick = () => { filtroVT = c.dataset.fvt; renderVT(); }));
  }

  // ================================================================== tiempo real
  const COLOR_FUENTE = { fortigate: "#e8743b", dc: "#f2777f", ad: "#c7a3d6", linux: "#8cc7a8", bitdefender: "#d9a441", entra: "#9db4cc", syslog: "#a8a0a8", csirt: "#ff8a5c", senuelos: "#e2c044" };
  const ventanaVivo = () => Number(cfgUsuario.ventanaVivoH) || 6;
  const hace = (ms) => { const s = Math.round((Date.now() - ms) / 1000); return s < 60 ? `hace ${s} s` : s < 3600 ? `hace ${Math.round(s / 60)} min` : `hace ${Math.round(s / 3600)} h`; };
  function alLlegarEventos(lotes) {
    if (est.modo !== "vivo") return;
    const limite = Date.now() - ventanaVivo() * 3600e3;
    for (const l of lotes) {
      let reg = est.archivos.find((a) => a.vivo && a.nombre === l.nombre);
      if (!reg) { reg = { nombre: l.nombre, vivo: true, fid: l.fid, tam: 0, sha256: "", formato: "Flujo en vivo", lector: l.fmt, evs: [], desde: NaN, hasta: NaN, error: "", ioc: [], cargado: Date.now() }; est.archivos.push(reg); }
      for (const e of l.evs) if (e.ts >= limite) reg.evs.push(e);
    }
    programarVivo();
  }
  let tmVivo = null, ultimoAnalisisVivo = 0;
  function programarVivo() {
    if (tmVivo) return;
    tmVivo = setTimeout(analisisVivo, Math.max(1200, 15000 - (Date.now() - ultimoAnalisisVivo)));
  }
  function analisisVivo() {
    tmVivo = null;
    if (est.modo !== "vivo") return;
    if (rep.timer) { tmVivo = setTimeout(analisisVivo, 4000); return; }
    const limite = Date.now() - ventanaVivo() * 3600e3;
    for (const a of est.archivos) if (a.vivo) {
      if (a.evs.length && a.evs[0].ts < limite) a.evs = a.evs.filter((e) => e.ts >= limite);
      const r = V.rango(a.evs, (e) => e.ts); a.desde = r.min; a.hasta = r.max;
    }
    ultimoAnalisisVivo = Date.now();
    analizar({ vivo: true });
  }
  function enlazarVivo() {
    V.vivo.onEventos = alLlegarEventos;
    V.vivo.onEstado = () => { pintarVivo(); if (est.tab === "vivo") renderVivo(); };
    V.vivo.onNombres = () => { if (est.modo === "vivo") programarVivo(); };
    V.vivo.onSigma = () => { if (est.modo === "vivo") programarVivo(); };
    // sesión de Microsoft Entra ID: nombre, rol y salir (solo cuando el servidor exige inicio de sesión)
    fetch("/auth/yo", { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)).then((u) => {
      if (!u || !u.activo) return;
      const ROL = { admin: "Administrador", operador: "Operador", lector: "Solo lectura" };
      const c = document.createElement("div");
      c.className = "usuario-chip";
      c.innerHTML = `<span>${esc(u.nombre)}</span><b class="rol-${esc(u.rol)}">${ROL[u.rol] || esc(u.rol)}</b><a href="/auth/salir" title="Cerrar sesión">Salir</a>`;
      const ref = $("#bAjustes"); ref.parentNode.insertBefore(c, ref);
      if (!u.puede_operar) document.body.classList.add("rol-lector");
    }).catch(() => {});
    V.vivo.onDefensa = () => { pintarBadgeDefensa(); pintarHUD(); if (est.tab === "defensa" && !document.activeElement.closest("#t-defensa")) renderDefensa(); };
    V.vivo.onInventario = () => {
      if (priv.activo) construirMascara();
      pintarVivo(); pintarBadgeAnci(); avisarAnciNuevas();
      if (est.tab === "postura") renderPostura();
      if (est.tab === "vivo") renderVivo();
      if (est.tab === "anci" && document.activeElement.tagName !== "SELECT") renderAnci();
    };
  }
  function iniciarVivo(irA) {
    est.modo = "vivo";
    enlazarVivo();
    V.vivo.iniciar();
    if (irA !== false) irTab("vivo");
  }
  function volverVivo() {
    if (tourI >= 0) tourSalir(true);
    V.vt.cola = []; V.vt.demo = null;
    est.archivos = []; est.eventos = []; est.detecciones = []; est.incidentes = []; est.sel = null; est.esDemo = false;
    est.modo = "vivo";
    enlazarVivo(); V.vivo.reiniciar();
    renderTodo(); irTab("vivo");
    toast("De vuelta a la red en vivo");
  }
  function pintarVivo() {
    const b = $("#bVivo"), t = $("#vivoTxt"), vv = V.vivo;
    const n = vv.estado ? vv.estado.fuentes.length : 0;
    const err = vv.estado ? vv.estado.fuentes.filter((f) => f.estado === "error").length : 0;
    if (est.modo === "vivo" && vv.conectado) { b.className = "vivo-chip on" + (err ? " aviso" : ""); t.textContent = `EN VIVO · ${n - err}/${n} fuentes`; }
    else if (est.modo === "demo" && est.modoPrevio === "vivo") { b.className = "vivo-chip pausa"; t.textContent = "En vivo en pausa · volver"; }
    else if (est.modo === "vivo") { b.className = "vivo-chip caido"; t.textContent = "Servicio desconectado"; }
    else if (vv.conectado) { b.className = "vivo-chip pausa"; t.textContent = "En vivo disponible · conectar"; }
    else { b.className = "vivo-chip"; t.textContent = "Sin servicio en vivo"; }
    const inv = vv.inventario || {};
    const hall = [...((inv.ad || {}).hallazgos || []), ...((inv.entra || {}).hallazgos || []), ...((inv.bitdefender || {}).hallazgos || [])];
    const np = $("#nPos");
    np.textContent = hall.length ? hall.length : "–";
    np.classList.toggle("alerta", hall.some((h) => h.sev >= 3));
    pintarModo();
    pintarHUD();
  }
  /** Barra inferior: el Centinela y el estado general, con los datos que tiene la consola en este momento. */
  function pintarHUD() {
    const h = $("#hud");
    if (!h || !V.centinela) return;
    const C = V.centinela, vv = V.vivo, inv = vv.inventario || {};
    const ahora = Date.now();
    const vigente = (i) => !["Cerrado", "Falso positivo"].includes(tri(i.id).estado);
    const incs = (est.incidentes || []).filter(vigente);
    const por = (sev) => incs.filter((i) => i.banda.sev === sev);
    const criticos = por(4).filter((i) => ahora - (i.tsFin || i.ts) < 2 * 3600e3);
    const hall = [...((inv.ad || {}).hallazgos || []), ...((inv.entra || {}).hallazgos || []), ...((inv.bitdefender || {}).hallazgos || [])];
    const postura = hall.length ? notaPostura(hall) : null;
    const fu = vv.estado ? vv.estado.fuentes : [];
    const caidas = fu.filter((f) => f.estado === "error");
    const vivas = fu.filter((f) => f.estado === "ok").length;
    const cara = C.estadoDe({ postura, critico: criticos.length > 0, caidas: caidas.length, altos: por(3).length });
    const reg = ((vv.defensa || {}).registro || []).filter((r) => r.estado === "ejecutada");
    const ultima = reg.reduce((m, r) => Math.max(m, (r.ts || 0) * 1000), 0);
    const def = C.defensaDe(ultima);
    const hoy = reg.filter((r) => ahora - (r.ts || 0) * 1000 < 24 * 3600e3).length;
    const agentes = ((vv.defensa || {}).agentes || []).filter((a) => a.activo).length;
    const am = C.amenazaDe({ critico: criticos.length, altos: por(3).length, medios: por(2).length, otros: incs.length });
    const kev = ((inv.csirt || {}).resumen || {}).kev_stack_30d;
    const clsP = postura == null ? "" : postura >= 70 ? "ok" : postura >= 50 ? "med" : "mal";
    const motivo = cara === "furioso" ? `${criticos.length} incidente(s) crítico(s) activo(s)` : cara === "reojo" ? `Fuente caída: ${caidas.map((f) => f.nombre).join(", ")}`
      : postura != null ? `Postura ${postura}/100` : "Sin datos de postura";
    const firma = [cara, def, postura, am.n, vivas, fu.length, incs.length, hoy, agentes, kev].join("|");
    if (h.dataset.firma === firma) return;
    h.dataset.firma = firma;
    h.innerHTML = `
      <div class="c"><div class="r">Postura</div><div class="d ${clsP}">${postura == null ? "—" : postura + "%"}</div></div>
      <div class="c"><div class="r">Amenaza</div><div class="p ${am.n >= 4 ? "mal" : am.n === 3 ? "med" : "ok"}">${esc(am.nombre)}</div>
        <div class="seg">${[1, 2, 3, 4, 5].map((i) => `<i class="${i <= am.n ? "on" + (i >= 4 ? " f" : "") : ""}"></i>`).join("")}</div></div>
      <div class="c def"><div class="marco">${C.svg(def, 56)}</div><div><div class="r">Defensa</div>
        <div class="p ${def === "feliz" ? "ok" : ""}" style="font-size:16px">${def === "feliz" ? "Resguardando" : "En guardia"}</div>
        <div class="s">${agentes ? `${agentes} agentes` : "—"} · ${hoy} acción(es) en 24 h</div></div></div>
      <div class="cara ${cara}" data-ir="postura" title="${esc(motivo)}. Abre la postura."><div class="marco">${C.svg(cara, 84)}</div><div class="s ${cara === "furioso" ? "mal" : ""}">${esc(C.NOMBRES[cara])}</div></div>
      <div class="c extra"><div class="r">Fuentes</div><div class="d ${caidas.length ? "mal" : "ok"}">${fu.length ? `${vivas}/${fu.length}` : "—"}</div></div>
      <div class="c extra"><div class="r">Incidentes</div><div class="d ${criticos.length || por(3).length ? "mal" : ""}">${incs.length}</div></div>
      <div class="c extra"><div class="r">Explotadas KEV</div><div class="d ${kev ? "med" : ""}">${kev ?? "—"}</div></div>`;
    const ir = h.querySelector("[data-ir]");
    if (ir) ir.onclick = () => irTab(OFICIAL ? "postura" : "incidentes");
  }
  /** Franja bajo las pestañas: deja claro si lo que se ve es real, ficticio o cargado a mano. */
  function pintarModo() {
    const bd = $("#modoBanda");
    if (!bd) return;
    const vv = V.vivo;
    const dom = (((vv.inventario || {}).ad || {}).resumen || {}).dominio;
    const fu = vv.estado ? vv.estado.fuentes : [];
    const n = fu.length, ok = fu.filter((f) => f.estado === "ok").length, ini = fu.filter((f) => f.estado === "iniciando").length, mal = fu.filter((f) => f.estado === "error");
    const volver = vv.conectado || est.modoPrevio === "vivo" ? ` <button class="btn peq" data-modo="vivo">Volver a los datos reales</button>` : "";
    let cls, html;
    if (BETA) {
      cls = est.modo === "demo" || !est.archivos.length ? "demo" : "archivos";
      html = est.modo === "demo" || !est.archivos.length
        ? `<i></i><b>SAURON BETA · DEMOSTRACIÓN CON DATOS FICTICIOS.</b> Ataque simulado a una empresa de ejemplo. Esta edición no se conecta a ninguna red real: los datos reales están en SAURON OFICIAL.`
        : `<i></i><b>SAURON BETA · ARCHIVOS CARGADOS A MANO (${est.archivos.length}).</b> Análisis de esos archivos en este equipo; no es monitoreo en vivo.`;
      bd.className = "modo-banda " + cls; bd.innerHTML = html; return;
    }
    if (!vv.intentado && est.modo !== "demo") { cls = "archivos"; html = `<i></i><b>Conectando con el servicio SAURON…</b>`; }
    else if (est.modo === "demo") { cls = "demo"; html = `<i></i><b>DEMOSTRACIÓN · DATOS FICTICIOS.</b> Ataque simulado a una empresa de ejemplo: nada de esto ocurrió en ${esc(dom || "tu red")}.${volver}`; }
    else if (est.modo === "archivos" && est.archivos.length) { cls = "archivos"; html = `<i></i><b>ARCHIVOS CARGADOS A MANO (${est.archivos.length}).</b> Es un análisis de esos archivos, no el monitoreo en vivo.${volver}`; }
    else if (est.modo === "vivo" && vv.conectado) { cls = "real"; html = `<i></i><b>DATOS REALES EN VIVO</b> · ${dom ? esc(dom) + " · " : ""}${ok}/${n} fuentes al día${ini ? ` (${ini} arrancando)` : ""}${mal.length ? ` · <span class="ojo">con error: ${esc(mal.map((f) => f.nombre).join(", "))}</span>` : ""} · último dato ${vv.ultimoSondeo ? hace(vv.ultimoSondeo) : "—"} · ventana de ${ventanaVivo()} h · servicio ${esc((vv.estado || {}).equipo || "")} ${esc((vv.estado || {}).version ? "v" + vv.estado.version : "")} · solo lectura${est.archivos.some((x) => !x.vivo) ? ` · <span class="ojo">además hay ${est.archivos.filter((x) => !x.vivo).length} archivo(s) cargados a mano mezclados</span>` : ""}`; }
    else if (est.modo === "vivo") { cls = "caido"; html = `<i></i><b>SIN CONEXIÓN CON EL SERVICIO.</b> Lo que ves son los últimos datos reales recibidos; reintentando cada pocos segundos.`; }
    else if (OFICIAL) { cls = "caido"; html = `<i></i><b>SIN CONEXIÓN CON EL SERVICIO SAURON.</b> Ábrela con el acceso directo SAURON OFICIAL de este equipo: el servicio arranca solo al iniciar sesión. Para una demostración usa SAURON BETA.`; }
    else { cls = "publica"; html = `<i></i><b>VERSIÓN DE DEMOSTRACIÓN SIN DATOS REALES.</b> Los datos reales solo aparecen en la app SAURON instalada, con su servicio corriendo en el equipo. Aquí puedes ver la demo o cargar registros a mano.`; }
    bd.className = "modo-banda " + cls;
    bd.innerHTML = html;
  }
  /** De qué regla Sigma viene una detección: nivel, autor, enlace y falsos positivos conocidos. */
  function htmlSigma(sg) {
    return `<div class="sigma-ficha"><div><span class="chip sigma">Sigma</span> <b>Regla de la comunidad</b> · nivel ${esc(V.sigma.NIVEL_ES[sg.nivel] || sg.nivel)}${sg.estado ? ` · ${esc(sg.estado === "stable" ? "estable" : sg.estado === "test" ? "en prueba" : sg.estado)}` : ""}${sg.fecha ? ` · ${esc(sg.fecha)}` : ""}
      · <a href="${esc(sg.url)}" target="_blank" rel="noopener">ver la regla ↗</a></div>
      ${sg.autor ? `<div class="muted">Autor: ${esc(sg.autor)}</div>` : ""}
      ${(sg.fp || []).length ? `<div class="muted">Falsos positivos conocidos: ${esc(sg.fp.join(" · "))}</div>` : ""}</div>`;
  }
  /** Panel En vivo: reglas Sigma cargadas, qué cubren y cuáles se dispararon. */
  function panelSigma() {
    const m = V.sigma && V.sigma.meta;
    if (!m) return "";
    const por = {};
    for (const r of V.sigma.reglas) por[r.o] = (por[r.o] || 0) + 1;
    const ORIG = { "win:security": "Seguridad de Windows", "win:system": "Sistema de Windows", "win:ps_script": "PowerShell", "win:windefend": "Defender",
      "win:process_creation": "Procesos", "win:powershell": "PowerShell (clásico)", linux: "Linux" };
    const disparadas = {};
    for (const d of est.detecciones) if (d.sigma) { const k = d.sigma.id; (disparadas[k] = disparadas[k] || { d, n: 0 }).n += d.eventos.length; }
    const top = Object.values(disparadas).sort((a, b) => b.d.sev - a.d.sev || b.n - a.n).slice(0, 6);
    const procesos = est.eventos.some((e) => e.win && Number(e.win.Id) === 4688);
    return `<div class="panel" style="margin-top:16px"><h3>Reglas de detección Sigma <span class="muted" style="font-weight:400;font-size:12.5px">· comunidad SigmaHQ · versión ${esc(m.version || "—")}</span><span style="flex:1"></span><a class="btn peq" href="https://github.com/SigmaHQ/sigma" target="_blank" rel="noopener">SigmaHQ ↗</a></h3>
      <div class="sigma-cab"><div class="sigma-num"><b>${m.activas.toLocaleString("es-CL")}</b><span>reglas activas</span></div>
        <div class="sigma-orig">${Object.entries(por).sort((a, b) => b[1] - a[1]).map(([k, n]) => `<span class="chip">${esc(ORIG[k] || k)} · ${n.toLocaleString("es-CL")}</span>`).join("")}</div></div>
      ${top.length ? `<div class="sigma-top">${top.map(({ d, n }) => `<div class="tl-item"><div class="h">${fmtHora(d.ts)}</div><div class="dot" style="background:var(--s${d.sev})"></div><div><div class="ti">${esc(d.sigma.titulo)}</div><div class="rs">${n} evento(s) · nivel ${esc(V.sigma.NIVEL_ES[d.sigma.nivel] || d.sigma.nivel)} · <a href="${esc(d.sigma.url)}" target="_blank" rel="noopener">regla ↗</a></div></div></div>`).join("")}</div>`
        : `<div class="vacio" style="padding:18px">Ninguna regla Sigma se disparó en la ventana actual.</div>`}
      ${!procesos && por["win:process_creation"] ? `<div class="sigma-nota">Las ${por["win:process_creation"].toLocaleString("es-CL")} reglas de <b>procesos</b> están cargadas, pero los DC casi no registran procesos. Se encienden con la auditoría de creación de procesos con línea de comandos (o Sysmon) en los servidores.</div>` : ""}</div>`;
  }

  function renderVivo() {
    const s = $("#t-vivo"), vv = V.vivo;
    if (est.modo !== "vivo" || !vv.estado) {
      s.innerHTML = `<div class="panel" style="max-width:920px;margin:20px auto"><h3>Monitoreo en tiempo real</h3><div class="pasos-vt">
        ${est.modo === "demo" && est.modoPrevio === "vivo" ? `<p>Estás viendo la demostración. <button class="btn pri" id="bVolverVivo">● Volver a en vivo</button></p>` :
        `<p>${esc(vv.error || "SAURON se conecta a su servicio colector para mirar la red en tiempo real.")}</p>
        <ol><li>Inicia el servicio en este equipo: doble clic en <code>SAURON.cmd</code> (o <code>python herramientas\\sauron_servicio.py</code>).</li>
        <li>Abre la consola en <code>http://127.0.0.1:8765</code> o instálala como aplicación (Edge → <i>Instalar SAURON</i>).</li></ol>
        <p><button class="btn pri" id="bProbarVivo">↻ Probar conexión</button></p>`}</div></div>`;
      const pv = $("#bProbarVivo"); if (pv) pv.onclick = () => V.vivo.conectar(cfgUsuario).then((ok) => (ok ? iniciarVivo() : (toast("No responde el servicio en este equipo"), renderVivo())));
      const vb = $("#bVolverVivo"); if (vb) vb.onclick = volverVivo;
      return;
    }
    const e = vv.estado;
    const ahora = Date.now();
    // actividad por minuto, última hora, apilada por fuente
    const fidDe = {}; est.archivos.forEach((a) => { if (a.vivo) fidDe[a.nombre] = a.fid; });
    const buckets = Array.from({ length: 60 }, () => ({}));
    for (let i = est.eventos.length - 1; i >= 0; i--) {
      const ev = est.eventos[i];
      const m = Math.floor((ahora - ev.ts) / 60000);
      if (m >= 60) break;
      if (m < 0) continue;
      const f = fidDe[ev.archivo] || "otro";
      buckets[59 - m][f] = (buckets[59 - m][f] || 0) + 1;
    }
    const maxB = Math.max(1, ...buckets.map((b) => Object.values(b).reduce((a, x) => a + x, 0)));
    const ultHora = buckets.reduce((a, b) => a + Object.values(b).reduce((x, y) => x + y, 0), 0);
    const incs = est.incidentes.slice(0, 6);
    const dets = [...est.detecciones].sort((a, b) => b.ts - a.ts).slice(0, 12);
    const ultimos = est.eventos.slice(-30).reverse();
    const ESTADO = { ok: ["ok", "operando"], error: ["err", "con error"], iniciando: ["ini", "iniciando"] };
    s.innerHTML = `
      <div class="vivo-cab"><span class="latido"></span><div><b>Monitoreando ${e.fuentes.length} fuentes en tiempo real</b>
        <div class="muted">Servicio en ${esc(e.equipo)} · ventana de ${ventanaVivo()} h · ${est.eventos.length.toLocaleString("es-CL")} eventos en análisis · ${ultHora.toLocaleString("es-CL")} en la última hora · recibido ${vv.ultimoSondeo ? hace(vv.ultimoSondeo) : "—"}</div></div>
        <div class="esp" style="flex:1"></div><span class="muted mono">${new Date().toLocaleTimeString("es-CL")}</span></div>
      <div class="fuentes-grid">${e.fuentes.map((f) => {
        const [c, txt] = ESTADO[f.estado] || ["ini", f.estado];
        return `<div class="fuente ${c}" style="--c:${COLOR_FUENTE[f.id] || "#a8a0a8"}"><div class="f-cab"><i></i><b>${esc(f.nombre)}</b><span class="esp" style="flex:1"></span><span class="f-n">${f.por_min}<small>/min</small></span></div>
          <div class="f-det">${esc(f.detalle || "")}</div>
          <div class="f-pie">${txt} · ${f.total.toLocaleString("es-CL")} registros · ${f.ultimo_ok ? "último OK " + hace(f.ultimo_ok * 1000) : "sin datos aún"}</div>
          ${f.error ? `<div class="err" style="font-size:12px;margin-top:4px">${esc(f.error)}</div>` : ""}</div>`;
      }).join("")}</div>
      <div class="dos" style="margin-top:16px">
        <div class="panel"><h3>Actividad por minuto · última hora</h3>
          <div class="barras">${buckets.map((b, i) => `<div class="col" title="hace ${59 - i} min: ${Object.entries(b).map(([k, v]) => `${V.vivo.NOMBRES[k] || k} ${v}`).join(", ") || "sin eventos"}">${Object.entries(b).map(([k, v]) => `<i style="height:${(v / maxB) * 100}%;background:${COLOR_FUENTE[k] || "#a8a0a8"}"></i>`).join("")}</div>`).join("")}</div>
          <div class="leyenda-f">${Object.entries(COLOR_FUENTE).filter(([k]) => e.fuentes.some((f) => f.id === k)).map(([k, c]) => `<span><i style="background:${c}"></i>${V.vivo.NOMBRES[k]}</span>`).join("")}</div></div>
        <div class="panel"><h3>Incidentes activos <span style="flex:1"></span><button class="btn peq" data-ir="incidentes">Ver todos</button></h3>
          ${incs.length ? incs.map((i) => `<div class="inc-mini" data-id="${esc(i.id)}">${V.anillo(i.score, i.banda.sev, 40)}<div><b>${esc(i.titulo)}</b><div class="muted" style="font-size:12px">${fmtFecha(i.ts).slice(11, 16)} → ${fmtFecha(i.tsFin).slice(11, 16)} · ${i.detecciones.length} det. · ${i.fuentes.map(esc).join(", ")}</div></div></div>`).join("")
          : `<div class="vacio" style="padding:30px">Sin incidentes en la ventana actual.</div>`}</div>
      </div>
      ${(() => { // alertas de la ANCI que nos afectan
        const c = anci(); if (!c) return "";
        const pend = anciPendientes(c).slice(0, 4);
        return `<div class="panel" style="margin-top:16px"><h3>Alertas de la ANCI que nos afectan <span class="muted" style="font-weight:400;font-size:12.5px">· últimos 30 días, sin cerrar</span><span style="flex:1"></span><button class="btn peq" data-ir="anci">Ver todas</button></h3>
          ${pend.length ? pend.map((a) => `<div class="inc-mini" data-anci="${esc(a.cod)}">${chipCVSS(a.cvss) || '<span class="chip">s/CVSS</span>'}<div><b>${esc(a.cod)} · ${esc(a.titulo)}</b><div class="muted" style="font-size:12px">${(a.kev || []).length ? '<b style="color:#ff9fa8">explotada activamente</b> · ' : ""}${fechaCorta(a.ts)} · nos afecta: ${esc(a.afecta.map((x) => `${x.tec} (${x.n})`).join(", "))} · ${esc(estAnci(a.cod))}</div></div></div>`).join("")
            : `<div class="vacio" style="padding:24px">Ninguna alerta pendiente que nos afecte. Última lectura del CSIRT ${hace(c.leido * 1000)}.</div>`}</div>`;
      })()}
      ${panelSigma()}
      <div class="dos" style="margin-top:16px">
        <div class="panel"><h3>Últimas detecciones</h3>${dets.length ? `<div class="tl">${dets.map((d) => `<div class="tl-item"><div class="h">${fmtHora(d.ts)}</div><div class="dot" style="background:var(--s${d.sev})"></div><div><div class="ti">${esc(d.titulo)}</div><div class="rs">${esc(d.resumen).slice(0, 180)}</div></div></div>`).join("")}</div>` : `<div class="vacio" style="padding:30px">Sin detecciones todavía.</div>`}</div>
        <div class="panel"><h3>Eventos recientes</h3><div class="ticker">${ultimos.map((x) => `<div class="tk"><span class="mono dim">${fmtHora(x.ts)}</span><span class="chip">${esc(x.fuente)}</span><span class="${x.accion === "falla" || x.accion === "bloqueo" ? "err" : ""}">${esc(x.tipo)}${x.accion && x.accion !== "info" ? " · " + esc(x.accion) : ""}</span><span>${esc(x.usuario || "")}</span><span class="mono dim">${esc(x.srcip || x.srcHost || "")}${x.dstip ? " → " + esc(x.dstip) : ""}</span><span class="dim tk-d">${esc(x.detalle).slice(0, 90)}</span></div>`).join("")}</div></div>
      </div>`;
    $$("[data-ir]", s).forEach((b) => (b.onclick = () => irTab(b.dataset.ir)));
    $$(".inc-mini", s).forEach((c) => (c.onclick = () => { if (c.dataset.anci) return irAlertaAnci(c.dataset.anci); est.sel = c.dataset.id; irTab("incidentes"); }));
  }
  // ------------------------------------------------------------------ postura
  function notaPostura(hall) {
    // Cada hallazgo descuenta un porcentaje de lo que queda: la nota baja con cada problema pero nunca llega a cero por acumulación
    const peso = { 4: 0.10, 3: 0.06, 2: 0.03, 1: 0.01 };
    return Math.round(100 * hall.reduce((a, h) => a * (1 - (peso[h.sev] || 0)), 1));
  }
  // ------------------------------------------------------------------ plan de mejora de la postura
  const simPostura = new Set();
  const PLAN = [ // [patrón del título, quién lo resuelve, esfuerzo]
    [/deshabilitadas siguen|marca de administrador residual|sin uso hace|sin iniciar sesión|nunca han iniciado|sin conectarse/i, "TI (AD)", "Rápido"],
    [/administradores globales|invitados/i, "Admin. global de Entra", "Rápido"],
    [/acceso delegado/i, "Admin. global de Entra", "Medio"],
    [/SPN|kerberoasting|krbtgt|cuentas de equipo en Admins|cuentas habilitadas en Admins|misma contraseña|largo mínimo|nunca vence|no bloquea|preautenticación|PASSWD_NOTREQD/i, "TI (AD)", "Ventana coordinada"],
    [/permisos de aplicación|credencial/i, "TI + dueño de cada integración", "Ventana coordinada"],
    [/Windows (10|7|8|Server)/i, "TI (renovación)", "Proyecto"],
    [/Bitdefender|sin agente/i, "TI (despliegue)", "Medio"],
  ];
  const planDe = (h) => (PLAN.find(([re]) => re.test(h.titulo)) || [null, "TI", "Medio"]).slice(1);
  const claveH = (h) => `${h.origen}|${h.titulo.replace(/^\d+\s*/, "")}`;
  function graficoPostura(hist) {
    if (hist.length < 2) return "";
    const W = 320, Hh = 70, xs = (i) => 8 + (i * (W - 40)) / (hist.length - 1), ys = (v) => 6 + (Hh - 18) * (1 - v / 100);
    const pts = hist.map((x, i) => `${xs(i).toFixed(1)},${ys(x[1]).toFixed(1)}`).join(" ");
    const u = hist[hist.length - 1];
    return `<svg viewBox="0 0 ${W} ${Hh}" width="${W}" height="${Hh}" role="img" aria-label="Evolución de la postura: de ${hist[0][1]} a ${u[1]}">
      <line x1="8" x2="${W - 32}" y1="${ys(50)}" y2="${ys(50)}" stroke="#3a1c21" stroke-dasharray="3 3"/><polyline points="${pts}" fill="none" stroke="#f2777f" stroke-width="2"/>
      <circle cx="${xs(hist.length - 1)}" cy="${ys(u[1])}" r="4" fill="#f2777f" stroke="#160d0f" stroke-width="2"/>
      <text x="${xs(hist.length - 1) + 8}" y="${ys(u[1]) + 4}" font-size="12" fill="#f3eaea" font-family="IBM Plex Mono, monospace">${u[1]}</text>
      <text x="8" y="${Hh - 2}" font-size="10" fill="#a98d91" font-family="IBM Plex Mono, monospace">${esc(hist[0][0].slice(5))}</text></svg>`;
  }
  function panelPlan(hall, nota, inv) {
    const filas = hall.map((h) => ({ h, sube: notaPostura(hall.filter((x) => x !== h)) - nota, plan: planDe(h), k: claveH(h) }))
      .filter((f) => f.sube > 0 || f.h.sev >= 2).sort((a, b) => b.sube - a.sube || b.h.sev - a.h.sev);
    const marcados = hall.filter((h) => simPostura.has(claveH(h)));
    const proy = notaPostura(hall.filter((h) => !simPostura.has(claveH(h))));
    const rapidos = filas.filter((f) => f.plan[1] === "Rápido");
    const notaRapidos = notaPostura(hall.filter((h) => !rapidos.some((f) => f.h === h)));
    const graf = graficoPostura(((inv.postura || {}).hist || []).slice(-60));
    const cifra = (v, l, color) => `<div><div class="muted" style="font-size:12px">${l}</div><div style="font:400 46px/1 var(--digitos);color:${color}">${v}</div></div>`;
    return `<div class="panel" style="margin-top:16px"><h3>Plan de mejora</h3>
      <div style="display:flex;flex-wrap:wrap;gap:18px 36px;align-items:center;padding:4px 16px 12px">
        ${cifra(nota, "Nota actual", "#f3eaea")}${cifra(notaRapidos, `Solo con los rápidos (${rapidos.length})`, "#e8a06b")}${cifra(proy, `Con lo marcado abajo (${marcados.length})`, "#8cc7a8")}
        <div style="flex:1"></div>
        <div>${graf ? `<div class="muted" style="font-size:12px">Evolución diaria</div>${graf}` : `<div class="muted" style="font-size:12px">La evolución diaria se empieza a dibujar mañana.</div>`}</div>
      </div>
      <table class="t"><thead><tr><th style="width:58px">Simular</th><th style="width:60px">Sube</th><th>Hallazgo</th><th>Quién</th><th>Esfuerzo</th></tr></thead><tbody>
      ${filas.map((f) => `<tr><td><input type="checkbox" data-sim="${esc(f.k)}" ${simPostura.has(f.k) ? "checked" : ""} aria-label="Simular que se corrige: ${esc(f.h.titulo)}"></td>
        <td style="font:400 22px/1 var(--digitos);color:${f.sube >= 3 ? "#ff6b75" : f.sube >= 2 ? "#e8a06b" : "#c9adb0"}">+${f.sube}</td>
        <td><span class="chip s${f.h.sev}">${V.SEV[f.h.sev]}</span> ${esc(f.h.titulo)}<div class="muted" style="font-size:12px">${esc(f.h.accion)}</div></td>
        <td style="font-size:12.5px">${esc(f.plan[0])}</td><td style="font-size:12.5px">${esc(f.plan[1])}</td></tr>`).join("")}
      </tbody></table>
      <div class="muted" style="font-size:12px;padding:8px 16px 14px">Cada hallazgo resta un porcentaje de lo que queda según su gravedad, así que el orden en que se corrijan no cambia la nota final. Las marcas de «Simular» no cambian nada real.</div></div>`;
  }
  // ================================================================== cobertura de Bitdefender (Postura)
  const cobUI = { filtro: "faltan", q: "" };
  const COB_ETQ = { desconocido: ["Sin Bitdefender", "s4"], sin_agente: ["Agente ausente o sin reportar", "s3"], verificar: ["Por verificar", "s2"], protegido: ["Protegido", "s1"] };
  const COB_F = {
    faltan: (x) => x.estado === "desconocido" || x.estado === "sin_agente", desconocido: (x) => x.estado === "desconocido", sin_agente: (x) => x.estado === "sin_agente",
    verificar: (x) => x.estado === "verificar",
    servidores: (x) => (x.estado === "desconocido" || x.estado === "sin_agente") && x.tipo === "servidor", red: (x) => (x.estado === "desconocido" || x.estado === "sin_agente") && x.fuentes.includes("Red (DHCP)"),
    protegido: (x) => x.estado === "protegido", todos: () => true,
  };
  // Cómo se le instala Bitdefender a cada equipo sin protección (lo calcula el servidor; SAURON no instala)
  const COB_RUTA = {
    dominio: ["En el dominio", "GPO de instalación (MSI de GravityZone) o tarea «Instalar» desde GravityZone"],
    servidor: ["Servidor", "Manual, en una ventana coordinada con TI"],
    entra: ["Solo Entra ID", "Fuera del dominio: Intune o instalación manual con el kit"],
    macos: ["macOS", "Kit de macOS de GravityZone"],
    red: ["Solo visto en la red", "Identificar al dueño e instalar a mano"],
  };
  function panelCobertura(bd) {
    const c = bd.cobertura;
    if (!c) return "";
    const r = c.resumen || {};
    const q = cobUI.q.trim().toLowerCase();
    const filas = c.equipos.filter(COB_F[cobUI.filtro] || COB_F.faltan).filter((x) => !q || [x.nombre, x.ip, x.so, x.mac].join(" ").toLowerCase().includes(q));
    const n = (k) => c.equipos.filter(COB_F[k]).length;
    const botones = [["faltan", "Sin protección"], ["desconocido", "Sin Bitdefender"], ["sin_agente", "Agente ausente o sin reportar"], ["servidores", "Servidores"], ["red", "Conectados ahora"], ["verificar", "Por verificar"], ["protegido", "Protegidos"], ["todos", "Todos"]];
    return `<div class="panel" id="panelCob" style="margin-top:16px"><h3>Cobertura de Bitdefender <span class="muted" style="font-weight:400;font-size:12.5px">· computadores activos en los últimos ${c.dias} días según AD, Entra ID y la red, cruzados con GravityZone</span></h3>
      <div class="cob-kpis">
        <div><b>${r.porcentaje ?? "—"}%</b><span>cobertura</span></div><div><b>${r.protegidos ?? 0}</b><span>protegidos de ${r.activos ?? 0}</span></div>
        <div class="${r.sin_bitdefender ? "mal" : ""}"><b>${r.sin_bitdefender ?? 0}</b><span>sin Bitdefender</span></div>
        <div class="${r.servidores_sin ? "mal" : ""}"><b>${r.servidores_sin ?? 0}</b><span>servidores sin Bitdefender</span></div>
        <div class="${r.en_red_ahora ? "mal" : ""}"><b>${r.en_red_ahora ?? 0}</b><span>sin protección conectados ahora</span></div>
      </div>
      ${r.rutas && Object.keys(r.rutas).length ? `<div class="cob-plan"><b>Plan de instalación</b>${Object.entries(COB_RUTA).filter(([k]) => r.rutas[k]).map(([k, [t, d]]) =>
        `<div><span class="chip ${k === "servidor" ? "s3" : ""}">${r.rutas[k]}</span> <b>${t}</b> <span class="muted">· ${d}</span></div>`).join("")}</div>` : ""}
      <div class="hist-filtros" style="align-items:center">${botones.map(([k, l]) => `<button class="btn peq ${cobUI.filtro === k ? "pri" : ""}" data-cob="${k}">${l} · ${n(k)}</button>`).join("")}
        <input id="cobQ" placeholder="Buscar equipo, IP o MAC…" value="${esc(cobUI.q)}" style="flex:1;min-width:180px;background:var(--bg2);border:1px solid var(--line2);border-radius:8px;padding:6px 10px">
        <button class="btn peq" id="cobCsv">⬇ CSV</button></div>
      <div class="hist-tabla"><table class="t"><thead><tr><th>Equipo</th><th>Estado</th><th>Dónde aparece</th><th>Última actividad</th><th>IP · MAC</th><th>Sistema</th></tr></thead><tbody>
        ${filas.slice(0, 500).map((x) => `<tr><td><span class="fg-link mono" ${fgAttr("host", x.nombre.toLowerCase())}><b>${esc(x.nombre)}</b></span>${x.tipo === "servidor" ? ' <span class="chip s3">servidor</span>' : ""}</td>
          <td><span class="chip ${COB_ETQ[x.estado][1]}">${COB_ETQ[x.estado][0]}</span><div class="muted" style="font-size:11.5px;margin-top:3px">${esc(x.nota || "")}</div>${x.ruta && COB_RUTA[x.ruta] ? `<div style="font-size:11.5px;margin-top:3px">Instalar: ${esc(COB_RUTA[x.ruta][1])}</div>` : ""}</td>
          <td>${x.fuentes.map((f) => `<span class="chip" style="margin:0 4px 4px 0">${esc(f)}</span>`).join("")}</td>
          <td class="mono" style="white-space:nowrap">${x.ultimo ? fmtFecha(x.ultimo * 1000).slice(0, 10) : "—"}${x.fuentes.includes("Red (DHCP)") ? '<br><span class="punto-vivo"></span><span class="muted">en la red ahora</span>' : ""}</td>
          <td class="mono" style="font-size:12px">${esc(x.ip || "—")}${x.mac ? `<br><span class="muted">${esc(x.mac)}</span>` : ""}</td><td style="font-size:12px">${esc(x.so || "—")}</td></tr>`).join("") || `<tr><td colspan="6" class="muted">Nada en este filtro.${cobUI.filtro === "faltan" ? " Todos los computadores activos tienen Bitdefender." : ""}</td></tr>`}
      </tbody></table></div>
      <div class="muted" style="padding:10px 16px 14px;font-size:12px">«Sin Bitdefender» es lo más riesgoso: muchos de esos equipos ni siquiera aparecen en la consola de GravityZone. Para los dudosos, SAURON pregunta a GravityZone cuándo reportó el agente por última vez (más de 7 días sin reportar = sin protección efectiva). Los equipos personales registrados en Entra ID (${c.personales || 0}) no se cuentan. Un equipo que ya no existe sale de esta lista al deshabilitarlo en el AD.</div>
    </div>`;
  }
  function enlazarCobertura(bd) {
    $$("[data-cob]").forEach((b) => (b.onclick = () => { cobUI.filtro = b.dataset.cob; renderPostura(); const p = $("#panelCob"); if (p) p.scrollIntoView({ block: "start" }); }));
    const qi = $("#cobQ");
    let tq;
    if (qi) qi.oninput = (e) => { clearTimeout(tq); tq = setTimeout(() => { cobUI.q = e.target.value; const pos = e.target.selectionStart; renderPostura(); const n = $("#cobQ"); n.focus(); n.setSelectionRange(pos, pos); }, 250); };
    const b = $("#cobCsv");
    if (b) b.onclick = () => {
      const c = bd.cobertura;
      const csv = (f) => f.map((r) => r.map((x) => `"${String(x == null ? "" : x).replace(/"/g, '""')}"`).join(";")).join("\r\n");
      const filas = c.equipos.map((x) => [x.nombre, x.tipo, COB_ETQ[x.estado][0], x.nota, x.ruta && COB_RUTA[x.ruta] ? COB_RUTA[x.ruta][1] : "", x.fuentes.join(", "), x.ultimo ? fmtFecha(x.ultimo * 1000) : "", x.ip, x.mac, x.so]);
      descargar(`SAURON-cobertura-bitdefender-${new Date().toISOString().slice(0, 10)}.csv`, "\ufeff" + csv([["Equipo", "Tipo", "Estado", "Detalle", "Cómo instalar", "Dónde aparece", "Última actividad", "IP", "MAC", "Sistema"], ...filas]), "text/csv;charset=utf-8");
    };
  }
  function renderPostura() {
    const s = $("#t-postura"), inv = V.vivo.inventario;
    if (!inv || !Object.keys(inv).length) {
      s.innerHTML = `<div class="vacio">${est.modo === "vivo" ? "Leyendo el inventario del AD, Entra ID y Bitdefender… (la primera lectura toma unos segundos)" : "La postura se calcula con el servicio en vivo conectado al AD, Entra ID y Bitdefender."}</div>`;
      return;
    }
    const ad = inv.ad || {}, en = inv.entra || {}, bd = inv.bitdefender || {};
    const ra = ad.resumen || {}, re = en.resumen || {}, rb = bd.resumen || {};
    const hall = [...(ad.hallazgos || []), ...(en.hallazgos || []), ...(bd.hallazgos || [])].sort((a, b) => b.sev - a.sev || b.n - a.n);
    const nota = notaPostura(hall);
    const sevNota = nota >= 80 ? 1 : nota >= 60 ? 2 : nota >= 40 ? 3 : 4;
    const kpi = (v, l, cls = "") => `<div class="kpi ${cls}"><div class="v">${v}</div><div class="l">${l}</div></div>`;
    s.innerHTML = `
      <div class="postura-cab panel"><div>${V.anillo(nota, sevNota, 96)}</div><div><h2 style="margin:0 0 6px">Postura de seguridad: ${nota}/100</h2>
        <div class="muted">Calculada sobre ${hall.length} hallazgos del Active Directory, Entra ID y Bitdefender. Cada hallazgo resta según su gravedad; corregirlos sube la nota.</div>
        <div class="muted" style="font-size:12px;margin-top:6px">Leído: AD ${ad.leido ? hace(ad.leido * 1000) : "—"} · Entra ID ${en.leido ? hace(en.leido * 1000) : "—"} · Bitdefender ${bd.leido ? hace(bd.leido * 1000) : "—"}</div></div></div>
      <div class="kpis" style="margin-top:16px">
        ${kpi(`${ra.habilitados ?? "—"}<span class="kpi-s"> / ${ra.usuarios ?? "—"}</span>`, `cuentas habilitadas en el AD (${esc(ra.dominio || "")})`)}
        ${kpi(ra.privilegiados ?? "—", "cuentas con privilegios en el AD", ra.privilegiados > 10 ? "alerta" : "")}
        ${kpi(`${ra.equipos_habilitados ?? "—"}`, `equipos en el dominio · ${(ra.dcs || []).length} DC · ${ra.gpos ?? "—"} GPO`)}
        ${kpi(`${re.admins_globales ?? "—"}`, `administradores globales en Entra ID (${re.cuentas ?? "—"} cuentas, ${re.invitados ?? "—"} invitados)`, re.admins_globales > 4 ? "alerta" : "")}
        ${rb.cobertura ? kpi(`${rb.cobertura.protegidos}<span class="kpi-s"> / ${rb.cobertura.activos}</span>`, `computadores activos con Bitdefender${rb.cobertura.sin_bitdefender ? ` · <b style="color:var(--s4)">${rb.cobertura.sin_bitdefender} sin protección</b>` : ""}`, rb.cobertura.sin_bitdefender ? "alerta" : "")
          : kpi(`${rb.protegidos ?? "—"}<span class="kpi-s"> / ${rb.equipos ?? "—"}</span>`, `equipos protegidos por Bitdefender${rb.sin_agente ? ` · ${rb.sin_agente} sin agente` : ""}`)}
      </div>
      ${panelPlan(hall, nota, inv)}
      ${panelCobertura(bd)}
      <div class="panel" style="margin-top:16px"><h3>Hallazgos priorizados</h3>
        ${hall.map((h) => `<div class="hallazgo s${h.sev}"><div class="h-cab"><span class="chip s${h.sev}">${V.SEV[h.sev]}</span><span class="chip">${esc(h.origen)}</span><b>${esc(h.titulo)}</b></div>
          <div class="h-det">${esc(h.detalle)}</div><div class="h-acc"><b>Qué hacer:</b> ${esc(h.accion)}</div>
          ${h.objetos && h.objetos.length ? `<details><summary>Ver ${h.n} afectado(s)</summary><div class="objs">${h.objetos.map((o) => { const t0 = String(o).split(" ")[0].replace(/:$/, ""); const t = h.tipo === "equipos" ? "host" : h.tipo === "cuentas" || t0.includes("@") ? "usuario" : null; return t ? `<span class="fg-link" ${fgAttr(t, t0.toLowerCase())}>${esc(o)}</span>` : `<span>${esc(o)}</span>`; }).join("")}${h.n > h.objetos.length ? `<span class="dim">… y ${h.n - h.objetos.length} más</span>` : ""}</div></details>` : ""}</div>`).join("")}
      </div>
      <div class="dos" style="margin-top:16px">
        <div class="panel"><h3>Grupos privilegiados del AD</h3><table class="t"><thead><tr><th>Grupo</th><th>Miembros</th><th></th></tr></thead><tbody>
          ${(ad.grupos || []).map((g) => `<tr><td>${esc(g.nombre)}${g.privilegiado ? "" : ' <span class="dim">(vigilado)</span>'}</td><td><b>${g.miembros.length}</b></td><td>${g.miembros.length ? `<details><summary class="muted">ver</summary><div class="objs">${g.miembros.map((m) => `<span class="fg-link" ${fgAttr(m.endsWith("$") ? "host" : "usuario", m.replace(/\$$/, "").toLowerCase())}>${esc(m)}</span>`).join("")}</div></details>` : ""}</td></tr>`).join("")}</tbody></table></div>
        <div class="panel"><h3>Roles con miembros en Entra ID</h3><table class="t"><thead><tr><th>Rol</th><th>Miembros</th><th></th></tr></thead><tbody>
          ${(en.roles || []).map((r) => `<tr><td>${esc(r.nombre)}</td><td><b>${r.miembros.length}</b></td><td><details><summary class="muted">ver</summary><div class="objs">${r.miembros.map((m) => `<span class="fg-link" ${fgAttr("usuario", m.toLowerCase())}>${esc(m)}</span>`).join("")}</div></details></td></tr>`).join("")}</tbody></table></div>
      </div>
      <div class="panel" style="margin-top:16px"><h3>Sistemas operativos con Bitdefender</h3><div class="ents">${(rb.sistemas || []).map(([so, n]) => `<span class="chip">${esc(so)} · <b>${n}</b></span>`).join("")}</div>
        <div class="muted" style="padding:0 16px 14px;font-size:12.5px">Política de contraseñas del dominio: largo mínimo ${ra.politica ? ra.politica.largo_min : "—"}, bloqueo tras ${ra.politica ? ra.politica.umbral_bloqueo : "—"} intentos, historial de ${ra.politica ? ra.politica.historial : "—"}, vigencia ${ra.politica ? ra.politica.vigencia_dias : "—"} días.</div></div>`;
    enlazarCobertura(bd);
    $$("[data-sim]", s).forEach((c) => (c.onchange = () => { if (c.checked) simPostura.add(c.dataset.sim); else simPostura.delete(c.dataset.sim); renderPostura(); }));
  }

  // ================================================================== presentación guiada
  const fmtN = (n) => n.toLocaleString("es-CL");
  const incN = (n) => est.incidentes[n];
  function elegirInc(n) { const i = incN(n); if (i) { est.sel = i.id; irTab("incidentes"); } return i; }
  const panelDe = (sel) => { const e = $(sel); return e ? e.closest(".panel") || e : null; };
  const TOUR = [
    { t: "De miles de líneas a una historia", go: () => irTab("evidencias"), sel: () => $(".kpis"),
      x: () => `Cargamos ${est.archivos.length} archivos de un ataque simulado: ${fmtN(est.eventos.length)} eventos del firewall, del dominio Windows, de un servidor Linux, de Entra ID, de Microsoft 365 y del antivirus. Revisados por separado no muestran un ataque que salta de un sistema a otro. SAURON los junta y cuenta la historia.` },
    { t: "Cadena de custodia", go: () => irTab("evidencias"), sel: () => panelDe("#t-evidencias table"),
      x: "SAURON reconoce solo el formato de cada archivo y calcula su huella SHA-256. La página no puede conectarse a internet y nunca modifica los originales, así que la evidencia sirve para una investigación o una auditoría." },
    { t: "Los agentes de detección", go: () => irTab("flujo"), sel: () => panelDe("#sankey"),
      x: "A la izquierda, las fuentes de evidencia; al centro, 10 agentes especializados que revisan cada evento; a la derecha, los incidentes correlacionados. El grosor de cada banda es la cantidad de hallazgos. Pasa el mouse por un nodo para seguir su recorrido." },
    { t: "Qué busca cada agente", go: () => irTab("flujo"), sel: () => $(".agentes"),
      x: "Fuerza bruta y password spraying, accesos desde el extranjero o fuera de horario, escaneos de red, cuentas nuevas y altas en grupos de administradores, movimiento lateral, robo de datos, comunicación con servidores del atacante, indicadores de compromiso, reputación en VirusTotal y reglas propias escritas en español simple." },
    { t: "Mapa MITRE ATT&CK", go: () => irTab("flujo"), sel: () => $(".mitre"),
      x: "Cada hallazgo se clasifica con MITRE ATT&CK, el estándar mundial para describir ataques. Aquí se ve en qué etapas hubo actividad: en este caso casi la cadena completa, desde robar credenciales hasta sacar datos." },
    { t: "Incidentes priorizados", go: () => elegirInc(0), sel: () => $("#lista"),
      x: () => `De ${fmtN(est.eventos.length)} eventos quedan ${est.incidentes.length} incidentes ordenados por puntaje. ${est.incidentes.filter((i) => i.banda.sev >= 3).length} son críticos; el resto es ruido de bajo riesgo que no quita tiempo.` },
    { t: "¿Por qué 100 puntos?", go: () => elegirInc(0), sel: () => $(".det-cab"),
      x: "El puntaje no es una caja negra: suma la severidad de los hallazgos, cuántas etapas del ataque se observan, cuántas fuentes independientes coinciden y si hay evidencia de que el atacante logró entrar. Cada parte se muestra a la derecha." },
    { t: "La película del ataque", go: () => { const i = elegirInc(0); rep.vel = 2; $("#selVel").value = "2"; reproducir(i); }, sel: () => $(".repro"),
      x: "SAURON reproduce el ataque en orden: password spraying contra la VPN, entrada con la cuenta tecnico.faena, barrido de la red interna, fuerza bruta al dominio, robo de la cuenta svc_backup, cuenta nueva en Domain Admins, malware, comunicación con el atacante, 1,1 GB enviados afuera y borrado de los registros." },
    { t: "Paciente cero y origen", go: () => { elegirInc(0); }, sel: () => $(".lienzo"),
      x: () => { const i = incN(0); return `El nodo P0 es la primera identidad interna comprometida (${i.p0 ? i.p0.v : "—"}) y ORIGEN es la IP externa donde empezó todo (${i.origen ? i.origen.v : "—"}). Así se sabe qué contener primero: esa cuenta, esa IP y los equipos que tocó. Los nodos se pueden arrastrar.`; } },
    { t: "Evidencia original en cada paso", go: () => { elegirInc(0); const it = $('#tl .tl-item[data-i="1"]'); if (it) it.click(); }, sel: () => $('#tl .tl-item[data-i="1"]'),
      x: "Cada paso de la línea de tiempo trae su técnica MITRE y las líneas exactas del registro original, con archivo y número de línea, para verificarlo sin depender de la herramienta." },
    { t: "Reputación en VirusTotal, en forma continua", go: () => irTab("vt"), sel: () => $("#t-vt .kpis"),
      x: "SAURON consulta en VirusTotal las IP, dominios y archivos de la evidencia, partiendo por los incidentes más graves. Lo que resulta malicioso entra como un hallazgo más y sube el puntaje. La key queda en un puente local y a internet solo salen indicadores, nunca los registros. (En la demo, los resultados son simulados.)" },
    { t: "Otro ataque: robo de una cuenta de Microsoft 365", go: () => { const i = elegirInc(1); rep.vel = 1; reproducir(i); }, sel: () => $(".repro"),
      x: "Bombardeo de solicitudes MFA contra la cuenta recepcion hasta que la persona aprobó una, acceso desde Estados Unidos y una regla oculta que reenvía su correo a una dirección externa. Es uno de los ataques más comunes hoy, y aquí se ve completo en segundos." },
    { t: "Triage y protección de datos", go: () => elegirInc(1), sel: () => panelDe(".triage"),
      x: "Cada incidente lleva estado, responsable y notas. Si pudo afectar datos personales, SAURON lo marca y recuerda evaluar con el encargado de protección de datos la notificación que exige la Ley 21.719." },
    { t: "Informe en un clic", go: () => elegirInc(0), sel: () => $("#bInforme"),
      x: "Un clic genera el informe del incidente: puntaje, historia, grafo, línea de tiempo, entidades y huellas SHA-256 de la evidencia. Sirve para la gerencia, un comité o un auditor." },
    { t: "Un buscador para todo", go: () => { irTab("incidentes"); $("#qG").value = "svc_backup"; busq.q = "svc_backup"; busq.sel = 0; busq.dir = []; pintarBusqueda(); }, sel: () => $("#qRes"),
      x: "Ctrl+K (o /) busca en todo a la vez: cuentas, equipos, direcciones IP, incidentes, hallazgos y eventos. Cada resultado abre su ficha completa: quién es en el Active Directory, qué PC usa, en qué incidentes aparece y todo lo que hizo en el dominio, en los servidores y en el Linux. Aquí, la cuenta svc_backup." },
    { t: "Esto no es solo una demo: la red en vivo", vivo: true, go: () => { if (V.vivo.conectado || est.modoPrevio === "vivo") { volverVivoDesdeTour(); } else irTab("vivo"); }, sel: () => $(".fuentes-grid") || $("#t-vivo .panel"),
      x: () => V.vivo.conectado ? "SAURON está leyendo ahora mismo el FortiGate, los controladores de dominio, el Active Directory, los servidores Linux, Bitdefender y Entra ID, en solo lectura. Los nombres de las personas quedan ocultos para proyectar (botón ◐ Privacidad)." : "Con el servicio SAURON corriendo en la red, esta vista muestra en tiempo real el FortiGate, los controladores de dominio, el AD, los servidores Linux, Bitdefender y Entra ID." },
    { t: "Alertas de la ANCI, cruzadas con lo que tenemos", vivo: true, go: () => irTab("anci"), sel: () => $(".anci-cuerpo") || $("#t-anci .vacio"),
      x: "Cada vez que el CSIRT Nacional publica una vulnerabilidad, SAURON la lee sola y la compara con nuestro inventario real: las versiones de Windows del Active Directory, el FortiOS del firewall, el software instalado en cada servidor Linux, Bitdefender y Microsoft 365. Responde la pregunta que importa: ¿nos afecta y a qué equipos? Si nos afecta, avisa en pantalla y queda pendiente hasta que se marque como parchada." },
    { t: "Postura: cómo estamos hoy", vivo: true, go: () => irTab("postura"), sel: () => $(".postura-cab") || $("#t-postura .vacio"),
      x: "La postura revisa el Active Directory, Entra ID y Bitdefender buscando lo que un atacante aprovecharía: administradores de más, claves que no vencen, cuentas olvidadas, sistemas sin soporte. Cada hallazgo trae qué hacer, y la nota sube a medida que se corrigen." },
    { t: "Sin servidores, sin licencias, sin sacar datos", vivo: true, go: () => irTab("evidencias"), sel: () => $(".zona"),
      x: "SAURON corre en un equipo de la red, lee todo en solo lectura y no saca datos fuera. Siguiente paso: dejar el servicio en un servidor 24/7 y conectar el syslog del FortiGate para ver el 100 % del tráfico. Siguiente paso: cargar registros reales de la red, ajustar los umbrales a lo normal en la empresa y usarlo en cada revisión de incidentes." },
  ];
  if (BETA) TOUR.splice(0, TOUR.length, ...TOUR.filter((p) => !p.vivo), {
    t: "Fin de la demostración", go: () => elegirInc(0), sel: () => $(".det-cab") || $("#t-incidentes"),
    x: "Todo lo que viste fue un ataque simulado con datos ficticios. En la operación real, SAURON OFICIAL hace lo mismo en vivo con los registros del firewall, de los controladores de dominio, de los servidores Linux, del antivirus y de Microsoft 365, más la postura del Active Directory y las alertas del CSIRT Nacional: en solo lectura y sin sacar datos de la red." });
  let tourI = -1;
  function reaplicarFoco() {
    const p = TOUR[tourI];
    const e = p && p.sel && p.sel();
    if (e && !e.classList.contains("foco")) { $$(".foco").forEach((x) => x.classList.remove("foco")); e.classList.add("foco"); }
  }
  function focoEn(e) {
    $$(".foco").forEach((x) => x.classList.remove("foco"));
    if (!e) return;
    e.classList.add("foco");
    // centrar el elemento en el espacio libre entre la cabecera y el panel del tour
    const cab = $("header.top").getBoundingClientRect().height;
    const tour = $("#tour").classList.contains("oculto") ? 0 : $("#tour").getBoundingClientRect().height;
    const libre = window.innerHeight - cab - tour;
    const r = e.getBoundingClientRect();
    const y = window.scrollY + r.top - cab - Math.max(12, (libre - r.height) / 2);
    window.scrollTo({ top: Math.max(0, y), behavior: "smooth" });
  }
  async function tourIr(i) {
    if (i < 0 || i >= TOUR.length) return;
    tourI = i;
    const p = TOUR[i];
    detener(); cerrarBusqueda(true); if (fg.e) cerrarFichaGlobal();
    if (!est.esDemo && !p.vivo) {
      await cargarDemo();
      // esperar los resultados simulados de VirusTotal para que no reinicien la reproducción a mitad de un paso
      for (let k = 0; k < 60 && (V.vt.cola.length || V.vt.enCurso); k++) await new Promise((r) => setTimeout(r, 100));
      clearTimeout(tmVT); analizar();
    }
    if (p.go) p.go();
    await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
    $("#tourN").textContent = `Paso ${i + 1} de ${TOUR.length}`;
    $("#tourT").textContent = p.t;
    $("#tourX").textContent = typeof p.x === "function" ? p.x() : p.x;
    $("#tourDots").innerHTML = TOUR.map((_, k) => `<i class="${k === i ? "on" : ""}" data-k="${k}" title="${esc(TOUR[k].t)}"></i>`).join("");
    $$("#tourDots i").forEach((d) => (d.onclick = () => tourIr(Number(d.dataset.k))));
    $("#tourAnt").disabled = i === 0;
    $("#tourSig").textContent = i === TOUR.length - 1 ? "Terminar ✓" : "Siguiente ▶";
    focoEn(p.sel && p.sel());
  }
  function tourIniciar(k) { document.body.classList.add("en-tour"); $("#tour").classList.remove("oculto"); tourIr(typeof k === "number" ? k : 0); }
  function tourSalir(sinVolver) {
    tourI = -1; document.body.classList.remove("en-tour"); $("#tour").classList.add("oculto"); focoEn(null); detener();
    if (!sinVolver && est.modo === "demo" && est.modoPrevio === "vivo") volverVivo();
  }
  function volverVivoDesdeTour() {
    if (est.modo !== "vivo") {
      est.archivos = []; est.eventos = []; est.detecciones = []; est.incidentes = []; est.sel = null; est.esDemo = false;
      V.vt.cola = []; V.vt.demo = null; est.modo = "vivo"; enlazarVivo(); V.vivo.reiniciar();
    }
    if (!priv.activo) { priv.activo = true; construirMascara(); $("#bPriv").classList.add("on"); toast("Datos personales ocultos para proyectar (◐ Privacidad para mostrarlos)"); }
    irTab("vivo");
  }

  // ================================================================== arranque
  function iniciar() {
    $$("#tabs button").forEach((b) => b.addEventListener("click", () => irTab(b.dataset.tab)));
    $("#bCargar").onclick = () => (OFICIAL ? (irTab("lab"), $("#archivoLab").click()) : $("#archivo").click());
    $("#archivoLab").onchange = (e) => { analizarLab(e.target.files); e.target.value = ""; };
    $("#archivo").onchange = (e) => { cargarArchivos(e.target.files); e.target.value = ""; };
    $("#bDemo").onclick = cargarDemo;
    $("#bPresentar").onclick = () => tourIniciar(0);
    $("#tourSig").onclick = () => (tourI >= TOUR.length - 1 ? tourSalir() : tourIr(tourI + 1));
    $("#tourAnt").onclick = () => tourIr(tourI - 1);
    $("#tourFin").onclick = tourSalir;
    let tmR, anchoPrev = window.innerWidth;
    window.addEventListener("resize", () => {
      clearTimeout(tmR);
      tmR = setTimeout(() => {
        if (Math.abs(window.innerWidth - anchoPrev) < 40) return;
        anchoPrev = window.innerWidth;
        if (est.tab === "flujo") dibujarSankey();
        const inc = est.incidentes.find((i) => i.id === est.sel);
        if (est.tab === "incidentes" && inc && $("#grafo")) { dibujarGrafo(inc); rep.graf.hasta(rep.i); if (rep.ficha) rep.graf.seleccionar(rep.ficha); }
      }, 250);
    });
    $("#bAjustes").onclick = abrirAjustes;
    $("#modoBanda").addEventListener("click", (e) => { if (e.target.closest("[data-modo=vivo]")) volverVivo(); });
    setInterval(pintarModo, 5000);
    setInterval(() => { if (est.tab === "historial") cargarHistorial(); }, 20000);
    // buscador global y fichas
    const qG = $("#qG");
    qG.addEventListener("input", alEscribir);
    qG.addEventListener("focus", () => { if (busq.q) pintarBusqueda(); });
    qG.addEventListener("keydown", (e) => {
      const n = busq.items.length;
      if (e.key === "ArrowDown") { e.preventDefault(); busq.sel = (busq.sel + 1) % Math.max(1, n); marcarSel(); }
      else if (e.key === "ArrowUp") { e.preventDefault(); busq.sel = (busq.sel - 1 + n) % Math.max(1, n); marcarSel(); }
      else if (e.key === "Enter") { e.preventDefault(); if (busq.q) { clearTimeout(busq.tm); if ($("#qRes").classList.contains("oculto")) pintarBusqueda(); elegirResultado(busq.sel); } }
      else if (e.key === "Escape") { e.stopPropagation(); cerrarBusqueda(true); }
    });
    $("#qRes").addEventListener("mousedown", (e) => { const it = e.target.closest(".q-it"); if (it) { e.preventDefault(); elegirResultado(Number(it.dataset.qi)); } });
    document.addEventListener("mousedown", (e) => { if (!e.target.closest(".buscador")) cerrarBusqueda(); });
    $("#fichaG").addEventListener("click", clicFichaGlobal);
    $("#fgVelo").addEventListener("click", cerrarFichaGlobal);
    document.addEventListener("click", (e) => { // cualquier [data-fg-t] abre la ficha de esa cuenta, equipo o IP
      const t = e.target.closest("[data-fg-t]");
      if (!t) return;
      e.preventDefault(); e.stopPropagation();
      abrirFichaGlobal(t.dataset.fgT, t.dataset.fgV);
    }, true);
    $("#bVT").onclick = () => irTab("vt");
    $("#bVivo").onclick = () => (est.modo === "demo" && est.modoPrevio === "vivo" ? volverVivo() : est.modo !== "vivo" && V.vivo.conectado ? volverVivo() : irTab("vivo"));
    $("#novedades").onclick = () => { $("#novedades").classList.add("oculto"); irTab(est.tab); };
    $("#bPriv").onclick = () => {
      priv.activo = !priv.activo;
      if (priv.activo) construirMascara();
      $("#bPriv").classList.toggle("on", priv.activo);
      toast(priv.activo ? "Datos personales ocultos" : "Datos personales visibles");
      renderTodo(); irTab(est.tab);
    };
    V.vt.onCambio = alCambiarVT;
    V.vt.sondear(() => ({ est, cfg: est.cfg && est.cfg.vtActivo !== undefined ? est.cfg : V.prepararCfg(cfgUsuario) }));
    est.cfg = V.prepararCfg(cfgUsuario);
    if (cfgUsuario.vtActivo) { V.vt.estado = "buscando"; V.vt.conectar(est.cfg).then(() => { pintarEstadoVT(); if (est.tab === "vt") renderVT(); }); }
    $("#bCerrarAj").onclick = () => $("#dlgAjustes").close();
    $("#bGuardarAj").onclick = guardarAjustes;
    $("#bRestablecer").onclick = () => { cfgUsuario = {}; guardarLS(LS_CFG, {}); $("#dlgAjustes").close(); abrirAjustes(); };
    let prof = 0;
    document.addEventListener("dragenter", (e) => { e.preventDefault(); prof++; const z = $("#zona"); if (z) z.classList.add("sobre"); });
    document.addEventListener("dragleave", () => { if (--prof <= 0) { prof = 0; const z = $("#zona"); if (z) z.classList.remove("sobre"); } });
    document.addEventListener("dragover", (e) => e.preventDefault());
    document.addEventListener("drop", (e) => { e.preventDefault(); prof = 0; const z = $("#zona"); if (z) z.classList.remove("sobre"); if (e.dataTransfer.files.length) cargarArchivos(e.dataTransfer.files); });
    document.addEventListener("keydown", (e) => {
      const escribiendo = /input|textarea|select/i.test(document.activeElement.tagName);
      if ((e.key === "k" && (e.ctrlKey || e.metaKey)) || (e.key === "/" && !escribiendo)) { e.preventDefault(); qG.focus(); qG.select(); return; }
      if (e.key === "Escape" && fg.e) { cerrarFichaGlobal(); return; }
      if (tourI >= 0 && !/input|textarea|select/i.test(document.activeElement.tagName)) {
        if (e.key === "ArrowRight" || e.key === "PageDown") { e.preventDefault(); $("#tourSig").click(); }
        else if (e.key === "ArrowLeft" || e.key === "PageUp") { e.preventDefault(); tourIr(tourI - 1); }
        else if (e.key === "Escape") tourSalir();
        return;
      }
      if (est.tab !== "incidentes" || /input|textarea|select/i.test(document.activeElement.tagName)) return;
      const inc = est.incidentes.find((i) => i.id === est.sel);
      if (!inc) return;
      if (e.key === " ") { e.preventDefault(); $("#bPlay").click(); }
      if (e.key === "ArrowRight") $("#bSig").click();
      if (e.key === "ArrowLeft") $("#bAnt").click();
    });
    renderTodo();
    if (/^https?:$/.test(location.protocol) && "serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});
    // atajos por URL: #demo&tab=incidentes&inc=1&paso=5 · #vivo&tab=postura&privado
    const p = new URLSearchParams(location.hash.slice(1));
    if (p.has("privado")) { priv.activo = true; $("#bPriv").classList.add("on"); }
    // identidad de la edición
    $("#edBadge").textContent = OFICIAL ? `OFICIAL · ${VERSION_APP.replace(/\.0$/, "")}` : BETA ? "BETA · DEMOSTRACIÓN" : "DESARROLLO";
    $("#edSub").textContent = OFICIAL ? "Centro de Operaciones de Seguridad" : BETA ? "Edición de demostración · datos ficticios" : "Centro de operaciones de seguridad";
    if (OFICIAL) { const bc = $("#bCargar"); bc.textContent = "⤓ Analizar archivos"; bc.classList.remove("pri"); bc.title = "Analiza archivos aparte: registros, listas de IOC o archivos sospechosos (pestaña Análisis de archivos)"; }
    if (BETA) $("#bVivo").style.display = "none"; // pintarVivo reescribe sus clases
    if (BETA) { $("#bDemo").textContent = "↺ Reiniciar demo"; $("#bDemo").title = "Vuelve a cargar el ataque simulado desde cero"; }
    if (BETA) { // la beta nunca toca la red real: carga el ataque simulado y, si se pidió, la presentación
      pintarModo();
      cargarDemo().then(() => {
        if (p.has("presentacion")) tourIniciar(Math.max(0, Number(p.get("paso") || 1) - 1));
        else { irTab(p.get("tab") || "incidentes"); if (p.get("inc")) { const i = est.incidentes[Number(p.get("inc")) - 1]; if (i) { est.sel = i.id; renderIncidentes(); } } }
      });
      return;
    }
    if (OFICIAL) { p.delete("demo"); p.delete("presentacion"); }
    const conexion = V.vivo.conectar(cfgUsuario);
    conexion.then((ok) => {
      if (ok && !p.has("demo") && !p.has("presentacion")) { iniciarVivo(false); irTab(p.get("tab") || "vivo"); }
      else { if (ok) est.modoPrevio = "vivo"; pintarVivo(); }
    });
    if (p.has("presentacion")) conexion.then(() => tourIniciar(Math.max(0, Number(p.get("paso") || 1) - 1)));
    else if (p.has("demo")) {
      cargarDemo().then(() => {
        if (p.get("tab")) irTab(p.get("tab"));
        if (p.get("inc")) { const i = est.incidentes[Number(p.get("inc")) - 1]; if (i) { est.sel = i.id; renderIncidentes(); } }
        if (p.get("paso")) { const inc = est.incidentes.find((i) => i.id === est.sel); if (inc) irPaso(inc, Math.min(inc.detecciones.length - 1, Number(p.get("paso")) - 1)); }
      });
    }
  }
  iniciar();
})();
