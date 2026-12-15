/* VIGÍA — aplicación: carga de evidencia, análisis, pestañas, reproducción, triage e informes. */
(function () {
  "use strict";
  const V = window.VIGIA;
  const { esc, fmtFecha, fmtHora, fmtDur, fmtBytes } = V;
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];

  const LS_CFG = "vigia.cfg.v1", LS_TRI = "vigia.triage.v1";
  const leerLS = (k) => { try { return JSON.parse(localStorage.getItem(k) || "null"); } catch (e) { return null; } };
  const guardarLS = (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { /* almacenamiento lleno o bloqueado */ } };

  const est = { archivos: [], eventos: [], detecciones: [], incidentes: [], porDetector: {}, cfg: V.prepararCfg({}), ipHost: {}, sel: null, tab: "evidencias", filtroFuentes: new Set() };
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
        reg.desde = Math.min(...ts); reg.hasta = Math.max(...ts);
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
    if (!window.VIGIA_DEMO) { toast("No está el escenario de demostración en esta copia"); return; }
    limpiar(false);
    const enc = new TextEncoder();
    for (const a of window.VIGIA_DEMO.archivos) await agregar(a.nombre, enc.encode(a.contenido));
    await agregar("ioc-demo.txt", enc.encode(window.VIGIA_DEMO.ioc));
    est.esDemo = true;
    analizar();
    toast("Escenario ficticio cargado: usuarios, IPs y dominios son de demostración");
  }
  function limpiar(rerender = true) {
    est.archivos = []; est.eventos = []; est.detecciones = []; est.incidentes = []; est.sel = null; est.porDetector = {}; est.esDemo = false;
    V.vt.cola = []; V.vt.demo = null;
    if (rerender) { renderTodo(); irTab("evidencias"); }
  }

  // ================================================================== análisis
  function analizar() {
    est.eventos = est.archivos.flatMap((a) => a.evs).sort((a, b) => a.ts - b.ts);
    const enr = V.enriquecer(est.eventos);
    est.ipHost = enr.ipHost;
    const ioc = [cfgUsuario.ioc || "", ...est.archivos.filter((a) => a.lector === "ioc").map((a) => a.ioc.join("\n"))].join("\n");
    const r = V.detectar(est.eventos, Object.assign({}, cfgUsuario, {
      ioc, vtResultados: V.vt.resultados, vtVigilancia: V.vt.vigilancia,
      vtArchivos: est.archivos.filter((a) => a.lector === "archivo").map((a) => ({ nombre: a.nombre, sha256: a.sha256, ts: a.cargado })),
    }));
    est.detecciones = r.detecciones; est.porDetector = r.porDetector; est.cfg = r.cfg;
    est.incidentes = V.correlacionar(r.detecciones, { cfg: r.cfg, ipHost: est.ipHost });
    if (!est.incidentes.find((i) => est.sel && i.id === est.sel)) est.sel = est.incidentes[0] ? est.incidentes[0].id : null;
    renderTodo();
    V.vt.planificar(est, est.cfg);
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
    window.scrollTo(0, 0);
  }
  function renderTodo() {
    $("#nArch").textContent = est.archivos.length;
    $("#nEv").textContent = est.eventos.length.toLocaleString("es-CL");
    const altos = est.incidentes.filter((i) => i.banda.sev >= 3).length;
    const nInc = $("#nInc");
    nInc.textContent = est.incidentes.length;
    nInc.classList.toggle("alerta", altos > 0);
    renderEvidencias();
    renderEventos();
    if (est.tab === "flujo") renderFlujo();
    if (est.tab === "incidentes") renderIncidentes();
    if (est.tab === "vt") renderVT();
    pintarEstadoVT();
    if (tourI >= 0) reaplicarFoco();
  }

  // ================================================================== evidencias
  const FORMATOS = ["FortiGate", "Windows (DC y servidores)", "Linux auth.log", "Entra ID", "M365 auditoría", "Bitdefender CEF", "JSON", "Listas de IOC"];
  function zonaCarga(grande) {
    return `<div class="zona" id="zona" style="${grande ? "" : "padding:20px"}">
      ${grande ? `<svg width="54" height="54" viewBox="0 0 32 32"><path d="M2 16 C8 6, 24 6, 30 16 C24 26, 8 26, 2 16 Z" fill="none" stroke="#39d5cf" stroke-width="1.6"/><circle cx="16" cy="16" r="5.5" fill="#39d5cf"/><circle cx="16" cy="16" r="2.2" fill="#0a0f1c"/></svg>
      <h2>Arrastra aquí los registros</h2>
      <p>VIGÍA reconoce el formato, calcula el SHA-256 de cada archivo, normaliza los eventos, los pasa por 10 agentes de detección y los correlaciona en incidentes con su historia de ataque.</p>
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
      <tr><td><b>Windows</b></td><td>En el controlador de dominio o servidor, como administrador: <span class="mono">herramientas\\exportar_eventos_windows.ps1 -Horas 48</span>. Deja un CSV con los campos que VIGÍA necesita (4624, 4625, 4720, 4728/4732/4756, 4740, 7045, 4698, 1102, 4719).</td></tr>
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
    const desde = Math.min(...ts), hasta = Math.max(...ts);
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
          <button class="btn peq" data-accion="manifiesto">⬇ Manifiesto SHA-256</button></h3>
        <div style="overflow:auto"><table class="t"><thead><tr><th>Archivo</th><th>Formato detectado</th><th>Eventos</th><th>Desde</th><th>Hasta</th><th>Tamaño</th><th>SHA-256 (clic para copiar)</th><th>VirusTotal</th></tr></thead><tbody>
        ${est.archivos.map((a) => `<tr><td><b>${esc(a.nombre)}</b>${a.error ? `<div class="err">${esc(a.error)}</div>` : ""}</td>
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
  }
  function exportarManifiesto() {
    const lineas = [
      `# Manifiesto de evidencia — VIGÍA`, `# Generado: ${fmtFecha(Date.now())}`, `# Algoritmo: SHA-256 sobre los bytes originales`,
      `# Verificar en Windows: Get-FileHash -Algorithm SHA256 <archivo>`, `# Verificar en Linux:   sha256sum -c <este archivo sin las líneas #>`, "",
      ...est.archivos.map((a) => `${a.sha256}  ${a.nombre}`), "",
      ...est.archivos.map((a) => `# ${a.nombre}: ${fmtBytes(a.tam)}, ${a.formato || "sin formato"}, ${a.lector === "ioc" ? a.ioc.length + " IOC" : a.evs.length + " eventos"}${isFinite(a.desde) ? `, ${fmtFecha(a.desde)} a ${fmtFecha(a.hasta)}` : ""}`),
    ];
    descargar(`MANIFIESTO_VIGIA_${sello()}.txt`, lineas.join("\n") + "\n");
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
  let rep = { i: null, timer: null, vel: 1, graf: null };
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
    $("#lista").innerHTML = est.incidentes.map((i) => `
      <div class="inc-card ${i.id === est.sel ? "on" : ""}" data-id="${esc(i.id)}">
        <div>${V.anillo(i.score, i.banda.sev, 50)}</div>
        <div><div class="t">${esc(i.titulo)}</div>
          <div class="m"><span class="chip s${i.banda.sev}">${i.banda.nombre}</span>${i.p0 ? `<span class="chip p0">P0</span> ${esc(i.p0.v)}` : ""}</div>
          <div class="m">${fmtFecha(i.ts).slice(0, 16)} · ${i.detecciones.length} det. · ${esc(tri(i.id).estado)}</div></div>
      </div>`).join("");
    $$("#lista .inc-card").forEach((c) => c.addEventListener("click", () => { est.sel = c.dataset.id; renderIncidentes(); }));
    renderDetalle();
  }

  function renderDetalle() {
    const inc = est.incidentes.find((i) => i.id === est.sel);
    const d = $("#detalle");
    if (!inc) { d.innerHTML = ""; return; }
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
            ${inc.p0 ? `<span class="chip p0">P0</span><span title="${esc(inc.p0motivo)}">${esc(V.ETQ_TIPO[inc.p0.t])} <b style="color:var(--text)">${esc(inc.p0.v)}</b></span>` : ""}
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
          <div class="leyenda"><span><i style="background:var(--ext)"></i>IP externa</span><span><i style="background:var(--int)"></i>IP interna</span><span><i style="background:var(--usr)"></i>Cuenta</span><span><i style="background:var(--host)"></i>Equipo</span><span><i style="background:var(--dom)"></i>Dominio</span><span class="dim">· arrastra los nodos</span></div>
        </div>
        <div class="paso" id="paso"></div>
      </div>
      <div class="controles">
        <button class="btn" id="bIni" title="Al inicio">⏮</button>
        <button class="btn" id="bAnt" title="Paso anterior">◀</button>
        <button class="btn pri" id="bPlay">▶ Reproducir</button>
        <button class="btn" id="bSig" title="Paso siguiente">▶︎|</button>
        <button class="btn" id="bTodo" title="Ver todo">Ver todo</button>
        <select class="sel" id="selVel"><option value="0.5">0,5×</option><option value="1" selected>1×</option><option value="2">2×</option><option value="4">4×</option></select>
        <div class="pista" id="pista"><div class="riel"></div><div class="avance" id="avance" style="width:0"></div>
          ${inc.detecciones.map((x, i) => `<div class="tick" style="left:${n === 1 ? 50 : (i / (n - 1)) * 100}%;background:${sc[x.sev]}" title="${i + 1}. ${esc(x.titulo)}"></div>`).join("")}</div>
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
          <div class="ents">${inc.entidades.sort((a, b) => a.primera - b.primera).map((e) => `<span class="chip" style="border-color:${V.colorEntidad(e, est.cfg)}55" title="${esc(V.ETQ_TIPO[e.t])} · ${e.roles.join(", ")}">${V.iconoEntidad(e, est.cfg)} ${esc(e.t === "hash" ? e.v.slice(0, 16) + "…" : e.v)}${e.alias.length ? ` <span class="dim">${esc(e.alias.join(", "))}</span>` : ""}${V.vt.insignia(e.t, e.v)}</span>`).join("")}</div>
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
    rep.graf = V.grafo($("#grafo"), inc, est.cfg, (nodo) => { $("#tl").scrollIntoView({ behavior: "smooth" }); toast(`${V.ETQ_TIPO[nodo.t]}: ${nodo.v}`); });
    rep.i = null;
    pintarPaso(inc);
    $("#bPlay").onclick = () => (rep.timer ? detener() : reproducir(inc));
    $("#bIni").onclick = () => { detener(); irPaso(inc, 0); };
    $("#bAnt").onclick = () => { detener(); irPaso(inc, Math.max(0, (rep.i == null ? n : rep.i) - 1)); };
    $("#bSig").onclick = () => { detener(); irPaso(inc, Math.min(n - 1, rep.i == null ? 0 : rep.i + 1)); };
    $("#bTodo").onclick = () => { detener(); rep.i = null; rep.graf.hasta(null); pintarPaso(inc); };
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
    $("#selEstado").onchange = (e) => { t.estado = e.target.value; guardar(); $$(`#lista .inc-card[data-id="${CSS.escape(inc.id)}"] .m`)[1].innerHTML = `${fmtFecha(inc.ts).slice(0, 16)} · ${inc.detecciones.length} det. · ${esc(t.estado)}`; };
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
    $("#avance").style.width = rep.i == null ? "100%" : `${n === 1 ? 100 : (rep.i / (n - 1)) * 100}%`;
    $("#contador").textContent = rep.i == null ? `${n} pasos` : `${rep.i + 1} / ${n}`;
    if (rep.i == null) {
      $("#reloj").textContent = `${fmtHora(inc.ts)} → ${fmtHora(inc.tsFin)}`;
      p.innerHTML = `<div class="num">Vista completa</div><h4>${inc.detecciones.length} detecciones, ${inc.entidades.length} entidades</h4>
        <p>Presiona <b>▶ Reproducir</b> para ver cómo avanzó el ataque, paso a paso y en orden cronológico. Las flechas muestran quién actuó sobre quién; el nodo <b style="color:var(--s4)">P0</b> es el paciente cero.</p>
        ${inc.p0 ? `<p class="muted">${esc(inc.p0motivo)}</p>` : ""}
        <p style="color:#b9c0ff;font-size:12.5px">${inc.tacticas.map((x) => V.TACTICAS[x].n).join(" → ") || "sin táctica asignada"}</p>`;
      return;
    }
    const d = inc.detecciones[rep.i];
    $("#reloj").textContent = fmtFecha(d.ts);
    p.innerHTML = `<div class="num">Paso ${rep.i + 1} de ${n} · ${fmtHora(d.ts)}${d.tsFin > d.ts ? " – " + fmtHora(d.tsFin) : ""}</div>
      <h4>${esc(d.titulo)}</h4>
      <div class="cs" style="display:flex;gap:5px;flex-wrap:wrap"><span class="chip s${d.sev}">${V.SEV[d.sev]}</span>${d.tactica ? `<span class="chip tac">${esc(V.TACTICAS[d.tactica].n)}</span>` : ""}${d.tecnica ? `<span class="chip tec">${d.tecnica}</span>` : ""}${d.compromiso ? `<span class="chip s4">Compromiso</span>` : ""}</div>
      <p>${esc(d.resumen)}</p>
      <div class="muted" style="font-size:12px">${d.eventos.length} evento(s) · ${[...new Set(d.eventos.map((e) => e.fuente))].join(", ")} · agente: ${esc((V.DETECTORES.find((x) => x.id === d.detector) || {}).nombre || d.detector)}</div>
      <div style="display:flex;flex-wrap:wrap;gap:5px">${d.entidades.map((e) => `<span class="chip" title="${e.rol}">${V.iconoEntidad(e, est.cfg)} ${esc(e.t === "hash" ? e.v.slice(0, 16) + "…" : e.v)}${V.vt.insignia(e.t, e.v)}</span>`).join("")}</div>`;
  }

  // ================================================================== informe
  function exportarInforme(inc) {
    const t = tri(inc.id);
    const h = V.historia(inc);
    if (rep.graf) rep.graf.hasta(null);
    const svg = $("#grafo").cloneNode(true);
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
<div class="muted mono">${esc(inc.id)} · Informe generado por VIGÍA el ${fmtFecha(Date.now())}</div>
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
    descargar(`VIGIA_${inc.id}.html`, html, "text/html;charset=utf-8");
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
  function filtrarEventos() {
    const q = ($("#fTexto").value || "").toLowerCase().trim();
    const soloDet = $("#fSoloDet").checked;
    const conDet = soloDet ? new Set(est.detecciones.flatMap((d) => d.eventos)) : null;
    const res = [];
    let total = 0;
    for (const e of est.eventos) {
      if (est.filtroFuentes.has(e.fuente)) continue;
      if (conDet && !conDet.has(e)) continue;
      if (q && !(e.raw || "").toLowerCase().includes(q) && !(e.usuario || "").includes(q) && !(e.host || "").includes(q)) continue;
      total++;
      if (res.length < 400) res.push(e);
    }
    $("#tbEv").innerHTML = res.map((e, i) => `<tr data-i="${i}"><td class="mono">${fmtFecha(e.ts)}</td><td>${esc(e.fuente)}</td><td>${esc(e.tipo)}</td><td>${esc(e.accion)}</td><td>${esc(e.usuario)}</td><td class="mono">${esc(e.srcip || e.srcHost)}</td><td class="mono">${esc(e.dstip ? e.dstip + (e.dport ? ":" + e.dport : "") : e.dominio || e.host)}</td><td>${esc(e.detalle).slice(0, 140)}</td></tr>`).join("");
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
        <label style="margin-top:10px">No usar para enlazar incidentes (NAT, proxies, servidores DNS)</label><textarea id="aj-noEnlazar" style="min-height:60px">${esc(c.noEnlazar)}</textarea></div>
      <div class="full"><label>Reglas propias — una por línea: <span class="mono">severidad | título | condición</span>. Operadores: <span class="mono">=  !=  ~ (contiene)  &gt;  &lt;  en (redes)</span>; une condiciones con <span class="mono">y</span>. Campos: tipo, accion, usuario, srcip, dstip, dport, dominio, pais, detalle, fuente, codigo, host, bytesOut, extra.grupo…</label>
        <textarea id="aj-reglas" style="min-height:110px" placeholder="alta | Acceso con la cuenta administrador | tipo=auth y accion=ok y usuario=administrador&#10;media | RDP desde fuera de la oficina | dport=3389 y accion=permitido y srcip en 0.0.0.0/0&#10;critica | Cuenta de servicio en la VPN | tipo=auth y extra.canal~VPN y usuario~svc_">${esc(c.reglas)}</textarea></div>
      <div class="grupo">VirusTotal · análisis continuo</div>
      <div><label class="chk"><input type="checkbox" id="aj-vtActivo" ${c.vtActivo ? "checked" : ""}> Consultar VirusTotal a través del puente local</label>
        <label style="margin-top:10px">Dirección del puente (corre en este equipo)</label><input id="aj-vtPuente" value="${esc(c.vtPuente)}"></div>
      <div class="nums" style="grid-template-columns:repeat(3,1fr)">${VTNUMS.map(([k, l]) => `<div><label style="font-size:11.5px">${l}</label><input type="number" id="aj-${k}" value="${esc(c[k])}"></div>`).join("")}</div>
      <div class="full muted" style="font-size:12.5px">La API key nunca se escribe aquí: vive en el puente (<span class="mono">herramientas/vigia_puente.py</span>). A VirusTotal solo salen IP, dominios y hashes, nunca los registros.</div>`;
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
    ["redes", "paisBase", "dominiosPropios", "ioc", "confiables", "noEnlazar", "reglas"].forEach((k) => (n[k] = $("#aj-" + k).value));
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
    $("#vtTxt").textContent = vt.pausado && vt.estado !== "apagado" ? "VirusTotal en pausa" : txt;
    const malos = [...vt.resultados.values()].filter((r) => V.vt.veredicto(r).c === "mal").length;
    const n = $("#nVT");
    n.textContent = vt.resultados.size;
    n.classList.toggle("alerta", malos > 0);
    const red = cfg && cfg.vtActivo && vt.estado === "conectado";
    $("#sello").classList.toggle("red", !!red);
    $("#selloTxt").textContent = red ? "Sin red · solo VirusTotal vía puente local" : "Sin conexión · evidencia intacta";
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
      simulado: `<div class="txt"><b>Modo demostración:</b> los resultados de este escenario son <b>simulados</b> y no se consultó internet. Con tus registros, VIGÍA consulta VirusTotal de verdad a través del puente local.</div>`,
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
        <div class="muted" style="padding:0 16px 14px;font-size:12.5px">VIGÍA prioriza los indicadores de los incidentes más graves, recalcula los incidentes con cada resultado y vuelve a consultar lo que tenga más de ${cfg.vtTTLh} h. A VirusTotal solo salen IP, dominios y hashes; nunca los registros ni los archivos.</div>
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
        <li>Descarga <code>vigia_puente.py</code> de la carpeta <code>herramientas</code> del repositorio y ejecútalo: <code>python vigia_puente.py</code>. La primera vez pide la key y puede guardarla en <code>%USERPROFILE%\\.vigia</code>, fuera del repositorio.</li>
        <li>Opcional: <code>python vigia_puente.py --vigilar "C:\\Users\\tu_usuario\\Downloads"</code> para revisar cada archivo nuevo.</li>
        <li>En VIGÍA: <b>⚙ Ajustes → Consultar VirusTotal</b>. Deja la ventana del puente abierta mientras trabajas.</li>
        </ol><p class="muted" style="font-size:12.5px">La API gratuita permite 4 consultas por minuto y 500 al día, y su uso está limitado a fines no comerciales; el puente respeta esa cuota y guarda un caché para no repetir consultas.</p></div></div>`;
    const a = $("#vtAjustes"); if (a) a.onclick = abrirAjustes;
    const pz = $("#vtPausa"); if (pz) pz.onclick = () => { V.vt.pausar(!V.vt.pausado); if (!V.vt.pausado) V.vt.bucle(est.cfg); renderVT(); };
    const ah = $("#vtAhora"); if (ah) ah.onclick = () => { V.vt.pausado = false; V.vt.conectar(est.cfg).then(() => V.vt.planificar(est, est.cfg)); };
    const bo = $("#vtBorrar"); if (bo) bo.onclick = () => { V.vt.limpiarCache(); toast("Caché de VirusTotal borrada"); };
    $$("[data-fvt]", s).forEach((c) => (c.onclick = () => { filtroVT = c.dataset.fvt; renderVT(); }));
  }

  // ================================================================== presentación guiada
  const fmtN = (n) => n.toLocaleString("es-CL");
  const incN = (n) => est.incidentes[n];
  function elegirInc(n) { const i = incN(n); if (i) { est.sel = i.id; irTab("incidentes"); } return i; }
  const panelDe = (sel) => { const e = $(sel); return e ? e.closest(".panel") || e : null; };
  const TOUR = [
    { t: "De miles de líneas a una historia", go: () => irTab("evidencias"), sel: () => $(".kpis"),
      x: () => `Cargamos ${est.archivos.length} archivos de un ataque simulado: ${fmtN(est.eventos.length)} eventos del firewall, del dominio Windows, de un servidor Linux, de Entra ID, de Microsoft 365 y del antivirus. Revisados por separado no muestran un ataque que salta de un sistema a otro. VIGÍA los junta y cuenta la historia.` },
    { t: "Cadena de custodia", go: () => irTab("evidencias"), sel: () => panelDe("#t-evidencias table"),
      x: "VIGÍA reconoce solo el formato de cada archivo y calcula su huella SHA-256. La página no puede conectarse a internet y nunca modifica los originales, así que la evidencia sirve para una investigación o una auditoría." },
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
      x: "VIGÍA reproduce el ataque en orden: password spraying contra la VPN, entrada con la cuenta tecnico.faena, barrido de la red interna, fuerza bruta al dominio, robo de la cuenta svc_backup, cuenta nueva en Domain Admins, malware, comunicación con el atacante, 1,1 GB enviados afuera y borrado de los registros." },
    { t: "Paciente cero y origen", go: () => { elegirInc(0); }, sel: () => $(".lienzo"),
      x: () => { const i = incN(0); return `El nodo P0 es la primera identidad interna comprometida (${i.p0 ? i.p0.v : "—"}) y ORIGEN es la IP externa donde empezó todo (${i.origen ? i.origen.v : "—"}). Así se sabe qué contener primero: esa cuenta, esa IP y los equipos que tocó. Los nodos se pueden arrastrar.`; } },
    { t: "Evidencia original en cada paso", go: () => { elegirInc(0); const it = $('#tl .tl-item[data-i="1"]'); if (it) it.click(); }, sel: () => $('#tl .tl-item[data-i="1"]'),
      x: "Cada paso de la línea de tiempo trae su técnica MITRE y las líneas exactas del registro original, con archivo y número de línea, para verificarlo sin depender de la herramienta." },
    { t: "Reputación en VirusTotal, en forma continua", go: () => irTab("vt"), sel: () => $("#t-vt .kpis"),
      x: "VIGÍA consulta en VirusTotal las IP, dominios y archivos de la evidencia, partiendo por los incidentes más graves. Lo que resulta malicioso entra como un hallazgo más y sube el puntaje. La key queda en un puente local y a internet solo salen indicadores, nunca los registros. (En la demo, los resultados son simulados.)" },
    { t: "Otro ataque: robo de una cuenta de Microsoft 365", go: () => { const i = elegirInc(1); rep.vel = 1; reproducir(i); }, sel: () => $(".repro"),
      x: "Bombardeo de solicitudes MFA contra la cuenta recepcion hasta que la persona aprobó una, acceso desde Estados Unidos y una regla oculta que reenvía su correo a una dirección externa. Es uno de los ataques más comunes hoy, y aquí se ve completo en segundos." },
    { t: "Triage y protección de datos", go: () => elegirInc(1), sel: () => panelDe(".triage"),
      x: "Cada incidente lleva estado, responsable y notas. Si pudo afectar datos personales, VIGÍA lo marca y recuerda evaluar con el encargado de protección de datos la notificación que exige la Ley 21.719." },
    { t: "Informe en un clic", go: () => elegirInc(0), sel: () => $("#bInforme"),
      x: "Un clic genera el informe del incidente: puntaje, historia, grafo, línea de tiempo, entidades y huellas SHA-256 de la evidencia. Sirve para la gerencia, un comité o un auditor." },
    { t: "Búsqueda en todos los registros", go: () => { irTab("eventos"); const f = $("#fTexto"); if (f) { f.value = "svc_backup"; filtrarEventos(); } }, sel: () => $(".filtros"),
      x: "Para investigar a mano: se busca una IP, una cuenta o un equipo en todos los registros a la vez. Aquí, todo lo que hizo la cuenta svc_backup, en el dominio, en los servidores y en el Linux." },
    { t: "Sin servidores, sin licencias, sin sacar datos", go: () => irTab("evidencias"), sel: () => $(".zona"),
      x: "VIGÍA es un solo archivo que corre en el navegador, más un puente opcional para VirusTotal. Siguiente paso: cargar registros reales de la red, ajustar los umbrales a lo normal en la empresa y usarlo en cada revisión de incidentes." },
  ];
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
    detener();
    if (!est.esDemo) await cargarDemo();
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
  function tourSalir() { tourI = -1; document.body.classList.remove("en-tour"); $("#tour").classList.add("oculto"); focoEn(null); detener(); }

  // ================================================================== arranque
  function iniciar() {
    $$("#tabs button").forEach((b) => b.addEventListener("click", () => irTab(b.dataset.tab)));
    $("#bCargar").onclick = () => $("#archivo").click();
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
        if (est.tab === "incidentes" && inc && $("#grafo")) { rep.graf = V.grafo($("#grafo"), inc, est.cfg); rep.graf.hasta(rep.i); }
      }, 250);
    });
    $("#bLimpiar").onclick = () => limpiar(true);
    $("#bAjustes").onclick = abrirAjustes;
    $("#bVT").onclick = () => irTab("vt");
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
    // atajos por URL: #demo&tab=incidentes&inc=1&paso=5
    const p = new URLSearchParams(location.hash.slice(1));
    if (p.has("presentacion")) tourIniciar(Math.max(0, Number(p.get("paso") || 1) - 1));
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
