/* SAURON — motor de reglas Sigma (https://github.com/SigmaHQ/sigma).
 *
 * Evalúa las reglas de la comunidad que entrega el servicio (/api/sigma) sobre los eventos normalizados:
 * registros de seguridad, sistema, PowerShell y Defender de Windows, procesos (4688) y Linux.
 * Corre igual en la consola y en el motor 24/7. Las reglas no traen código: solo condiciones sobre campos.
 *
 * Soporta: selecciones por campo y por palabras clave; modificadores contains, startswith, endswith, all, re
 * (con i, m, s), windash, cidr, exists, gt/gte/lt/lte; comodines * y ?; condiciones con and, or, not,
 * paréntesis, «1 of», «all of» y «them». Las reglas con agregaciones o codificaciones no se cargan.
 */
(function (g) {
  "use strict";
  const V = g.SAURON;
  const S = (V.sigma = { reglas: [], meta: null, firma: "", indice: new Map(), errores: [], ultimas: {} });

  const TACTICA = {
    reconnaissance: "TA0043", "resource-development": "TA0042", "initial-access": "TA0001", execution: "TA0002",
    persistence: "TA0003", "privilege-escalation": "TA0004", "defense-evasion": "TA0005", "credential-access": "TA0006",
    discovery: "TA0007", "lateral-movement": "TA0008", collection: "TA0009", "command-and-control": "TA0011",
    exfiltration: "TA0010", impact: "TA0040",
  };
  const URL_REGLA = (r) => `https://github.com/SigmaHQ/sigma/blob/master/${String(r.arch || "").replace(/^\/+/, "")}`;
  const NIVEL_ES = { informational: "informativo", low: "bajo", medium: "medio", high: "alto", critical: "crítico" };
  const INTEGRIDAD = { "S-1-16-4096": "Low", "S-1-16-8192": "Medium", "S-1-16-12288": "High", "S-1-16-16384": "System" };

  // ------------------------------------------------------------------ valores
  const escRe = (s) => s.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  /** Patrón Sigma (con * y ? como comodines, \* literal) a expresión regular. */
  function patronARegex(p, prefijo, sufijo) {
    let out = "";
    for (let i = 0; i < p.length; i++) {
      const ch = p[i];
      if (ch === "\\" && (p[i + 1] === "*" || p[i + 1] === "?" || p[i + 1] === "\\")) { out += escRe(p[i + 1]); i++; }
      else if (ch === "*") out += "[\\s\\S]*";
      else if (ch === "?") out += "[\\s\\S]";
      else out += escRe(ch);
    }
    return new RegExp((prefijo ? "^" : "") + out + (sufijo ? "$" : ""), "i");
  }
  const tieneComodin = (s) => /(^|[^\\])[*?]/.test(s);
  function windash(v) {
    const out = new Set([v]);
    for (const d of ["/", "–", "—", "―"]) out.add(v.replace(/(^|\s)-/g, `$1${d}`));
    return [...out];
  }
  /** Una condición de valor -> función (valorDelCampo) => bool. */
  function compilarValor(v, mods) {
    if (mods.has("exists")) { const debe = v === true || String(v).toLowerCase() === "true"; return (x) => (x != null && x !== "") === debe; }
    if (v === null) return (x) => x == null || x === "";
    for (const op of ["gt", "gte", "lt", "lte"]) {
      if (mods.has(op)) {
        const n = Number(v);
        return (x) => { const y = Number(x); if (!isFinite(y)) return false; return op === "gt" ? y > n : op === "gte" ? y >= n : op === "lt" ? y < n : y <= n; };
      }
    }
    if (mods.has("cidr")) { const red = V.parseCidr(String(v)); return (x) => !!red && !!x && V.enRedes(String(x), [red]); }
    if (mods.has("re")) {
      const fl = (mods.has("i") ? "i" : "") + (mods.has("m") ? "m" : "") + (mods.has("s") ? "s" : "");
      let re;
      try { re = new RegExp(String(v).replace(/^\(\?i\)/, ""), fl || (String(v).startsWith("(?i)") ? "i" : "")); } catch (e) { return () => false; }
      return (x) => x != null && re.test(String(x));
    }
    if (typeof v === "number" || typeof v === "boolean") { const w = String(v).toLowerCase(); return (x) => x != null && String(x).toLowerCase() === w; }
    const s = String(v);
    const modo = mods.has("contains") ? "c" : mods.has("startswith") ? "s" : mods.has("endswith") ? "e" : "q";
    if (!tieneComodin(s)) {
      const w = s.replace(/\\([*?\\])/g, "$1").toLowerCase();
      if (modo === "c") return (x) => x != null && String(x).toLowerCase().includes(w);
      if (modo === "s") return (x) => x != null && String(x).toLowerCase().startsWith(w);
      if (modo === "e") return (x) => x != null && String(x).toLowerCase().endsWith(w);
      return (x) => x != null && String(x).toLowerCase() === w;
    }
    const re = patronARegex(s, modo === "q" || modo === "s", modo === "q" || modo === "e");
    return (x) => x != null && re.test(String(x));
  }
  /** Lista de valores de un campo: OR por defecto, AND con |all. */
  function compilarCampo(clave, valor) {
    const partes = clave.split("|");
    const campo = partes[0];
    const mods = new Set(partes.slice(1));
    let vals = Array.isArray(valor) ? valor : [valor];
    if (mods.has("windash")) vals = vals.flatMap((x) => (typeof x === "string" ? windash(x) : [x]));
    const fs = vals.map((x) => compilarValor(x, mods));
    const todos = mods.has("all");
    if (!campo) { // palabras clave con modificadores ("|all": [...])
      return (ctx) => { const t = ctx.texto(); return todos ? fs.every((f) => f(t)) : fs.some((f) => f(t)); };
    }
    return (ctx) => { const x = ctx.campo(campo); return todos ? fs.every((f) => f(x)) : fs.some((f) => f(x)); };
  }
  /** Una selección (mapa, lista de mapas o lista de palabras clave) -> función (ctx) => bool. */
  function compilarSeleccion(sel) {
    if (Array.isArray(sel)) {
      if (sel.every((x) => x === null || typeof x !== "object")) { // palabras clave: en cualquier parte del evento
        const fs = sel.map((x) => compilarValor(String(x), new Set(["contains"])));
        return (ctx) => { const t = ctx.texto(); return fs.some((f) => f(t)); };
      }
      const fs = sel.map((x) => (x && typeof x === "object" ? compilarSeleccion(x) : compilarValor(String(x), new Set(["contains"]))));
      return (ctx) => fs.some((f) => f(ctx));
    }
    if (sel && typeof sel === "object") {
      const fs = Object.entries(sel).map(([k, v]) => compilarCampo(k, v));
      return (ctx) => fs.every((f) => f(ctx));
    }
    const f = compilarValor(String(sel), new Set(["contains"]));
    return (ctx) => f(ctx.texto());
  }

  // ------------------------------------------------------------------ condición
  function tokens(c) {
    const out = [];
    const re = /\s*(\(|\)|\b(?:and|or|not)\b|(?:1|all)\s+of\s+[\w*]+|[\w*]+)\s*/giy;
    let m;
    while (re.lastIndex < c.length && (m = re.exec(c))) out.push(m[1]);
    if (re.lastIndex < c.length) throw new Error("condición no reconocida: " + c);
    return out;
  }
  function compilarCondicion(cond, sels) {
    const nombres = Object.keys(sels);
    const t = tokens(cond);
    let i = 0;
    const patron = (p) => {
      if (p.toLowerCase() === "them") return nombres.filter((n) => !n.startsWith("_"));
      const re = patronARegex(p, true, true);
      return nombres.filter((n) => re.test(n));
    };
    function primario() {
      const x = t[i++];
      if (x == null) throw new Error("condición incompleta");
      const lx = x.toLowerCase();
      if (lx === "(") { const f = expr(); if (t[i++] !== ")") throw new Error("falta «)»"); return f; }
      if (lx === "not") { const f = primario(); return (ctx) => !f(ctx); }
      const m = x.match(/^(1|all)\s+of\s+([\w*]+)$/i);
      if (m) {
        const fs = patron(m[2]).map((n) => sels[n]);
        if (!fs.length) throw new Error("ninguna selección calza con " + m[2]);
        return m[1] === "1" ? (ctx) => fs.some((f) => f(ctx)) : (ctx) => fs.every((f) => f(ctx));
      }
      if (!sels[x]) throw new Error("selección desconocida: " + x);
      return sels[x];
    }
    function y() { let f = primario(); while (t[i] && t[i].toLowerCase() === "and") { i++; const a = f, b = primario(); f = (ctx) => a(ctx) && b(ctx); } return f; }
    function expr() { let f = y(); while (t[i] && t[i].toLowerCase() === "or") { i++; const a = f, b = y(); f = (ctx) => a(ctx) || b(ctx); } return f; }
    const f = expr();
    if (i < t.length) throw new Error("sobra «" + t[i] + "» en la condición");
    return f;
  }

  // ------------------------------------------------------------------ carga
  /** Recibe el JSON de /api/sigma y compila las reglas. Las que fallan se anotan y se omiten. */
  S.cargar = function (datos) {
    if (!datos || !Array.isArray(datos.reglas)) return;
    if (datos.firma && datos.firma === S.firma) return;
    const reglas = [], errores = [];
    const indice = new Map();
    for (const r of datos.reglas) {
      try {
        const sels = {};
        for (const [n, s] of Object.entries(r.det || {})) sels[n] = compilarSeleccion(s);
        const f = compilarCondicion(r.c, sels);
        const tags = r.tags || [];
        const tac = tags.map((x) => TACTICA[x.replace(/^attack\./, "").replace(/_/g, "-")]).find((t) => t && (!V.TACTICAS || V.TACTICAS[t])) || "";
        const tec = (tags.find((x) => /^attack\.t\d{4}/.test(x)) || "").replace(/^attack\./, "").toUpperCase();
        const c = Object.assign({}, r, { f, tactica: tac, tecnica: tec, url: URL_REGLA(r) });
        delete c.det;
        reglas.push(c);
        const claves = r.ids && r.ids.length ? r.ids.map((id) => r.o + "|" + id) : [r.o + "|*"];
        for (const k of claves) { if (!indice.has(k)) indice.set(k, []); indice.get(k).push(c); }
      } catch (e) {
        errores.push({ id: r.id, t: r.t, error: String(e.message || e) });
      }
    }
    S.reglas = reglas; S.indice = indice; S.errores = errores; S.firma = datos.firma || String(Date.now());
    S.meta = { version: datos.version, total: datos.total, activas: reglas.length, omitidas: datos.omitidas, licencia: datos.licencia, repo: datos.repo, leido: datos.leido };
  };

  // ------------------------------------------------------------------ eventos -> contexto Sigma
  /** Orígenes Sigma de un evento: [["win:security", lector de campos], ...]. */
  function origenes(e) {
    const w = e.win;
    if (w) {
      const log = String(w.Log || "").toLowerCase();
      const id = Number(w.Id);
      const campoBase = (f) => {
        if (f === "EventID") return id;
        if (f === "Channel") return w.Log;
        if (f === "Provider_Name") return w.Provider;
        if (f === "Computer") return w.MachineName;
        const D = w.D;
        if (D && D[f] != null) return D[f];
        const v = w[f];
        return v == null || v === "" ? undefined : v;
      };
      const out = [];
      if (log === "security") out.push(["win:security", campoBase]);
      else if (log === "system") out.push(["win:system", campoBase]);
      else if (log.includes("powershell")) { out.push(["win:powershell", campoBase]); if (id === 4104) out.push(["win:ps_script", campoBase]); }
      else if (log.includes("defender")) out.push(["win:windefend", campoBase]);
      if (id === 4688 && log === "security") { // creación de procesos con los nombres de campo de Sysmon
        const D = w.D || {};
        const mapa = {
          Image: D.NewProcessName, ParentImage: D.ParentProcessName, CommandLine: D.CommandLine,
          User: w.SubjectUserName ? `${D.SubjectDomainName ? D.SubjectDomainName + "\\" : ""}${w.SubjectUserName}` : undefined,
          IntegrityLevel: INTEGRIDAD[D.MandatoryLabel] || D.MandatoryLabel, ProcessId: D.NewProcessId, ParentProcessId: D.ProcessId,
        };
        out.push(["win:process_creation", (f) => (f in mapa ? mapa[f] : campoBase(f))]);
      }
      return out;
    }
    if (e.fuente === "Linux") return [["linux", () => undefined]];
    return [];
  }

  // ------------------------------------------------------------------ detector
  let _n = 0;
  function evaluarEvento(e) {
    if (e._sgFirma === S.firma) return e._sg;
    const hits = [];
    for (const [o, campo] of origenes(e)) {
      const id = e.win ? Number(e.win.Id) : 0;
      const cand = (S.indice.get(o + "|" + id) || []).concat(S.indice.get(o + "|*") || []);
      if (!cand.length) continue;
      let txt = null;
      const ctx = { campo, texto: () => (txt == null ? (txt = String(e.raw || e.detalle || "")) : txt) };
      for (const r of cand) {
        try { if (r.f(ctx)) hits.push(r); } catch (err) { /* una regla rota no detiene las demás */ }
      }
    }
    Object.defineProperty(e, "_sg", { value: hits.length ? hits : null, writable: true, configurable: true, enumerable: false });
    Object.defineProperty(e, "_sgFirma", { value: S.firma, writable: true, configurable: true, enumerable: false });
    return e._sg;
  }

  const detector = {
    id: "sigma", nombre: "Reglas Sigma (comunidad)",
    run(E, c) {
      _n = 0;
      if (!S.reglas.length) return [];
      const porRegla = new Map();
      for (const e of E) {
        if (!e.win && e.fuente !== "Linux") continue;
        const hits = evaluarEvento(e);
        if (!hits) continue;
        for (const r of hits) {
          const k = r.id + "|" + (e.srcip || e.usuario || e.host || "?");
          if (!porRegla.has(k)) porRegla.set(k, { r, ev: [] });
          porRegla.get(k).ev.push(e);
        }
      }
      const out = [];
      const ultimas = {};
      for (const { r, ev } of porRegla.values()) {
        ev.sort((a, b) => a.ts - b.ts);
        // ráfagas de una hora: la misma regla sobre la misma entidad es un solo hallazgo
        let grupo = [];
        const cerrar = () => {
          if (!grupo.length) return;
          const e0 = grupo[0];
          const clave = e0.srcip || e0.usuario || e0.host || "";
          const { min: ts, max: tsFin } = V.rango(grupo, (x) => x.ts);
          const ents = [];
          if (e0.srcip) ents.push({ t: "ip", v: String(e0.srcip).toLowerCase(), rol: "origen" });
          if (e0.usuario) ents.push({ t: "usuario", v: String(e0.usuario).toLowerCase(), rol: "rel" });
          if (e0.host) ents.push({ t: "host", v: String(e0.host).toLowerCase(), rol: "objetivo" });
          out.push({
            id: "sg" + ++_n, detector: "sigma", ts, tsFin, compromiso: false,
            titulo: `${r.t}${clave ? ` — ${clave}` : ""}`,
            resumen: `Regla Sigma de la comunidad · nivel ${NIVEL_ES[r.n] || r.n} · ${grupo.length} evento${grupo.length === 1 ? "" : "s"}. ${r.d}`.trim(),
            sev: Math.max(1, Math.min(4, r.s || 2)), tactica: r.tactica, tecnica: r.tecnica, entidades: ents, eventos: grupo,
            sigma: { id: r.id, titulo: r.t, nivel: r.n, estado: r.st, autor: r.a, fecha: r.f, url: r.url, fp: r.fp, ref: r.ref, tags: r.tags },
          });
          ultimas[r.id] = (ultimas[r.id] || 0) + grupo.length;
          grupo = [];
        };
        for (const e of ev) { if (grupo.length && e.ts - grupo[grupo.length - 1].ts > 3600e3) cerrar(); grupo.push(e); }
        cerrar();
      }
      S.ultimas = ultimas;
      return out;
    },
  };
  if (V.DETECTORES && !V.DETECTORES.find((d) => d.id === "sigma")) V.DETECTORES.push(detector);
  S.urlRegla = URL_REGLA;
  S.NIVEL_ES = NIVEL_ES;
  S.evaluarEvento = evaluarEvento;
})(typeof window !== "undefined" ? window : globalThis);
