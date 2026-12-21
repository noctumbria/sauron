// SAURON — motor 24/7. Corre el MISMO motor de detección y correlación de la consola, pero dentro del servicio:
// así SAURON detecta, avisa y defiende aunque nadie tenga la consola abierta.
// Lo lanza sauron_defensa.py:  node sauron_motor.js http://127.0.0.1:8765 <archivo con el token>
"use strict";
process.env.TZ = process.env.TZ || "America/Santiago";
const fs = require("fs");
const path = require("path");
const RAIZ = path.join(__dirname, "..");
for (const f of ["nucleo", "parsers", "detectores", "sigma", "correlacion", "vivo"]) {
  (0, eval)(fs.readFileSync(path.join(RAIZ, "js", f + ".js"), "utf8")); // eslint-disable-line no-eval
}
const V = globalThis.SAURON;
const URL_BASE = process.argv[2] || "http://127.0.0.1:8765";
const TOKEN = fs.readFileSync(process.argv[3], "utf8").trim();
const CADA_MS = 60e3;
const log = (m) => process.stderr.write(`[${new Date().toISOString().slice(0, 19)}] motor: ${m}\n`);

const est = { seq: 0, grupos: new Map(), ventanaH: 6 };

async function pedir(ruta, opc = {}) {
  const r = await fetch(URL_BASE + ruta, { ...opc, headers: { "X-Sauron-Token": TOKEN, "Content-Type": "application/json", "Accept-Encoding": "identity", ...(opc.headers || {}) } }); // local: sin compresión
  if (!r.ok) throw new Error(`${ruta}: HTTP ${r.status}`);
  return r.json();
}

async function traer() {
  for (let vueltas = 0; vueltas < 40; vueltas++) {
    const j = await pedir(`/api/vivo?desde=${est.seq}&max=20000`);
    est.seq = j.seq;
    for (const l of V.vivo.procesar(j.registros)) {
      const k = l.fid + "|" + l.fmt;
      if (!est.grupos.has(k)) est.grupos.set(k, []);
      const a = est.grupos.get(k);
      for (const e of l.evs) a.push(e);
    }
    if (j.registros.length < 20000) break;
  }
  const limite = Date.now() - est.ventanaH * 3600e3;
  for (const [k, a] of est.grupos) if (a.length && a[0].ts < limite) est.grupos.set(k, a.filter((e) => e.ts >= limite));
}

const firma = (d) => `${d.detector}|${String(d.titulo || "").toLowerCase().replace(/\d+([.,]\d+)?/g, "#")}`;

async function analizar() {
  const [ctx, nombres, sg] = await Promise.all([pedir("/api/motor/contexto"), pedir("/api/nombres").catch(() => ({ ips: {} })),
    pedir("/api/sigma?firma=" + encodeURIComponent(V.sigma.firma)).catch(() => null)]);
  if (sg && !sg.igual && sg.reglas) { V.sigma.cargar(sg); log(`reglas Sigma: ${V.sigma.reglas.length} activas (${sg.version})`); }
  est.ventanaH = ctx.ventana_horas || 6;
  const eventos = [...est.grupos.values()].flat().sort((a, b) => a.ts - b.ts);
  const enr = V.enriquecer(eventos);
  const ipHost = {};
  for (const [ip, d] of Object.entries(nombres.ips || {})) { const h = V.normHost(d.n); if (h) ipHost[ip] = h; }
  Object.assign(ipHost, enr.ipHost);
  const p = ctx.consola || {};
  const r = V.detectar(eventos, { noEnlazar: p.noEnlazar || "", dnsInternos: p.dnsInternos || "", destinosConfiables: p.destinosConfiables || "", equiposAdmin: p.equiposAdmin || "", cuentasTrampa: (p.cuentasTrampa || []).join("\n"), ioc: (ctx.ioc || []).join("\n"), iocInfo: ctx.ioc_info || {}, nubes: ctx.nubes || [], externas: ctx.externas || [], rutinas: ctx.rutinas || [] });
  const sup = new Set(ctx.supresiones || []);
  const dets = r.detecciones.filter((d) => !sup.has(firma(d)));
  const incs = V.correlacionar(dets, { cfg: r.cfg, ipHost });
  const resumen = incs.map((i) => ({
    id: i.id, titulo: i.titulo, score: i.score, sev: i.banda.sev, ts: i.ts, tsFin: i.tsFin, fuentes: i.fuentes, tacticas: i.tacticas || [...new Set(i.detecciones.map((d) => d.tactica).filter(Boolean))],
    historia: (i.historia || "").slice(0, 400), p0: i.p0 ? { t: i.p0.t, v: i.p0.v } : null, origen: i.origen ? { t: i.origen.t, v: i.origen.v } : null,
    detecciones: i.detecciones.map((d) => ({ detector: d.detector, titulo: d.titulo, sev: d.sev, tactica: d.tactica, tecnica: d.tecnica, ts: d.ts, firma: firma(d),
      sigma: d.sigma ? { id: d.sigma.id, url: d.sigma.url, nivel: d.sigma.nivel } : undefined,
      entidades: (d.entidades || []).filter(Boolean).filter((e) => e.v).map((e) => ({ t: e.t, v: e.v, rol: e.rol })) })),
  }));
  // Destinos de beaconing sin dueño conocido: pedir su ficha encola la consulta RDAP y el próximo ciclo ya los nombra
  const sinDueno = [...new Set(dets.filter((d) => d.detector === "exfiltracion" && /beaconing/.test(d.titulo) && !/\(.+\) cada/.test(d.titulo))
    .flatMap((d) => (d.entidades || []).filter((e) => e && e.t === "ip" && e.rol === "objetivo").map((e) => e.v)))].slice(0, 100);
  if (sinDueno.length) pedir("/api/ip?ips=" + sinDueno.join(",")).catch(() => {});
  // Para la línea base aprendida: qué cuenta entra desde dónde a qué equipo (sin horas ni detalle)
  const acc = new Map();
  for (const e of eventos) if (e.tipo === "auth" && e.accion === "ok" && e.usuario && e.srcip) { const k = e.usuario + "|" + e.srcip + "|" + (e.host || ""); acc.set(k, (acc.get(k) || 0) + 1); }
  const accesos = [...acc].sort((a, b) => b[1] - a[1]).slice(0, 5000);
  await pedir("/api/motor", { method: "POST", body: JSON.stringify({ accesos, incidentes: resumen, eventos: eventos.length, detecciones: dets.length, suprimidas: r.detecciones.length - dets.length }) });
}

async function ciclo() {
  try { await traer(); await analizar(); }
  catch (e) { log(e.message); }
  setTimeout(ciclo, CADA_MS);
}
log("iniciado");
ciclo();
