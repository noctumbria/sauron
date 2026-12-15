// Prueba el motor de SAURON en Node con los archivos de muestras/ (o los que se pasen).
// Uso:  node herramientas/probar_motor.js [archivo ...]
process.env.TZ = process.env.TZ || "America/Santiago";
const fs = require("fs");
const path = require("path");
const RAIZ = path.join(__dirname, "..");
for (const f of ["nucleo", "parsers", "detectores", "correlacion"]) {
  // eslint-disable-next-line no-eval
  (0, eval)(fs.readFileSync(path.join(RAIZ, "js", f + ".js"), "utf8"));
}
const V = globalThis.SAURON;

const args = process.argv.slice(2).filter((a) => !a.startsWith("--"));
const archivos = args.length ? args : fs.readdirSync(path.join(RAIZ, "muestras")).map((f) => path.join(RAIZ, "muestras", f));
let eventos = [];
let ioc = "";
for (const ruta of archivos) {
  const texto = fs.readFileSync(ruta, "utf8");
  const nombre = path.basename(ruta);
  if (V.esIOC(texto)) { ioc += texto + "\n"; console.log(`IOC      ${nombre}: ${V.leerIOC(texto).length} indicadores`); continue; }
  const f = V.detectarFormato(texto);
  if (!f) { console.log(`??       ${nombre}: formato no reconocido`); continue; }
  const evs = f.lector.leer(texto, nombre, { anio: 2026 });
  console.log(`${f.lector.id.padEnd(8)} ${nombre}: ${evs.length} eventos (confianza ${f.confianza.toFixed(2)}) sha256 ${V.sha256Puro(fs.readFileSync(ruta)).slice(0, 16)}…`);
  eventos.push(...evs);
}
const enr = V.enriquecer(eventos);
console.log("IP->equipo:", enr.ipHost);
const t0 = Date.now();
// Resultados simulados de VirusTotal del escenario (con --sin-vt se omiten)
let vtResultados = new Map();
if (!process.argv.includes("--sin-vt")) {
  const demo = fs.readFileSync(path.join(RAIZ, "js", "escenario-demo.js"), "utf8");
  vtResultados = new Map(Object.entries(JSON.parse(demo.slice(demo.indexOf("=") + 1).trim().replace(/;$/, "")).vt));
}
const { detecciones, porDetector, cfg } = V.detectar(eventos, { ioc, vtResultados });
const incs = V.correlacionar(detecciones, { cfg, ipHost: enr.ipHost });
console.log(`\n${eventos.length} eventos -> ${detecciones.length} detecciones -> ${incs.length} incidentes en ${Date.now() - t0} ms`);
console.log("Por detector:", porDetector);
for (const i of incs) {
  console.log(`\n[${i.score}] ${i.banda.nombre.toUpperCase()}  ${i.id}\n  ${i.titulo}`);
  console.log(`  P0: ${i.p0 ? i.p0.t + ":" + i.p0.v : "-"} | origen: ${i.origen ? i.origen.v : "-"} | fuentes: ${i.fuentes.join(", ")}`);
  console.log(`  Puntaje: ${i.partes.map((p) => p.v).join(" + ")}`);
  for (const d of i.detecciones) console.log(`   ${V.fmtHora(d.ts)} [${V.SEV[d.sev]}] ${d.tecnica || "-"} ${d.titulo}`);
}
// SHA-256 propio vs. el de Node
const crypto = require("crypto");
const prueba = fs.readFileSync(archivos[0]);
const ok = crypto.createHash("sha256").update(prueba).digest("hex") === V.sha256Puro(new Uint8Array(prueba));
console.log(`\nSHA-256 propio coincide con el de Node: ${ok}`);
