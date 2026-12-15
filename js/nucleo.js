/* SAURON — núcleo: utilidades compartidas (navegador y Node). Sin red. */
(function (g) {
  "use strict";
  const V = (g.SAURON = g.SAURON || {});

  // ------------------------------------------------------------ fechas
  const MESES = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11,
    ene: 0, abr: 3, ago: 7, dic: 11 };

  /** Interpreta una fecha. Sin zona explícita se toma como hora local del equipo. */
  function parseTs(s, opts) {
    if (s == null || s === "") return NaN;
    if (typeof s === "number") {
      if (s > 1e17) return Math.round(s / 1e6); // nanosegundos
      if (s > 1e14) return Math.round(s / 1e3); // microsegundos
      return s > 1e11 ? s : s * 1000; // milisegundos / segundos
    }
    s = String(s).trim();
    if (/^\d{10,19}$/.test(s)) return parseTs(Number(s));
    const dn = s.match(/\/Date\((\d+)/); // ConvertTo-Json de PowerShell 5.1
    if (dn) return Number(dn[1]);
    // ISO 8601 / "2026-12-10 03:15:22"
    let m = s.match(/^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d+))?)?\s*(Z|[+-]\d{2}:?\d{2})?$/i);
    if (m) {
      const ms = m[7] ? Number((m[7] + "000").slice(0, 3)) : 0;
      let tz = m[8];
      if (!tz && opts && opts.utc) tz = "Z";
      if (tz) {
        const iso = `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6] || "00"}.${String(ms).padStart(3, "0")}${tz.length === 5 ? tz.slice(0, 3) + ":" + tz.slice(3) : tz}`;
        return Date.parse(iso);
      }
      return new Date(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0), ms).getTime();
    }
    // dd-mm-yyyy hh:mm:ss o dd/mm/yyyy (formato chileno del Visor de eventos)
    m = s.match(/^(\d{1,2})[-/](\d{1,2})[-/](\d{4})\s+(\d{1,2}):(\d{2})(?::(\d{2}))?/);
    if (m) return new Date(+m[3], +m[2] - 1, +m[1], +m[4], +m[5], +(m[6] || 0)).getTime();
    // syslog "Dec 10 03:26:41" o CEF "Dec 10 2026 03:26:41"
    m = s.match(/^([A-Za-z]{3})\s+(\d{1,2})\s+(?:(\d{4})\s+)?(\d{2}):(\d{2}):(\d{2})/);
    if (m && MESES[m[1].toLowerCase()] != null) {
      const anio = m[3] ? +m[3] : (opts && opts.anio) || new Date().getFullYear();
      return new Date(anio, MESES[m[1].toLowerCase()], +m[2], +m[4], +m[5], +m[6]).getTime();
    }
    const d = Date.parse(s);
    return isNaN(d) ? NaN : d;
  }

  const pad = (n, w = 2) => String(n).padStart(w, "0");
  function fmtFecha(ts) {
    if (!isFinite(ts)) return "—";
    const d = new Date(ts);
    return `${pad(d.getDate())}-${pad(d.getMonth() + 1)}-${d.getFullYear()} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }
  function fmtHora(ts) {
    if (!isFinite(ts)) return "—";
    const d = new Date(ts);
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }
  function fmtDur(ms) {
    if (!isFinite(ms) || ms < 0) return "—";
    const s = Math.round(ms / 1000);
    if (s < 60) return `${s} s`;
    if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60 ? (s % 60) + " s" : ""}`.trim();
    const h = Math.floor(s / 3600), mi = Math.round((s % 3600) / 60);
    return `${h} h ${mi} min`;
  }
  function fmtBytes(b) {
    if (!isFinite(b)) return "—";
    const u = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
    return `${b.toFixed(b < 10 && i ? 1 : 0).replace(".", ",")} ${u[i]}`;
  }

  // ------------------------------------------------------------ redes
  function ipNum(ip) {
    const p = String(ip).split(".");
    if (p.length !== 4) return null;
    let n = 0;
    for (const x of p) {
      const v = Number(x);
      if (!/^\d{1,3}$/.test(x) || v > 255) return null;
      n = n * 256 + v;
    }
    return n;
  }
  const esIPv4 = (s) => ipNum(s) !== null;
  function parseCidr(c) {
    const [ip, bits] = String(c).trim().split("/");
    const n = ipNum(ip);
    if (n === null) return null;
    const b = bits === undefined ? 32 : Number(bits);
    const mask = b === 0 ? 0 : (0xffffffff << (32 - b)) >>> 0;
    return { red: (n & mask) >>> 0, mask };
  }
  function enRedes(ip, redes) {
    const n = ipNum(ip);
    if (n === null) return false;
    for (const r of redes) if (r && ((n & r.mask) >>> 0) === r.red) return true;
    return false;
  }

  // ------------------------------------------------------------ identidades
  /** "DEMO\\Juan.P" , "juan.p@demo.cl" -> "juan.p". Cuentas de equipo (terminan en $) se descartan. */
  function normUsuario(u) {
    if (!u) return "";
    let s = String(u).trim();
    if (!s || s === "-" || /^n\/?a$/i.test(s) || s.endsWith("$")) return "";
    if (s.includes("\\")) s = s.split("\\").pop();
    if (s.includes("@")) s = s.split("@")[0];
    s = s.toLowerCase();
    if (["system", "anonymous logon", "local service", "network service", "sistema"].includes(s)) return "";
    return s;
  }
  /** "SRV-ARCHIVOS.demo.local" -> "srv-archivos" */
  function normHost(h) {
    if (!h) return "";
    const s = String(h).trim().toLowerCase();
    if (!s || s === "-" || esIPv4(s)) return "";
    return s.split(".")[0];
  }

  // ------------------------------------------------------------ texto
  /** CSV con comillas (RFC 4180). Devuelve array de arrays. Detecta ; o , */
  function parseCSV(texto) {
    const filas = [];
    const primera = texto.slice(0, texto.indexOf("\n") >>> 0 || texto.length);
    const sep = (primera.match(/;/g) || []).length > (primera.match(/,/g) || []).length ? ";" : ",";
    let fila = [], campo = "", q = false;
    for (let i = 0; i < texto.length; i++) {
      const c = texto[i];
      if (q) {
        if (c === '"') {
          if (texto[i + 1] === '"') { campo += '"'; i++; } else q = false;
        } else campo += c;
      } else if (c === '"') q = true;
      else if (c === sep) { fila.push(campo); campo = ""; }
      else if (c === "\n" || c === "\r") {
        if (c === "\r" && texto[i + 1] === "\n") i++;
        fila.push(campo); campo = "";
        if (fila.length > 1 || fila[0] !== "") filas.push(fila);
        fila = [];
      } else campo += c;
    }
    if (campo !== "" || fila.length) { fila.push(campo); filas.push(fila); }
    return filas;
  }
  /** Convierte filas CSV a objetos; las claves conservan su nombre original. */
  function csvObjetos(texto) {
    const f = parseCSV(texto.replace(/^﻿/, ""));
    if (!f.length) return [];
    const cab = f[0].map((h) => h.trim());
    return f.slice(1).map((r, i) => {
      const o = { __linea: i + 2 };
      cab.forEach((h, j) => (o[h] = r[j] !== undefined ? r[j] : ""));
      return o;
    });
  }
  /** Busca un campo sin importar mayúsculas, espacios ni guiones bajos. */
  function campo(o, ...nombres) {
    if (!o.__idx) {
      Object.defineProperty(o, "__idx", { value: {}, enumerable: false });
      for (const k of Object.keys(o)) o.__idx[k.toLowerCase().replace(/[\s_()-]/g, "")] = k;
    }
    for (const n of nombres) {
      const k = o.__idx[n.toLowerCase().replace(/[\s_()-]/g, "")];
      if (k !== undefined && o[k] !== "" && o[k] != null) return o[k];
    }
    return "";
  }
  /** key=value y key="valor con espacios" (FortiGate). */
  function parseKV(linea) {
    const o = {};
    const re = /([A-Za-z_][\w-]*)=("((?:[^"\\]|\\.)*)"|[^\s]*)/g;
    let m;
    while ((m = re.exec(linea))) o[m[1]] = m[3] !== undefined ? m[3] : m[2];
    return o;
  }
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  // ------------------------------------------------------------ SHA-256
  // Implementación propia como respaldo cuando crypto.subtle no está disponible.
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
    0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
    0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
  function sha256Puro(bytes) {
    const H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    const l = bytes.length;
    const total = ((l + 9 + 63) >> 6) << 6;
    const m = new Uint8Array(total);
    m.set(bytes);
    m[l] = 0x80;
    const bits = l * 8;
    const dv = new DataView(m.buffer);
    dv.setUint32(total - 4, bits >>> 0);
    dv.setUint32(total - 8, Math.floor(bits / 0x100000000));
    const W = new Uint32Array(64);
    const r = (x, n) => (x >>> n) | (x << (32 - n));
    for (let o = 0; o < total; o += 64) {
      for (let i = 0; i < 16; i++) W[i] = dv.getUint32(o + i * 4);
      for (let i = 16; i < 64; i++) {
        const s0 = r(W[i - 15], 7) ^ r(W[i - 15], 18) ^ (W[i - 15] >>> 3);
        const s1 = r(W[i - 2], 17) ^ r(W[i - 2], 19) ^ (W[i - 2] >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, gg, h] = H;
      for (let i = 0; i < 64; i++) {
        const t1 = (h + (r(e, 6) ^ r(e, 11) ^ r(e, 25)) + ((e & f) ^ (~e & gg)) + K[i] + W[i]) >>> 0;
        const t2 = ((r(a, 2) ^ r(a, 13) ^ r(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
        h = gg; gg = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += gg; H[7] += h;
    }
    return Array.from(H, (x) => x.toString(16).padStart(8, "0")).join("");
  }
  async function sha256(bytes) {
    try {
      const c = g.crypto && g.crypto.subtle;
      if (c) {
        const d = await c.digest("SHA-256", bytes);
        return Array.from(new Uint8Array(d), (x) => x.toString(16).padStart(2, "0")).join("");
      }
    } catch (e) { /* respaldo */ }
    return sha256Puro(bytes);
  }

  /** Mínimo y máximo sin expandir el arreglo (Math.min(...a) revienta la pila con >100 mil elementos). */
  function rango(arr, fn) {
    let min = Infinity, max = -Infinity;
    for (const x of arr) { const v = fn ? fn(x) : x; if (v < min) min = v; if (v > max) max = v; }
    return { min, max };
  }

  Object.assign(V, {
    rango, parseTs, fmtFecha, fmtHora, fmtDur, fmtBytes, ipNum, esIPv4, parseCidr, enRedes,
    normUsuario, normHost, parseCSV, csvObjetos, campo, parseKV, esc, sha256, sha256Puro, pad,
  });
})(typeof window !== "undefined" ? window : globalThis);
