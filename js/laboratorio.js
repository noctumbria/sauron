/* SAURON — Análisis de archivos (laboratorio).
 *
 * Cada archivo se analiza aparte, sin mezclarse con los datos en vivo, y sin salir del navegador:
 *   - Registros (FortiGate, Windows, Linux, Entra, M365, CEF…): se corren los detectores solo sobre ese archivo y se muestran
 *     sus detecciones e incidentes. Se pueden sumar al análisis en vivo con un botón.
 *   - Listas de IOC: se cruzan con lo que vio la red en la ventana en vivo.
 *   - Cualquier otro archivo (ejecutable, Office, PDF, comprimido, script, acceso directo): tipo real según sus primeros bytes,
 *     extensión engañosa, macros, JavaScript en PDF, ejecutables dentro de comprimidos, firma digital, comandos peligrosos,
 *     URLs e IPs que contiene, y su reputación en VirusTotal por la huella SHA-256 (el archivo nunca se sube).
 */
(function (g) {
  "use strict";
  const V = (g.SAURON = g.SAURON || {});

  const EXT_EJEC = /\.(exe|dll|scr|com|msi|cpl|sys|pif)$/i;
  const EXT_SCRIPT = /\.(ps1|psm1|js|jse|vbs|vbe|bat|cmd|hta|wsf|wsh|sh|py)$/i;
  const DOBLE_EXT = /\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|zip)\s*\.(exe|scr|com|js|jse|vbs|vbe|bat|cmd|hta|lnk|ps1|pif)$/i;
  const SOSPECHOSOS = [ // [expresión, gravedad 1-4, qué es]
    [/-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{40,}/i, 4, "PowerShell con comando codificado en Base64"],
    [/\b(vssadmin|wmic)\b[^\n]{0,40}\bshadowcopy\b|\bvssadmin\b[^\n]{0,20}\bdelete\b|\bwbadmin\b[^\n]{0,20}\bdelete\b|bcdedit[^\n]{0,40}recoveryenabled/i, 4, "Borra copias de seguridad (típico de ransomware)"],
    [/mimikatz|sekurlsa|lsadump|kerberos::golden/i, 4, "Herramienta de robo de credenciales (Mimikatz)"],
    [/Add-MpPreference[^\n]{0,60}Exclusion|Set-MpPreference[^\n]{0,60}Disable/i, 4, "Desactiva o excluye al antivirus"],
    [/certutil(\.exe)?[^\n]{0,40}-(urlcache|decode)/i, 3, "Usa certutil para descargar o decodificar"],
    [/\bmshta\b|\brundll32\b[^\n]{0,80}(javascript|http)|regsvr32[^\n]{0,40}\/i:\s*http/i, 3, "Ejecuta código remoto con un binario de Windows (LOLBin)"],
    [/bitsadmin[^\n]{0,40}\/transfer|Start-BitsTransfer/i, 3, "Descarga archivos con BITS"],
    [/DownloadString|DownloadFile|Invoke-WebRequest|\biwr\b|Net\.WebClient|URLDownloadToFile|XMLHTTP/i, 2, "Descarga contenido de internet"],
    [/\bIEX\b|Invoke-Expression/i, 2, "Ejecuta texto como código (Invoke-Expression)"],
    [/FromBase64String|atob\(/i, 2, "Decodifica Base64 (contenido oculto)"],
    [/WScript\.Shell|Shell\.Application|ActiveXObject|CreateObject\(/i, 2, "Lanza programas desde un script"],
    [/schtasks[^\n]{0,20}\/create|New-ScheduledTask/i, 2, "Crea una tarea programada (persistencia)"],
    [/\\CurrentVersion\\Run\b/i, 2, "Se instala para arrancar con Windows (llave Run)"],
    [/VirtualAlloc|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection/i, 2, "Inyección de código en memoria"],
  ];
  const SEV = { 4: "Crítica", 3: "Alta", 2: "Media", 1: "Baja" };

  const latin1 = (b, n) => { let s = ""; const m = Math.min(b.length, n || b.length); for (let i = 0; i < m; i += 8192) s += String.fromCharCode.apply(null, b.subarray(i, Math.min(m, i + 8192))); return s; };
  const u16 = (b, o) => b[o] | (b[o + 1] << 8);
  const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
  const empieza = (b, ...xs) => xs.every((x, i) => b[i] === x);

  function tipoReal(b) {
    if (empieza(b, 0x4d, 0x5a)) return ["pe", "Ejecutable de Windows (PE)"];
    if (empieza(b, 0x25, 0x50, 0x44, 0x46)) return ["pdf", "PDF"];
    if (empieza(b, 0x50, 0x4b, 0x03, 0x04)) return ["zip", "ZIP (o documento de Office moderno)"];
    if (empieza(b, 0xd0, 0xcf, 0x11, 0xe0)) return ["ole", "Office antiguo (OLE: .doc, .xls, .msg, .msi)"];
    if (empieza(b, 0x7f, 0x45, 0x4c, 0x46)) return ["elf", "Ejecutable de Linux (ELF)"];
    if (empieza(b, 0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00)) return ["lnk", "Acceso directo de Windows (.lnk)"];
    if (empieza(b, 0x52, 0x61, 0x72, 0x21)) return ["rar", "RAR"];
    if (empieza(b, 0x37, 0x7a, 0xbc, 0xaf)) return ["7z", "7-Zip"];
    if (empieza(b, 0x7b, 0x5c, 0x72, 0x74, 0x66)) return ["rtf", "RTF"];
    if (empieza(b, 0x89, 0x50, 0x4e, 0x47) || empieza(b, 0xff, 0xd8) || empieza(b, 0x47, 0x49, 0x46)) return ["img", "Imagen"];
    if (b.length > 0x8006 && latin1(b.subarray(0x8001, 0x8006)) === "CD001") return ["iso", "Imagen de disco (ISO)"];
    if (!b.subarray(0, 8000).includes(0) || empieza(b, 0xff, 0xfe) || empieza(b, 0xfe, 0xff)) return ["texto", "Texto"];
    return ["bin", "Binario desconocido"];
  }

  function nombresZip(b) {
    const out = [];
    for (let i = 0; i < b.length - 30 && out.length < 400; i++) {
      if (b[i] === 0x50 && b[i + 1] === 0x4b && b[i + 2] === 0x03 && b[i + 3] === 0x04) {
        const n = u16(b, i + 26), x = u16(b, i + 28);
        if (n > 0 && n < 400) out.push(latin1(b.subarray(i + 30, i + 30 + n)));
        i += 29 + n + x;
      }
    }
    return out;
  }

  function analizarPE(b, hall) {
    const pe = u32(b, 0x3c);
    if (pe + 24 > b.length || latin1(b.subarray(pe, pe + 4)) !== "PE\0\0") { hall.push([2, "Cabecera PE dañada o manipulada"]); return {}; }
    const maquina = u16(b, pe + 4), nSec = u16(b, pe + 6), fecha = u32(b, pe + 8), carac = u16(b, pe + 22), opt = pe + 24, magic = u16(b, opt);
    const dirs = opt + (magic === 0x20b ? 112 : 96);
    const firmaTam = dirs + 4 * 8 + 8 <= b.length ? u32(b, dirs + 4 * 8 + 4) : 0;
    const secOff = opt + u16(b, pe + 20);
    const secciones = [];
    for (let i = 0; i < nSec && secOff + i * 40 + 8 <= b.length; i++) secciones.push(latin1(b.subarray(secOff + i * 40, secOff + i * 40 + 8)).replace(/\0+$/, ""));
    const info = { arquitectura: maquina === 0x8664 ? "64 bits" : maquina === 0x14c ? "32 bits" : `0x${maquina.toString(16)}`, tipo: carac & 0x2000 ? "DLL" : "Programa",
      compilado: fecha ? new Date(fecha * 1000).toISOString().slice(0, 10) : "—", firmado: firmaTam > 0, secciones };
    if (!info.firmado) hall.push([1, "Sin firma digital incrustada (los programas de Windows se firman por catálogo; los instaladores y programas de terceros normalmente la traen)"]);
    if (secciones.some((s) => /upx|aspack|mpress|themida|vmp/i.test(s))) hall.push([3, `Empaquetado u ofuscado (secciones ${secciones.join(", ")})`]);
    if (fecha && fecha * 1000 > Date.now() + 86400e3) hall.push([2, "Fecha de compilación en el futuro (manipulada)"]);
    return info;
  }

  function indicadores(texto) {
    const urls = [...new Set((texto.match(/\bhttps?:\/\/[^\s"'<>()\\^`{}|]{4,200}/gi) || []).map((u) => u.replace(/[.,;)\]]+$/, "")))].slice(0, 40);
    const ips = [...new Set((texto.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).filter((ip) => ip.split(".").every((x) => +x < 256) && !/^(10|127|0|169\.254|192\.168)\./.test(ip) && !/^172\.(1[6-9]|2\d|3[01])\./.test(ip) && !/^(\d+)\.0\.0\.0$/.test(ip)))].slice(0, 40);
    const dominios = [...new Set(urls.map((u) => { try { return new URL(u).hostname.toLowerCase(); } catch (e) { return ""; } }).filter(Boolean))];
    return { urls, ips, dominios };
  }

  /** Análisis de un archivo cualquiera. contexto: { decodificar, cfg, vistos (Set de IP/dominios vistos en vivo) } */
  async function analizar(nombre, bytes, ctx) {
    const r = { nombre, tam: bytes.length, sha256: await V.sha256(bytes), cargado: Date.now(), hallazgos: [], tipo: "", tipoNombre: "", clase: "", indicadores: null, vt: null };
    const [t, tn] = tipoReal(bytes);
    r.tipo = t; r.tipoNombre = tn;
    const hall = [];
    // registros e IOC
    if (t === "texto") {
      const texto = ctx.decodificar(bytes);
      if (V.esIOC(texto)) {
        r.clase = "ioc"; r.ioc = V.leerIOC(texto);
        r.ioc_vistos = r.ioc.filter((x) => ctx.vistos.has(String(x).toLowerCase()));
        if (r.ioc_vistos.length) hall.push([4, `${r.ioc_vistos.length} indicador(es) de la lista aparecieron en la red en la ventana en vivo`]);
      } else {
        const f = V.detectarFormato(texto);
        if (f && !EXT_SCRIPT.test(nombre)) {
          r.clase = "registro"; r.formato = f.lector.nombre;
          try { r.evs = f.lector.leer(texto, nombre, { anio: new Date().getFullYear() }); } catch (e) { r.error = "No se pudo leer: " + e.message; r.evs = []; }
          if (r.evs.length) {
            const ts = r.evs.map((e) => e.ts).filter(isFinite).sort((a, b) => a - b);
            r.desde = ts[0]; r.hasta = ts[ts.length - 1];
            const res = V.detectar(r.evs.slice().sort((a, b) => a.ts - b.ts), ctx.cfg);
            r.detecciones = res.detecciones;
            r.incidentes = V.correlacionar(res.detecciones, { cfg: res.cfg, ipHost: V.enriquecer(r.evs).ipHost });
            const peor = Math.max(0, ...r.detecciones.map((d) => d.sev));
            if (peor >= 3) hall.push([peor, `${r.detecciones.filter((d) => d.sev >= 3).length} detección(es) altas o críticas en el registro`]);
          } else if (!r.error) r.error = "Se reconoció el formato, pero no trae eventos útiles";
        } else {
          r.clase = EXT_SCRIPT.test(nombre) ? "script" : "texto";
        }
        if (r.clase !== "registro") {
          for (const [re, s, que] of SOSPECHOSOS) if (re.test(texto)) hall.push([s, que]);
          r.indicadores = indicadores(texto);
        }
      }
    } else {
      r.clase = "archivo";
      const crudo = latin1(bytes, 6e6);
      const ancho = latin1(bytes.subarray(0, 4e6).filter((x, i) => i % 2 === 0)); // texto UTF-16 (accesos directos, scripts dentro de binarios)
      if (t === "pe") r.pe = analizarPE(bytes, hall);
      if (t === "pdf") {
        const marcas = [["/JavaScript", 3, "Contiene JavaScript"], ["/JS", 3, "Contiene JavaScript"], ["/OpenAction", 2, "Ejecuta una acción al abrirse"], ["/AA", 2, "Acciones automáticas"],
          ["/Launch", 4, "Intenta lanzar un programa"], ["/EmbeddedFile", 3, "Trae archivos incrustados"], ["/XFA", 2, "Formulario XFA (vector de ataques antiguos)"]];
        const vistas = new Set();
        for (const [m, s, que] of marcas) if (crudo.includes(m) && !vistas.has(que)) { vistas.add(que); hall.push([s, `${que} (${m})`]); }
      }
      if (t === "zip") {
        r.contenido = nombresZip(bytes);
        if (r.contenido.some((n) => /vbaProject\.bin$/i.test(n))) hall.push([3, "Documento de Office con macros"]);
        if (r.contenido.some((n) => /(^|\/)(embeddings|activeX)\//i.test(n))) hall.push([2, "Trae objetos incrustados o controles ActiveX"]);
        const peligro = r.contenido.filter((n) => EXT_EJEC.test(n) || EXT_SCRIPT.test(n) || /\.(lnk|iso|img|vhdx?)$/i.test(n));
        if (peligro.length) hall.push([3, `El comprimido trae ejecutables, scripts o accesos directos: ${peligro.slice(0, 5).join(", ")}`]);
      }
      if (t === "ole" && /_VBA_PROJECT|Attribute VB_|VBA/.test(crudo)) hall.push([3, "Documento de Office con macros"]);
      if (t === "lnk" && /powershell|cmd\.exe|mshta|wscript|cscript|rundll32|http/i.test(ancho + crudo)) hall.push([4, "Acceso directo que lanza comandos o descarga algo"]);
      if (t === "iso") hall.push([2, "Imagen de disco: se usa para saltarse las protecciones de archivos descargados"]);
      for (const [re, s, que] of SOSPECHOSOS) if (s >= 3 && (re.test(crudo) || re.test(ancho))) hall.push([s, que]);
      r.indicadores = indicadores(crudo + "\n" + ancho);
    }
    // extensión engañosa
    if (DOBLE_EXT.test(nombre)) hall.push([4, "Doble extensión: se hace pasar por documento pero es ejecutable"]);
    if ((t === "pe" || t === "elf") && !EXT_EJEC.test(nombre)) hall.push([4, `Es un ejecutable disfrazado: la extensión dice otra cosa (${(nombre.match(/\.[^.]+$/) || ["sin extensión"])[0]})`]);
    if (t === "zip" && /\.(pdf|jpe?g|png|txt)$/i.test(nombre)) hall.push([3, "Es un comprimido disfrazado de documento o imagen"]);
    if (r.indicadores) {
      const enRed = [...new Set([...r.indicadores.ips, ...r.indicadores.dominios].map((x) => x.toLowerCase()))].filter((x) => ctx.vistos.has(x));
      r.indicadores.enRed = enRed;
      if (enRed.length) hall.push([3, `${enRed.length} dirección(es) del archivo ya aparecieron en la red: ${enRed.slice(0, 4).join(", ")}`]);
    }
    r.hallazgos = hall.sort((a, b) => b[0] - a[0]);
    return r;
  }

  /** Veredicto final con lo estático y VirusTotal. */
  function veredicto(r) {
    const vt = r.vt && r.vt.encontrado ? r.vt : null;
    const peor = Math.max(0, ...r.hallazgos.map((h) => h[0]));
    if (r.clase === "registro") {
      const d = Math.max(0, ...(r.detecciones || []).map((x) => x.sev));
      return d >= 4 ? ["s4", "Detecciones críticas"] : d >= 3 ? ["s3", "Detecciones altas"] : d ? ["s2", "Con detecciones"] : ["ok", "Sin detecciones"];
    }
    if (r.clase === "ioc") return r.ioc_vistos.length ? ["s4", "IOC vistos en la red"] : ["ok", "Ningún IOC en la red"];
    if ((vt && vt.malicioso >= 3) || peor >= 4) return ["s4", "Malicioso"];
    if ((vt && (vt.malicioso || vt.sospechoso)) || peor >= 3) return ["s3", "Sospechoso"];
    if (peor >= 2) return ["s2", "Revisar"];
    if (vt) return ["ok", "Sin hallazgos"];
    return ["", "Sin hallazgos estáticos"];
  }

  V.laboratorio = { analizar, veredicto, tipoReal, SEV };
})(typeof window !== "undefined" ? window : globalThis);
