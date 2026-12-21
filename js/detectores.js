/* SAURON — detectores. Cada uno recibe los eventos normalizados y devuelve detecciones.
 *
 * Detección:
 *  { id, detector, titulo, resumen, sev(1-4), ts, tsFin, tactica, tecnica, compromiso,
 *    entidades:[{t:'ip'|'usuario'|'host'|'dominio'|'correo', v, rol:'origen'|'objetivo'|'rel'}], eventos:[...] }
 */
(function (g) {
  "use strict";
  const V = g.SAURON;
  const { enRedes, parseCidr, fmtBytes, fmtDur, normUsuario } = V;

  // ------------------------------------------------------------------ MITRE ATT&CK
  const TACTICAS = {
    TA0043: { n: "Reconocimiento", o: 1 }, TA0042: { n: "Desarrollo de recursos", o: 1 }, TA0001: { n: "Acceso inicial", o: 3 }, TA0002: { n: "Ejecución", o: 4 },
    TA0003: { n: "Persistencia", o: 5 }, TA0004: { n: "Escalada de privilegios", o: 6 }, TA0005: { n: "Evasión de defensas", o: 7 },
    TA0006: { n: "Acceso a credenciales", o: 2 }, TA0007: { n: "Descubrimiento", o: 9 }, TA0008: { n: "Movimiento lateral", o: 10 },
    TA0009: { n: "Recolección", o: 11 }, TA0011: { n: "Comando y control", o: 12 }, TA0010: { n: "Exfiltración", o: 13 },
    TA0040: { n: "Impacto", o: 14 },
  };
  const TECNICAS = {
    T1110: "Fuerza bruta", "T1110.003": "Password spraying", T1078: "Cuentas válidas",
    T1621: "Bombardeo de solicitudes MFA", T1046: "Descubrimiento de servicios de red", T1595: "Escaneo activo",
    "T1136.001": "Crear cuenta local", "T1136.002": "Crear cuenta de dominio", T1098: "Manipulación de cuentas",
    "T1098.002": "Permisos adicionales de correo", "T1098.003": "Roles adicionales en la nube",
    "T1543.003": "Servicio de Windows", "T1053.005": "Tarea programada", "T1070.001": "Borrar registros de eventos de Windows",
    "T1562.002": "Deshabilitar el registro de eventos", "T1548.003": "Sudo y caché de sudo", T1021: "Servicios remotos",
    "T1071.001": "Protocolos web (C2)", "T1071.004": "DNS (C2)", T1071: "Protocolo de capa de aplicación",
    T1048: "Exfiltración por protocolo alternativo", "T1114.003": "Regla de reenvío de correo",
    "T1564.008": "Reglas para ocultar correo", T1560: "Archivar datos recolectados", T1105: "Transferencia de herramientas",
    T1190: "Explotación de aplicación expuesta", T1567: "Exfiltración por servicio web", "T1021.001": "Escritorio remoto (RDP)",
    T1528: "Robo de token de aplicación (consentimiento ilícito)", "T1098.001": "Credenciales adicionales en la nube", "T1078.004": "Cuentas de nube",
    "T1556.006": "Modificar la autenticación multifactor", "T1484.002": "Modificar la confianza de dominio (federación)", T1530: "Datos de almacenamiento en la nube",
    "T1114.002": "Recolección de correo remoto", T1199: "Relación de confianza (socio)", T1556: "Modificar el proceso de autenticación",
    T1485: "Destrucción de datos", T1486: "Cifrado de datos (ransomware)", "T1567.002": "Exfiltración a almacenamiento en la nube",
  };
  const SEV = { 1: "Baja", 2: "Media", 3: "Alta", 4: "Crítica" };

  // ------------------------------------------------------------------ configuración
  const CFG_BASE = {
    redes: "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16",
    paisBase: "CL, Chile, Reserved",
    horaDesde: 7, horaHasta: 21,
    fbIntentos: 8, fbVentanaMin: 10, sprayUsuarios: 5, mfaFallas: 3, exitoTrasMin: 30,
    escaneoPuertos: 15, escaneoHosts: 20, lateralEquipos: 3, exfilMB: 200, beaconMin: 8,
    ventanaCorrelacionH: 6, nubeDescargas: 500, nubeBorrados: 300, nubeRenombres: 100,
    ioc: "", iocInfo: {}, nubes: [], externas: [], rutinas: [], automatizadoMin: 12, reglas: "", confiables: "", equiposAdmin: "", cuentasTrampa: "", noEnlazar: "", dominiosPropios: "", dnsInternos: "", destinosConfiables: "",
    vtActivo: false, vtPuente: "http://127.0.0.1:8765", vtTTLh: 24, vtMax: 60, vtUmbral: 3,
  };

  function prepararCfg(cfg) {
    const c = Object.assign({}, CFG_BASE, cfg || {});
    const lista = (s) => String(s || "").split(/[\n,;]+/).map((x) => x.trim()).filter((x) => x && !x.startsWith("#"));
    c._redes = lista(c.redes).map(parseCidr).filter(Boolean);
    c._paisBase = new Set(lista(c.paisBase).map((x) => x.toLowerCase()));
    c._ioc = new Set(lista(c.ioc).map((x) => x.toLowerCase()));
    c._confiables = new Set(lista(c.confiables).map((x) => x.toLowerCase()));
    c._admin = new Set(lista(c.equiposAdmin).map((x) => x.toLowerCase()));
    c._noEnlazar = new Set(lista(c.noEnlazar).map((x) => x.toLowerCase()));
    c._dominios = new Set(lista(c.dominiosPropios).map((x) => x.toLowerCase()));
    c._dnsInternos = new Set(lista(c.dnsInternos));
    c._destConf = lista(c.destinosConfiables).map(parseCidr).filter(Boolean);
    c._nubes = Array.isArray(c.nubes) ? c.nubes.slice().sort((a, b) => a[0] - b[0]) : [];
    c._rutinas = new Set(Array.isArray(c.rutinas) ? c.rutinas : []);
    c._externas = Array.isArray(c.externas) ? c.externas : []; // [ini, fin, objeto, política, nombre, destino] leídos del firewall
    c._trampa = new Set(lista(Array.isArray(c.cuentasTrampa) ? c.cuentasTrampa.join("\n") : c.cuentasTrampa).map((x) => normUsuario(x)).filter(Boolean));
    c.interno = (ip) => !!ip && enRedes(ip, c._redes);
    return c;
  }

  // ------------------------------------------------------------------ utilidades
  let _n = 0;
  function det(o) {
    _n++;
    const { min: ts, max: tsFin } = V.rango(o.eventos, (e) => e.ts);
    const ents = [];
    const vistos = new Set();
    for (const x of o.entidades || []) {
      if (!x || !x.v) continue;
      const k = x.t + ":" + String(x.v).toLowerCase() + ":" + x.rol;
      if (vistos.has(k)) continue;
      vistos.add(k);
      ents.push({ t: x.t, v: String(x.v).toLowerCase(), rol: x.rol || "rel" });
    }
    return Object.assign({ id: "d" + _n, ts, tsFin, compromiso: false, resumen: "" }, o, { entidades: ents });
  }
  /** Agrupa en ráfagas: eventos con la misma clave separados por menos de `gap` ms. */
  function rafagas(eventos, clave, gap) {
    const m = new Map();
    for (const e of eventos) {
      const k = clave(e);
      if (k == null || k === "") continue;
      if (!m.has(k)) m.set(k, []);
      m.get(k).push(e);
    }
    const out = [];
    for (const [k, lista] of m) {
      lista.sort((a, b) => a.ts - b.ts);
      let cur = [lista[0]];
      for (let i = 1; i < lista.length; i++) {
        if (lista[i].ts - lista[i - 1].ts <= gap) cur.push(lista[i]);
        else { out.push({ k, ev: cur }); cur = [lista[i]]; }
      }
      out.push({ k, ev: cur });
    }
    return out;
  }
  const uniq = (arr) => [...new Set(arr.filter(Boolean))];
  const lista = (arr, n = 5) => (arr.length > n ? arr.slice(0, n).join(", ") + ` y ${arr.length - n} más` : arr.join(", "));
  const canalDe = (e) => e.extra.canal || (e.fuente === "Windows" ? (e.extra.logonType === "10" ? "RDP" : "dominio Windows") : e.fuente);
  const hora = (ts) => new Date(ts).getHours();

  // =================================================================== D1 credenciales
  const credenciales = {
    id: "credenciales", nombre: "Ataque a credenciales", icono: "llave",
    descripcion: "Fuerza bruta, password spraying, bombardeo MFA y acceso exitoso justo después.",
    run(E, c) {
      const out = [];
      const gap = c.fbVentanaMin * 60e3;
      const fallas = E.filter((e) => e.tipo === "auth" && e.accion === "falla");
      const exitos = E.filter((e) => e.tipo === "auth" && e.accion === "ok");
      const usados = new Set();
      // Por IP de origen
      for (const r of rafagas(fallas, (e) => e.srcip, gap)) {
        if (r.ev.length < c.fbIntentos) continue;
        r.ev.forEach((e) => usados.add(e));
        const users = uniq(r.ev.map((e) => e.usuario));
        const hosts = uniq(r.ev.map((e) => e.host));
        const spray = users.length >= c.sprayUsuarios;
        const canal = canalDe(r.ev[0]);
        const int = c.interno(r.k);
        const d = det({
          detector: this.id, eventos: r.ev, tactica: "TA0006", tecnica: spray ? "T1110.003" : "T1110",
          sev: spray || int || r.ev.length >= c.fbIntentos * 3 ? 3 : 2,
          titulo: `${spray ? "Password spraying" : "Fuerza bruta"} contra ${canal} desde ${r.k}`,
          resumen: `${r.ev.length} intentos fallidos en ${fmtDur(r.ev[r.ev.length - 1].ts - r.ev[0].ts)} contra ${users.length} cuenta(s): ${lista(users)}.${int ? " El origen es una IP interna." : ""}`,
          entidades: [{ t: "ip", v: r.k, rol: "origen" }, ...users.slice(0, 12).map((u) => ({ t: "usuario", v: u, rol: "objetivo" })), ...hosts.map((h) => ({ t: "host", v: h, rol: "objetivo" }))],
        });
        out.push(d);
        // ¿entró después?
        const fin = r.ev[r.ev.length - 1].ts;
        const ok = exitos.find((e) => e.srcip === r.k && e.ts >= r.ev[0].ts && e.ts - fin <= c.exitoTrasMin * 60e3);
        if (ok) {
          out.push(det({
            detector: this.id, eventos: [ok], tactica: "TA0001", tecnica: "T1078", sev: 4, compromiso: true,
            titulo: `Acceso exitoso tras ${spray ? "spraying" : "fuerza bruta"}: ${ok.usuario || "cuenta"} vía ${canalDe(ok)}`,
            resumen: `Después de ${r.ev.length} fallas, ${r.k} entró con la cuenta ${ok.usuario}${ok.extra.tunnelip ? ` y recibió la IP de túnel ${ok.extra.tunnelip}` : ""}${ok.host ? ` en ${ok.host}` : ""}.`,
            entidades: [{ t: "ip", v: r.k, rol: "origen" }, { t: "usuario", v: ok.usuario, rol: "objetivo" }, { t: "host", v: ok.host, rol: "objetivo" }, ok.extra.tunnelip ? { t: "ip", v: ok.extra.tunnelip, rol: "rel" } : null],
          }));
        }
      }
      // Por cuenta (ataque distribuido desde varias IP)
      const resto = fallas.filter((e) => !usados.has(e));
      for (const r of rafagas(resto, (e) => e.usuario, gap)) {
        const ips = uniq(r.ev.map((e) => e.srcip));
        if (r.ev.length < c.fbIntentos || ips.length < 3) continue;
        out.push(det({
          detector: this.id, eventos: r.ev, tactica: "TA0006", tecnica: "T1110", sev: 2,
          titulo: `Fuerza bruta distribuida contra la cuenta ${r.k}`,
          resumen: `${r.ev.length} fallas desde ${ips.length} IP distintas: ${lista(ips)}.`,
          entidades: [{ t: "usuario", v: r.k, rol: "objetivo" }, ...ips.slice(0, 8).map((ip) => ({ t: "ip", v: ip, rol: "origen" }))],
        }));
      }
      // Contraseña errónea repetida en una cuenta (sin IP de origen: NTLM 4776, sudo…) — típico de una clave vieja guardada o de un ataque
      const sinIP = fallas.filter((e) => !e.srcip && e.usuario && !usados.has(e));
      for (const r of rafagas(sinIP, (e) => e.usuario, gap)) {
        if (r.ev.length < c.fbIntentos) continue;
        const equipos = uniq(r.ev.map((e) => e.srcHost));
        out.push(det({
          detector: this.id, eventos: r.ev, tactica: "TA0006", tecnica: "T1110", sev: r.ev.length >= c.fbIntentos * 4 ? 3 : 2,
          titulo: `Contraseña errónea repetida: ${r.k} (${r.ev.length} intentos)`,
          resumen: `${r.ev.length} intentos fallidos en ${fmtDur(r.ev[r.ev.length - 1].ts - r.ev[0].ts)}${equipos.length ? ` desde ${lista(equipos, 4)}` : ""}. Suele ser una sesión o un servicio con la clave antigua guardada; si no, un intento de adivinarla.`,
          entidades: [{ t: "usuario", v: r.k, rol: "objetivo" }, ...equipos.slice(0, 4).map((h) => ({ t: "host", v: h, rol: "origen" })), ...uniq(r.ev.map((e) => e.host)).map((h) => ({ t: "host", v: h, rol: "rel" }))],
        }));
      }
      // Bombardeo MFA
      const mfa = E.filter((e) => e.tipo === "auth" && e.accion === "mfa-falla");
      for (const r of rafagas(mfa, (e) => e.usuario, 15 * 60e3)) {
        if (r.ev.length < c.mfaFallas) continue;
        const ips = uniq(r.ev.map((e) => e.srcip));
        out.push(det({
          detector: this.id, eventos: r.ev, tactica: "TA0006", tecnica: "T1621", sev: 3,
          titulo: `Bombardeo de MFA contra ${r.k}`,
          resumen: `${r.ev.length} solicitudes MFA rechazadas en ${fmtDur(r.ev[r.ev.length - 1].ts - r.ev[0].ts)}. Alguien ya tiene la contraseña.`,
          entidades: [{ t: "usuario", v: r.k, rol: "objetivo" }, ...ips.map((ip) => ({ t: "ip", v: ip, rol: "origen" }))],
        }));
        const fin = r.ev[r.ev.length - 1].ts;
        const ok = exitos.find((e) => e.usuario === r.k && e.ts >= fin && e.ts - fin <= c.exitoTrasMin * 60e3);
        if (ok) out.push(det({
          detector: this.id, eventos: [ok], tactica: "TA0001", tecnica: "T1078", sev: 4, compromiso: true,
          titulo: `MFA aprobado tras el bombardeo: ${r.k}`,
          resumen: `La persona terminó aceptando la solicitud desde ${ok.srcip}${ok.pais ? ` (${ok.pais})` : ""}. La cuenta debe tratarse como comprometida.`,
          entidades: [{ t: "usuario", v: r.k, rol: "objetivo" }, { t: "ip", v: ok.srcip, rol: "origen" }],
        }));
      }
      // Cuentas bloqueadas
      for (const e of E.filter((x) => x.tipo === "bloqueo-cuenta")) {
        out.push(det({
          detector: this.id, eventos: [e], tactica: "TA0006", tecnica: "T1110", sev: 1,
          titulo: `Cuenta bloqueada: ${e.usuario}`, resumen: `El controlador ${e.host} bloqueó la cuenta por intentos fallidos.`,
          entidades: [{ t: "usuario", v: e.usuario, rol: "objetivo" }, { t: "host", v: e.host, rol: "rel" }],
        }));
      }
      return out;
    },
  };

  // =================================================================== D2 accesos anómalos
  const accesos = {
    id: "accesos", nombre: "Accesos anómalos", icono: "externa",
    descripcion: "Inicios de sesión desde otro país, viaje imposible y acceso remoto fuera de horario.",
    run(E, c) {
      const out = [];
      const ok = E.filter((e) => e.tipo === "auth" && e.accion === "ok" && e.usuario);
      const extranjero = ok.filter((e) => e.pais && !c._paisBase.has(e.pais.toLowerCase()));
      for (const r of rafagas(extranjero, (e) => e.usuario + "|" + e.pais, 12 * 3600e3)) {
        const e0 = r.ev[0];
        out.push(det({
          detector: this.id, eventos: r.ev, tactica: "TA0001", tecnica: "T1078", sev: 3,
          titulo: `Inicio de sesión desde el extranjero (${e0.pais}): ${e0.usuario}`,
          resumen: `${r.ev.length} acceso(s) exitoso(s) desde ${uniq(r.ev.map((e) => e.srcip)).join(", ")}${e0.extra.ciudad ? ` (${e0.extra.ciudad})` : ""} vía ${canalDe(e0)}.`,
          entidades: [{ t: "usuario", v: e0.usuario, rol: "objetivo" }, ...uniq(r.ev.map((e) => e.srcip)).map((ip) => ({ t: "ip", v: ip, rol: "origen" }))],
        }));
      }
      // viaje imposible
      const porUsuario = {};
      ok.filter((e) => e.pais && e.pais.toLowerCase() !== "reserved").forEach((e) => (porUsuario[e.usuario] = porUsuario[e.usuario] || []).push(e));
      for (const [u, l] of Object.entries(porUsuario)) {
        l.sort((a, b) => a.ts - b.ts);
        for (let i = 1; i < l.length; i++) {
          if (l[i].pais !== l[i - 1].pais && l[i].ts - l[i - 1].ts < 2 * 3600e3) {
            out.push(det({
              detector: this.id, eventos: [l[i - 1], l[i]], tactica: "TA0001", tecnica: "T1078", sev: 3,
              titulo: `Viaje imposible: ${u} (${l[i - 1].pais} → ${l[i].pais})`,
              resumen: `Dos accesos exitosos desde países distintos con ${fmtDur(l[i].ts - l[i - 1].ts)} de diferencia.`,
              entidades: [{ t: "usuario", v: u, rol: "objetivo" }, { t: "ip", v: l[i - 1].srcip, rol: "origen" }, { t: "ip", v: l[i].srcip, rol: "origen" }],
            }));
            break;
          }
        }
      }
      // fuera de horario (solo acceso remoto)
      const remoto = ok.filter((e) => {
        const h = hora(e.ts);
        const fuera = h < c.horaDesde || h >= c.horaHasta;
        const esRemoto = /VPN|SSH|Entra/.test(e.extra.canal || "") || e.extra.logonType === "10";
        return fuera && esRemoto;
      });
      // Orígenes de internet que el firewall deja entrar por una política propia (no la implícita 0) a SSH o RDP:
      // los autorizó TI (integraciones de proveedores). Su acceso automatizado de noche no es un intruso.
      const autorizadas = new Map();
      for (const e of E) if (e.tipo === "trafico" && e.accion === "permitido" && e.srcip && !c.interno(e.srcip) && e.extra.politica && e.extra.politica !== "0" && /^(22|2222|3389)$/.test(String(e.dport))) autorizadas.set(e.srcip, e.extra.politica);
      const polDe = (ip) => autorizadas.get(ip) || (externaAutorizada(c, ip) || {}).politica;
      const rutina = rutinaDe(E, c);
      const clase = (e) => (polDe(e.srcip) ? "|aut" : !c.interno(e.srcip) ? "" : rutina(e) ? "|rut" : "");
      for (const r of rafagas(remoto, (e) => e.usuario + clase(e), 6 * 3600e3)) {
        const e0 = r.ev[0];
        const ips = uniq(r.ev.map((e) => e.srcip));
        const aut = ips.length && ips.every((ip) => polDe(ip));
        if (!aut && clase(e0) === "|rut") {
          // tareas programadas entre equipos internos (respaldos, sincronización, monitoreo)
          out.push(det({
            detector: this.id, eventos: r.ev, tactica: "TA0001", tecnica: "T1078", sev: 1,
            titulo: `Accesos automatizados fuera de horario: ${e0.usuario} desde ${ips.length === 1 ? ips[0] : ips.length + " equipos internos"}`,
            resumen: `${r.ev.length} accesos por ${uniq(r.ev.map(canalDe)).join(", ")} a ${lista(uniq(r.ev.map((e) => e.host)))} desde ${ips.join(", ")}: la misma cuenta desde el mismo origen al mismo equipo una y otra vez, propio de tareas programadas.` +
              (/^(root|administrador|administrator)$/i.test(e0.usuario) && r.ev.some((e) => e.extra.metodo === "password") ? ` Ojo: usan ${e0.usuario} con contraseña; conviene una cuenta de servicio con llave.` : ""),
            entidades: ips.map((ip) => ({ t: "ip", v: ip, rol: "origen" })),
          }));
          continue;
        }
        const conClave = r.ev.some((e) => e.extra.metodo === "password");
        const priv = /^(root|administrador|administrator|admin)$/i.test(e0.usuario);
        out.push(det({
          detector: this.id, eventos: r.ev, tactica: "TA0001", tecnica: "T1078", sev: aut ? 1 : 2,
          titulo: aut ? `Acceso automatizado de integración externa autorizada: ${e0.usuario}` : `Acceso remoto fuera de horario: ${e0.usuario} (${V.fmtHora(e0.ts).slice(0, 5)})`,
          resumen: aut
            ? `${r.ev.length} acceso(s) por ${uniq(r.ev.map(canalDe)).join(", ")} desde ${ips.join(", ")}, IPs que el firewall permite por la política ${uniq(ips.map(polDe)).join(", ")}${uniq(ips.map((ip) => (externaAutorizada(c, ip) || {}).objeto).filter(Boolean)).length ? ` (${uniq(ips.map((ip) => (externaAutorizada(c, ip) || {}).objeto).filter(Boolean)).join(", ")})` : ""}, autorizadas por TI.` +
              (priv && conClave ? ` Ojo: entra como ${e0.usuario} y con contraseña desde internet; conviene una cuenta sin privilegios con llave.` : conClave ? " Entra con contraseña desde internet; conviene usar llave." : "")
            : `${r.ev.length} acceso(s) por ${uniq(r.ev.map(canalDe)).join(", ")} fuera del horario ${c.horaDesde}:00–${c.horaHasta}:00 desde ${ips.join(", ")}.`,
          entidades: [{ t: "usuario", v: e0.usuario, rol: "objetivo" }, ...uniq(r.ev.map((e) => e.srcip)).map((ip) => ({ t: "ip", v: ip, rol: "origen" })), ...uniq(r.ev.map((e) => e.host)).map((h) => ({ t: "host", v: h, rol: "objetivo" }))],
        }));
      }
      return out;
    },
  };

  // Origen de internet autorizado por una política del firewall (leída por el servidor): devuelve la regla o null
  function externaAutorizada(c, ip) {
    const n = V.ipNum(ip);
    if (n === null) return null;
    const xs = c._externas.filter((r) => n >= r[0] && n <= r[1]);
    return xs.length ? { objeto: uniq(xs.map((x) => x[2])).join(", "), politica: uniq(xs.map((x) => x[3])).join(" y "), nombre: uniq(xs.map((x) => x[4])).join(", ") } : null;
  }
  // Inicios de sesión «de rutina»: la misma cuenta desde el mismo origen al mismo equipo muchas veces en la ventana
  // (respaldos, sincronizaciones, monitoreo). Una persona no entra 12 veces seguidas; un script sí.
  function rutinaDe(E, c) {
    const n = new Map();
    for (const e of E) if (e.tipo === "auth" && e.accion === "ok" && e.usuario && e.srcip) { const k = e.usuario + "|" + e.srcip + "|" + (e.host || ""); n.set(k, (n.get(k) || 0) + 1); }
    return (e) => { const k = e.usuario + "|" + e.srcip + "|" + (e.host || ""); return (n.get(k) || 0) >= c.automatizadoMin || c._rutinas.has(k); };
  }
  // Dueño del rango de una IP (RDAP resuelto por el servidor), por búsqueda binaria
  function duenoDe(c, ip) {
    const n = V.ipNum(ip), l = c._nubes;
    if (n === null || !l || !l.length) return "";
    let a = 0, b = l.length - 1;
    while (a <= b) { const m = (a + b) >> 1; if (l[m][0] > n) b = m - 1; else if (l[m][1] < n) a = m + 1; else return l[m][2]; }
    return "";
  }
  // Proveedores cuya infraestructura usan apps legítimas a diario (no los VPS baratos que suelen alojar C2)
  const RE_NUBE_GRANDE = /google|amazon|aws|microsoft|cloudflare|akamai|apple|facebook|meta platforms|fastly|zoom|salesforce|adobe|dropbox|netflix|edgecast|level 3|lumen|zscaler/i;

  // =================================================================== D3 reconocimiento
  // Puertos que cualquier teléfono o PC usa hacia internet (web, QUIC, push de Google, WhatsApp/XMPP, IPsec, NTP, DNS, ping)
  const PUERTOS_COMUNES = new Set(["80", "443", "53", "123", "500", "4500", "5222", "5223", "5228", "3478", "19302", "8080", "8443", "7", "0", "undefined"]);
  const reconocimiento = {
    id: "reconocimiento", nombre: "Reconocimiento y escaneo", icono: "radar",
    descripcion: "Barridos de puertos y de equipos, desde adentro o desde internet.",
    run(E, c) {
      const out = [];
      const tr = E.filter((e) => e.tipo === "trafico" && e.srcip && e.dport);
      const ruido = [];
      // IPs de internet a las que el firewall dejó pasar algo: su escaneo es parte de la historia y no ruido
      // (o que además aparece en el IPS, en un login o en el antivirus).
      const conPaso = new Set([...tr.filter((e) => e.accion !== "bloqueo" && !c.interno(e.srcip) && !(e.extra.subtipo === "local" && e.extra.rcvd === 0)),
        ...E.filter((e) => (e.tipo === "ids" || e.tipo === "auth" || e.tipo === "malware" || e.tipo === "alerta") && e.srcip && !c.interno(e.srcip))].map((e) => e.srcip));
      for (const r of rafagas(tr, (e) => e.srcip, 2 * 60e3)) {
        if (r.ev.length < Math.min(c.escaneoPuertos, c.escaneoHosts)) continue;
        const puertos = uniq(r.ev.map((e) => e.dport));
        const destinos = uniq(r.ev.map((e) => e.dstip));
        if (puertos.length < c.escaneoPuertos && destinos.length < c.escaneoHosts) continue;
        const int = c.interno(r.k);
        const users = uniq(r.ev.map((e) => e.usuario));
        // Desde adentro solo es barrido lo que apunta a la red interna. Un teléfono al que el firewall le bloquea
        // TikTok o Instagram reintenta miles de veces contra decenas de IPs de internet en el 443: eso no es un escaneo.
        let ev = r.ev, modo = int ? "interno" : "entrante";
        if (int) {
          const evI = r.ev.filter((e) => c.interno(e.dstip));
          const pI = uniq(evI.map((e) => e.dport)), dI = uniq(evI.map((e) => e.dstip));
          if (pI.length >= c.escaneoPuertos || dI.length >= c.escaneoHosts) ev = evI;
          else {
            const evE = r.ev.filter((e) => !c.interno(e.dstip) && !PUERTOS_COMUNES.has(String(e.dport)));
            if (uniq(evE.map((e) => e.dport)).length < c.escaneoPuertos) continue;
            const udp = evE.filter((e) => e.extra.proto === "17").length / evE.length;
            if (udp >= 0.8 && uniq(evE.map((e) => e.dstip)).length <= 5) continue; // llamadas de voz/video y juegos abren muchos puertos UDP a pocos servidores
            ev = evE; modo = "saliente";
          }
        }
        const pu = uniq(ev.map((e) => e.dport)), de = uniq(ev.map((e) => e.dstip));
        const bloq = ev.filter((e) => e.accion === "bloqueo").length;
        // Escaneo desde internet que el firewall bloqueó entero: es el ruido de fondo de cualquier IP pública.
        // Se junta en una sola detección informativa en vez de un incidente por IP.
        if (modo === "entrante" && bloq === ev.length && !conPaso.has(r.k)) { ruido.push({ ip: r.k, pais: ev[0].pais, ev, pu: pu.length }); continue; }
        const respondieron = uniq(ev.filter((e) => e.accion === "permitido").map((e) => e.dstip));
        out.push(det({
          detector: this.id, eventos: ev, tactica: modo === "interno" ? "TA0007" : "TA0043", tecnica: modo === "interno" ? "T1046" : "T1595",
          sev: modo === "interno" ? 3 : modo === "saliente" ? 2 : bloq === ev.length ? 1 : 2,
          titulo: modo === "interno" ? `Barrido de red interno desde ${r.k}${users.length ? ` (${users[0]})` : ""}`
            : modo === "saliente" ? `Escaneo de puertos hacia internet desde ${r.k}${users.length ? ` (${users[0]})` : ""}`
            : `Escaneo de puertos desde internet: ${r.k}${ev[0].pais ? ` (${ev[0].pais})` : ""}`,
          resumen: `${ev.length} conexiones a ${de.length} equipo(s) ${modo === "interno" ? "internos " : ""}y ${pu.length} puerto(s) en ${fmtDur(ev[ev.length - 1].ts - ev[0].ts)}; ${bloq} bloqueadas.${respondieron.length && modo === "interno" ? ` Respondieron: ${lista(respondieron, 6)}.` : ""}${users.length ? ` La IP pertenece al túnel VPN de ${users.join(", ")}.` : ""}`,
          entidades: [{ t: "ip", v: r.k, rol: "origen" }, ...users.map((u) => ({ t: "usuario", v: u, rol: "rel" })),
            ...(modo === "interno" ? de.slice(0, 25).map((ip) => ({ t: "ip", v: ip, rol: "objetivo" })) : [])],
        }));
      }
      if (ruido.length) {
        const evs = ruido.flatMap((x) => x.ev).sort((x, y) => x.ts - y.ts);
        const paises = Object.entries(ruido.reduce((m, x) => ((m[x.pais || "?"] = (m[x.pais || "?"] || 0) + 1), m), {})).sort((x, y) => y[1] - x[1]);
        const top = ruido.slice().sort((x, y) => y.ev.length - x.ev.length).slice(0, 5);
        out.push(det({
          detector: this.id, eventos: evs, tactica: "TA0043", tecnica: "T1595", sev: 1,
          titulo: `Escaneo de puertos desde internet bloqueado: ${ruido.length} IP(s)`,
          resumen: `${evs.length.toLocaleString("es-CL")} intentos de ${ruido.length} IP(s) en ${fmtDur(evs[evs.length - 1].ts - evs[0].ts)}, todos bloqueados por el firewall. Países: ${paises.slice(0, 5).map(([p, n]) => `${p} (${n})`).join(", ")}. Los más insistentes: ${top.map((x) => `${x.ip} (${x.pu} puertos)`).join(", ")}. Es el escaneo de fondo que recibe cualquier IP pública; no requiere acción.`,
          entidades: [],
        }));
      }
      return out;
    },
  };

  // =================================================================== D4 privilegios y persistencia
  const RE_GRUPO_PRIV = /admin|administrador|domain admins|enterprise|schema|backup operators|account operators|server operators|remote desktop|escritorio remoto|^sudo$|^wheel$|^exc-/i;
  const RE_GRUPO_TOP = /domain admins|admins\. del dominio|enterprise admins|schema admins|administradores de empresas|administradores de esquema/i;
  const privilegios = {
    id: "privilegios", nombre: "Privilegios y persistencia", icono: "corona",
    descripcion: "Cuentas nuevas, altas en grupos privilegiados, servicios, tareas, sudo sospechoso, borrado de registros y reglas de correo.",
    run(E, c) {
      const out = [];
      for (const e of E) {
        const fuera = hora(e.ts) < c.horaDesde || hora(e.ts) >= c.horaHasta;
        if (e.tipo === "cuenta-creada") {
          if (/inventario/.test(e.fuente) && E.some((x) => x.tipo === "cuenta-creada" && x.usuario === e.usuario && !/inventario/.test(x.fuente))) continue;
          out.push(det({ detector: this.id, eventos: [e], tactica: "TA0003", tecnica: e.fuente === "Linux" ? "T1136.001" : "T1136.002", sev: fuera ? 3 : 2,
            titulo: `Cuenta creada: ${e.usuario}${e.actor ? ` (por ${e.actor})` : ""}`,
            resumen: `${e.host ? `En ${e.host}. ` : ""}${fuera ? "Fuera de horario. " : ""}Verifica que exista una solicitud de alta.`,
            entidades: [{ t: "usuario", v: e.usuario, rol: "objetivo" }, { t: "usuario", v: e.actor, rol: "origen" }, { t: "host", v: e.host, rol: "rel" }] }));
        } else if (e.tipo === "cuenta-borrada") {
          // crear y borrar una cuenta en la misma ventana es borrar el rastro: se sube la severidad
          const creada = E.find(x => x.tipo === "cuenta-creada" && x.usuario === e.usuario && x.ts <= e.ts);
          const priv = E.some(x => x.tipo === "grupo-alta" && x.usuario === e.usuario && RE_GRUPO_PRIV.test(x.extra.grupo || ""));
          out.push(det({ detector: this.id, eventos: creada ? [creada, e] : [e], tactica: creada ? "TA0005" : "TA0040", tecnica: creada ? "T1070" : "T1531",
            sev: creada && priv ? 4 : creada ? 3 : fuera ? 2 : 1,
            titulo: `Cuenta eliminada: ${e.usuario}${e.actor ? ` (por ${e.actor})` : ""}`,
            resumen: `${e.host ? `En ${e.host}. ` : ""}${creada ? `Se había creado ${priv ? "y metido en un grupo privilegiado " : ""}poco antes: posible cuenta temporal para un ataque. ` : ""}${fuera ? "Fuera de horario. " : ""}Verifica que exista una solicitud de baja.`,
            entidades: [{ t: "usuario", v: e.usuario, rol: "objetivo" }, { t: "usuario", v: e.actor, rol: "origen" }, { t: "host", v: e.host, rol: "rel" }] }));
        } else if (e.tipo === "cuenta-habilitada") {
          out.push(det({ detector: this.id, eventos: [e], tactica: "TA0003", tecnica: "T1098", sev: 2, titulo: `Cuenta rehabilitada: ${e.usuario}`,
            resumen: `${e.detalle}. Verifica que haya una solicitud que lo respalde.`, entidades: [{ t: "usuario", v: e.usuario, rol: "objetivo" }, { t: "host", v: e.host, rol: "rel" }] }));
        } else if (e.tipo === "clave-no-vence") {
          out.push(det({ detector: this.id, eventos: [e], tactica: "TA0003", tecnica: "T1098", sev: 2, titulo: `Contraseña marcada para no vencer: ${e.usuario}`,
            resumen: e.detalle, entidades: [{ t: "usuario", v: e.usuario, rol: "objetivo" }] }));
        } else if (e.tipo === "equipo-creado") {
          out.push(det({ detector: this.id, eventos: [e], tactica: "TA0003", tecnica: "", sev: 1, titulo: `Equipo nuevo en el dominio: ${e.host}`,
            resumen: e.detalle, entidades: [{ t: "host", v: e.host, rol: "objetivo" }] }));
        } else if (e.tipo === "grupo-alta" && (e.extra.privilegiado || RE_GRUPO_PRIV.test(e.extra.grupo || ""))) {
          const top = RE_GRUPO_TOP.test(e.extra.grupo), excepcion = /^exc-/i.test(e.extra.grupo || "");
          out.push(det({ detector: this.id, eventos: [e], tactica: "TA0004", tecnica: "T1098", sev: top ? 4 : excepcion ? 2 : 3,
            titulo: `Alta en grupo privilegiado «${e.extra.grupo}»: ${e.usuario}`,
            resumen: `${e.actor ? `Lo hizo ${e.actor}` : "Alta"}${e.host ? ` en ${e.host}` : ""}${fuera ? ", fuera de horario" : ""}.`,
            entidades: [{ t: "usuario", v: e.usuario, rol: "objetivo" }, { t: "usuario", v: e.actor, rol: "origen" }, { t: "host", v: e.host, rol: "rel" }] }));
        } else if (e.tipo === "servicio") {
          const raro = /\\temp\\|\\appdata\\|\\users\\|\\programdata\\|\\public\\|\.ps1|powershell|cmd\.exe/i.test(e.extra.imagen || e.detalle);
          const confiable = !raro && /\\program files( \(x86\))?\\|\\windowsapps\\|system32\\drivers\\wd\\|\\windows defender\\|\\microsoft\\windows defender/i.test(e.extra.imagen || "");
          out.push(det({ detector: this.id, eventos: [e], tactica: "TA0003", tecnica: "T1543.003", sev: raro ? 3 : confiable ? 1 : 2,
            titulo: `Servicio nuevo «${e.extra.servicio || "?"}» en ${e.host}`,
            resumen: `${e.extra.imagen ? `Ejecutable: ${e.extra.imagen}. ` : ""}${raro ? "La ruta es típica de malware (carpeta temporal o de usuario)." : ""}`,
            entidades: [{ t: "host", v: e.host, rol: "objetivo" }, { t: "usuario", v: e.actor, rol: "origen" }] }));
        } else if (e.tipo === "tarea") {
          continue; // se agrupan más abajo: una GPO o un script que recrea la misma tarea cada pocos minutos no son 20 incidentes
        } else if (e.tipo === "log-borrado") {
          out.push(det({ detector: this.id, eventos: [e], tactica: "TA0005", tecnica: "T1070.001", sev: 4,
            titulo: `Registro de seguridad borrado en ${e.host}`,
            resumen: `${e.actor ? `Cuenta: ${e.actor}. ` : ""}Borrar el registro es una acción típica para ocultar rastros: preserva la evidencia de otras fuentes.`,
            entidades: [{ t: "host", v: e.host, rol: "objetivo" }, { t: "usuario", v: e.actor, rol: "origen" }] }));
        } else if (e.tipo === "politica-auditoria") {
          continue; // se agrupan más abajo: un DC con GPO en conflicto genera cientos por hora
        } else if (e.tipo === "sudo") {
          const cmd = e.extra.comando || e.detalle;
          let r = null;
          if (/\b(curl|wget|scp|rsync|ncat|nc|socat)\b.*(-T\b|--upload-file|-F\b|--data-binary|@[\w.-]+:)/.test(cmd)) r = ["TA0010", "T1048", 4, "Envío de archivos hacia afuera con sudo"];
          else if (/\b(curl|wget)\b.*\|\s*(ba|z)?sh\b/.test(cmd)) r = ["TA0011", "T1105", 4, "Descarga y ejecución con sudo"];
          else if (/\b(tar\s+-?\w*c\w*|zip|7z|rar)\b/.test(cmd) && /\/(srv|home|var\/www|etc|opt|root|data)/.test(cmd)) r = ["TA0009", "T1560", 3, "Compresión de datos con privilegios"];
          else if (/\/etc\/shadow|\buseradd\b|\busermod\b|visudo|chmod\s+(\+s|[24]7)|\/etc\/sudoers/.test(cmd)) r = ["TA0004", "T1548.003", 3, "Comando sensible con sudo"];
          if (r) out.push(det({ detector: this.id, eventos: [e], tactica: r[0], tecnica: r[1], sev: r[2],
            titulo: `${r[3]}: ${e.usuario} en ${e.host}`, resumen: `Comando: ${cmd}`,
            entidades: [{ t: "usuario", v: e.usuario, rol: "origen" }, { t: "host", v: e.host, rol: "objetivo" }] }));
        } else if (e.tipo === "regla-correo" || e.tipo === "reenvio-buzon") {
          const dest = (e.extra.reenvio || "").toLowerCase();
          const domDest = dest.includes("@") ? dest.split("@").pop() : "";
          const externo = domDest && !c._dominios.has(domDest);
          const p = e.extra.parametros || {};
          const oculta = /true/i.test(p.DeleteMessage || "") || /true/i.test(p.MarkAsRead || "") || /^[.\s_-]{0,3}$/.test(p.Name || "x") || /rss|archive|conversation history/i.test(p.MoveToFolder || "");
          if (!externo && !oculta) continue;
          out.push(det({ detector: this.id, eventos: [e], tactica: externo ? "TA0009" : "TA0005", tecnica: externo ? "T1114.003" : "T1564.008",
            sev: externo && oculta ? 4 : 3,
            titulo: externo ? `Reenvío de correo hacia afuera: ${e.usuario} → ${dest}` : `Regla de correo que oculta mensajes: ${e.usuario}`,
            resumen: `${e.extra.operacion}${p.Name ? ` (regla «${p.Name}»)` : ""}${oculta ? ". La regla además marca como leído o borra los mensajes para que la persona no note nada" : ""}. Creada desde ${e.srcip || "IP desconocida"}.`,
            entidades: [{ t: "usuario", v: e.usuario, rol: "objetivo" }, { t: "ip", v: e.srcip, rol: "origen" }, domDest ? { t: "dominio", v: domDest, rol: "objetivo" } : null] }));
        } else if (e.tipo === "permiso-buzon" || e.tipo === "rol-admin") {
          out.push(det({ detector: this.id, eventos: [e], tactica: "TA0004", tecnica: e.tipo === "rol-admin" ? "T1098.003" : "T1098.002", sev: e.tipo === "rol-admin" ? 3 : 2,
            titulo: `${e.tipo === "rol-admin" ? "Rol administrativo asignado" : "Permiso sobre buzón ajeno"}: ${e.usuario}${e.extra.grupo ? ` («${e.extra.grupo}»)` : ""}`, resumen: e.detalle,
            entidades: [{ t: "usuario", v: e.usuario, rol: "objetivo" }, { t: "ip", v: e.srcip, rol: "origen" }] }));
        }
      }
      for (const r of rafagas(E.filter((e) => e.tipo === "tarea"), (e) => `${e.host}|${(e.extra.tarea || "").toLowerCase()}`, 6 * 3600e3)) {
        const e0 = r.ev[0], n = r.ev.length;
        const gaps = r.ev.slice(1).map((e, i) => e.ts - r.ev[i].ts);
        const cada = n > 2 ? gaps.sort((a, b) => a - b)[Math.floor(gaps.length / 2)] : 0;
        const actores = uniq(r.ev.map((e) => e.actor));
        out.push(det({ detector: this.id, eventos: r.ev, tactica: "TA0003", tecnica: "T1053.005", sev: n >= 3 ? 1 : 2,
          titulo: n > 1 ? `Tarea programada creada ${n} veces en ${e0.host}: ${e0.extra.tarea || ""}` : `Tarea programada creada en ${e0.host}: ${e0.extra.tarea || ""}`,
          resumen: (actores.length ? `Creada por ${actores.join(", ")}. ` : "") + (n >= 3 ? `Se vuelve a crear cada ~${fmtDur(cada)}: es el patrón de una GPO o de un script de administración. Confirmar que es de TI; si lo es, agregarla a las entidades confiables.` : ""),
          entidades: [{ t: "host", v: e0.host, rol: "objetivo" }, ...actores.slice(0, 3).map((u) => ({ t: "usuario", v: u, rol: "origen" }))] }));
      }
      for (const r of rafagas(E.filter((e) => e.tipo === "politica-auditoria"), (e) => e.host, 3600e3)) {
        const muchos = r.ev.length >= 20;
        const personas = uniq(r.ev.map((e) => e.actor)).filter((a) => a && a !== "-" && !/\$$/.test(a) && !/^(system|sistema|local service|network service)$/i.test(a));
        const porGPO = !personas.length;
        out.push(det({ detector: this.id, eventos: r.ev, tactica: "TA0005", tecnica: "T1562.002", sev: porGPO ? 1 : muchos ? 2 : 3,
          titulo: porGPO ? `Política de auditoría actualizada en ${r.k} (aplicada por GPO)` : `${r.ev.length} cambio(s) en la política de auditoría de ${r.k}`,
          resumen: muchos ? "Cambios repetidos y automáticos: suele ser un conflicto entre GPO que reescriben la auditoría una y otra vez. Revisar las GPO aplicadas al DC." : `Cuenta: ${uniq(r.ev.map((e) => e.actor)).join(", ") || "s/i"}.`,
          entidades: [{ t: "host", v: r.k, rol: "objetivo" }, ...uniq(r.ev.map((e) => e.actor)).slice(0, 3).map((u) => ({ t: "usuario", v: u, rol: "origen" }))] }));
      }
      return out;
    },
  };

  // =================================================================== D5 movimiento lateral
  const lateral = {
    id: "lateral", nombre: "Movimiento lateral", icono: "lateral",
    descripcion: "Una misma IP interna que inicia sesión en varios equipos en poco tiempo.",
    run(E, c) {
      const out = [];
      const ok = E.filter((e) => e.tipo === "auth" && e.accion === "ok" && e.srcip && e.host && c.interno(e.srcip) &&
        (e.fuente !== "Windows" || ["3", "10"].includes(String(e.extra.logonType))));
      const rutinaLat = rutinaDe(E, c);
      for (const r of rafagas(ok, (e) => e.srcip, 30 * 60e3)) {
        const hosts = uniq(r.ev.map((e) => e.host));
        if (hosts.length < c.lateralEquipos) continue;
        const users = uniq(r.ev.map((e) => e.usuario));
        const canales = uniq(r.ev.map(canalDe));
        const nombre = uniq(r.ev.map((e) => e.srcHost).filter(Boolean))[0] || "";
        if (!c._admin.has(r.k) && r.ev.every(rutinaLat)) {
          out.push(det({
            detector: this.id, eventos: r.ev, tactica: "TA0008", tecnica: "T1021", sev: 1,
            titulo: `Tareas automáticas desde ${nombre || r.k}: ${hosts.length} equipos`,
            resumen: `Inicios de sesión repetitivos en ${lista(hosts)} con ${lista(users)} por ${canales.join(", ")}: cada combinación cuenta-equipo se repite muchas veces en la ventana o es habitual hace días (línea base aprendida), propio de respaldos, sincronización o monitoreo. Si aparece un equipo o cuenta nueva, sale aparte.`,
            entidades: [{ t: "ip", v: r.k, rol: "origen" }],
          }));
          continue;
        }
        if (c._admin.has(r.k) || (nombre && c._admin.has(nombre.toLowerCase()))) {
          // estación de administración de TI: es su trabajo; se registra, pero no encadena incidentes con todo lo que toca
          out.push(det({
            detector: this.id, eventos: r.ev, tactica: "TA0008", tecnica: "T1021", sev: 1,
            titulo: `Administración remota desde estación de TI ${nombre || r.k}: ${hosts.length} equipos`,
            resumen: `Inicios de sesión en ${lista(hosts)} con ${lista(users)} por ${canales.join(", ")} en ${fmtDur(r.ev[r.ev.length - 1].ts - r.ev[0].ts)}. Es una estación de administración registrada en Ajustes; si no reconoces esta actividad, quítala de esa lista.`,
            entidades: [{ t: "ip", v: r.k, rol: "origen" }],
          }));
          continue;
        }
        out.push(det({
          detector: this.id, eventos: r.ev, tactica: "TA0008", tecnica: "T1021", sev: users.length === 1 ? 3 : 2,
          titulo: `Movimiento lateral desde ${r.k}: ${hosts.length} equipos`,
          resumen: `Inicios de sesión en ${lista(hosts)} con ${lista(users)} por ${canales.join(", ")} en ${fmtDur(r.ev[r.ev.length - 1].ts - r.ev[0].ts)}.`,
          entidades: [{ t: "ip", v: r.k, rol: "origen" }, ...users.map((u) => ({ t: "usuario", v: u, rol: "rel" })), ...hosts.map((h) => ({ t: "host", v: h, rol: "objetivo" }))],
        }));
      }
      return out;
    },
  };

  // =================================================================== D6 exfiltración y C2
  const RE_CAT_MAL = /malicious|malware|phishing|botnet|c&c|command and control|spyware|newly observed|dynamic dns|proxy avoidance|ransom/i;
  const RE_CAT_GRAVE = /malicious|malware|phishing|botnet|c&c|command and control|spyware|ransom/i;
  const RE_APP_IA = /openai|chatgpt|anthropic|claude|gemini|bard|copilot|deepseek|perplexity|mistral|poe\b/i;
  const RE_APP_GENERICA = /^(quic|ssl|https?|tls|unknown|unscanned|tcp|udp)/i;
  const dominioBase = (d) => { const p = String(d || "").toLowerCase().split("."); return p.length > 2 && /^(com|co|net|org|gob|gov|edu|ac)$/.test(p[p.length - 2]) ? p.slice(-3).join(".") : p.slice(-2).join("."); };
  // Rangos publicados de Microsoft 365 (Exchange, SharePoint/OneDrive, Teams y comunes): tráfico esperado de la empresa
  const M365 = ["13.107.6.152/31", "13.107.18.10/31", "13.107.128.0/22", "13.107.136.0/22", "23.103.160.0/20", "40.96.0.0/13", "40.104.0.0/15",
    "40.108.128.0/17", "52.96.0.0/14", "52.104.0.0/14", "52.108.0.0/14", "52.112.0.0/14", "52.122.0.0/15", "104.146.128.0/17", "131.253.33.215/32",
    "132.245.0.0/16", "150.171.32.0/22", "150.171.40.0/22", "204.79.197.215/32"].map(V.parseCidr);
  const esM365 = (ip) => enRedes(ip, M365);
  const PUERTO_REMOTO = { 5938: "TeamViewer", 7070: "AnyDesk", 6568: "AnyDesk", 5900: "VNC", 5650: "RemotePC", 8040: "ScreenConnect", 21118: "RustDesk" };
  // servicios SaaS que sondean solos cada pocos minutos (correo, chat, sincronización, actualizaciones)
  const RE_APP_SAAS = /microsoft|office|outlook|teams|onedrive|sharepoint|skype|windows|azure|google|gmail|youtube|apple|icloud|whatsapp|facebook|meta\.|instagram|zoom|webex|slack|dropbox|spotify|openai|chatgpt|anthropic|claude|gemini|copilot|bitdefender|fortinet|forticlient|anydesk|teamviewer/i;
  const exfiltracion = {
    id: "exfiltracion", nombre: "Exfiltración y C2", icono: "salida",
    descripcion: "Salidas masivas de datos, comunicaciones periódicas (beaconing) y dominios maliciosos.",
    run(E, c) {
      const out = [];
      const salientes = E.filter((e) => e.tipo === "trafico" && e.accion === "permitido" && c.interno(e.srcip) && e.dstip && !c.interno(e.dstip) && !enRedes(e.dstip, c._destConf));
      // Volumen: el FortiGate registra una sesión larga varias veces con bytes acumulados; cada sesión se cuenta una sola vez
      const bytesSesiones = (evs) => {
        const ses = new Map();
        for (const e of evs) {
          const k = e.extra.sesion || e.raw;
          const s = ses.get(k) || { delta: 0, conDelta: false, max: 0 };
          if (e.extra.delta !== null && e.extra.delta !== undefined) { s.delta += e.extra.delta; s.conDelta = true; }
          s.max = Math.max(s.max, e.bytesOut || 0);
          ses.set(k, s);
        }
        let t = 0; for (const s of ses.values()) t += s.conDelta ? Math.max(s.delta, 0) || s.max : s.max;
        return { total: t, sesiones: ses.size };
      };
      for (const r of rafagas(salientes, (e) => e.srcip + ">" + e.dstip, 60 * 60e3)) {
        const { total, sesiones } = bytesSesiones(r.ev);
        if (total < c.exfilMB * 1048576) continue;
        const [src, dst] = r.k.split(">");
        const apps = uniq(r.ev.map((e) => e.extra.app)).filter((a) => !RE_APP_GENERICA.test(a));
        const app = apps[0] || (esM365(dst) ? "Microsoft 365 (OneDrive/SharePoint/Teams)" : "");
        const ia = RE_APP_IA.test(app);
        const grandes = r.ev.filter((e) => e.bytesOut > 1048576);
        const sev = ia ? 2 : app ? 1 : total >= 5 * 1073741824 ? 4 : total >= 1073741824 ? 3 : 2;
        out.push(det({
          detector: this.id, eventos: grandes.length ? grandes : r.ev, tactica: "TA0010", tecnica: app ? "T1567" : "T1048", sev,
          titulo: ia ? `Subida a IA generativa: ${fmtBytes(total)} de ${src} a ${app}` : app ? `Subida grande a ${app}: ${fmtBytes(total)} desde ${src}` : `Salida masiva de datos: ${fmtBytes(total)} de ${src} a ${dst}`,
          resumen: `${sesiones} sesión(es) hacia ${dst}${r.ev[0].extra.paisDestino ? ` (${r.ev[0].extra.paisDestino})` : ""} en ${fmtDur(r.ev[r.ev.length - 1].ts - r.ev[0].ts)}.` +
            (ia ? " Información de la empresa enviada a un servicio de IA externo: revisar qué se compartió y si está permitido." : app ? " Servicio conocido identificado por el firewall; informativo salvo que el volumen no calce con el uso normal." : " Destino sin aplicación conocida: revisar qué equipo y qué proceso enviaron los datos."),
          // un servicio conocido (OneDrive, Teams…) lo usan todos: su IP no debe amarrar a equipos que no tienen relación
          entidades: app ? [{ t: "ip", v: src, rol: "origen" }] : [{ t: "ip", v: src, rol: "origen" }, { t: "ip", v: dst, rol: "objetivo" }],
        }));
      }
      // Escritorio remoto (RDP) saliente hacia internet
      const rdp = salientes.filter((e) => String(e.dport) === "3389" || /^RDP$/i.test(e.extra.app || ""));
      for (const r of rafagas(rdp, (e) => e.dstip, 3600e3)) {
        const srcs = uniq(r.ev.map((e) => e.srcip));
        const corporativo = srcs.length >= 3; // varios equipos al mismo destino: casi siempre un servicio de la empresa
        out.push(det({
          detector: this.id, eventos: r.ev, tactica: "TA0008", tecnica: "T1021.001", sev: corporativo ? 1 : 2,
          titulo: `Escritorio remoto (RDP) hacia ${r.k}: ${srcs.length} equipo(s)`,
          resumen: `${r.ev.length} conexión(es) RDP desde ${lista(srcs, 5)}${r.ev[0].extra.paisDestino ? ` hacia ${r.ev[0].extra.paisDestino}` : ""}. ` +
            (corporativo ? "Lo usan varios equipos: probablemente un servicio de la empresa (por ejemplo, un ERP en la nube). Confirmar y registrarlo como destino confiable." : "RDP hacia internet es una vía común de intrusión y de fuga: confirmar que sea soporte autorizado."),
          entidades: [{ t: "ip", v: r.k, rol: "objetivo" }, ...(corporativo ? [] : srcs.slice(0, 4).map((s0) => ({ t: "ip", v: s0, rol: "origen" })))],
        }));
      }
      // beaconing: un implante habla desde 1-2 equipos; un destino que sondean muchos equipos es un servicio (Microsoft 365, ChatGPT…)
      const pref = (ip, n) => ip.split(".").slice(0, n).join(".");
      const prevalencia = new Map();
      for (const e of salientes) for (const k of ["24:" + pref(e.dstip, 3), "16:" + pref(e.dstip, 2)]) {
        if (!prevalencia.has(k)) prevalencia.set(k, new Set());
        prevalencia.get(k).add(e.srcip);
      }
      const comun = (dst) => (prevalencia.get("24:" + pref(dst, 3)) || new Set()).size >= 4 || (prevalencia.get("16:" + pref(dst, 2)) || new Set()).size >= 8;
      const grupos = new Map();
      for (const e of salientes) {
        const k = e.srcip + ">" + e.dstip + ":" + e.dport;
        if (!grupos.has(k)) grupos.set(k, []);
        grupos.get(k).push(e);
      }
      for (const [k, l] of grupos) {
        if (l.length < c.beaconMin) continue;
        l.sort((a, b) => a.ts - b.ts);
        const iv = [];
        for (let i = 1; i < l.length; i++) iv.push(l[i].ts - l[i - 1].ts);
        const med = [...iv].sort((a, b) => a - b)[Math.floor(iv.length / 2)];
        if (med < 10e3) continue;
        const regulares = iv.filter((x) => Math.abs(x - med) <= med * 0.15).length / iv.length;
        if (regulares < 0.7) continue;
        const [src, resto] = k.split(">");
        const dst = resto.split(":")[0];
        const puerto = resto.split(":")[1];
        if (puerto === "3389" || comun(dst) || esM365(dst) || l.some((e) => RE_APP_SAAS.test(e.extra.app || "") || RE_APP_SAAS.test(e.extra.servicio || ""))) continue;
        if (PUERTO_REMOTO[puerto]) {
          out.push(det({
            detector: this.id, eventos: l, tactica: "TA0011", tecnica: "T1219", sev: 1,
            titulo: `Acceso remoto activo (${PUERTO_REMOTO[puerto]}) desde ${src}`,
            resumen: `${l.length} conexiones a ${resto} cada ~${Math.round(med / 1000)} s durante ${fmtDur(l[l.length - 1].ts - l[0].ts)}: es el «latido» de ${PUERTO_REMOTO[puerto]} esperando conexiones. Normal si es soporte autorizado; si nadie lo reconoce, alguien podría controlar ese equipo desde afuera.`,
            entidades: [{ t: "ip", v: src, rol: "origen" }, { t: "ip", v: dst, rol: "objetivo" }],
          }));
          continue;
        }
        // Quién es el destino: una app que sincroniza con Google, Amazon o Cloudflare por el 443 hace exactamente esto.
        const org = duenoDe(c, dst);
        const grande = org && RE_NUBE_GRANDE.test(org) && (puerto === "443" || puerto === "80");
        const sevB = grande ? 1 : regulares > 0.9 && l.length >= 20 ? 3 : 2;
        out.push(det({
          detector: this.id, eventos: l, tactica: "TA0011", tecnica: "T1071.001", sev: sevB,
          titulo: `Comunicación periódica (beaconing) de ${src} a ${dst}${org ? ` (${org})` : ""} cada ~${Math.round(med / 1000)} s`,
          resumen: `${l.length} conexiones a ${resto}${org ? ` (${org})` : ""} con intervalo regular en el ${Math.round(regulares * 100)} % de los casos, durante ${fmtDur(l[l.length - 1].ts - l[0].ts)}. ` +
            (grande ? `El destino es infraestructura de ${org}: lo más probable es una aplicación sincronizando (correo, nube, actualizaciones, videollamadas). Solo es sospechoso si ese equipo no debería usar ese servicio.`
              : "Patrón típico de un implante que consulta a su servidor de control: confirmar qué programa del equipo lo genera."),
          entidades: [{ t: "ip", v: src, rol: "origen" }, { t: "ip", v: dst, rol: "objetivo" }],
        }));
      }
      // DNS / web hacia dominios maliciosos
      const malos = E.filter((e) => (e.tipo === "dns" || e.tipo === "web") && e.dominio && RE_CAT_MAL.test(e.detalle));
      const RELAY = /(^|\.)mask(-api|-h2|-t)?\.icloud\.com$|mask\.apple-dns\.net$/i;
      const baseDe = (d) => (RELAY.test(d) ? "iCloud Private Relay" : dominioBase(d));
      for (const r of rafagas(malos, (e) => (c._dnsInternos.has(e.srcip) ? "dns" : e.srcip) + ">" + baseDe(e.dominio) + (RE_CAT_GRAVE.test(e.detalle) ? "!" : ""), 3600e3)) {
        const e0 = Object.assign(Object.create(r.ev[0]), { dominio: (() => { const subs = uniq(r.ev.map((e) => e.dominio)); const b = baseDe(r.ev[0].dominio); return subs.length > 1 ? `${b} (${subs.length} subdominios: ${subs.slice(0, 3).join(", ")}${subs.length > 3 ? "…" : ""})` : subs[0]; })() });
        const grave = RE_CAT_GRAVE.test(e0.detalle);
        const reenviada = c._dnsInternos.has(e0.srcip);
        out.push(det({
          detector: this.id, eventos: r.ev, tactica: grave ? "TA0011" : "TA0005", tecnica: grave ? "T1071.004" : "", sev: grave ? 3 : 1,
          titulo: grave ? `Consulta a dominio malicioso: ${e0.dominio}` : `Intento de evadir el filtro web: ${e0.dominio}`,
          resumen: `${reenviada ? `Se consultó ${e0.dominio} ${r.ev.length} ${r.ev.length === 1 ? "vez" : "veces"} a través del DNS interno ${e0.srcip}; el equipo que la originó queda en el registro de ese DNS` : `${e0.srcip} consultó ${e0.dominio} ${r.ev.length} ${r.ev.length === 1 ? "vez" : "veces"}`} (categoría de FortiGuard: ${e0.detalle}). ` +
            (grave ? (/phishing/i.test(e0.detalle) && !/malware|botnet|c&c|command|spyware|ransom/i.test(e0.detalle)
              ? (e0.accion === "bloqueo" ? "El firewall lo bloqueó. Alguien abrió un enlace o una página marcada como phishing (a veces es un sitio legítimo mal clasificado): confirmar quién fue y que no haya ingresado su clave." : "No fue bloqueado: confirmar quién lo abrió y si ingresó su clave.")
              : (e0.accion === "bloqueo" ? "El firewall lo bloqueó, pero un equipo que consulta dominios de malware o de control probablemente está infectado: escanearlo." : "No fue bloqueado: aislar y escanear el equipo."))
              : "Es un servicio de privacidad o túnel que salta el filtrado (por ejemplo, iCloud Private Relay); más política que amenaza."),
          entidades: [reenviada ? null : { t: "ip", v: e0.srcip, rol: "origen" }, { t: "dominio", v: baseDe(r.ev[0].dominio) === "iCloud Private Relay" ? "icloud.com" : baseDe(r.ev[0].dominio), rol: "objetivo" }],
        }));
      }
      return out;
    },
  };

  // =================================================================== D7 IOC
  const inteligencia = {
    id: "inteligencia", nombre: "Inteligencia (IOC)", icono: "diana",
    descripcion: "Coincidencias con tu lista de indicadores: IP, dominios y hashes.",
    run(E, c) {
      const out = [];
      if (!c._ioc.size) return out;
      const hashes = [...c._ioc].filter((x) => /^[a-f0-9]{32,64}$/.test(x));
      const hits = [];
      for (const e of E) {
        let ioc = null, campo = "";
        if (c._ioc.has(e.dstip)) { ioc = e.dstip; campo = "dstip"; }
        else if (c._ioc.has(e.srcip)) { ioc = e.srcip; campo = "srcip"; }
        else if (e.dominio) {
          const p = e.dominio.split(".");
          for (let i = 0; i < p.length - 1 && !ioc; i++) { const d = p.slice(i).join("."); if (c._ioc.has(d)) { ioc = d; campo = "dominio"; } }
        }
        if (!ioc && hashes.length) { const raw = (e.raw || "").toLowerCase(); const h = hashes.find((x) => raw.includes(x)); if (h) { ioc = h; campo = "hash"; } }
        if (ioc) hits.push({ e, ioc, campo });
      }
      // Ruido de fondo de internet: IPs de mala reputación que intentan ENTRAR y el firewall bloquea en todo.
      // Va en UNA detección por ráfaga (no una por IP), sin entidades que enlacen: si no, cientos de escáneres
      // (Modat, Censys…) forman un «incidente» gigante e ilegible. Si alguna pasó, queda fuera y se ve aparte.
      const porIP = new Map();
      for (const h of hits) if (h.campo === "srcip") { if (!porIP.has(h.ioc)) porIP.set(h.ioc, []); porIP.get(h.ioc).push(h); }
      // «Contenido» = no logró nada: bloqueado, login fallido, negociación de VPN fallida, o un paquete al propio
      // firewall (por ejemplo al 500 de IKE, que debe estar abierto para la VPN) que no recibió ni un byte de respuesta.
      const contenido = (e) => e.accion === "bloqueo" || e.accion === "falla" || (e.extra.subtipo === "local" && e.extra.rcvd === 0) ||
        (e.tipo === "vpn" && (e.extra.accionFG === "negotiate" || /error|fail/i.test(e.detalle))); // negociación IKE que nunca levantó un túnel
      const ruidoIPs = new Set([...porIP].filter(([, l]) => l.every((h) => contenido(h.e))).map(([ip]) => ip));
      const ruido = hits.filter((h) => h.campo === "srcip" && ruidoIPs.has(h.ioc));
      for (const r of rafagas(ruido.map((h) => Object.assign(Object.create(h.e), { __h: h })), () => "ruido", 3600e3)) {
        const ips = uniq(r.ev.map((x) => x.__h.ioc));
        const quien = {};
        for (const ip of ips) { const i = (c.iocInfo || {})[ip] || ""; const dueno = i.split(" · ").pop() || "sin dueño conocido"; quien[dueno] = (quien[dueno] || 0) + 1; }
        const topQ = Object.entries(quien).sort((a, b) => b[1] - a[1]).slice(0, 4).map(([q, n]) => `${q} (${n})`).join(", ");
        const destinos = uniq(r.ev.map((x) => x.dstip).filter(Boolean));
        out.push(det({
          detector: this.id, eventos: r.ev.map((x) => x.__h.e).slice(0, 400), tactica: "TA0043", tecnica: "T1595", sev: 1,
          titulo: `Ruido de internet contenido: ${ips.length} IP(s) de mala reputación intentaron entrar`,
          resumen: `${r.ev.length.toLocaleString("es-CL")} intentos contra ${destinos.length} IP(s) públicas nuestras; el firewall los bloqueó o no obtuvieron respuesta (por ejemplo, sondeos al puerto de la VPN). Quiénes: ${topQ}. Es el escaneo constante de internet (empresas de escaneo y bots); no requiere acción salvo que alguna IP haya pasado, que se informa aparte.`,
          entidades: [],
        }));
      }
      const porClave = new Map();
      for (const h of hits) {
        if (h.campo === "srcip" && ruidoIPs.has(h.ioc)) continue;
        const otro = h.campo === "srcip" ? h.e.dstip || h.e.host : h.e.srcip || h.e.host;
        const k = h.ioc + "|" + otro;
        if (!porClave.has(k)) porClave.set(k, []);
        porClave.get(k).push(h);
      }
      for (const [k, l] of porClave) {
        for (const r of rafagas(l.map((h) => Object.assign(Object.create(h.e), { __h: h })), () => k, 3600e3)) {
          const h0 = r.ev[0].__h;
          const eventos = r.ev.map((x) => x.__h.e);
          const t = h0.campo === "dominio" ? "dominio" : h0.campo === "hash" ? "hash" : "ip";
          const internoParte = h0.campo === "srcip" ? h0.e.dstip : h0.e.srcip;
          const info = (c.iocInfo || {})[h0.ioc] || "";
          // Lo que el firewall ya bloqueó (el ruido de fondo de internet) queda como información; lo que pasó, o un equipo
          // interno hablando con algo malicioso, es grave.
          const saliente = h0.campo !== "srcip";
          const bloqueado = saliente ? eventos.every((e) => e.accion === "bloqueo") : eventos.every(contenido);
          out.push(det({
            detector: this.id, eventos, tactica: t === "hash" ? "TA0002" : saliente ? "TA0011" : "TA0001", tecnica: t === "hash" ? "" : saliente ? "T1071" : "T1190",
            sev: bloqueado ? 1 : saliente ? 4 : 3,
            titulo: info ? `${saliente ? "Comunicación con" : "Conexión desde"} IP de mala reputación: ${h0.ioc}${bloqueado ? " (bloqueada por el firewall)" : ""}` : `Indicador de compromiso: ${h0.ioc}`,
            resumen: `${eventos.length} evento(s) de ${uniq(eventos.map((e) => e.fuente)).join(", ")} ${info ? `con una IP que figura en: ${info}` : "coinciden con tu lista de IOC"}${internoParte ? `, involucrando a ${internoParte}` : ""}.${bloqueado ? " El firewall ya la bloqueó." : ""}` +
              (!bloqueado && !saliente ? (() => { const ok = eventos.filter((e) => e.accion !== "bloqueo"); const pts = uniq(ok.map((e) => e.dport).filter(Boolean)); return ` Pasaron ${ok.length} de ${eventos.length} conexiones${pts.length ? `, al puerto ${pts.slice(0, 5).join(", ")}` : ""}: revisa qué servicio expuesto respondió.`; })() : ""),
            entidades: [t === "hash" ? null : { t, v: h0.ioc, rol: h0.campo === "srcip" ? "origen" : "objetivo" },
              internoParte ? { t: "ip", v: internoParte, rol: h0.campo === "srcip" ? "objetivo" : "origen" } : null,
              { t: "host", v: h0.e.host, rol: "rel" }],
          }));
        }
      }
      return out;
    },
  };

  // =================================================================== D8 alertas de la fuente
  const fuentes = {
    id: "fuentes", nombre: "Alertas de las fuentes", icono: "escudo",
    descripcion: "Lo que ya avisan el IPS del FortiGate, el antivirus y otros equipos, agrupado.",
    run(E, c) {
      const out = [];
      const ids = E.filter((e) => e.tipo === "ids");
      for (const r of rafagas(ids, (e) => e.srcip + "|" + e.detalle, 3600e3)) {
        const e0 = r.ev[0];
        const ext = e0.srcip && !c.interno(e0.srcip);
        const nivel = Math.max(V.rango(r.ev, (e) => e.nivel).max, 1);
        const bloq = r.ev.every((e) => e.accion === "bloqueo");
        out.push(det({
          detector: this.id, eventos: r.ev, tactica: ext ? "TA0001" : "TA0002", tecnica: ext ? "T1190" : "", sev: Math.min(4, Math.max(1, bloq ? nivel - 1 : nivel)),
          titulo: `IPS: ${e0.detalle}`,
          resumen: `${r.ev.length} detección(es) desde ${e0.srcip}${e0.pais ? ` (${e0.pais})` : ""} hacia ${uniq(r.ev.map((e) => e.dstip)).join(", ")}. ${bloq ? "Todas bloqueadas." : "Al menos una NO fue bloqueada."}`,
          entidades: [{ t: "ip", v: e0.srcip, rol: "origen" }, ...(ext ? [] : uniq(r.ev.map((e) => e.dstip)).map((d) => ({ t: "ip", v: d, rol: "objetivo" })))],
        }));
      }
      const mal = E.filter((e) => e.tipo === "malware");
      for (const r of rafagas(mal, (e) => (e.host || e.srcip) + "|" + (e.extra.malware || e.detalle), 6 * 3600e3)) {
        const e0 = r.ev[0];
        const contenido = r.ev.every((e) => e.accion === "bloqueo");
        out.push(det({
          detector: this.id, eventos: r.ev, tactica: "TA0002", tecnica: "", sev: contenido ? 2 : Math.max(3, Math.min(4, e0.nivel)),
          titulo: `Malware ${contenido ? "contenido" : "NO contenido"} en ${e0.host || e0.srcip}: ${e0.extra.malware || "detección"}`,
          resumen: `${e0.fuente}: ${e0.detalle}. ${contenido ? "El antivirus lo eliminó o aisló." : "La acción registrada no lo eliminó: revisa el equipo."}`,
          entidades: [{ t: "host", v: e0.host, rol: "objetivo" }, { t: "ip", v: e0.srcip, rol: "rel" }, { t: "usuario", v: e0.usuario, rol: "rel" }],
        }));
      }
      const otras = E.filter((e) => e.tipo === "alerta" || (e.fuente === "FortiGate" && e.tipo === "otro" && e.nivel >= 3));
      const campoRaw = (e, k) => ((e.raw || "").match(new RegExp(`\\b${k}="?([^"\\s]*)`)) || [])[1] || "";
      for (const r of rafagas(otras, (e) => e.fuente + "|" + e.detalle, 3600e3)) {
        const e0 = r.ev[0];
        let sev = Math.max(1, Math.min(4, V.rango(r.ev, (e) => e.nivel).max)), resumen = `${r.ev.length} alerta(s) de la fuente.`;
        if (/REST API request failed/i.test(e0.detalle)) {
          // Una herramienta que pide rutas que no existen (404) o desde una estación de TI es ruido de administración;
          // 401/403 desde otro equipo puede ser alguien probando claves de la API.
          const estados = uniq(r.ev.map((e) => campoRaw(e, "status")).filter(Boolean));
          const usuarios = uniq(r.ev.map((e) => campoRaw(e, "user")).filter(Boolean));
          const desde = uniq(r.ev.map((e) => (campoRaw(e, "ui").match(/\(([\d.]+)\)/) || [])[1]).filter(Boolean));
          const deTI = desde.length && desde.every((ip) => c._admin && c._admin.has(ip));
          const soloNoExiste = estados.length && estados.every((x) => x === "404" || x === "405");
          sev = soloNoExiste || deTI ? 1 : 3;
          resumen = `${r.ev.length} petición(es) fallidas a la API del firewall${usuarios.length ? ` con ${usuarios.join(", ")}` : ""}${desde.length ? ` desde ${desde.join(", ")}` : ""}${estados.length ? ` (código ${estados.join(", ")})` : ""}. ` +
            (soloNoExiste ? "Una herramienta pidió rutas que no existen: es un error de configuración, no un ataque." : deTI ? "Viene de una estación de administración de TI." : "Si nadie de TI lo reconoce, alguien podría estar probando claves de la API.");
        }
        out.push(det({
          detector: this.id, eventos: r.ev, tactica: "TA0002", tecnica: "", sev,
          titulo: `${e0.fuente}: ${e0.detalle.slice(0, 80)}`, resumen,
          entidades: [{ t: "ip", v: e0.srcip, rol: "origen" }, { t: "host", v: e0.host, rol: "rel" }],
        }));
      }
      return out;
    },
  };

  // =================================================================== D9 reglas propias
  /** Sintaxis por línea:  alta | Título | campo=valor y campo~texto y bytesOut>1000000 y srcip en 10.0.0.0/8 */
  function compilarReglas(texto) {
    const reglas = [], errores = [];
    String(texto || "").split(/\r?\n/).forEach((l, i) => {
      const s = l.trim();
      if (!s || s.startsWith("#")) return;
      const p = s.split("|").map((x) => x.trim());
      if (p.length < 3) { errores.push(`Línea ${i + 1}: faltan partes (sev | título | condición)`); return; }
      const sevTxt = p[0].toLowerCase();
      const sev = { baja: 1, media: 2, alta: 3, critica: 4, "crítica": 4 }[sevTxt] || Number(sevTxt);
      if (!(sev >= 1 && sev <= 4)) { errores.push(`Línea ${i + 1}: severidad «${p[0]}» no válida`); return; }
      const conds = p.slice(2).join("|").split(/\s+(?:y|and|&&)\s+/i).map((cnd) => {
        const m = cnd.match(/^([\w.]+)\s*(!=|=|~|>|<|\sen\s)\s*(.+)$/i);
        if (!m) { errores.push(`Línea ${i + 1}: no entiendo «${cnd}»`); return null; }
        const op = m[2].trim().toLowerCase();
        return { campo: m[1], op, valor: m[3].trim().replace(/^["']|["']$/g, ""), redes: op === "en" ? m[3].split(/[,\s]+/).map(parseCidr).filter(Boolean) : null };
      });
      if (conds.some((x) => !x)) return;
      reglas.push({ sev, titulo: p[1], conds, linea: i + 1 });
    });
    return { reglas, errores };
  }
  const valorCampo = (e, campo) => (campo.startsWith("extra.") ? e.extra[campo.slice(6)] : e[campo]);
  function cumple(e, r) {
    return r.conds.every((cnd) => {
      const v = valorCampo(e, cnd.campo);
      const sv = String(v == null ? "" : v).toLowerCase();
      const w = cnd.valor.toLowerCase();
      switch (cnd.op) {
        case "=": return sv === w;
        case "!=": return sv !== w;
        case "~": return sv.includes(w);
        case ">": return Number(v) > Number(cnd.valor);
        case "<": return Number(v) < Number(cnd.valor);
        case "en": return enRedes(String(v), cnd.redes);
        default: return false;
      }
    });
  }
  const propias = {
    id: "propias", nombre: "Reglas propias", icono: "lapiz",
    descripcion: "Tus reglas escritas en Ajustes, en lenguaje simple.",
    run(E, c) {
      const out = [];
      const { reglas } = compilarReglas(c.reglas);
      for (const r of reglas) {
        const hits = E.filter((e) => cumple(e, r));
        for (const g of rafagas(hits, (e) => e.srcip || e.usuario || e.host || "?", 3600e3)) {
          const e0 = g.ev[0];
          out.push(det({
            detector: this.id, eventos: g.ev, tactica: "", tecnica: "", sev: r.sev,
            titulo: `${r.titulo}${g.k !== "?" ? ` — ${g.k}` : ""}`, resumen: `${g.ev.length} evento(s) cumplen la regla de la línea ${r.linea}.`,
            entidades: [{ t: "ip", v: e0.srcip, rol: "origen" }, { t: "usuario", v: e0.usuario, rol: "rel" }, { t: "host", v: e0.host, rol: "rel" }, { t: "ip", v: e0.dstip && !c.interno(e0.dstip) ? e0.dstip : "", rol: "objetivo" }],
          }));
        }
      }
      return out;
    },
  };

  // =================================================================== D10 VirusTotal
  /** Indicadores externos de un evento: [[tipo, valor, rol]] (IP pública, dominio, hash). */
  function indicadoresEvento(e, c) {
    const out = [];
    const ext = (ip) => ip && V.esIPv4(ip) && !(c && c.interno(ip));
    if (ext(e.srcip)) out.push(["ip", e.srcip, "origen"]);
    if (ext(e.dstip)) out.push(["ip", e.dstip, "objetivo"]);
    if (e.dominio && e.dominio.includes(".")) out.push(["dominio", e.dominio.toLowerCase(), "objetivo"]);
    const r = e.extra && e.extra.reenvio;
    if (r && r.includes("@")) out.push(["dominio", r.split("@").pop().toLowerCase(), "objetivo"]);
    if (e.extra && e.extra.hash && /^[a-f0-9]{32,64}$/i.test(e.extra.hash)) out.push(["hash", e.extra.hash.toLowerCase(), "rel"]);
    return out;
  }
  function resumenVT(r) {
    const p = [];
    if (r.etiqueta_amenaza) p.push(`Clasificación: ${r.etiqueta_amenaza}.`);
    if (r.nombre) p.push(`Archivo conocido como «${r.nombre}»${r.tipo_archivo ? ` (${r.tipo_archivo})` : ""}.`);
    if (r.red) p.push(`Red: ${r.red}${r.pais ? ` (${r.pais})` : ""}.`);
    if (r.categorias && r.categorias.length) p.push(`Categorías: ${r.categorias.join(", ")}.`);
    if (r.motores && r.motores.length) p.push(`Motores: ${r.motores.slice(0, 3).join(" · ")}${r.motores.length > 3 ? "…" : ""}.`);
    if (r.sospechoso) p.push(`${r.sospechoso} más lo consideran sospechoso.`);
    return p.join(" ");
  }
  const virustotal = {
    id: "virustotal", nombre: "Reputación en VirusTotal", icono: "lupa",
    descripcion: "IP, dominios y archivos que VirusTotal marca como maliciosos, consultados en forma continua.",
    run(E, c) {
      const out = [];
      const R = c.vtResultados;
      if (!R || !R.size) return out;
      const grave = (r) => r && !r.error && r.encontrado !== false && (r.malicioso >= 1 || r.sospechoso >= 3);
      const sevDe = (r) => (r.malicioso >= 10 ? 4 : r.malicioso >= c.vtUmbral ? 3 : 2);
      const calif = (r) => (r.malicioso >= c.vtUmbral ? "malicioso" : "sospechoso");
      const nota = (r) => (r.simulado ? " Resultado simulado para la demostración." : "");
      const hits = [];
      for (const e of E) for (const [t, v, rol] of indicadoresEvento(e, c)) {
        const k = t + ":" + v;
        // la contraparte interna es el otro extremo (para un dominio: el equipo que preguntó, no el servidor DNS)
        const otro = rol === "origen" ? e.dstip : e.srcip;
        if (grave(R.get(k))) hits.push({ ts: e.ts, k, t, v, rol, e, otro: otro && c.interno(otro) ? otro : "" });
      }
      for (const g of rafagas(hits, (h) => h.k, 6 * 3600e3)) {
        const h0 = g.ev[0], r = R.get(g.k), evs = g.ev.map((h) => h.e);
        const internos = uniq(g.ev.map((h) => h.otro));
        const otroRol = h0.rol === "origen" ? "objetivo" : "origen";
        // Saliente hacia algo malicioso = comando y control; entrante = contexto del atacante, sin etapa propia
        const tac = h0.t === "hash" ? ["TA0002", ""] : h0.rol === "origen" ? ["", ""] : ["TA0011", "T1071"];
        out.push(det({
          detector: this.id, eventos: evs, tactica: tac[0], tecnica: tac[1], sev: sevDe(r),
          titulo: `VirusTotal: ${h0.t === "hash" ? `archivo ${r.nombre ? "«" + r.nombre + "» " : ""}(${h0.v.slice(0, 12)}…)` : h0.v} es ${calif(r)} (${r.malicioso}/${r.total} motores)`,
          resumen: `${evs.length} evento(s) ${h0.rol === "origen" ? "con origen en" : "hacia"} este indicador${internos.length ? `, involucrando a ${lista(internos, 4)}` : ""}. ${resumenVT(r)}${nota(r)}`,
          entidades: [{ t: h0.t, v: h0.v, rol: h0.rol === "origen" ? "origen" : "objetivo" }, ...internos.slice(0, 6).map((ip) => ({ t: "ip", v: ip, rol: otroRol })),
            ...uniq(evs.map((e) => e.usuario)).slice(0, 4).map((u) => ({ t: "usuario", v: u, rol: "rel" }))],
        }));
      }
      const sintetico = (ts, archivo, raw, host) => ({ ts, fuente: "VirusTotal", archivo, linea: 0, raw, tipo: "archivo", accion: "info", host: host || "", srcHost: "", usuario: "", actor: "", srcip: "", dstip: "", dport: "", pais: "", bytesOut: 0, dominio: "", nivel: 0, codigo: "", detalle: raw, extra: {} });
      for (const a of c.vtArchivos || []) {
        const r = R.get("hash:" + a.sha256);
        if (!grave(r)) continue;
        out.push(det({ detector: this.id, eventos: [sintetico(a.ts, a.nombre, `SHA-256 ${a.sha256} · ${a.nombre}`)], tactica: "TA0002", tecnica: "", sev: sevDe(r),
          titulo: `Archivo ${calif(r)} en la evidencia: ${a.nombre} (${r.malicioso}/${r.total})`, resumen: resumenVT(r) + nota(r),
          entidades: [{ t: "hash", v: a.sha256, rol: "objetivo" }] }));
      }
      for (const w of c.vtVigilancia || []) {
        const r = w.resultado;
        if (!grave(r)) continue;
        const host = V.normHost(w.equipo);
        out.push(det({ detector: this.id, eventos: [sintetico(w.detectado * 1000, w.ruta, `SHA-256 ${w.sha256} · ${w.ruta}`, host)], tactica: "TA0002", tecnica: "", sev: sevDe(r),
          titulo: `Archivo ${calif(r)} en carpeta vigilada: ${w.nombre} (${r.malicioso}/${r.total})`, resumen: `Apareció en ${w.ruta}. ${resumenVT(r)}`,
          entidades: [{ t: "hash", v: w.sha256, rol: "objetivo" }, { t: "host", v: host, rol: "rel" }] }));
      }
      return out;
    },
  };

  // =================================================================== D11 Señuelos (deception): cero falsos positivos por diseño
  const senuelos = {
    id: "senuelos", nombre: "Señuelos y credenciales trampa",
    run(E, c) {
      const out = [];
      // 1) contacto con un servicio trampa: nadie legítimo lo usa
      const toques = E.filter((e) => e.tipo === "senuelo");
      for (const g of rafagas(toques, (e) => e.srcip, 3600e3)) {
        const servicios = [...new Set(g.ev.map((e) => e.extra.servicio))];
        const creds = g.ev.filter((e) => e.extra.tipoSenuelo === "credencial");
        const vioTrampa = g.ev.some((e) => e.extra.tipoSenuelo === "credencial_trampa_vista");
        const agentes = [...new Set(g.ev.map((e) => e.extra.agente).filter(Boolean))];
        const interno = c.interno(g.k);
        out.push(det({
          detector: this.id, eventos: g.ev, tactica: creds.length ? "TA0006" : "TA0007", tecnica: creds.length ? "T1110" : "T1046", sev: 4,
          compromiso: interno,
          titulo: `${g.k} tocó un señuelo (${servicios.join(", ")})${creds.length ? " e intentó credenciales" : ""}`,
          resumen: `${interno ? "Un equipo interno" : "Una IP externa"} se conectó a servicios trampa que ningún usuario ni sistema legítimo usa: reconocimiento o ataque en curso, sin falsos positivos.`
            + (creds.length ? ` Probó ${creds.length} credencial(es) (usuarios: ${[...new Set(creds.map((e) => e.usuario || "—"))].slice(0, 5).join(", ")}).` : "")
            + (vioTrampa ? " Descargó el archivo con credenciales trampa: si las usa, SAURON lo verá." : "")
            + (agentes.length ? ` Agente: ${agentes.slice(0, 2).join(" | ")}.` : ""),
          entidades: [{ t: "ip", v: g.k, rol: "origen" }, { t: "host", v: (c._ipHost || {})[g.k] || "", rol: "origen" }],
        }));
      }
      // 2) uso de una credencial trampa en cualquier fuente (dominio, VPN, Microsoft 365, Linux)
      if (c._trampa.size) {
        const usos = E.filter((e) => e.tipo !== "senuelo" && e.usuario && c._trampa.has(e.usuario));
        for (const g of rafagas(usos, (e) => e.usuario + "|" + (e.srcip || e.srcHost || e.host || "?"), 3600e3)) {
          const e0 = g.ev[0];
          out.push(det({
            detector: this.id, eventos: g.ev, tactica: "TA0006", tecnica: "T1078", sev: 4, compromiso: true,
            titulo: `Uso de credencial trampa «${e0.usuario}» desde ${e0.srcip || e0.srcHost || e0.host || "?"}`,
            resumen: `La cuenta «${e0.usuario}» no existe: solo aparece en un archivo trampa del señuelo. Quien la usa (${e0.fuente}, ${g.ev.length} intento(s)) obtuvo esas credenciales del señuelo o de un robo de archivos: es un atacante.`,
            entidades: [{ t: "ip", v: e0.srcip, rol: "origen" }, { t: "host", v: e0.srcHost, rol: "origen" }, { t: "usuario", v: e0.usuario, rol: "objetivo" }, { t: "host", v: e0.host, rol: "objetivo" }],
          }));
        }
      }
      return out;
    },
  };

  // =================================================================== Nube Microsoft 365 (Entra ID, Exchange Online, SharePoint/OneDrive)
  // Extensiones normales de oficina: un renombrado masivo hacia otra cosa es la firma del ransomware que cifra OneDrive o SharePoint
  const RE_EXT_NORMAL = /^(docx?|xlsx?|xlsm|pptx?|pdf|txt|csv|jpe?g|png|gif|heic|mp4|mov|zip|msg|eml|dwg|xml|json|one|vsdx?|rtf|odt|ods|tmp|bak)$/i;
  const nube = {
    id: "nube", nombre: "Nube Microsoft 365", icono: "nube",
    descripcion: "Consentimientos y credenciales de apps, federación, MFA desactivado, reglas de transporte, alertas de Microsoft y descargas, borrados o cifrado masivo en SharePoint y OneDrive.",
    run(E, c) {
      const out = [];
      const fuera = (ts) => hora(ts) < c.horaDesde || hora(ts) >= c.horaHasta;
      const vistosApp = new Set();
      for (const e of E) {
        const x = e.extra;
        if (e.tipo === "consentimiento-app" || e.tipo === "permiso-app" || e.tipo === "credencial-app") {
          const app = x.app || "?";
          const k = e.tipo + "|" + app.toLowerCase() + "|" + (x.permisos || []).join(",");
          if (vistosApp.has(k)) continue; // el mismo hecho puede llegar por el inventario y por la auditoría
          vistosApp.add(k);
          const riesgo = (x.riesgo && x.riesgo.length) ? x.riesgo : (x.permisos || []).filter((p) => /mail|files|sites|directory\.readwrite|readwrite\.all|full_access|rolemanagement|application\.readwrite/i.test(p));
          let sev, tec, tac, titulo;
          if (e.tipo === "consentimiento-app") {
            // por la auditoría no se sabe si la app es de otra organización: con permisos de riesgo se trata como externa hasta revisarla
            const ext = x.externa || !/inventario/.test(e.fuente);
            sev = riesgo.length ? (ext ? (x.admin ? 4 : 3) : 2) : 1; tec = "T1528"; tac = "TA0006";
            titulo = `Consentimiento a la app «${app}»${x.externa ? " (de otra organización)" : ""}${x.admin ? " para toda la organización" : e.usuario ? `: ${e.usuario}` : ""}`;
          } else if (e.tipo === "permiso-app") {
            sev = riesgo.length ? (x.externa ? 4 : 3) : 2; tec = "T1098.003"; tac = "TA0003";
            titulo = `Permiso de aplicación otorgado a «${app}»: ${(x.permisos || []).join(", ")}`;
          } else {
            sev = riesgo.length ? 3 : fuera(e.ts) ? 2 : 1; tec = "T1098.001"; tac = "TA0003";
            titulo = `Credencial nueva en la aplicación «${app}»`;
          }
          out.push(det({ detector: this.id, eventos: [e], tactica: tac, tecnica: tec, sev,
            titulo, resumen: `${e.detalle}.${riesgo.length ? ` Permisos de alto riesgo: ${lista(riesgo, 6)}.` : ""} ` +
              (e.tipo === "credencial-app" ? "Si nadie de TI la creó, alguien se dejó una puerta trasera que no pide MFA: eliminar la credencial y revisar quién la agregó." :
                "Si nadie la reconoce, revocar el consentimiento en Entra → Aplicaciones empresariales y revisar qué leyó."),
            entidades: [{ t: "usuario", v: e.usuario, rol: "objetivo" }, { t: "usuario", v: e.actor, rol: "origen" }, { t: "ip", v: e.srcip, rol: "origen" }] }));
        } else if (e.tipo === "federacion") {
          out.push(det({ detector: this.id, eventos: [e], tactica: "TA0005", tecnica: "T1484.002", sev: 4, compromiso: true,
            titulo: `Cambio en la federación o autenticación de un dominio: ${e.actor || e.usuario}`,
            resumen: `${e.detalle}. Con esto un atacante puede firmar sus propios inicios de sesión para cualquier cuenta (Golden SAML), sin clave ni MFA. Confirmar con TI de inmediato.`,
            entidades: [{ t: "usuario", v: e.actor || e.usuario, rol: "origen" }, { t: "ip", v: e.srcip, rol: "origen" }] }));
        } else if (e.tipo === "mfa-deshabilitado") {
          out.push(det({ detector: this.id, eventos: [e], tactica: "TA0006", tecnica: "T1556.006", sev: 3,
            titulo: `MFA desactivado o método de autenticación borrado: ${e.usuario}`,
            resumen: `${e.detalle}${e.actor && e.actor !== e.usuario ? ` (lo hizo ${e.actor})` : ""}. Es lo que hace un atacante para registrar su propio teléfono. Confirmar con la persona.`,
            entidades: [{ t: "usuario", v: e.usuario, rol: "objetivo" }, { t: "usuario", v: e.actor, rol: "origen" }, { t: "ip", v: e.srcip, rol: "origen" }] }));
        } else if (e.tipo === "socio-delegado") {
          out.push(det({ detector: this.id, eventos: [e], tactica: "TA0001", tecnica: "T1199", sev: 3, titulo: `Socio con acceso delegado agregado al tenant`,
            resumen: `${e.detalle}. Un proveedor con acceso delegado puede administrar el tenant. Confirmar que es un proveedor contratado.`,
            entidades: [{ t: "usuario", v: e.actor, rol: "origen" }] }));
        } else if (e.tipo === "politica-acceso") {
          const borra = /delete/i.test(x.operacion);
          out.push(det({ detector: this.id, eventos: [e], tactica: "TA0005", tecnica: "T1556", sev: borra ? 3 : 2,
            titulo: `${borra ? "Política de acceso condicional eliminada" : "Política de acceso condicional modificada"}: ${e.actor || e.usuario}`,
            resumen: `${e.detalle}. Las políticas de acceso condicional exigen MFA y bloquean países; cambiarlas abre la puerta. Confirmar con TI.`,
            entidades: [{ t: "usuario", v: e.actor || e.usuario, rol: "origen" }, { t: "ip", v: e.srcip, rol: "origen" }] }));
        } else if (e.tipo === "dominio-nuevo") {
          out.push(det({ detector: this.id, eventos: [e], tactica: "TA0003", tecnica: "T1484.002", sev: 2, titulo: `Dominio agregado o verificado en el tenant`,
            resumen: `${e.detalle}. Confirmar que es un dominio de la empresa.`, entidades: [{ t: "usuario", v: e.actor || e.usuario, rol: "origen" }] }));
        } else if (e.tipo === "regla-transporte") {
          const p = x.parametros || {};
          const dest = String(x.reenvio || "").toLowerCase();
          const doms = uniq((dest.match(/@[\w.-]+/g) || []).map((d) => d.slice(1)));
          const externo = doms.some((d) => !c._dominios.has(d));
          out.push(det({ detector: this.id, eventos: [e], tactica: "TA0009", tecnica: "T1114.003", sev: externo ? 4 : 2,
            titulo: externo ? `Regla de transporte que copia o desvía correo hacia afuera: ${lista(doms, 3)}` : `Regla de transporte creada o modificada${p.Name ? `: «${p.Name}»` : ""}`,
            resumen: `${x.operacion}${p.Name ? ` «${p.Name}»` : ""} por ${e.actor || e.usuario}. ${externo ? "Una regla de transporte afecta a todo el correo de la empresa, no a un buzón: si TI no la creó, es exfiltración." : "Confirmar que la creó TI."}`,
            entidades: [{ t: "usuario", v: e.actor || e.usuario, rol: "origen" }, ...doms.slice(0, 3).map((d) => ({ t: "dominio", v: d, rol: "objetivo" }))] }));
        } else if (e.tipo === "politica-correo") {
          const p = x.parametros || {};
          const abre = /^on$|true/i.test(p.AutoForwardingMode || p.AutoForwardEnabled || p.ImapEnabled || p.PopEnabled || "");
          if (!abre && !/inboundconnector/i.test(x.operacion)) continue;
          out.push(det({ detector: this.id, eventos: [e], tactica: "TA0005", tecnica: "T1114.003", sev: abre ? 3 : 2,
            titulo: `${/inboundconnector/i.test(x.operacion) ? "Conector de correo entrante nuevo" : "Se habilitó el reenvío automático o un protocolo heredado"}: ${e.actor || e.usuario}`,
            resumen: `${x.operacion}${Object.keys(p).length ? " · " + Object.entries(p).slice(0, 4).map(([k, v]) => `${k}=${v}`).join(", ") : ""}. Confirmar con TI.`,
            entidades: [{ t: "usuario", v: e.actor || e.usuario, rol: "origen" }] }));
        } else if (e.tipo === "busqueda-correo") {
          out.push(det({ detector: this.id, eventos: [e], tactica: "TA0009", tecnica: "T1114.002", sev: 3,
            titulo: `Búsqueda o exportación de correo de otras personas: ${e.actor || e.usuario}`,
            resumen: `${e.detalle}. Una búsqueda de contenido (eDiscovery) puede leer y exportar el correo de cualquier buzón. Confirmar que hay una solicitud formal (legal o auditoría).`,
            entidades: [{ t: "usuario", v: e.actor || e.usuario, rol: "origen" }, { t: "ip", v: e.srcip, rol: "origen" }] }));
        } else if (e.tipo === "alerta-m365") {
          const s = String(x.severidad).toLowerCase();
          const sev = s === "high" || s === "alta" ? 3 : s === "medium" || s === "media" ? 2 : s === "low" || s === "baja" ? 1 : 0;
          if (!sev) continue;
          out.push(det({ detector: this.id, eventos: [e], tactica: /forward|redirect|reenv/i.test(x.nombre) ? "TA0009" : /malware|phish/i.test(x.nombre) ? "TA0001" : "TA0040",
            tecnica: /forward|redirect|reenv/i.test(x.nombre) ? "T1114.003" : /phish/i.test(x.nombre) ? "T1566" : "", sev,
            titulo: `Alerta de Microsoft 365: ${x.nombre}${e.usuario ? ` (${e.usuario})` : ""}`,
            resumen: `${e.detalle}${x.categoria ? ` · Categoría: ${x.categoria}` : ""}. Detalle en Microsoft Defender → Alertas.`,
            entidades: [{ t: "usuario", v: e.usuario, rol: "objetivo" }, { t: "ip", v: e.srcip, rol: "origen" }] }));
        }
      }
      // SharePoint / OneDrive: masivos por persona y por hora
      const arch = E.filter((e) => e.tipo === "archivos-nube");
      for (const r of rafagas(arch, (e) => `${e.usuario}|${e.extra.grupo}`, 3600e3)) {
        const e0 = r.ev[0], g = e0.extra.grupo;
        const n = r.ev.reduce((s, e) => s + (e.extra.cantidad || 1), 0);
        const fh = r.ev.some((e) => fuera(e.ts));
        const ips = uniq(r.ev.map((e) => e.srcip)), sitios = uniq(r.ev.flatMap((e) => e.extra.sitios || []));
        const muestra = uniq(r.ev.flatMap((e) => e.extra.muestra || [])).slice(0, 5);
        const ents = [{ t: "usuario", v: e0.usuario, rol: "origen" }, ...ips.slice(0, 3).map((ip) => ({ t: "ip", v: ip, rol: "origen" }))];
        const base = `${muestra.length ? ` Ejemplos: ${lista(muestra, 4)}.` : ""}${sitios.length ? ` Sitios: ${lista(sitios, 2)}.` : ""}${ips.length ? ` Desde ${lista(ips, 3)}.` : ""}`;
        if (g === "descarga") {
          const umbral = fh ? c.nubeDescargas / 2 : c.nubeDescargas;
          if (n < umbral) continue;
          out.push(det({ detector: this.id, eventos: r.ev, tactica: "TA0009", tecnica: "T1530", sev: n >= umbral * 4 ? 4 : 3,
            titulo: `Descarga masiva de SharePoint/OneDrive: ${e0.usuario} (${n.toLocaleString("es-CL")} archivos)`,
            resumen: `${n.toLocaleString("es-CL")} archivos descargados o sincronizados en ${fmtDur(r.ev[r.ev.length - 1].ts - r.ev[0].ts)}${fh ? ", fuera de horario" : ""}.${base} Puede ser una sincronización nueva de OneDrive; si la persona no lo reconoce, es fuga de información.`,
            entidades: ents }));
        } else if (g === "borrado") {
          if (n < c.nubeBorrados) continue;
          out.push(det({ detector: this.id, eventos: r.ev, tactica: "TA0040", tecnica: "T1485", sev: n >= c.nubeBorrados * 4 ? 4 : 3,
            titulo: `Borrado masivo en SharePoint/OneDrive: ${e0.usuario} (${n.toLocaleString("es-CL")} archivos)`,
            resumen: `${n.toLocaleString("es-CL")} archivos borrados en ${fmtDur(r.ev[r.ev.length - 1].ts - r.ev[0].ts)}.${base} Se pueden recuperar desde la papelera del sitio durante 93 días.`,
            entidades: ents }));
        } else if (g === "renombre") {
          const ext = {};
          r.ev.forEach((e) => Object.entries(e.extra.extensiones || {}).forEach(([k, v]) => (ext[k] = (ext[k] || 0) + v)));
          const raras = Object.entries(ext).filter(([k]) => !RE_EXT_NORMAL.test(k)).sort((a, b) => b[1] - a[1]);
          const nRaras = raras.reduce((s, x) => s + x[1], 0);
          if (n < c.nubeRenombres || nRaras < n * 0.5) continue;
          out.push(det({ detector: this.id, eventos: r.ev, tactica: "TA0040", tecnica: "T1486", sev: 4, compromiso: true,
            titulo: `Posible ransomware en la nube: ${e0.usuario} renombró ${n.toLocaleString("es-CL")} archivos a «.${raras[0][0]}»`,
            resumen: `Cambio masivo de extensión (${raras.slice(0, 3).map(([k, v]) => `.${k}: ${v}`).join(", ")}) en ${fmtDur(r.ev[r.ev.length - 1].ts - r.ev[0].ts)}.${base} ` +
              "Aislar de inmediato el equipo de la persona, cerrar su sesión en Microsoft 365 y restaurar OneDrive a una fecha anterior.",
            entidades: ents }));
        } else if (g === "enlace-anonimo" || g === "invitacion-externa") {
          const dest = uniq(r.ev.flatMap((e) => e.extra.destinatarios || []));
          out.push(det({ detector: this.id, eventos: r.ev, tactica: "TA0010", tecnica: "T1567.002", sev: n >= 20 ? 2 : 1,
            titulo: g === "enlace-anonimo" ? `Enlaces públicos creados en SharePoint/OneDrive: ${e0.usuario} (${n})` : `Archivos compartidos con personas externas: ${e0.usuario} (${n})`,
            resumen: `${g === "enlace-anonimo" ? "Cualquiera con el enlace puede abrir el archivo, sin iniciar sesión." : `Destinatarios: ${lista(dest, 4)}.`}${base}`,
            entidades: ents }));
        }
      }
      return out;
    },
  };

  const DETECTORES = [credenciales, accesos, reconocimiento, privilegios, lateral, exfiltracion, inteligencia, fuentes, virustotal, propias, senuelos, nube];

  /** Corre todos los detectores. Descarta lo que involucra entidades confiables. */
  function detectar(eventos, cfgCruda) {
    _n = 0;
    const c = prepararCfg(cfgCruda);
    if (!c._dominios.size) { // dominios propios: los que aparecen en las cuentas UPN
      for (const e of eventos) if (e.extra.upn && e.extra.upn.includes("@")) c._dominios.add(e.extra.upn.split("@").pop().toLowerCase());
    }
    const filtrados = c._confiables.size
      ? eventos.filter((e) => !c._confiables.has(e.srcip) && !c._confiables.has(e.usuario) && !c._confiables.has(e.host))
      : eventos;
    const res = [];
    const porDetector = {};
    for (const d of DETECTORES) {
      let r = [];
      try { r = d.run(filtrados, c); } catch (err) { console.error("Detector", d.id, err); r = []; }
      porDetector[d.id] = r.length;
      res.push(...r);
    }
    res.sort((a, b) => a.ts - b.ts);
    return { detecciones: res, porDetector, cfg: c };
  }

  Object.assign(V, { TACTICAS, TECNICAS, SEV, CFG_BASE, DETECTORES, detectar, compilarReglas, prepararCfg, indicadoresEvento });
})(typeof window !== "undefined" ? window : globalThis);
