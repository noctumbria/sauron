/* SAURON — lectores de formatos. Cada lector convierte texto en eventos normalizados.
 *
 * Evento normalizado:
 *  { id, ts, fuente, archivo, linea, tipo, accion, host, srcHost, usuario, actor,
 *    srcip, dstip, dport, pais, bytesOut, dominio, nivel(0-4), codigo, detalle, extra{}, raw }
 */
(function (g) {
  "use strict";
  const V = g.SAURON;
  const { parseTs, parseKV, csvObjetos, campo, normUsuario, normHost, esIPv4 } = V;

  const limpiaIP = (ip) => {
    if (!ip) return "";
    let s = String(ip).trim().replace(/^\[|\]$/g, "");
    if (/^\d+\.\d+\.\d+\.\d+:\d+$/.test(s)) s = s.split(":")[0];
    if (s === "-" || s === "::1" || s === "127.0.0.1" || s === "0.0.0.0") return "";
    return s;
  };
  const NIVEL_TXT = { emergency: 4, alert: 4, critical: 4, error: 3, warning: 2, notice: 1, information: 0, debug: 0 };
  const NIVEL_SEV = { critical: 4, high: 3, medium: 2, low: 1, info: 0, informational: 0 };

  function ev(base) {
    return Object.assign({
      ts: NaN, tipo: "otro", accion: "info", host: "", srcHost: "", usuario: "", actor: "", srcip: "", dstip: "",
      dport: "", pais: "", bytesOut: 0, dominio: "", nivel: 0, codigo: "", detalle: "", extra: {},
    }, base);
  }
  const lineas = (texto) => texto.replace(/^﻿/, "").split(/\r?\n/);
  const muestra = (texto, n = 40) => lineas(texto).filter((l) => l.trim()).slice(0, n);

  // =============================================================== FortiGate
  const fortigate = {
    id: "fortigate", nombre: "FortiGate (syslog / descarga de logs)", fuente: "FortiGate",
    detecta(t) {
      const m = muestra(t);
      const ok = m.filter((l) => /\bdate=\d{4}-\d{2}-\d{2}\b/.test(l) && /\btime=\d/.test(l) && /\b(logid|devname|type)=/.test(l)).length;
      return m.length ? ok / m.length : 0;
    },
    leer(texto, archivo) {
      const out = [];
      lineas(texto).forEach((l, i) => {
        if (!/\bdate=/.test(l)) return;
        const k = parseKV(l);
        let ts = k.eventtime ? parseTs(Number(k.eventtime)) : NaN;
        if (!isFinite(ts)) {
          const tz = k.tz && /^[+-]\d{4}$/.test(k.tz) ? k.tz : "";
          ts = parseTs(`${k.date}T${k.time}${tz}`);
        }
        const e = ev({ ts, fuente: "FortiGate", archivo, linea: i + 1, raw: l,
          srcip: limpiaIP(k.srcip || k.remip), dstip: limpiaIP(k.dstip), dport: k.dstport || "",
          usuario: normUsuario(k.user || k.unauthuser || k.srcuser), srcHost: normHost(k.srcname),
          codigo: k.logid || "", nivel: NIVEL_TXT[k.level] || 0, detalle: k.logdesc || k.msg || "",
          extra: { dispositivo: k.devname || "", tipoFG: k.type, subtipo: k.subtype, accionFG: k.action || "", paisOrigen: k.srccountry || "",
            paisDestino: k.dstcountry || "", servicio: k.service || "", politica: k.policyid || "", proto: k.proto || "" } });
        const tipo = k.type, sub = k.subtype, act = (k.action || "").toLowerCase();
        if (tipo === "traffic") {
          e.tipo = "trafico";
          e.accion = /deny|block|drop|reset/.test(act) ? "bloqueo" : "permitido";
          e.bytesOut = Number(k.sentbyte) || 0;
          e.extra.rcvd = k.rcvdbyte !== undefined ? Number(k.rcvdbyte) || 0 : null; // 0 = el destino nunca respondió
          e.extra.sesion = k.sessionid || "";
          e.extra.delta = k.sentdelta !== undefined ? Number(k.sentdelta) || 0 : null; // bytes desde el registro anterior de la misma sesión
          e.extra.app = k.app || ""; e.extra.appcat = k.appcat || "";
          e.pais = k.srccountry && k.srccountry !== "Reserved" ? k.srccountry : k.dstcountry || "";
          e.detalle = `${k.service || "tcp/" + k.dstport} ${act}`;
        } else if (tipo === "event" && sub === "vpn") {
          if (/fail|denied/.test(act) || /fail/i.test(k.logdesc || "")) { e.tipo = "auth"; e.accion = "falla"; e.extra.canal = "VPN SSL"; }
          else if (act === "tunnel-up" || act === "ssl-login" || /tunnel up/i.test(k.logdesc || "")) {
            e.tipo = "auth"; e.accion = "ok"; e.extra.canal = "VPN SSL"; e.extra.tunnelip = limpiaIP(k.tunnelip);
          } else if (act === "tunnel-down") { e.tipo = "vpn-fin"; e.extra.tunnelip = limpiaIP(k.tunnelip); }
          else e.tipo = "vpn";
        } else if (tipo === "event" && /admin login/i.test(k.logdesc || "")) {
          e.tipo = "auth"; e.extra.canal = "Administración FortiGate";
          e.accion = /fail/i.test(k.logdesc + k.status) ? "falla" : "ok";
        } else if (tipo === "utm" && sub === "ips") {
          e.tipo = "ids"; e.nivel = Math.max(NIVEL_SEV[k.severity] || 0, e.nivel >= 4 ? 3 : e.nivel);
          e.detalle = k.attack || k.msg || "Firma IPS"; e.accion = /drop|block|reset/.test(act) ? "bloqueo" : "detectado";
          e.pais = k.srccountry || "";
        } else if (tipo === "utm" && (sub === "virus" || sub === "anomaly")) {
          e.tipo = sub === "virus" ? "malware" : "ids"; e.detalle = k.virus || k.attack || k.msg || "";
          e.nivel = Math.max(e.nivel, 3); e.accion = /block/.test(act) ? "bloqueo" : "detectado";
        } else if (tipo === "utm" && sub === "dns") {
          e.tipo = "dns"; e.dominio = (k.qname || "").toLowerCase();
          e.accion = /block|redirect/.test(act) ? "bloqueo" : "permitido";
          e.detalle = k.catdesc ? `${k.catdesc}` : `consulta ${k.qtype || ""}`;
        } else if (tipo === "utm" && sub === "webfilter") {
          e.tipo = "web"; e.dominio = (k.hostname || "").toLowerCase(); e.detalle = k.catdesc || k.msg || "";
          e.accion = /block/.test(act) ? "bloqueo" : "permitido";
        } else if (tipo === "utm") {
          e.tipo = sub || "utm";
        }
        out.push(e);
      });
      return out;
    },
  };

  // =============================================================== Windows
  const WIN_TIPOS = {
    4624: ["auth", "ok"], 4625: ["auth", "falla"], 4648: ["auth-explicita", "info"], 4720: ["cuenta-creada", "info"],
    4722: ["cuenta-mod", "info"], 4724: ["cuenta-mod", "info"], 4728: ["grupo-alta", "info"], 4732: ["grupo-alta", "info"],
    4756: ["grupo-alta", "info"], 4740: ["bloqueo-cuenta", "info"], 7045: ["servicio", "info"], 4697: ["servicio", "info"],
    4698: ["tarea", "info"], 1102: ["log-borrado", "info"], 104: ["log-borrado", "info"], 4719: ["politica-auditoria", "info"],
    4672: ["privilegios", "info"], 4768: ["kerberos", "info"], 4771: ["auth", "falla"], 4776: ["ntlm", "info"],
    4769: ["kerberos", "info"], 4688: ["proceso", "info"], 4104: ["powershell", "info"], 5136: ["ad-cambio", "info"],
    4662: ["ad-acceso", "info"], 4738: ["cuenta-mod", "info"], 4699: ["tarea", "info"], 4702: ["tarea", "info"],
    4726: ["cuenta-borrada", "info"], 4729: ["grupo-baja", "info"], 4733: ["grupo-baja", "info"], 4757: ["grupo-baja", "info"],
  };
  function winEvento(o, archivo, linea) {
    const id = Number(campo(o, "Id", "EventId", "EventID", "Event ID", "Id. del evento"));
    const ts = parseTs(campo(o, "TimeCreated", "Date and Time", "Fecha y hora", "TimeGenerated", "Date"));
    const tipoAcc = (WIN_TIPOS[id] || ["windows", "info"]).slice();
    if (id === 4776) { const st = String(campo(o, "Status")).toLowerCase(); if (st && st !== "0x0") { tipoAcc[0] = "auth"; tipoAcc[1] = "falla"; } }
    let usuario = campo(o, "TargetUserName", "TargetUser", "AccountName");
    const miembro = campo(o, "MemberName");
    let grupo = campo(o, "GroupName", "TargetGroup");
    if (miembro) { // formato nativo: el grupo viene en TargetUserName y el miembro como DN
      if (!grupo) grupo = usuario;
      const cn = String(miembro).match(/CN=([^,]+)/i);
      usuario = cn ? cn[1] : miembro;
    }
    const e = ev({
      ts, fuente: "Windows", archivo, linea, tipo: tipoAcc[0], accion: tipoAcc[1], codigo: String(id),
      host: normHost(campo(o, "MachineName", "Computer", "Equipo")),
      usuario: normUsuario(usuario), actor: normUsuario(campo(o, "SubjectUserName")),
      srcip: limpiaIP(campo(o, "IpAddress", "SourceAddress", "ClientAddress")),
      srcHost: normHost(campo(o, "WorkstationName", "Workstation")),
      codigoEstado: campo(o, "Status"),
      detalle: campo(o, "Message", "Mensaje").split(/\r?\n/)[0].slice(0, 200),
      raw: o.__raw || JSON.stringify(o),
      extra: { logonType: campo(o, "LogonType"), grupo, servicio: campo(o, "ServiceName"), tarea: campo(o, "TaskName"),
        imagen: campo(o, "ImagePath", "ServiceFileName") },
    });
    if (e.srcHost === "-" ) e.srcHost = "";
    // el evento original completo (con los campos extra que piden las reglas Sigma), sin copiarlo
    if (o.Log || o.D) Object.defineProperty(e, "win", { value: o, enumerable: false, writable: true, configurable: true });
    if (o.Log && !/^(security|system)$/i.test(o.Log)) e.tipo = id === 4104 ? "powershell" : /defender/i.test(o.Log) ? "antivirus" : e.tipo;
    if (id === 7045 && !e.extra.imagen) {
      const m = String(campo(o, "Message")).match(/[A-Z]:\\[^\s"]+\.(exe|dll|ps1|bat)/i);
      if (m) e.extra.imagen = m[0];
    }
    return e;
  }
  const windows = {
    id: "windows", nombre: "Eventos de Windows (CSV o JSON)", fuente: "Windows",
    detecta(t) {
      const c = t.replace(/^﻿/, "").slice(0, 600).split(/\r?\n/)[0].toLowerCase();
      if (/(^|[,;"])\s*(id|eventid|event id|id\. del evento)\s*("|[,;]|$)/.test(c) && /(timecreated|date and time|fecha y hora|timegenerated)/.test(c)) return 0.95;
      const j = t.trimStart();
      if ((j[0] === "[" || j[0] === "{") && /"(Id|EventId)"\s*:\s*\d{3,5}/.test(j.slice(0, 3000)) && /TimeCreated/.test(j.slice(0, 3000))) return 0.95;
      return 0;
    },
    leer(texto, archivo) {
      const j = texto.trimStart();
      let objs;
      if (j[0] === "[" || j[0] === "{") {
        try { objs = JSON.parse(j); if (!Array.isArray(objs)) objs = [objs]; }
        catch (e) { objs = lineas(j).filter((l) => l.trim()).map((l) => { try { return JSON.parse(l); } catch (x) { return null; } }).filter(Boolean); }
        objs.forEach((o, i) => { o.__linea = i + 1; Object.defineProperty(o, "__raw", { value: JSON.stringify(o), enumerable: false }); });
      } else {
        const filas = lineas(texto);
        objs = csvObjetos(texto);
        objs.forEach((o) => Object.defineProperty(o, "__raw", { value: filas[o.__linea - 1] || "", enumerable: false }));
      }
      return objs.map((o) => winEvento(o, archivo, o.__linea)).filter((e) => isFinite(e.ts));
    },
  };

  // =============================================================== Linux
  const RE_SYSLOG = /^(?:<\d+>)?(?:([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?))\s+(\S+)\s+([\w./-]+?)(?:\[\d+\])?:\s*(.*)$/;
  const linux = {
    id: "linux", nombre: "Linux auth.log / secure / journal", fuente: "Linux",
    detecta(t) {
      const m = muestra(t);
      const ok = m.filter((l) => { const x = l.match(RE_SYSLOG); return x && !/CEF:/.test(l) && /^(sshd|sudo|su|useradd|usermod|passwd|cron|CRON|systemd-logind|login|groupadd|pam|polkitd)/i.test(x[4]); }).length;
      return m.length ? ok / m.length : 0;
    },
    leer(texto, archivo, ctx) {
      const out = [];
      const ahora = Date.now();
      lineas(texto).forEach((l, i) => {
        const x = l.match(RE_SYSLOG);
        if (!x) return;
        let ts = parseTs(x[1] || x[2], { anio: ctx && ctx.anio });
        if (x[1] && ts > ahora + 2 * 864e5) ts = parseTs(x[1], { anio: new Date(ts).getFullYear() - 1 });
        const host = normHost(x[3]), proc = x[4], msg = x[5];
        const base = { ts, fuente: "Linux", archivo, linea: i + 1, raw: l, host, extra: { proceso: proc } };
        let m;
        if ((m = msg.match(/^Failed (password|publickey|keyboard-interactive\/pam) for (?:invalid user )?(\S+) from (\S+)/))) {
          out.push(ev({ ...base, tipo: "auth", accion: "falla", usuario: normUsuario(m[2]), srcip: limpiaIP(m[3]), detalle: `SSH: falla de ${m[1]}`, extra: { ...base.extra, canal: "SSH" } }));
        } else if ((m = msg.match(/^Accepted (\S+) for (\S+) from (\S+)/))) {
          out.push(ev({ ...base, tipo: "auth", accion: "ok", usuario: normUsuario(m[2]), srcip: limpiaIP(m[3]), detalle: `SSH: acceso con ${m[1]}`, extra: { ...base.extra, canal: "SSH", metodo: m[1] } }));
        } else if (/^sudo/i.test(proc) && (m = msg.match(/^\s*(\S+) : (?:(\d+) incorrect password attempts ; )?.*?USER=(\S+) ; COMMAND=(.*)$/))) {
          if (m[2]) out.push(ev({ ...base, tipo: "auth", accion: "falla", usuario: normUsuario(m[1]), detalle: `sudo: ${m[2]} claves incorrectas`, extra: { ...base.extra, canal: "sudo" } }));
          else out.push(ev({ ...base, tipo: "sudo", usuario: normUsuario(m[1]), detalle: m[4], extra: { ...base.extra, como: m[3], comando: m[4] } }));
        } else if ((m = msg.match(/new user: name=([^,\s]+)/))) {
          out.push(ev({ ...base, tipo: "cuenta-creada", usuario: normUsuario(m[1]), detalle: msg }));
        } else if ((m = msg.match(/add '([^']+)' to (?:shadow )?group '([^']+)'/))) {
          out.push(ev({ ...base, tipo: "grupo-alta", usuario: normUsuario(m[1]), detalle: msg, extra: { ...base.extra, grupo: m[2] } }));
        } else if ((m = msg.match(/session opened for user (\S+?)(?:\(uid=\d+\))? by (\S+?)(?:\(uid=\d+\))?$/)) && /^su/.test(proc)) {
          out.push(ev({ ...base, tipo: "su", usuario: normUsuario(m[1]), actor: normUsuario(m[2]), detalle: msg }));
        }
      });
      return out;
    },
  };

  // =============================================================== Entra ID
  const entra = {
    id: "entra", nombre: "Entra ID — inicios de sesión (CSV o JSON)", fuente: "Entra ID",
    detecta(t) {
      const c = t.replace(/^﻿/, "").slice(0, 2000).split(/\r?\n/)[0].toLowerCase();
      if (/ip address/.test(c) && /(username|user principal name)/.test(c) && /(sign-in error code|status)/.test(c)) return 0.95;
      const j = t.trimStart().slice(0, 4000);
      if (/"userPrincipalName"/.test(j) && /"createdDateTime"/.test(j) && /"ipAddress"/.test(j)) return 0.95;
      return 0;
    },
    leer(texto, archivo) {
      const j = texto.trimStart();
      let objs, esJson = j[0] === "[" || j[0] === "{";
      if (esJson) {
        let d;
        try { d = JSON.parse(j); } catch (e) { d = lineas(j).filter((l) => l.trim()).map((l) => JSON.parse(l)); }
        objs = Array.isArray(d) ? d : d.value || [d];
      } else objs = csvObjetos(texto);
      const filas = esJson ? null : lineas(texto);
      return objs.map((o, i) => {
        let codigo, upn, ip, pais, ciudad, app, mfa, motivo, ts;
        if (esJson) {
          ts = parseTs(o.createdDateTime); upn = o.userPrincipalName; ip = o.ipAddress;
          pais = (o.location && o.location.countryOrRegion) || ""; ciudad = (o.location && o.location.city) || "";
          codigo = o.status ? Number(o.status.errorCode) : 0; motivo = (o.status && o.status.failureReason) || "";
          app = o.appDisplayName || ""; mfa = (o.status && o.status.additionalDetails) || "";
        } else {
          ts = parseTs(campo(o, "Date (UTC)", "Date", "Fecha (UTC)", "createdDateTime"), { utc: true });
          upn = campo(o, "Username", "User principal name", "Nombre de usuario", "User");
          ip = campo(o, "IP address", "Dirección IP"); const loc = campo(o, "Location", "Ubicación");
          const p = String(loc).split(",").map((s) => s.trim());
          pais = p.length ? p[p.length - 1] : ""; ciudad = p[0] || "";
          codigo = Number(campo(o, "Sign-in error code", "Código de error de inicio de sesión") || 0);
          const st = String(campo(o, "Status", "Estado")).toLowerCase();
          if (!codigo && /fail|error/.test(st)) codigo = -1;
          motivo = campo(o, "Failure reason", "Motivo del error"); app = campo(o, "Application", "Aplicación");
          mfa = campo(o, "Multifactor authentication result", "Resultado de la autenticación multifactor");
        }
        let accion = "falla";
        if (codigo === 0) accion = "ok";
        else if ([50074, 50076, 50079, 50072].includes(codigo)) accion = "mfa-requerido";
        else if ([500121, 50158].includes(codigo)) accion = "mfa-falla";
        return ev({ ts, fuente: "Entra ID", archivo, linea: esJson ? i + 1 : o.__linea, tipo: "auth", accion,
          usuario: normUsuario(upn), srcip: limpiaIP(ip), pais, codigo: String(codigo || 0),
          detalle: accion === "ok" ? `Inicio de sesión en ${app || "Microsoft 365"}` : motivo || `Error ${codigo}`,
          raw: esJson ? JSON.stringify(o) : filas[o.__linea - 1] || "",
          extra: { canal: "Entra ID", app, ciudad, mfa, upn } });
      }).filter((e) => isFinite(e.ts));
    },
  };

  // =============================================================== M365 auditoría
  const m365 = {
    id: "m365", nombre: "Microsoft 365 — registro de auditoría unificado", fuente: "M365",
    detecta(t) {
      const c = t.replace(/^﻿/, "").slice(0, 400).split(/\r?\n/)[0].toLowerCase();
      return /creationdate/.test(c) && /operations?/.test(c) && /auditdata/.test(c) ? 0.97 : 0;
    },
    leer(texto, archivo) {
      if (/^\s*\[/.test(texto)) return leerM365Json(texto, archivo);
      const filas = lineas(texto);
      return csvObjetos(texto).map((o) => {
        let a = {};
        try { a = JSON.parse(campo(o, "AuditData")); } catch (e) { /* sin AuditData */ }
        const op = campo(o, "Operations", "Operation") || a.Operation || "";
        const params = {};
        (a.Parameters || []).forEach((p) => (params[p.Name] = p.Value));
        const reenvio = params.ForwardTo || params.RedirectTo || params.ForwardAsAttachmentTo || params.ForwardingSmtpAddress || params.ForwardingAddress || "";
        let tipo = "m365";
        if (/inboxrule/i.test(op)) tipo = "regla-correo";
        else if (/^set-mailbox$/i.test(op) && reenvio) tipo = "reenvio-buzon";
        else if (/mailboxpermission|add-recipientpermission/i.test(op)) tipo = "permiso-buzon";
        else if (/member to role/i.test(op)) tipo = "rol-admin";
        else if (/^filedownloaded$|filesyncdownloadedfull/i.test(op)) tipo = "descarga-archivo";
        else if (/userloggedin|userloginfailed/i.test(op)) tipo = "auth";
        const ts = parseTs(campo(o, "CreationDate", "CreationTime") || a.CreationTime, { utc: true });
        return ev({ ts, fuente: "M365", archivo, linea: o.__linea, tipo,
          accion: /failed/i.test(op) ? "falla" : tipo === "auth" ? "ok" : "info",
          usuario: normUsuario(campo(o, "UserIds", "UserId") || a.UserId), srcip: limpiaIP(a.ClientIP || a.ClientIPAddress),
          codigo: op, detalle: reenvio ? `${op}: reenvía a ${reenvio}` : `${op}${a.ObjectId ? " · " + a.ObjectId : ""}`,
          raw: filas[o.__linea - 1] || "",
          extra: { operacion: op, reenvio: String(reenvio).replace(/^smtp:/i, ""), parametros: params, workload: a.Workload || "", canal: "M365" } });
      }).filter((e) => isFinite(e.ts));
    },
  };

  // Registros que entrega el servicio SAURON desde la API de actividad de Office 365 (ya filtrados y resumidos)
  const M365_FALLA_CLAVE = new Set([50126, 50053, 50034, 50056, 50064, 50055, 50057]);
  const M365_TIPO_AAD = [
    [/^add (eligible )?member to role/i, "rol-admin"], [/^consent to application|^add delegated permission grant/i, "consentimiento-app"],
    [/^add app role assignment to service principal/i, "permiso-app"], [/^add service principal credentials|certificates and secrets/i, "credencial-app"],
    [/^set domain authentication|^set federation settings/i, "federacion"], [/^add domain to company|^verify domain/i, "dominio-nuevo"],
    [/^disable strong authentication|deleted security info/i, "mfa-deshabilitado"], [/^delete user/i, "cuenta-borrada"], [/^add user/i, "cuenta-creada"],
    [/^add partner to company/i, "socio-delegado"], [/^reset user password/i, "clave-restablecida"], [/^add (service principal|application)\.?$/i, "app-nueva"],
    [/conditional access policy/i, "politica-acceso"], [/^set company information/i, "tenant-cambio"],
  ];
  const M365_TIPO_EXO = [
    [/inboxrule/i, "regla-correo"], [/^set-mailbox$/i, "reenvio-buzon"], [/mailboxpermission|recipientpermission|mailboxfolderpermission/i, "permiso-buzon"],
    [/transportrule/i, "regla-transporte"], [/^new-managementroleassignment$/i, "rol-admin"], [/^new-inboundconnector$/i, "politica-correo"],
    [/^set-remotedomain$|^set-hostedoutboundspamfilterpolicy$|^set-casmailbox$/i, "politica-correo"], [/^new-mailboxsearch$|^new-compliancesearchaction$/i, "busqueda-correo"],
  ];
  function leerM365Json(texto, archivo) {
    let arr; try { arr = JSON.parse(texto); } catch (e) { return []; }
    return arr.map((a, i) => {
      const op = String(a.Operation || ""), w = String(a.Workload || "");
      const ts = parseTs(String(a.CreationTime || "").replace(/(\d)$/, "$1Z"), { utc: true });
      const params = {};
      (a.Parameters || []).forEach((p) => (params[p.Name] = p.Value));
      const mod = {};
      (a.Modified || []).forEach((m) => (mod[m.n] = m.v));
      const base = { ts, fuente: "M365", archivo, linea: i + 1, raw: JSON.stringify(a).slice(0, 4000), srcip: limpiaIP(a.ClientIP), usuario: normUsuario(a.UserId),
        codigo: op, extra: { operacion: op, workload: w, canal: "M365", parametros: params } };
      if (/^userlog(gedin|infailed)$/i.test(op)) {
        const n = Number(a.ErrorNumber || 0);
        let accion = "ok";
        if (/failed/i.test(op)) accion = [50074, 50076, 50079, 50072].includes(n) ? "mfa-requerido" : [500121, 50158].includes(n) ? "mfa-falla" : M365_FALLA_CLAVE.has(n) ? "falla" : "info";
        const legacy = /BAV2ROPC|python|curl|okhttp/i.test(a.UserAgent || "") || /ropc/i.test(a.RequestType || "");
        return ev({ ...base, tipo: "auth", accion, pais: a.Pais || "", codigo: String(n || 0),
          detalle: accion === "ok" ? `Inicio de sesión en Microsoft 365${legacy ? " con autenticación heredada" : ""}` : `${a.LogonError || "Falla"}${n ? ` (${n})` : ""}`,
          extra: { ...base.extra, canal: "Entra ID", ua: a.UserAgent || "", legacy, solicitud: a.RequestType || "" } });
      }
      if (w === "AzureActiveDirectory") {
        const t = (M365_TIPO_AAD.find(([re]) => re.test(op)) || [null, "m365"])[1];
        const objetivo = normUsuario((a.ObjectId && /@/.test(a.ObjectId) ? a.ObjectId : (a.Target || []).find((x) => /@/.test(x || ""))) || "");
        const permisos = String(mod["ConsentAction.Permissions"] || mod["DelegatedPermissionGrant.Scope"] || mod["AppRole.Value"] || "").match(/Scope:\s*([^,\]]+)/i);
        return ev({ ...base, tipo: t, accion: "info", usuario: ["rol-admin", "cuenta-borrada", "cuenta-creada", "mfa-deshabilitado", "clave-restablecida"].includes(t) ? objetivo || normUsuario(a.UserId) : normUsuario(a.UserId),
          actor: normUsuario(a.UserId), detalle: `${op.replace(/\.$/, "")}${a.ObjectId ? " · " + String(a.ObjectId).slice(0, 120) : ""}`,
          extra: { ...base.extra, grupo: mod["Role.DisplayName"] || "", app: t.endsWith("-app") ? String(a.ObjectId || "").slice(0, 120) : "",
            permisos: permisos ? permisos[1].trim().split(/\s+/) : [], admin: /true/i.test(mod["ConsentContext.IsAdminConsent"] || ""), modificado: mod } });
      }
      if (w === "Exchange") {
        const t = (M365_TIPO_EXO.find(([re]) => re.test(op)) || [null, "m365"])[1];
        const reenvio = params.ForwardTo || params.RedirectTo || params.ForwardAsAttachmentTo || params.ForwardingSmtpAddress || params.ForwardingAddress
          || params.RedirectMessageTo || params.BlindCopyTo || params.CopyTo || "";
        return ev({ ...base, tipo: t, accion: "info", usuario: normUsuario(t === "regla-correo" || t === "reenvio-buzon" ? (params.Mailbox || params.Identity || a.ObjectId || a.UserId).toString().split("\\")[0] : a.UserId),
          actor: normUsuario(a.UserId), detalle: reenvio ? `${op}: reenvía a ${reenvio}` : `${op}${a.ObjectId ? " · " + String(a.ObjectId).slice(0, 120) : ""}`,
          extra: { ...base.extra, reenvio: String(reenvio).replace(/^smtp:/i, "") } });
      }
      if (a.Grupo) {
        return ev({ ...base, tipo: "archivos-nube", accion: "info", detalle: `${a.Cantidad} × ${op} en ${w}${a.Sitios && a.Sitios[0] ? " · " + a.Sitios[0] : ""}`,
          extra: { ...base.extra, grupo: a.Grupo, cantidad: Number(a.Cantidad || 1), muestra: a.Muestra || [], sitios: a.Sitios || [],
            extensiones: a.Extensiones || {}, destinatarios: a.Destinatarios || [], hasta: parseTs(String(a.Ultimo || "").replace(/(\d)$/, "$1Z"), { utc: true }) } });
      }
      if (/^alerttriggered$/i.test(op)) {
        if (/securitycompliancealerts/i.test(base.usuario)) base.usuario = "";
        return ev({ ...base, tipo: "alerta-m365", accion: "info", detalle: `${a.Name}${a.Detalle ? " · " + a.Detalle : ""}`.slice(0, 300),
          extra: { ...base.extra, nombre: a.Name || "", severidad: a.Severity || "", categoria: a.Category || "", alertaId: a.AlertId || "" } });
      }
      return ev({ ...base, tipo: "m365", accion: "info", detalle: op });
    }).filter((e) => isFinite(e.ts));
  }

  // =============================================================== CEF (Bitdefender y otros)
  function partirCEF(s) {
    const p = []; let cur = "";
    for (let i = 0; i < s.length; i++) {
      if (s[i] === "\\" && i + 1 < s.length && p.length < 7) { cur += s[i + 1]; i++; }
      else if (s[i] === "|" && p.length < 7) { p.push(cur); cur = ""; }
      else cur += s[i];
    }
    p.push(cur);
    return p;
  }
  function extCEF(s) {
    const o = {};
    const re = /(\w+)=((?:[^=\\]|\\.)*?)(?=\s+\w+=|$)/g;
    let m;
    while ((m = re.exec(s))) o[m[1]] = m[2].replace(/\\(.)/g, "$1").trim();
    return o;
  }
  const cef = {
    id: "cef", nombre: "CEF (Bitdefender GravityZone, otros)", fuente: "CEF",
    detecta(t) {
      const m = muestra(t);
      const ok = m.filter((l) => /CEF:\d\|/.test(l)).length;
      return m.length ? ok / m.length : 0;
    },
    leer(texto, archivo, ctx) {
      const out = [];
      lineas(texto).forEach((l, i) => {
        const p = l.indexOf("CEF:");
        if (p < 0) return;
        const c = partirCEF(l.slice(p + 4));
        const x = extCEF(c[7] || "");
        const vendor = c[1] || "", producto = c[2] || "";
        let ts = x.rt ? parseTs(/^\d+$/.test(x.rt) ? Number(x.rt) : x.rt, { anio: ctx && ctx.anio }) : NaN;
        if (!isFinite(ts)) ts = parseTs(l.slice(0, p).replace(/^<\d+>/, "").trim(), { anio: ctx && ctx.anio });
        const sev = Number(c[6]);
        const nombre = c[5] || "";
        const esMalware = /infect|malware|virus|ransom|trojan|exploit/i.test(nombre + " " + JSON.stringify(x));
        const host = normHost(x.dvchost || x.shost || x.dhost);
        const ip = limpiaIP(x.dvc || x.src || x.shostip);
        const fuente = /bitdefender/i.test(vendor) ? "Bitdefender" : vendor || "CEF";
        out.push(ev({ ts, fuente, archivo, linea: i + 1, raw: l, host, srcHost: host, srcip: ip, dstip: limpiaIP(x.dst),
          usuario: normUsuario(x.suser || x.duser), tipo: esMalware ? "malware" : "alerta",
          accion: /block|delet|quarant|clean/i.test(x.act || "") ? "bloqueo" : "detectado",
          nivel: isFinite(sev) ? (sev >= 9 ? 4 : sev >= 7 ? 3 : sev >= 4 ? 2 : 1) : 2, codigo: c[4] || "",
          detalle: `${nombre}${x.BitdefenderGZMalwareName ? " · " + x.BitdefenderGZMalwareName : ""}${x.filePath ? " · " + x.filePath : ""}${x.act ? " · acción: " + x.act : ""}`,
          extra: { vendor, producto, archivo: x.filePath || x.fname || "", malware: x.BitdefenderGZMalwareName || "", accionFuente: x.act || "",
            hash: (x.fileHash || x.fileHashSha256 || x.BitdefenderGZFileHash || x.hash || "").toLowerCase() } }));
      });
      return out;
    },
  };

  // =============================================================== JSON genérico
  const generico = {
    id: "json", nombre: "JSON por líneas (genérico)", fuente: "JSON",
    detecta(t) {
      const m = muestra(t, 10);
      const ok = m.filter((l) => { try { const o = JSON.parse(l); return o && typeof o === "object" && Object.keys(o).some((k) => /time|date|@timestamp|^ts$/i.test(k)); } catch (e) { return false; } }).length;
      return m.length ? (ok / m.length) * 0.6 : 0;
    },
    leer(texto, archivo) {
      const out = [];
      const get = (o, ...ks) => { for (const k of ks) { const v = k.split(".").reduce((a, p) => (a == null ? a : a[p]), o); if (v != null && v !== "") return v; } return ""; };
      lineas(texto).forEach((l, i) => {
        let o; try { o = JSON.parse(l); } catch (e) { return; }
        const ts = parseTs(get(o, "@timestamp", "timestamp", "time", "ts", "date", "TimeCreated"));
        if (!isFinite(ts)) return;
        out.push(ev({ ts, fuente: "JSON", archivo, linea: i + 1, raw: l,
          srcip: limpiaIP(get(o, "src_ip", "srcip", "source.ip", "client.ip", "remote_addr")),
          dstip: limpiaIP(get(o, "dst_ip", "dstip", "destination.ip")), dport: String(get(o, "dst_port", "dstport", "destination.port")),
          usuario: normUsuario(get(o, "user", "user.name", "username", "usuario")), host: normHost(get(o, "host", "host.name", "hostname")),
          dominio: String(get(o, "domain", "dns.question.name", "url.domain")).toLowerCase(),
          detalle: String(get(o, "message", "msg", "event.action", "mensaje")).slice(0, 200) }));
      });
      return out;
    },
  };

  // =============================================================== IOC
  const RE_HASH = /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i;
  const RE_DOM = /^(?=.{3,253}$)([a-z0-9-]+\.)+[a-z]{2,}$/i;
  function esIOC(t) {
    const m = lineas(t).map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
    if (!m.length || m.length > 100000) return false;
    return m.every((l) => esIPv4(l.split("/")[0]) || RE_HASH.test(l) || RE_DOM.test(l.replace(/^\*\./, "")));
  }
  function leerIOC(t) {
    return lineas(t).map((l) => l.trim().toLowerCase()).filter((l) => l && !l.startsWith("#"));
  }

  // =============================================================== Cambios de inventario (servicio SAURON)
  const TIPO_CAMBIO = { "cuenta-creada": "cuenta-creada", "cuenta-habilitada": "cuenta-habilitada", "clave-no-vence": "clave-no-vence",
    "grupo-alta": "grupo-alta", "grupo-baja": "grupo-baja", "equipo-creado": "equipo-creado", "rol-admin": "rol-admin", "alerta-anci": "alerta-anci",
    "consentimiento-app": "consentimiento-app", "permiso-app": "permiso-app", "credencial-app": "credencial-app" };
  const inventario = {
    id: "inventario", nombre: "Cambios de inventario (AD / Entra ID)", fuente: "Inventario",
    detecta: () => 0,
    leer(texto, archivo) {
      let arr; try { arr = JSON.parse(texto); } catch (e) { return []; }
      return (Array.isArray(arr) ? arr : [arr]).map((o, i) => ev({
        ts: parseTs(o.TimeCreated), fuente: `${o.Origen || "AD"} (inventario)`, archivo, linea: i + 1, raw: JSON.stringify(o),
        tipo: TIPO_CAMBIO[o.Cambio] || "inventario", usuario: normUsuario(o.Cuenta), host: normHost(o.Host), detalle: o.Detalle || o.Cambio,
        extra: { grupo: o.Grupo || "", privilegiado: !!o.Privilegiado, operacion: o.Detalle || "", origenInv: o.Origen || "AD",
          app: o.App || "", permisos: o.Permisos || [], riesgo: o.Riesgo || [], externa: !!o.Externa, admin: !!o.Admin },
      })).filter((e) => isFinite(e.ts));
    },
  };

  // =============================================================== Señuelos (servicios y credenciales trampa de SAURON)
  const senuelo = {
    id: "senuelo", nombre: "Señuelos de SAURON", fuente: "Señuelo",
    detecta: () => 0,
    leer(texto, archivo) {
      let arr; try { arr = JSON.parse(texto); } catch (e) { return []; }
      return (Array.isArray(arr) ? arr : [arr]).map((o, i) => ev({
        ts: parseTs(o.ts), fuente: "Señuelo", archivo, linea: i + 1, raw: JSON.stringify(o), tipo: "senuelo",
        accion: o.tipo === "credencial" ? "falla" : "info", srcip: limpiaIP(o.srcip), dport: String(o.puerto || ""),
        usuario: normUsuario(o.usuario || ""), detalle: `${o.servicio} · ${o.tipo}${o.datos ? " · " + o.datos : ""}`.slice(0, 200),
        extra: { servicio: o.servicio, tipoSenuelo: o.tipo, agente: o.agente || "", largoClave: o.largo_clave },
      })).filter((e) => isFinite(e.ts));
    },
  };

  const LECTORES = [fortigate, windows, linux, entra, m365, cef, generico];
  const LECTOR_POR_ID = { fortigate, windows, linux, entra, m365, cef, json: generico, inventario, senuelo };

  /** Devuelve {lector, confianza} o null. */
  function detectarFormato(texto) {
    let mejor = null;
    for (const l of LECTORES) {
      const c = l.detecta(texto);
      if (c >= 0.3 && (!mejor || c > mejor.confianza)) mejor = { lector: l, confianza: c };
    }
    return mejor;
  }

  /** Enriquecimiento entre fuentes: arriendo de IP de la VPN -> usuario, y IP -> nombre de equipo. */
  function enriquecer(eventos) {
    eventos.sort((a, b) => a.ts - b.ts);
    const leases = {}; // tunnelip -> {usuario, desde}
    const ipHost = {};
    for (const e of eventos) {
      if (e.extra.tunnelip && e.tipo === "auth" && e.accion === "ok") leases[e.extra.tunnelip] = { usuario: e.usuario, desde: e.ts, remip: e.srcip };
      else if (e.tipo === "vpn-fin" && e.extra.tunnelip) delete leases[e.extra.tunnelip];
      else if (e.srcip && !e.usuario && leases[e.srcip] && e.ts - leases[e.srcip].desde < 24 * 3600e3) {
        e.usuario = leases[e.srcip].usuario;
        e.extra.usuarioPorVPN = true;
      }
      if (e.srcip && e.srcHost) (ipHost[e.srcip] = ipHost[e.srcip] || new Set()).add(e.srcHost);
    }
    const mapa = {};
    for (const [ip, set] of Object.entries(ipHost)) if (set.size === 1) mapa[ip] = [...set][0];
    return { ipHost: mapa };
  }

  Object.assign(V, { LECTORES, LECTOR_POR_ID, detectarFormato, enriquecer, esIOC, leerIOC, limpiaIP });
})(typeof window !== "undefined" ? window : globalThis);
