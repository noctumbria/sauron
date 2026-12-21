/* SAURON — cobertura MITRE ATT&CK: qué ataques ve SAURON hoy, cuáles no y qué falta para verlos.
 *
 * El catálogo reúne las técnicas que usan los equipos rojos (las mismas familias que cubren las guías ofensivas
 * públicas, como claude-red de SnailSploit: Active Directory, movimiento lateral, persistencia, exfiltración, C2,
 * phishing, evasión, escalada) traducidas a MITRE ATT&CK. Para cada técnica cruza:
 *   - los detectores propios de SAURON,
 *   - las reglas Sigma activas que la etiquetan,
 *   - y si hoy llegan los datos que esas reglas necesitan (por ejemplo, el evento 4769 para Kerberoasting).
 * Lo que falta se dice en concreto: qué auditoría o fuente hay que encender.
 */
(function (g) {
  "use strict";
  const V = g.SAURON;
  const PERMISO_M365 = "Permiso ActivityFeed.Read en la app de SAURON (registro de auditoría de Microsoft 365)";

  // técnica -> detectores propios que la emiten (ver js/detectores.js)
  const PROPIAS = {
    T1110: "Credenciales: fuerza bruta y contraseña repetida", "T1110.003": "Credenciales: password spraying", T1621: "Credenciales: bombardeo MFA",
    T1078: "Accesos anómalos y credenciales trampa", T1046: "Reconocimiento interno y señuelos", T1595: "Escaneo desde internet",
    "T1136.001": "Cuentas locales nuevas (Linux)", "T1136.002": "Cuentas de dominio nuevas", T1098: "Cambios de grupos y cuentas privilegiadas",
    "T1543.003": "Servicios nuevos en Windows", "T1053.005": "Tareas programadas nuevas", "T1070.001": "Borrado de registros de eventos",
    "T1562.002": "Cambios a la auditoría", "T1548.003": "Sudo en Linux", T1021: "Movimiento lateral", "T1021.001": "Escritorio remoto",
    "T1071.001": "Inteligencia de amenazas (C2 web)", "T1071.004": "DNS hacia dominios maliciosos", T1048: "Exfiltración", T1567: "Subidas a servicios web",
    "T1114.003": "Reglas de reenvío de correo", "T1564.008": "Reglas para ocultar correo", T1105: "Descarga de herramientas", T1190: "Explotación de servicios expuestos",
    T1528: "Nube: consentimientos de apps", "T1098.001": "Nube: credenciales nuevas en apps", "T1098.003": "Nube: roles y permisos de aplicación",
    "T1078.004": "Accesos anómalos en Microsoft 365", "T1556.006": "Nube: MFA desactivado", "T1484.002": "Nube: federación de dominios", T1530: "Nube: descarga masiva",
    "T1114.002": "Nube: búsquedas de correo (eDiscovery)", T1199: "Nube: socios con acceso delegado", T1485: "Nube: borrado masivo", T1486: "Nube: cifrado masivo en OneDrive",
  };

  // [categoría ofensiva, técnica, nombre, eventos que la delatan, origen Sigma, EventID que deben llegar, qué hace falta si no hay datos]
  const CAT = [
    ["Active Directory", "T1558.003", "Kerberoasting", "4769 con cifrado RC4", "win:security", [4769], "Auditoría «Kerberos Service Ticket Operations» en los DC"],
    ["Active Directory", "T1558.004", "AS-REP roasting", "4768 sin preautenticación", "win:security", [4768], "Auditoría «Kerberos Authentication Service» en los DC"],
    ["Active Directory", "T1003.006", "DCSync (copiar las contraseñas del dominio)", "4662 con derechos de replicación", "win:security", [4662], "Auditoría «Directory Service Access» (ya activa) y SACL en la raíz del dominio"],
    ["Active Directory", "T1649", "Abuso de certificados (ADCS ESC1–ESC15)", "4886/4887 en la entidad certificadora", "win:security", [4886, 4887], "Auditoría de Certificate Services en la CA y enviar sus eventos a SAURON"],
    ["Active Directory", "T1484.001", "Modificar GPO", "5136 sobre groupPolicyContainer", "win:security", [5136], "Auditoría «Directory Service Changes» (ya activa)"],
    ["Active Directory", "T1207", "DCShadow / DC falso", "4742 y 5137 con SPN de DC", "win:security", [4742, 5137], "Auditoría «Computer Account Management» (ya activa)"],
    ["Credenciales", "T1110", "Fuerza bruta", "4625, 4771, 4776, VPN, Entra", "win:security", [4625, 4776], ""],
    ["Credenciales", "T1110.003", "Password spraying", "Muchas cuentas, una clave", "win:security", [4625, 4776], ""],
    ["Credenciales", "T1003.001", "Volcado de LSASS (Mimikatz)", "Procesos y PowerShell", "win:process_creation", [4688], "Auditoría de creación de procesos con línea de comandos, o Sysmon"],
    ["Credenciales", "T1557.001", "Envenenamiento LLMNR/NBT-NS (Responder)", "Tráfico 5355/137 anómalo", "", [], "Sensor de red (puerto espejo) o desactivar LLMNR/NBT-NS por GPO"],
    ["Credenciales", "T1552.001", "Credenciales en archivos", "Señuelos con credenciales trampa", "", [], ""],
    ["Movimiento lateral", "T1021", "Servicios remotos", "4624 tipo 3/10 entre equipos", "win:security", [4624], ""],
    ["Movimiento lateral", "T1021.001", "Escritorio remoto (RDP)", "4624 tipo 10", "win:security", [4624], ""],
    ["Movimiento lateral", "T1021.002", "Recursos compartidos de admin (PsExec)", "7045 PSEXESVC, 5145", "win:system", [7045], ""],
    ["Movimiento lateral", "T1550.002", "Pass-the-hash", "4624 NTLM tipo 3 con clave 0", "win:security", [4624], ""],
    ["Movimiento lateral", "T1021.006", "WinRM remoto", "Procesos wsmprovhost", "win:process_creation", [4688], "Auditoría de creación de procesos, o Sysmon"],
    ["Persistencia", "T1543.003", "Servicio nuevo de Windows", "7045, 4697", "win:system", [7045], ""],
    ["Persistencia", "T1053.005", "Tarea programada", "4698, 4702", "win:security", [4698], ""],
    ["Persistencia", "T1136.002", "Cuenta de dominio nueva", "4720 e inventario del AD", "", [], ""],
    ["Persistencia", "T1098", "Manipulación de cuentas y grupos", "4728/4732/4756 e inventario", "", [], ""],
    ["Persistencia", "T1547.001", "Llaves Run del registro", "Cambios de registro", "", [], "Sysmon (eventos 12/13) en servidores y equipos críticos"],
    ["Escalada", "T1548.003", "Abuso de sudo (Linux)", "auth.log / journal", "linux", [], "Cuenta «sauron» de solo lectura en los Linux"],
    ["Escalada", "T1068", "Explotación para escalar privilegios", "Exposición real a CVE", "", [], ""],
    ["Ejecución", "T1059.001", "PowerShell malicioso", "4104 (bloques de script)", "win:ps_script", [4104], "Registro de bloques de script de PowerShell en todos los servidores (hoy solo en un DC)"],
    ["Ejecución", "T1059.003", "Línea de comandos (cmd)", "Procesos", "win:process_creation", [4688], "Auditoría de creación de procesos con línea de comandos, o Sysmon"],
    ["Evasión", "T1070.001", "Borrar registros de eventos", "1102, 104", "win:security", [1102], ""],
    ["Evasión", "T1562.001", "Apagar el antivirus o EDR", "Defender 5001/5007, Bitdefender", "win:windefend", [5001, 5007], ""],
    ["Evasión", "T1562.002", "Apagar la auditoría", "4719", "win:security", [4719], ""],
    ["Evasión", "T1070.006", "Timestomping (anti-forense)", "Cambios de fechas de archivos", "", [], "Sysmon (evento 2) en servidores críticos"],
    ["Comando y control", "T1071.001", "C2 por web (Cobalt Strike, Sliver…)", "Inteligencia de amenazas + FortiGate", "", [], ""],
    ["Comando y control", "T1071.004", "C2 por DNS", "Filtro DNS del FortiGate", "", [], ""],
    ["Comando y control", "T1090.003", "Proxy multisalto (Tor)", "Lista de nodos Tor", "", [], ""],
    ["Exfiltración", "T1048", "Exfiltración por otro protocolo", "Salidas grandes (FortiGate)", "", [], ""],
    ["Exfiltración", "T1567", "Exfiltración a servicios web", "Subidas a la nube", "", [], ""],
    ["Acceso inicial", "T1190", "Explotar un servicio expuesto", "IPS/WAF del FortiGate + exposición a CVE", "", [], ""],
    ["Acceso inicial", "T1566", "Phishing", "Correo y filtro web", "", [], "Registros de Defender for Office / Exchange Online (licencia) o del filtro de correo"],
    ["Acceso inicial", "T1078", "Cuentas válidas robadas", "Accesos anómalos, viaje imposible", "", [], ""],
    ["Reconocimiento", "T1046", "Escaneo de servicios internos", "Barridos + señuelos", "", [], ""],
    ["Reconocimiento", "T1595", "Escaneo desde internet", "FortiGate local-in", "", [], ""],
    ["Impacto", "T1490", "Borrar copias de seguridad (ransomware)", "vssadmin, wbadmin", "win:process_creation", [4688], "Auditoría de creación de procesos con línea de comandos, o Sysmon"],
    ["Impacto", "T1486", "Cifrado de datos (ransomware)", "Bitdefender + cambios masivos", "", [], ""],
    ["Nube Microsoft 365", "T1528", "Consentimiento ilícito a una app (OAuth)", "Consentimientos y permisos de apps en Entra", "", [], ""],
    ["Nube Microsoft 365", "T1098.001", "Credencial nueva en una aplicación (puerta trasera sin MFA)", "Credenciales de apps en Entra", "", [], ""],
    ["Nube Microsoft 365", "T1098.003", "Rol de administrador o permiso de aplicación", "Roles de Entra y permisos de aplicación", "", [], ""],
    ["Nube Microsoft 365", "T1078.004", "Cuenta de nube robada (otro país, viaje imposible)", "Inicios de sesión de Microsoft 365", "m365", [], PERMISO_M365],
    ["Nube Microsoft 365", "T1621", "Bombardeo de MFA", "Fallas de MFA repetidas", "m365", [], PERMISO_M365],
    ["Nube Microsoft 365", "T1114.003", "Reenvío de correo hacia afuera", "Reglas de buzón y reenvíos", "m365", [], PERMISO_M365],
    ["Nube Microsoft 365", "T1564.008", "Regla que oculta correos", "Reglas de buzón", "m365", [], PERMISO_M365],
    ["Nube Microsoft 365", "T1556.006", "Desactivar MFA o borrar métodos", "Auditoría de Entra", "m365", [], PERMISO_M365],
    ["Nube Microsoft 365", "T1484.002", "Federación de dominio (Golden SAML)", "Auditoría de Entra", "m365", [], PERMISO_M365],
    ["Nube Microsoft 365", "T1114.002", "Búsqueda y exportación de correo (eDiscovery)", "Auditoría de Exchange", "m365", [], PERMISO_M365],
    ["Nube Microsoft 365", "T1530", "Descarga masiva de SharePoint/OneDrive", "Auditoría de SharePoint", "m365", [], PERMISO_M365],
    ["Nube Microsoft 365", "T1485", "Borrado masivo en la nube", "Auditoría de SharePoint", "m365", [], PERMISO_M365],
  ];

  function reglasPorTecnica() {
    const m = new Map();
    for (const r of (V.sigma && V.sigma.reglas) || []) {
      for (const t of r.tags || []) {
        const x = t.match(/^attack\.(t\d{4}(?:\.\d{3})?)$/);
        if (!x) continue;
        const k = x[1].toUpperCase();
        if (!m.has(k)) m.set(k, []);
        m.get(k).push(r);
      }
    }
    return m;
  }

  /** Filas del mapa con su estado: cubierta, reglas sin datos o sin cobertura. */
  function calcular(est) {
    const reglas = reglasPorTecnica();
    const ids = new Set(), origenes = new Set();
    for (const e of est.eventos || []) {
      if (e.win) {
        ids.add(Number(e.win.Id));
        const log = String(e.win.Log || "").toLowerCase();
        origenes.add(log === "security" ? "win:security" : log === "system" ? "win:system" : log.includes("powershell") ? "win:ps_script" : log.includes("defender") ? "win:windefend" : "");
      }
      if (e.fuente === "Linux") origenes.add("linux");
      if (e.fuente === "M365") origenes.add("m365");
    }
    const vistas = new Map();
    for (const d of est.detecciones || []) if (d.tecnica) vistas.set(d.tecnica, (vistas.get(d.tecnica) || 0) + 1);
    return CAT.map(([cat, t, nombre, como, origen, evIds, falta]) => {
      const propia = PROPIAS[t] || PROPIAS[t.split(".")[0]] || "";
      const rs = reglas.get(t) || [];
      // sin «origen»: la cubren el firewall, la inteligencia, el inventario o la exposición (ver «como»)
      const conDatos = !origen ? true : (evIds.length ? evIds.some((i) => ids.has(i)) : origenes.has(origen));
      let estado;
      if (!origen) estado = propia || !falta ? "cubierta" : "sin";
      else if ((propia || rs.length) && conDatos) estado = "cubierta";
      else if (propia || rs.length) estado = "sin_datos";
      else estado = "sin";
      return { cat, t, nombre, como, origen, propia, reglas: rs.length, ejemplo: rs[0] ? rs[0].t : "", conDatos, estado, falta, vistas: vistas.get(t) || 0 };
    });
  }

  const ESTADO = { cubierta: ["ok", "Cubierta"], sin_datos: ["s3", "Regla lista, faltan datos"], sin: ["s4", "Sin cobertura"] };

  function render(el, est, esc) {
    const filas = calcular(est);
    const n = { cubierta: 0, sin_datos: 0, sin: 0 };
    filas.forEach((f) => n[f.estado]++);
    const pct = Math.round((100 * n.cubierta) / filas.length);
    const faltas = [...new Set(filas.filter((f) => f.estado !== "cubierta" && f.falta).map((f) => f.falta))];
    const porCat = {};
    filas.forEach((f) => (porCat[f.cat] = porCat[f.cat] || []).push(f));
    el.innerHTML = `
      <div class="panel cob-cab"><h3>Cobertura MITRE ATT&CK <span class="muted" style="font-weight:400;font-size:12.5px">· qué ataques ve SAURON hoy</span></h3>
        <div class="cob-res"><div class="cob-pct"><b>${pct}%</b><span>de ${filas.length} técnicas clave</span></div>
          <span class="chip ok">${n.cubierta} cubiertas</span><span class="chip s3">${n.sin_datos} con regla lista pero sin datos</span><span class="chip s4">${n.sin} sin cobertura</span>
          <span class="muted" style="font-size:12px">Fuentes: detectores propios, ${(V.sigma && V.sigma.reglas.length) || 0} reglas Sigma activas y los eventos que llegan hoy. Catálogo armado con las familias de ataque de las guías ofensivas públicas (p. ej. claude-red), traducidas a ATT&CK.</span></div>
        ${faltas.length ? `<div class="cob-faltas"><b>Para cubrir lo que falta, en orden de impacto:</b><ol>${faltas.map((x) => `<li>${esc(x)} <span class="dim">(${filas.filter((f) => f.falta === x && f.estado !== "cubierta").length} técnica(s))</span></li>`).join("")}</ol></div>` : ""}
      </div>
      ${Object.entries(porCat).map(([cat, fs]) => `<div class="panel" style="margin-top:12px"><h3>${esc(cat)}</h3><table class="t cob-t"><tbody>
        ${fs.map((f) => { const [cl, tx] = ESTADO[f.estado]; return `<tr><td class="mono" style="width:92px"><a href="https://attack.mitre.org/techniques/${f.t.replace(".", "/")}/" target="_blank" rel="noopener">${f.t}</a></td>
          <td><b>${esc(f.nombre)}</b><div class="muted" style="font-size:12px">${esc(f.como)}</div></td>
          <td style="font-size:12px">${f.propia ? `Detector: ${esc(f.propia)}<br>` : ""}${f.reglas ? `${f.reglas} regla(s) Sigma${f.ejemplo ? ` · p. ej. «${esc(f.ejemplo)}»` : ""}` : (!f.propia ? '<span class="dim">—</span>' : "")}${f.vistas ? `<br><b style="color:#ff9fa8">${f.vistas} detección(es) en la ventana</b>` : ""}</td>
          <td style="width:210px"><span class="chip ${cl}">${tx}</span>${f.estado !== "cubierta" && f.falta ? `<div class="muted" style="font-size:11.5px;margin-top:3px">Falta: ${esc(f.falta)}</div>` : ""}</td></tr>`; }).join("")}
      </tbody></table></div>`).join("")}`;
  }

  V.cobertura = { calcular, render, CAT, PROPIAS };
})(typeof window !== "undefined" ? window : globalThis);
