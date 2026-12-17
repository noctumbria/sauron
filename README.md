# SAURON — Centro de Operaciones de Seguridad · versión 1.1

**SAURON BETA en línea (demostración con datos ficticios):** https://noctumbria.github.io/sauron/ · **Presentación guiada:** https://noctumbria.github.io/sauron/#presentacion

## Dos ediciones

| | **SAURON OFICIAL 1.0** | **SAURON BETA** |
|---|---|---|
| Para qué | Operar: vigilar la red real | Demostrar y capacitar |
| Datos | Solo reales, en vivo, desde el servicio colector | Un ataque simulado con datos ficticios |
| Conexión a la red | Sí, en solo lectura | Ninguna |
| Presentación guiada y demo | No | Sí (16 pasos) |
| Se reconoce por | Insignia roja «OFICIAL · 1.0», franja verde «DATOS REALES EN VIVO» | Borde e ícono ámbar, insignia «BETA · DEMOSTRACIÓN» |
| Dónde | Acceso directo «SAURON OFICIAL» (`http://127.0.0.1:8765/`) | Acceso directo «SAURON BETA» (`http://127.0.0.1:8765/beta`) y GitHub Pages |

Las dos salen del mismo código (`dev.html` + `js/` + `css/`): `herramientas/construir.py` arma `oficial.html` e `index.html` (beta). La oficial no incluye el escenario ficticio; el compilador lo verifica.

SAURON vigila la red en **tiempo real y en solo lectura**: junta lo que registran el firewall, los controladores de dominio, Active Directory, los servidores Linux, el antivirus y Entra ID. Pasa cada evento por **10 agentes de detección**, correlaciona los hallazgos en **incidentes con su historia de ataque** (puntaje explicado, paciente cero, técnicas MITRE ATT&CK) y mide la **postura de seguridad** del directorio y la nube.

## Cómo está armado

```
 FortiGate ─┐  API REST
 DC (AD) ───┤  WinRM: eventos de seguridad          ┌──────────────────────────┐        ┌─────────────────────────┐
 AD ────────┤  LDAP: inventario y postura           │  Servicio colector       │  HTTP  │  Consola SAURON         │
 Linux ─────┼─────────────────────────────────────► │  sauron_servicio.py      │ ─────► │  (navegador o app)      │
 Bitdefender┤  API: cuarentenas, equipos            │  solo lectura · 127.0.0.1│        │  detección, correlación,│
 Entra ID ──┤  Graph: roles, cuentas, invitados     │  credenciales en memoria │        │  postura, triage        │
 Syslog ────┘  (opcional)                           └──────────────────────────┘        └─────────────────────────┘
```

Es la misma arquitectura de los SOC comerciales: **un colector instalado** cerca de las fuentes y **una consola web**. La consola se puede usar en el navegador o **instalar como aplicación de escritorio**, con su ícono y su ventana propia.

## Defensa, avisos, inteligencia y aprendizaje (1.1)

- **Motor 24/7:** el servicio lanza `herramientas/sauron_motor.js` (el mismo motor de la consola, en Node). Detecta, avisa y defiende aunque nadie tenga la consola abierta. Requiere Node.js.
- **Agentes de ciberdefensa** (pestaña Defensa):

  | Agente | Acción | Por defecto |
  |---|---|---|
  | Bloqueo de atacantes externos | IP de internet al grupo `SAURON-BLOQUEO` del FortiGate | Solo si la certeza es alta |
  | Corte de comunicaciones maliciosas | Bloquea la salida a un servidor malicioso | Solo si la certeza es alta |
  | Contención de equipos | Aísla el equipo con Bitdefender | Propone; decide una persona |
  | Contención de cuentas | Deshabilita la cuenta en el AD y cierra sus sesiones de Microsoft 365 | Propone; decide una persona |

  Resguardos fijos:
  - **Simulación por defecto** (`defensa.modo`).
  - **Intocables:** IPs internas, el propio firewall, los destinos confiables, los servidores y DC, y las cuentas integradas, de servicio o con privilegios de dominio.
  - **Proveedores grandes:** no se bloquean solos.
  - **Tope:** acciones automáticas por hora.
  - **Bloqueos:** vencen solos.
  - **Registro:** queda todo, con deshacer.

  Cada acción usa una **credencial de escritura propia y acotada** (`defensa.*`), nunca las de lectura. Para el FortiGate hay que crear una vez el grupo de direcciones `SAURON-BLOQUEO` y reglas de denegación que lo usen.
- **Avisos a Teams:** un flujo de Teams «Publicar en un canal cuando se recibe una solicitud de webhook». Se ingresa su URL en `avisos.teams.webhook` (como secreto). Avisa los incidentes desde nivel alto (`avisos.umbral`) y cada acción de defensa, y llega al celular con la app de Teams.
- **Inteligencia de IP:**
  - **Nombre del servicio:** cada IP externa muestra el servicio que hay detrás (Microsoft, Amazon AWS, Meta, «Coupa Software · Amazon AWS»…). Se arma con lo que vio el FortiGate, el DNS inverso y el dueño de la red según RDAP.
  - **Reputación:** se revisa en listas públicas que se descargan una vez al día al equipo: abuse.ch Feodo, Spamhaus DROP, Emerging Threats, CINS Army, blocklist.de y nodos Tor. Las IPs no se envían a nadie.
  - **Ruido de fondo:** lo que el firewall ya bloqueó queda como información.
- **Aprendizaje:**
  - **Falso positivo:** al marcarlo en el triage, SAURON ofrece no volver a alertar detecciones iguales.
  - **Ataque confirmado:** «Escalado» o «Contenido» guardan sus IP, dominios y hashes en la memoria de amenazas, que se vigila siempre.
  - **Precisión:** se mide según tu triage.

## Acceso con Microsoft Entra ID y roles (1.8)

`herramientas/sauron_auth.py` hace que cada persona entre con su propia cuenta de Microsoft. Aplica la MFA y el acceso condicional del tenant; reemplaza un login compartido.
- **Flujo:** OpenID Connect con código de autorización, PKCE, `state` y `nonce`. El `id_token` se valida con las llaves públicas de Entra (RS256: emisor, audiencia, tenant, vencimiento y nonce).
- **Sesión:** cookie `HttpOnly`, `Secure` y `SameSite=Lax`; el servidor guarda solo el hash del identificador.
- **Roles:**

  | Rol | Puede |
  |---|---|
  | `lector` | Ver todo |
  | `operador` | Además, aprobar, descartar y deshacer defensas, hacer triage y bloquear a mano |
  | `admin` | Todo |

  Salen de los roles de la aplicación en Entra (`SAURON.Lector`, `SAURON.Operador`, `SAURON.Admin`) o de `acceso.usuarios` del config. Sin rol no se entra.
- **Control en el servidor:** lo que llega por el proxy HTTPS exige sesión. Las acciones exigen el rol `operador`, y cada acción registra quién la ejecutó (`por`). Lo interno (el motor 24/7 y el vigilante) no pasa por el proxy.
- **Interfaz:** la consola y la app móvil muestran quién está conectado y con qué rol, y ocultan las acciones a los lectores.

## SAURON Móvil (1.7)

`movil.html`, en `/movil`: una app web instalable (PWA) para el teléfono con visión y control completos.
- **Liviana:** pide un solo resumen ya calculado en el servidor (`GET /api/movil`) y no descarga los cientos de miles de eventos que usa la consola completa.
- **Pestañas:**
  - **Inicio:** indicadores de 24 h, decisiones pendientes, incidentes altos y críticos, y estado del motor, la defensa y las fuentes.
  - **Incidentes:** cada uno en detalle, con «No es amenaza» o «Es un ataque» para el aprendizaje.
  - **Defensa:** aprobar o descartar propuestas, deshacer acciones y bloquear una IP a mano.
  - **ANCI:** alertas con la exposición real y qué hacer.
  - **Más:** fuentes, señuelos, postura del AD y envío del resumen diario.
- **Enlaces desde Teams:** las tarjetas traen «Ver en el teléfono» (`/movil#inc=…`, `/movil#defensa`), que abre la app justo ahí.
- **Seguridad:** las mismas defensas de la consola (proxy HTTPS con login, red interna o VPN, Origin propio para las acciones), y una confirmación antes de cada acción.

## Señuelos y cobertura ATT&CK (1.6)

**Señuelos (deception, al estilo de TraceBit).** `herramientas/sauron_senuelo.py` monta servicios trampa en el servidor de SAURON: FTP, Telnet, SMB, SQL Server, MySQL, RDP, VNC y un panel web de respaldos. Ningún usuario ni sistema legítimo los usa, así que cualquier contacto es reconocimiento o un ataque, **sin falsos positivos**.
- **Trampa de tiempo (tarpit):** las conexiones quedan abiertas recibiendo un byte cada 10 s, y el panel web ofrece un laberinto infinito de páginas lentas. Un escáner o un agente de IA automatizado queda pegado mientras SAURON avisa.
- **Credenciales trampa:** el panel deja ver un archivo de respaldo con cuentas que no existen (`consola.cuentasTrampa`). Si alguien las usa después contra el dominio, la VPN, Linux o Microsoft 365, el detector `senuelos` lo marca como crítico.
- **Privacidad:** las contraseñas que escribe el atacante no se guardan; solo el usuario y el largo.
- **Severidad:** un toque a un señuelo suma 30 puntos al incidente, así que queda crítico.

**Cobertura MITRE ATT&CK** (pestaña nueva, `js/cobertura.js`). Toma un catálogo de técnicas clave armado con las familias de las guías ofensivas públicas (Active Directory, credenciales, movimiento lateral, persistencia, evasión, C2, exfiltración, impacto) y cruza cada técnica con los detectores propios, las reglas Sigma activas y los eventos que llegan hoy. Dice qué está cubierto, qué tiene regla pero no datos y qué no se ve, con la auditoría o fuente concreta que hace falta.

## Salud propia y resumen diario (1.5)

`herramientas/sauron_salud.py` cubre dos cosas:

- **SAURON se vigila a sí mismo.** Avisa en Teams en estos casos, y otra vez cuando se recuperan:
  - una fuente deja de entregar datos;
  - el motor 24/7 se detiene;
  - un conector de defensa deja de estar disponible;
  - una acción de defensa falla.

  Si el servidor entero no responde, avisa `docker/vigilante.sh` con el mismo webhook.
- **Resumen diario** (08:00 por defecto) con las últimas 24 horas:
  - incidentes por severidad y los cinco más graves;
  - acciones de defensa;
  - alertas nuevas de la ANCI y equipos expuestos;
  - postura del AD frente al día anterior, eventos analizados y estado de las fuentes.

  `POST /api/salud/resumen` lo envía en el momento. Se configura en `avisos.salud` y `avisos.resumen`.

## En un servidor, con Docker (1.4)

Para un SOC 24/7, SAURON corre en un servidor Linux siempre encendido y no en un notebook.

- **Imagen:** `Dockerfile` (Python 3.13 + Node.js). El mismo código sirve para Windows y para el contenedor:
  - en Linux, el AD se lee por LDAPS con `herramientas/sauron_ldap.py` (ldap3) y la contención de cuentas también va por LDAPS;
  - los DC y los servidores Windows se leen por WinRM (pywinrm).
- **Orquestación:** `docker/compose.yaml`.
  - Puerto `127.0.0.1:8080`, con un proxy HTTPS con login delante (por ejemplo Caddy).
  - Estado persistente en `datos/`; secretos en un archivo montado en solo lectura (`/run/secrets/sauron.env`, especificaciones `{"dotenv": …}` del config).
- **Syslog:** si el servidor recibe el syslog del firewall con rsyslog, `fuentes.syslog.archivo` lo sigue como `tail -F`. `fortigate_relevante` se queda con lo bloqueado, los ataques al firewall, las salidas grandes y los eventos de seguridad; todo el tráfico igual alimenta la inteligencia de nombres de IP. Con syslog activo, `fuentes.fortigate.logs: false` evita contar dos veces.
- **Detrás del proxy:** `hosts` y `origenes` del config habilitan el nombre público del servicio, y `escuchar: "0.0.0.0"` lo expone dentro del contenedor.
- **Vigilante:** `docker/vigilante.sh` (timer de systemd cada 2 min) reinicia el contenedor si deja de responder. Docker ya lo reinicia si se cae o si el servidor se reinicia.

## Instalación (Windows, sin privilegios de administrador)

1. Python 3.9 o superior.
2. Copia `herramientas/config.ejemplo.json` a `%USERPROFILE%\.sauron\config.json` y completa las fuentes. Los secretos **no se escriben ahí**: se indican como referencia a una variable de entorno, a una bóveda de claves (`pass.py`) o a un archivo `.env`.
3. Ejecuta `powershell -ExecutionPolicy Bypass -File herramientas\instalar_sauron.ps1`. El instalador:
   - instala `pywinrm` si falta;
   - registra una tarea que inicia el colector al iniciar sesión y lo reinicia si se cae;
   - crea los accesos directos **SAURON OFICIAL** y **SAURON BETA** en el menú Inicio y en el escritorio, que abren cada edición como aplicación.

   Para quitarlo: `instalar_sauron.ps1 -Desinstalar`.
4. Para probar cada fuente una vez: `python herramientas\sauron_servicio.py --probar`.

También puedes usar `SAURON.cmd`: levanta el colector, si no está corriendo, y abre la consola.

## Qué mira cada fuente

| Fuente | Cómo | Qué entrega |
|---|---|---|
| FortiGate | API REST cada 20 s | Eventos de VPN y accesos administrativos, DNS y web bloqueados, tráfico denegado, subidas grandes, IPS, antivirus. Cada 2 min, las concesiones DHCP (qué equipo tiene cada IP; `"dhcp": false` lo apaga) |
| Controladores de dominio | WinRM cada 30 s | 4624/4625, fallas NTLM (4776), altas en grupos, cuentas creadas o rehabilitadas, tareas y servicios nuevos, borrado del registro, cambios de auditoría |
| Active Directory | LDAP cada 10 min | Inventario (cuentas con cargo y departamento; equipos con descripción y «Administrado por»), la zona DNS del dominio, grupos privilegiados (con anidamiento), postura y **cambios** entre lecturas (cuentas nuevas, altas en grupos privilegiados) |
| Linux | SSH + journalctl cada 30 s | sshd, sudo, su, useradd y usermod. Filtra el rastro del propio colector. Cada 6 h, el software instalado (dpkg o rpm, sin sudo) |
| Bitdefender GravityZone | API cada 2 min | Amenazas en cuarentena, equipos sin agente y sistemas operativos |
| Entra ID | Graph cada 10 min | Roles administrativos, cuentas, invitados y cambios. Los inicios de sesión exigen licencia Entra ID P1 |
| Syslog (opcional) | UDP/TCP 5514 | 100 % del tráfico del FortiGate, rsyslog de Linux y CEF |
| VirusTotal (opcional) | API v3 con cuota | Reputación de IP, dominios y hashes |
| CSIRT Nacional (ANCI) | RSS público cada 30 min | Alertas de vulnerabilidades (CVE, CVSS, productos y versiones) y campañas fraudulentas, cruzadas con el inventario |

## Reglas Sigma de la comunidad (1.2)

SAURON evalúa las reglas de [SigmaHQ](https://github.com/SigmaHQ/sigma), el estándar abierto de reglas de detección, además de sus detectores propios.

- **Al día solo:** `herramientas/sauron_sigma.py` revisa cada 24 h la última versión publicada en GitHub, la convierte y la sirve en `/api/sigma`. Requiere PyYAML.
- **Mismo motor en los dos lados:** `js/sigma.js` evalúa las reglas en la consola y en el motor 24/7.
  - Soporta selecciones por campo y por palabras clave, los modificadores habituales (`contains`, `startswith`, `endswith`, `all`, `re`, `windash`, `cidr`, `exists`, comparaciones) y condiciones con `and`, `or`, `not`, `1 of` y `all of`.
  - Las reglas con agregaciones o codificaciones no se cargan.
- **Qué evalúa:** registros de seguridad, sistema, PowerShell (4104) y Defender de Windows; procesos (4688, con los nombres de campo de Sysmon); Linux por palabras clave.
- **El colector se adapta a las reglas:** lee los EventID y los campos que piden las reglas activas, salvo los de volumen excesivo.
  - Recorre el registro del más nuevo al más antiguo hasta su marca, lo que toma segundos incluso en un DC.
  - Los scripts largos van por la entrada estándar de WinRM.
- **Filtro:** por defecto, nivel medio o superior y estado estable o en prueba (sección `sigma` del config). `excluir` apaga reglas por id.
- **En la consola:** cada detección muestra la regla, su nivel, su autor, sus falsos positivos conocidos y el enlace a la regla. El panel En vivo resume las reglas activas y las que se dispararon.
- **Defensa:** una regla Sigma sube el puntaje del incidente y los avisos, pero sola no activa a los agentes de bloqueo.
- **Licencia:** las reglas son de sus autores, bajo la Detection Rule License (DRL) 1.1. SAURON las descarga y muestra su autoría; no las redistribuye en este repositorio.

## Exposición real a las alertas del CSIRT (1.3)

El cruce del CSIRT dice «este producto lo tenemos». `herramientas/sauron_exposicion.py` responde lo que importa: con la versión que tenemos, ¿estamos expuestos?, ¿en qué equipos? y ¿qué hay que hacer?

| Dónde | Versión que tenemos | Versión que corrige |
|---|---|---|
| Servidores Linux (Debian) | Paquetes instalados (dpkg) y **kernel en uso** (uname) | [Tracker de seguridad de Debian](https://security-tracker.debian.org/), por CVE y por versión de Debian |
| Servidores Windows | Build y revisión, .NET (mscorlib), SQL Server y reinicio pendiente, por WinRM | Boletín CVRF del [MSRC](https://api.msrc.microsoft.com/cvrf/v3.0/) del mes |
| PC | Última versión informada a Entra ID (`Device.Read.All`); puede ir unos días atrasada | Boletín CVRF del MSRC |

- **Estados:** vulnerable, sin parche posible (Microsoft ya no lo publica para esa versión), falta reiniciar, protegido y sin dato.
- **Qué hacer:** cada alerta trae la acción concreta por equipo: el paquete o la KB a instalar, si hay que reiniciar, o la migración cuando no existe parche.
- **Windows 10 sin ESU:** si la revisión no pasó de la última actualización gratuita (19045.6466), el equipo no recibe parches desde octubre de 2025.
- Se recalcula cada hora y apenas llega una alerta nueva. Las credenciales son las de `fuentes.dc`; si un equipo las rechaza, no se reintenta en 24 h.

## Lo que detecta

- **Credenciales:** fuerza bruta, password spraying, bombardeo MFA, contraseña errónea repetida (por ejemplo, una clave vieja guardada en un servicio) y acceso exitoso justo después.
- **Accesos anómalos:** desde otro país, viaje imposible, acceso remoto fuera de horario.
- **Privilegios y persistencia:** altas en grupos privilegiados, cuentas creadas o rehabilitadas, servicios y tareas nuevas, borrado de registros, ráfagas de cambios de auditoría (conflictos de GPO).
- **Movimiento lateral, reconocimiento y escaneos.**
- **Exfiltración:**
  - salidas de datos, contando cada sesión una sola vez;
  - subidas a servicios de **IA generativa**;
  - RDP hacia internet;
  - beaconing;
  - dominios maliciosos y evasión del filtro web.
- **Indicadores de compromiso, reputación en VirusTotal, alertas de las fuentes y reglas propias.**

**Nombre de cada equipo:** el servicio cruza las concesiones DHCP del FortiGate, la zona DNS del AD, los servidores Linux vigilados y, al final, la IP que reporta Bitdefender (puede ser la de la casa del usuario). Con eso cada IP interna se muestra como su PC en el grafo, en los incidentes y en los eventos, y la ficha de una cuenta trae su equipo asignado: «Administrado por», la cuenta en la descripción o en el nombre del equipo (JPEREZ-NB). La asignación por DHCP es la de ahora: si una IP cambió de dueño dentro de la ventana, los eventos antiguos quedan con el nombre actual.

**Alertas de la ANCI:** el servicio lee el canal público de alertas del CSIRT Nacional (`csirt.gob.cl/rss/alertas`) y, de cada vulnerabilidad, su página con los CVE, el CVSS y los productos y versiones afectados. La primera vez trae hacia atrás las últimas 40 (los códigos AVC son correlativos), con una pausa entre páginas. Cada alerta se cruza con lo que hay de verdad: las versiones de Windows del AD, la versión de FortiOS, el software instalado en cada servidor Linux, Bitdefender, Microsoft 365 y lo declarado en `fuentes.csirt.tecnologias` (lo que SAURON no ve solo: SQL Server, SAP, navegadores, Office…). La pestaña **Alertas ANCI** dice si nos afecta y a qué equipos, y permite marcar cada alerta como En revisión, Parchado o No aplica. Cuando sale una alerta nueva que nos afecta, avisa en pantalla y la deja como evento. El cruce es por nombre de producto: confirma la versión antes de concluir que un equipo es vulnerable.

**Buscador (Ctrl+K o /):** busca a la vez en cuentas, equipos, IPs, dominios, incidentes, hallazgos de postura y eventos y, con el servicio en vivo, en el AD (nombre, cargo, departamento, correo), el DHCP, Entra ID y Bitdefender. Cada resultado abre una ficha lateral con todo lo que se sabe de esa entidad; los afectados de la Postura y los equipos de una cuenta también la abren con un clic.

**Investigación en el grafo:** un clic en cualquier nodo abre su ficha completa: qué detecciones lo tocan, con quién se relacionó, su actividad en toda la ventana, la evidencia, otros incidentes donde aparece y, con el servicio en vivo, su ficha del AD (estado, último inicio, contraseña, grupos privilegiados), Entra ID (roles) y Bitdefender (agente, política). Un clic en una flecha muestra qué pasó entre esas dos entidades.

La **postura** revisa cuentas inactivas, claves que no vencen, kerberoasting, AS-REP roasting, exceso de administradores, la edad de la clave de krbtgt, la política de contraseñas, los sistemas sin soporte, los equipos sin antivirus y los administradores globales e invitados de Entra ID. La nota va de 0 a 100 y cada hallazgo trae qué hacer.

## Seguridad y privacidad

- **Solo lectura:** ningún conector escribe en las fuentes.
- **Credenciales:** se resuelven al arrancar desde la bóveda, una variable de entorno o el `.env`, viven solo en memoria y no se registran.
- **Alcance del colector:** escucha únicamente en `127.0.0.1` y valida origen y host, para evitar DNS rebinding.
- **Política de la consola:** solo puede hablar con el colector local.
- **Datos:** los registros quedan en el equipo, en memoria y en `%USERPROFILE%\.sauron\estado` (la ventana se guarda comprimida cada 2 minutos y se recupera al reiniciar). Nada se sube a internet.
- **Privacidad al proyectar:** el botón **◐ Privacidad** oculta los nombres de cuentas y correos.
- **Repositorio:** no contiene configuración ni datos de ninguna organización. La configuración real vive en `%USERPROFILE%\.sauron`.

## Desarrollo

```
python herramientas/generar_escenario.py   # escenario de demostración (ficticio)
node   herramientas/probar_motor.js         # motor de detección en consola
python herramientas/construir.py            # arma index.html (consola autocontenida, con CSP)
python herramientas/sauron_servicio.py --probar
```

`dev.html` carga los JS sueltos y sirve para desarrollar. Después de cada cambio, corre `construir.py`.

## Límites conocidos

- Por API, el FortiGate entrega solo un minuto o dos de tráfico en memoria. Para ver el 100 % del tráfico y detectar beaconing, envía su syslog al colector (`syslog` en la configuración).
- Sin Entra ID P1, Graph no entrega los inicios de sesión de la nube.
- Las detecciones orientan la investigación: confirma cada hallazgo contra la evidencia original.
- Para un SOC 24/7, el colector debe correr en un servidor siempre encendido y no en un notebook.
- La cobertura de Sigma depende de lo que auditen los equipos. Sin auditoría de procesos con línea de comandos (o Sysmon), las reglas de procesos quedan cargadas pero sin datos.

## Versiones

- **1.8.0 (17-12-2026):** inicio de sesión con Microsoft Entra ID (OIDC con PKCE) y roles de lector, operador y administrador, con registro de quién ejecuta cada acción.
- **1.7.0 (17-12-2026):** SAURON Móvil, una app instalable para el teléfono con visión y control, y el botón «Ver en el teléfono» en los avisos de Teams.
- **1.6.0 (17-12-2026):** señuelos (servicios y credenciales trampa con tarpit para agentes de IA) y mapa de cobertura MITRE ATT&CK.
- **1.5.0 (17-12-2026):** salud propia (avisos si algo de SAURON falla y cuando se recupera) y resumen diario en Teams. 1.4.1–1.4.4: PowerShell Remoting para leer los DC con una cuenta de solo lectura; aislamiento por el módulo Incidents de GravityZone.
- **1.4.0 (17-12-2026):** SAURON corre en un servidor con Docker. AD por LDAPS, syslog del firewall desde archivo con filtro de entrada, vigilante de reinicio, y lista de equipos que nunca se bloquean.
- **1.3.0 (17-12-2026):** exposición real a cada alerta del CSIRT: versión instalada frente a la versión que corrige (tracker de Debian y MSRC), equipo por equipo y con la acción a tomar.
- **1.2.0 (17-12-2026):** reglas Sigma de la comunidad (unas 1.500 activas), evaluadas en la consola y en el motor 24/7. El colector de los DC lee también PowerShell, Defender y los campos que piden las reglas, ahora en segundos.
- **1.1.0 (15-12-2026):** motor 24/7, agentes de ciberdefensa con simulación y resguardos, avisos a Teams, nombre y reputación de cada IP externa, aprendizaje por triage.
- **1.0.0 (15-12-2026):** primera versión oficial. Separa la edición OFICIAL (datos reales) de la BETA (demostración). Incluye el monitoreo en vivo de 7 fuentes, la postura, las alertas del CSIRT Nacional cruzadas con el inventario y el catálogo KEV, el buscador, las fichas de entidades y la identificación de equipos por IP.
- Antes de la 1.0 hubo versiones de desarrollo: VIGÍA 1.x (analizador de archivos) y SAURON 2.0 a 2.3 (servicio en tiempo real, Active Directory, grafo interactivo, buscador y ANCI).
