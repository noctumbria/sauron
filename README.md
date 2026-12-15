# VIGÍA — Correlador de registros SOC

**Ver en línea:** https://noctumbria.github.io/vigia/ · **Presentación guiada:** https://noctumbria.github.io/vigia/#presentacion

VIGÍA convierte miles de líneas de registros en **incidentes con su historia de ataque**: quién entró, por dónde, qué hizo y en qué orden.
Es un solo archivo HTML que corre en el navegador. **No usa servidor y la evidencia no sale del equipo.** Opcionalmente consulta la reputación en **VirusTotal** a través de un puente local.

## Cómo se usa

1. Abre el link de arriba en Edge o Chrome. También puedes descargar `index.html` y abrirlo sin conexión.
2. Arrastra los registros: FortiGate, eventos de Windows, `auth.log` de Linux, inicios de sesión de Entra ID, auditoría de Microsoft 365, CEF de Bitdefender, JSON y listas de IOC.
3. En **Incidentes** está el puntaje de 0 a 100 con su explicación, el paciente cero (P0), la reproducción del ataque paso a paso y la línea de tiempo con MITRE ATT&CK.
4. Haz el triage (estado, responsable, notas, posible impacto en datos personales) y descarga el **informe del incidente** y el **manifiesto SHA-256**.

**◉ Presentación guiada** recorre todo en 16 pasos con un ataque ficticio: usuarios por rol e IPs de documentación (RFC 5737).
Se avanza con las flechas del teclado, con los botones o con un control de presentaciones. Esc la cierra.

## Qué hace por dentro

| Pieza | Detalle |
|---|---|
| Lectores (`js/parsers.js`) | Reconocen el formato solos y normalizan todo a un mismo esquema. Asocian la IP del túnel VPN con su usuario y una IP interna con el nombre del equipo. |
| 10 agentes (`js/detectores.js`) | Credenciales (fuerza bruta, spraying, bombardeo MFA, éxito posterior) · accesos anómalos · reconocimiento · privilegios y persistencia · movimiento lateral · exfiltración y C2 (volumen, beaconing, DNS malicioso) · IOC · alertas de las fuentes · reputación en VirusTotal · reglas propias |
| Correlación (`js/correlacion.js`) | Une detecciones que comparten IP, cuenta, equipo o dominio dentro de una ventana de tiempo. Calcula el puntaje con su desglose, el paciente cero y el origen externo. |
| Forense | La política del documento solo permite conectarse a `127.0.0.1` (el puente de VirusTotal, si lo activas): la página no puede enviar nada a internet. Los originales no se modifican. El SHA-256 se calcula sobre los bytes originales. |

Los umbrales, las redes internas, los IOC, las entidades confiables y las reglas propias se cambian en **⚙ Ajustes**. Se guardan solo en tu navegador.

## VirusTotal: análisis continuo

VirusTotal no acepta consultas directas desde una página web, y una API key no debe quedar dentro de una página. Por eso VIGÍA trae un **puente local**, `herramientas/vigia_puente.py`: solo biblioteca estándar de Python, corre en tu equipo y escucha únicamente en `127.0.0.1`.

1. Crea una cuenta gratuita en virustotal.com y copia **tu propia** API key.
2. Ejecuta `python herramientas/vigia_puente.py`. La primera vez pide la key y puede guardarla en `%USERPROFILE%\.vigia\`, fuera del repositorio. También puedes usar la variable `VT_API_KEY`.
3. En VIGÍA, entra a **⚙ Ajustes → Consultar VirusTotal**.

Qué hace en forma continua:
- Consulta las IP públicas, los dominios y los hashes de la evidencia, partiendo por los incidentes más graves, y recalcula los incidentes con cada resultado.
- Agrega lo malicioso como hallazgo del agente **Reputación en VirusTotal**, con su puntaje.
- Vuelve a consultar los resultados que tienen más de 24 h (configurable) mientras la página esté abierta.
- Con `--vigilar "C:\carpeta"` revisa cada 20 s los archivos nuevos de esa carpeta y consulta su hash.
- Para los archivos que se arrastran y no son registros, consulta su hash sin subirlos nunca.

El puente respeta la cuota gratuita (4 por minuto y 500 por día), guarda un caché local y rechaza orígenes web ajenos. A VirusTotal solo salen indicadores, nunca los registros ni los archivos. La API pública está limitada a uso no comercial: para uso en una empresa corresponde una licencia.

## Desarrollo

```
python herramientas/generar_escenario.py   # regenera muestras/ y js/escenario-demo.js
node   herramientas/probar_motor.js [arch]  # prueba el motor en consola (sin archivos: usa muestras/)
python herramientas/construir.py            # arma index.html autocontenido (con CSP), que es lo que se publica
```

`dev.html` carga los JS sueltos y sirve para desarrollar. Después de cada cambio hay que correr `construir.py`.

## Sacar los registros

- **Windows (controlador de dominio o servidores):** `herramientas\exportar_eventos_windows.ps1 -Horas 48`. Es de solo lectura y requiere permiso para leer el registro Security. Usa `-SinInicios` si hay demasiados 4624.
- **FortiGate:** Log & Report → *Download raw log*, o el archivo del servidor syslog.
- **Entra ID:** Registros de inicio de sesión → Descargar CSV/JSON.
- **Microsoft 365:** Purview → Auditoría → Exportar.

## Límites

- Las detecciones orientan la investigación, no la cierran: confirma cada hallazgo contra la evidencia original.
- No trae GeoIP local: el país sale del propio registro (Entra ID, campo `srccountry` del FortiGate).
- Los archivos muy grandes (cientos de MB) se procesan en la memoria del navegador.
