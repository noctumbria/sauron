#!/bin/sh
# Equipos autorizados a abrir la consola de SAURON (443), por NOMBRE: su IP cambia con el DHCP.
# Cada 2 min (timer de systemd) resuelve los nombres de /opt/sauron/equipos_consola.txt con el mapa IP→equipo que
# arma SAURON (DHCP del FortiGate y DNS del AD) y deja esas IPs en el set «consola_v4» del firewall (tabla inet sauron_fw).
# El inicio de sesión con Microsoft (Entra ID) y el rol se exigen igual: el firewall es solo la primera barrera.
LISTA=/opt/sauron/equipos_consola.txt
[ -f "$LISTA" ] || exit 0
nft list set inet sauron_fw consola_v4 >/dev/null 2>&1 || exit 0
JSON=$(curl -fsS -m 15 http://127.0.0.1:8080/api/nombres -H "Host: 127.0.0.1") || exit 0
IPS=$(printf '%s' "$JSON" | python3 -c '
import sys, json
nombres = {l.split("#")[0].strip().upper() for l in open("/opt/sauron/equipos_consola.txt") if l.split("#")[0].strip()}
ips = json.load(sys.stdin).get("ips", {})
print(",".join(sorted(ip for ip, d in ips.items() if (d.get("n") or "").upper() in nombres and ip.startswith("10.10."))))')
ACTUAL=$(nft -j list set inet sauron_fw consola_v4 2>/dev/null | python3 -c 'import sys,json
try:
    s=[x["set"] for x in json.load(sys.stdin)["nftables"] if "set" in x][0]; print(",".join(sorted(str(e) for e in s.get("elem",[]))))
except Exception: print("")')
[ "$IPS" = "$ACTUAL" ] && exit 0
nft flush set inet sauron_fw consola_v4
[ -n "$IPS" ] && nft add element inet sauron_fw consola_v4 "{ $IPS }"
logger -t sauron-acceso "equipos autorizados a la consola: ${IPS:-ninguno}"
