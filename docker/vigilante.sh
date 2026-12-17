#!/bin/sh
# Vigilante de SAURON (timer de systemd cada 2 min): si el contenedor no responde 3 veces seguidas, lo reinicia.
# Docker reinicia solo un contenedor que se cae, pero no uno que quedó colgado: esto cubre ese caso.
ESTADO=/run/sauron-vigilante
if curl -fsS -m 10 http://127.0.0.1:8080/api/estado -H "Host: 127.0.0.1" >/dev/null 2>&1; then
  echo 0 > "$ESTADO"; exit 0
fi
N=$(( $(cat "$ESTADO" 2>/dev/null || echo 0) + 1 )); echo "$N" > "$ESTADO"
logger -t sauron-vigilante "SAURON no responde ($N/3)"
avisar() {  # tarjeta a Teams con el webhook de SAURON (el contenedor no está para avisar)
  URL=$(grep -m1 '^SAURON_TEAMS_WEBHOOK=' /opt/sauron/secretos.env 2>/dev/null | cut -d= -f2-)
  [ -n "$URL" ] || return 0
  curl -s -m 20 -o /dev/null -H "Content-Type: application/json" -X POST "$URL" --data "{\"type\":\"message\",\"attachments\":[{\"contentType\":\"application/vnd.microsoft.card.adaptive\",\"content\":{\"type\":\"AdaptiveCard\",\"version\":\"1.4\",\"body\":[{\"type\":\"TextBlock\",\"weight\":\"Bolder\",\"color\":\"Attention\",\"wrap\":true,\"text\":\"$1\"},{\"type\":\"TextBlock\",\"wrap\":true,\"text\":\"$2\"}]}}]}" || true
}
if [ "$N" -ge 3 ]; then
  logger -t sauron-vigilante "reiniciando el contenedor sauron"
  avisar "🛑 SAURON no responde en $(hostname)" "Tres revisiones seguidas sin respuesta ($(date '+%H:%M')). El vigilante reinicia el contenedor; si no vuelve, revisar docker logs sauron."
  docker restart sauron >/dev/null 2>&1 || docker compose -f /opt/sauron/compose.yaml up -d
  echo 0 > "$ESTADO"
fi
