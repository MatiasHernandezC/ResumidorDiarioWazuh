#!/usr/bin/env bash
# Corre el informe diario con reintentos. Pensado para cron a las 06:00:
# prepara todo temprano y el correo sale a las HORA_ENVIO (hora local).
# - Espera a que haya red (DNS del SMTP y SSH de un servidor de referencia).
# - Si la corrida no confirma el envío, reintenta cada ESPERA_MIN minutos.
# - flock evita dos corridas a la vez.
set -u
cd "$(dirname "$0")" || exit 1

HORA_ENVIO="${HORA_ENVIO:-08:00}"   # hora local a la que sale el correo
HASTA="${HASTA:-10:00}"             # después de esta hora ya no se reintenta
ESPERA_MIN=15
LIMITE_CORRIDA=1800   # segundos máximos de trabajo por corrida (la IA en CPU tarda ~3 min)
HOST_REF="${HOST_REF:-192.0.2.20}"   # servidor Wazuh del firewall (definir en el crontab): sin SSH, no hay red
SMTP="${SMTP:-smtp.gmail.com}"   # servidor SMTP: se comprueba su DNS antes de cada intento
LOG=logs/cron.log
# rotación simple: sobre 5 MB se guarda una copia (.1) y se empieza de nuevo
if [ -f "$LOG" ] && [ "$(stat -c %s "$LOG")" -gt 5242880 ]; then mv -f "$LOG" "$LOG.1"; fi

exec 9>logs/.informe_diario.lock
if ! flock -n 9; then
    echo "$(date '+%F %T') informe_diario: ya hay una corrida en curso, salgo" >> "$LOG"
    exit 0
fi

hay_red() {
    getent hosts "$SMTP" >/dev/null 2>&1 && timeout 5 bash -c "</dev/tcp/$HOST_REF/22" 2>/dev/null
}

ENVIO=$(date -d "today $HORA_ENVIO" +%s)
FIN=$(date -d "today $HASTA" +%s)
i=0
while :; do
    i=$((i + 1))
    if ! hay_red; then
        echo "$(date '+%F %T') informe_diario: intento $i sin red, espero $ESPERA_MIN min" >> "$LOG"
    else
        espera=$(( ENVIO - $(date +%s) )); [ "$espera" -lt 0 ] && espera=0
        salida=$(timeout $((LIMITE_CORRIDA + espera)) \
            sudo docker-compose exec -T -e ENVIO_EPOCH="$ENVIO" monitor python monitor.py --run-once 2>&1)
        printf '%s\n' "$salida" >> "$LOG"
        if grep -qE "Email confirmed sent|No problems detected" <<< "$salida"; then
            echo "$(date '+%F %T') informe_diario: OK en el intento $i" >> "$LOG"
            if [ "$(date +%u)" = "1" ]; then      # lunes: resumen semanal (solo usa el historial local)
                if timeout 900 sudo docker-compose exec -T monitor python monitor.py --semanal >> "$LOG" 2>&1; then
                    echo "$(date '+%F %T') informe_diario: resumen semanal OK" >> "$LOG"
                else
                    echo "$(date '+%F %T') informe_diario: resumen semanal FALLÓ" >> "$LOG"
                fi
            fi
            exit 0
        fi
        echo "$(date '+%F %T') informe_diario: intento $i sin confirmar envío" >> "$LOG"
    fi
    [ $(( $(date +%s) + ESPERA_MIN * 60 )) -gt "$FIN" ] && break
    sleep $((ESPERA_MIN * 60))
done
echo "$(date '+%F %T') informe_diario: FALLÓ tras $i intentos (límite $HASTA)" >> "$LOG"
exit 1
