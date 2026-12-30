#!/usr/bin/env bash
# Corre el informe diario con reintentos. Pensado para cron a las 06:00:
# prepara todo temprano y el correo sale a las HORA_ENVIO (hora local).
# - Espera a que haya red (DNS del SMTP y SSH de un servidor de referencia).
# - Si la corrida no confirma el envío, reintenta cada ESPERA_MIN minutos.
# - flock evita dos corridas a la vez.
# Con --pendiente (al encender el equipo y cada hora): solo corre si el informe de hoy aún no
# salió, por ejemplo porque el equipo estaba apagado o suspendido a las 06:00.
set -u
cd "$(dirname "$0")" || exit 1
MODO="${1:-normal}"
MARCA=logs/.ultimo_envio          # fecha del último informe enviado (AAAA-MM-DD)
MARCA_SEM=logs/.ultimo_semanal    # semana ISO del último resumen semanal (AAAA-Www)

HORA_ENVIO="${HORA_ENVIO:-08:00}"   # hora local a la que sale el correo
HASTA="${HASTA:-10:00}"             # después de esta hora ya no se reintenta
ESPERA_MIN=15
LIMITE_CORRIDA=1800   # segundos máximos de trabajo por corrida (la IA en CPU tarda ~3 min)
HOST_REF="${HOST_REF:-192.0.2.20}"   # servidor Wazuh del firewall (definir en el crontab): sin SSH, no hay red
DC="${DOCKER_COMPOSE:-sudo docker-compose}"   # "docker compose" si el usuario está en el grupo docker
SMTP="${SMTP:-smtp.gmail.com}"   # servidor SMTP: se comprueba su DNS antes de cada intento
LOG=logs/cron.log
if [ "$MODO" = "--pendiente" ]; then
    [ "$(cat "$MARCA" 2>/dev/null)" = "$(date +%F)" ] && exit 0      # ya salió hoy
    [ "$(date +%H%M)" -lt 0600 ] && exit 0                            # temprano: lo hace el cron de las 06:00
    HASTA="${HASTA_RECUPERACION:-22:00}"                              # recuperación: se reintenta hasta la noche
fi
# rotación simple: sobre 5 MB se guarda una copia (.1) y se empieza de nuevo
if [ -f "$LOG" ] && [ "$(stat -c %s "$LOG")" -gt 5242880 ]; then mv -f "$LOG" "$LOG.1"; fi

exec 9>logs/.informe_diario.lock
if ! flock -n 9; then
    [ "$MODO" = "--pendiente" ] && exit 0                             # la corrida de las 06:00 sigue en curso
    echo "$(date '+%F %T') informe_diario: ya hay una corrida en curso, salgo" >> "$LOG"
    exit 0
fi

hay_red() {
    getent hosts "$SMTP" >/dev/null 2>&1 && timeout 5 bash -c "</dev/tcp/$HOST_REF/22" 2>/dev/null
}

[ "$MODO" = "--pendiente" ] && \
    echo "$(date '+%F %T') informe_diario: recuperando el informe de hoy (equipo apagado o suspendido a las 06:00)" >> "$LOG"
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
            $DC exec -T -e ENVIO_EPOCH="$ENVIO" monitor python monitor.py --run-once 2>&1)
        printf '%s\n' "$salida" >> "$LOG"
        if grep -qE "Email confirmed sent|No problems detected" <<< "$salida"; then
            echo "$(date '+%F %T') informe_diario: OK en el intento $i" >> "$LOG"
            date +%F > "$MARCA"
            # resumen semanal: el primer envío de cada semana (el lunes, o el día que se recupere)
            if [ "$(cat "$MARCA_SEM" 2>/dev/null)" != "$(date +%G-W%V)" ]; then
                if timeout 900 $DC exec -T monitor python monitor.py --semanal >> "$LOG" 2>&1; then
                    date +%G-W%V > "$MARCA_SEM"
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
