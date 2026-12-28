# Resumidor Diario Wazuh

Informe diario de seguridad que **cruza las alertas del firewall con las de los agentes Wazuh**,
las compara con el historial y envía cada mañana un correo breve con un PDF y una guía de
consultas para el operador.

Desarrollado y operado en producción en la unidad de monitoreo y ciberseguridad de una universidad
chilena, sobre una arquitectura de dos clústeres Wazuh (firewall FortiGate y agentes de servidores).

![Python](https://img.shields.io/badge/python-3.12-blue)
![Docker](https://img.shields.io/badge/docker-compose-2496ED)
![Licencia](https://img.shields.io/badge/licencia-MIT-green)

---

## Tabla de contenidos

- [Por qué existe](#por-qué-existe)
- [Qué entrega](#qué-entrega)
- [Cómo funciona](#cómo-funciona)
- [Requisitos](#requisitos)
- [Instalación](#instalación)
- [Uso](#uso)
- [Configuración](#configuración)
- [Excepciones (falsos positivos)](#excepciones-falsos-positivos)
- [Estructura del proyecto](#estructura-del-proyecto)
- [Seguridad y privacidad](#seguridad-y-privacidad)
- [Pruebas](#pruebas)
- [Licencia](#licencia)

---

## Por qué existe

Un firewall y un SIEM generan miles de alertas al día. Revisarlas por separado
consume horas y oculta lo importante. Por ejemplo, un servidor que el firewall ve
conectándose a un destino de minería **y** en el que el agente detecta un binario
nuevo es mucho más grave que cada alerta por sí sola.

Esta herramienta:

- **Cruza por IP** dos fuentes independientes: el firewall (FortiGate en un clúster Wazuh) y los
  agentes de los servidores (en otro clúster Wazuh).
- **Detecta patrones** de ataque que combinan ambas fuentes y los ubica en la Kill Chain y en
  MITRE ATT&CK.
- **Recuerda**: distingue lo nuevo de lo que sigue igual, detecta lo que escala y lo que se resolvió.
- **Resume**: el correo muestra solo lo que requiere atención hoy. El detalle completo va en el PDF.

## Qué entrega

| Entregable | Cuándo | Contenido |
|---|---|---|
| **Correo diario** | Todos los días, 08:00 | Asunto según la gravedad real; bloque "Requiere atención" con solo lo nuevo o lo que escala |
| **PDF diario** | Adjunto al correo | Patrones del cruce, casos graves del firewall, estado y salud de los servidores, Kill Chain, ATT&CK y análisis de la IA |
| **Guía del operador** (HTML) | Adjunto al correo | Por cada elemento del informe, la consulta lista para copiar en **Wazuh Dev Tools** (Indexer y API) |
| **Resumen semanal** (PDF) | Lunes | Pendientes abiertos, escaladas, resueltos, destinos compartidos entre servidores y servidores sin agente |

El asunto del correo indica la prioridad de un vistazo:

| Asunto | Significado |
|---|---|
| `ESCALADA …` | Un servidor avanzó de etapa en la Kill Chain |
| `CRUCE: N SERVIDOR(ES) CON PATRÓN DE ATAQUE NUEVO` | Firewall y agente coinciden en un patrón fuerte que no estaba ayer |
| `ALERTA MONITOREO …` | Umbrales superados en los servidores revisados por SSH (RAM, disco, CPU, reinicios) |
| `SALUD: N SERVIDOR(ES) CON PROBLEMAS NUEVOS` | Memoria agotada, disco lleno o agentes desconectados |
| `REPORTE FIREWALL - sin novedades graves (N pendientes conocidos)` | Nada nuevo; lo conocido sigue igual |
| `… (datos incompletos)` | Alguna fuente llegó vacía, vieja o con errores: no confiar en el "sin novedades" |

## Cómo funciona

```mermaid
flowchart LR
    subgraph C["Clúster Wazuh del firewall"]
        FW["fw_resumen.py<br/>(solo lectura)"]
    end
    subgraph B["Clúster Wazuh de agentes"]
        AG["b_resumen.py<br/>(solo lectura)"]
    end
    FW -- "SSH + sudo restringido<br/>JSON agregado" --> M
    AG -- "SSH + sudo restringido<br/>JSON agregado" --> M
    subgraph D["Docker"]
        M["monitor.py"] --> X["excepciones.py"] --> CR["cruce.py"]
        CR --> H["historial.py<br/>salud.py"]
        H --> IA["ia.py<br/>(Ollama local)"]
        IA --> I["informe.py<br/>operador.py"]
    end
    I --> E["Correo + PDF + guía HTML"]
```

1. **Recolección.** Un cron (`informe_diario.sh`, 06:00) ejecuta `monitor.py`. Este se conecta por
   SSH a cada clúster y ejecuta un script de resumen. La cuenta SSH solo puede ejecutar ese script
   (regla `sudoers` sin argumentos). Los scripts devuelven **agregados**, nunca alertas crudas.
2. **Excepciones.** Se descartan los falsos positivos documentados en `excepciones.yml`. Cada
   excepción tiene autor, motivo y fecha de vencimiento.
3. **Cruce.** `cruce.py` une ambas fuentes por IP y evalúa los patrones P1–P8 (intrusión con
   artefacto web, compromiso con salida anómala, ransomware, minería, servicios administrativos
   expuestos, etc.). Cada patrón tiene un puntaje y se mapea a la Kill Chain y a MITRE ATT&CK.
4. **Historial.** `historial.py` guarda las señales del día en SQLite y las compara con los 30 días
   previos. Así clasifica cada señal como nueva, persistente (con días seguidos), recurrente,
   escalando o resuelta. Una señal cuenta como resuelta solo después de dos corridas sin aparecer.
5. **Salud.** `salud.py` detecta en los agentes memoria agotada (OOM), discos llenos, colas de
   eventos saturadas y agentes que se desconectaron desde ayer. También valida la calidad de los
   datos recibidos.
6. **IA local.** `ia.py` pide a un modelo en Ollama, dentro de la misma red Docker y sin salida
   a internet, que redacte hipótesis. Las IP y técnicas que propone **se validan contra los datos**
   y se descarta lo que no calza.
7. **Envío.** `informe.py`, `operador.py` y `notifier.py` arman el correo, el PDF y la guía. Si la
   red falla, reintentan cada 15 minutos hasta las 10:00. Los lunes, `semanal.py` agrega el resumen
   de la semana.

## Requisitos

**Equipo que ejecuta la herramienta**

- Docker y Docker Compose
- Unos 8 GB de RAM libres para el modelo local (`qwen2.5:7b`), o 4 GB con `qwen2.5:3b`
- Acceso SSH por llave a los dos servidores Wazuh
- Una cuenta SMTP para enviar correos (por ejemplo, Gmail con contraseña de aplicación)

**Servidores Wazuh**

- Wazuh 4.x con `alerts.json` habilitado (`/var/ossec/logs/alerts`)
- Python 3.10 o superior. Los scripts de resumen usan solo la biblioteca estándar.

## Instalación

### Opción A: asistente de configuración (recomendado)

```bash
git clone https://github.com/MatiasHernandezC/ResumidorDiarioWazuh.git
cd ResumidorDiarioWazuh
python3 configurar.py
```

Se abre en el navegador un asistente paso a paso. Pide:

| Paso | Qué pide |
|---|---|
| **Organización** | Nombre de la unidad, remitente visible, administrador y encargados |
| **Correo** | Servidor SMTP (con ajustes para Gmail y Microsoft 365), cuenta, contraseña de aplicación y destinatarios. Puede enviar un correo de prueba |
| **Servidores Wazuh** | IP, usuario y puerto SSH de cada clúster (o de uno solo), llave SSH e ID del agente del firewall. Puede probar la conexión y si `sudo` ya permite los scripts |
| **Redes** | Redes propias y de usuarios en CIDR, interfaces del firewall donde viven los servidores |
| **Horario e informe** | Hora de envío y límite de reintentos, zona horaria, adjuntos, retención, IA local y encabezado con el logo propio |
| **Revisar y guardar** | Resumen de todo antes de escribir |

Al guardar, el asistente escribe:

- `.env` y `config.yml`, con permisos 600 y un respaldo `.bak-FECHA` si ya existían.
- `excepciones.yml`, si todavía no existe.
- `despliegue/`, con lo necesario para los servidores Wazuh: `resumidor_wazuh.json`, los `sudoers` ya
  completados, la línea del cron y un `PASOS.md` con los comandos exactos para terminar.

El asistente solo usa la biblioteca estándar de Python y escucha únicamente en `127.0.0.1`, con un
token aleatorio en la URL. La contraseña nunca vuelve al navegador. En un servidor sin escritorio:

```bash
ssh -L 8765:127.0.0.1:8765 usuario@servidor    # desde tu equipo
python3 configurar.py --sin-navegador           # en el servidor; abre en tu equipo la URL que muestra
```

Para cambiar la configuración más adelante, vuelve a ejecutar el asistente: se carga con los
valores actuales.

### Opción B: configuración manual

#### 1. Clonar y preparar la configuración

```bash
git clone https://github.com/MatiasHernandezC/ResumidorDiarioWazuh.git
cd ResumidorDiarioWazuh

cp .env.example .env                          # credenciales SMTP
cp config.example.yml config.yml              # servidores, destinatarios, módulos
cp excepciones.example.yml excepciones.yml    # falsos positivos (puede quedar vacío)
chmod 600 .env config.yml
```

> `excepciones.yml` debe existir antes de levantar los contenedores. Si falta, Docker crea un
> directorio con ese nombre y el montaje falla.

#### 2. Instalar los scripts de resumen en los servidores Wazuh

Los datos propios de la red (prefijo de IP de la institución, interfaces del firewall donde viven
los servidores, equipos que se autentican legítimamente) no están en el código: se leen de
`/etc/resumidor_wazuh.json` en cada servidor Wazuh. Sin ese archivo se usan valores de ejemplo.

En el clúster del firewall, como root:

```bash
install -o root -g root -m 0600 wazuh/resumidor_wazuh.example.json /etc/resumidor_wazuh.json
nano /etc/resumidor_wazuh.json                 # prefijo_red, zonas_servidores, ips_ignorar_40112
install -o root -g root -m 0755 wazuh/fw_resumen.py /usr/local/sbin/fw_resumen.py
# edita USUARIO_MONITOREO en wazuh/sudoers-fw_resumen y luego:
visudo -cf wazuh/sudoers-fw_resumen && install -m 0440 wazuh/sudoers-fw_resumen /etc/sudoers.d/fw_resumen
```

En el clúster de agentes, lo mismo con `resumidor_wazuh.json`, `b_resumen.py` y `sudoers-b_resumen`.

Prueba desde el equipo de monitoreo:

```bash
ssh USUARIO@servidor-wazuh sudo -n /usr/local/sbin/fw_resumen.py | head -c 300
```

#### 3. Llave SSH y encabezado

- En `.env`, `SSH_DIR` indica la carpeta con `id_rsa`, `id_rsa.pub` y `known_hosts`. Se montan en
  el contenedor en solo lectura.
- Opcional: reemplaza `assets/encabezado.png` (1654×173 px) por el encabezado de tu institución,
  y ajusta `PIE_INSTITUCION` en `informe.py`.

#### 4. Levantar los servicios y descargar el modelo

```bash
sudo docker-compose up -d --build
sudo docker-compose exec ollama ollama pull qwen2.5:7b
```

#### 5. Programar el informe diario

```bash
sudo crontab -e
# Informe diario: prepara a las 06:00, el correo sale a las 08:00
0 6 * * * HOST_REF=IP_DEL_WAZUH_FIREWALL /ruta/a/ResumidorDiarioWazuh/informe_diario.sh
```

`HOST_REF` es el servidor que se usa para comprobar la red antes de cada intento.
`informe_diario.sh` espera a que haya red, evita corridas simultáneas (`flock`), reintenta hasta
las 10:00, rota su log sobre 5 MB y los lunes envía el resumen semanal. La hora de envío y el
límite de reintentos se ajustan al inicio del script.

## Uso

```bash
# Ver el cruce con datos reales, sin enviar correo ni usar la IA
sudo docker-compose exec -T monitor python monitor.py --probar-cruce

# Generar y enviar el informe diario ahora (correo + PDF + guía)
sudo docker-compose exec -T monitor python monitor.py --run-once

# Enviar el resumen semanal (usa solo el historial local)
sudo docker-compose exec -T monitor python monitor.py --semanal
sudo docker-compose exec -T monitor python monitor.py --semanal --fin 2026-01-11
```

El código se copia dentro de la imagen. Después de cambiarlo hay que reconstruir con
`sudo docker-compose up -d --build`. En cambio, `config.yml` y `excepciones.yml` se montan
como volúmenes: editarlos **no** requiere reconstruir.

### Guía del operador

El adjunto `guia_operador_FECHA.html` se abre en el navegador. Cada consulta tiene un botón
**Copiar** e indica dónde pegarla:

- **Indexer** (*Indexer management → Dev Tools*): `GET wazuh-alerts-*/_search` con el mismo filtro
  y rango horario que usó el informe. Devuelve los 20 eventos más recientes y agregaciones por
  destino, puerto, aplicación o regla.
- **API de Wazuh** (*Server management → Dev Tools*): estado del agente de esa IP
  (`GET /agents?ip=…`).

Todas las consultas son de solo lectura.

## Configuración

`config.example.yml` documenta cada opción. Las secciones principales:

| Sección | Para qué sirve |
|---|---|
| `sitio` | Organización, remitente, administrador, redes de usuarios, agente del firewall y zona horaria |
| `email` | Servidor SMTP y destinatarios. Las credenciales se leen de `.env` |
| `servers` | Servidores Wazuh accesibles por SSH (host, usuario, llave) |
| `firewall_report` | Servidor y comando del resumen del firewall |
| `agent_report` | Servidor y comando del resumen de agentes |
| `report` | PDF, retención de copias (`retencion_dias`), guía del operador (`guia_operador`), encargados |
| `ia` | URL de Ollama, modelo, contexto y tiempo máximo |
| `excepciones` | Ruta del archivo de excepciones |
| `database` | Ruta del historial SQLite |

Variables de entorno (`.env`):

| Variable | Descripción |
|---|---|
| `EMAIL_USERNAME` | Usuario SMTP |
| `EMAIL_PASSWORD` | Contraseña SMTP (en Gmail, una contraseña de aplicación) |
| `EMAIL_ADDRESS` | Dirección remitente |
| `SSH_DIR`, `SSH_KEY` | Carpeta y nombre de la llave SSH que se monta en el contenedor |

## Excepciones (falsos positivos)

Las excepciones quitan evidencia del cruce **antes** de evaluar los patrones. No borran nada en
Wazuh y el PDF lista cuántos eventos suprimió cada una. Reglas:

- Cada excepción indica `id`, `ip` (red mínima /24), `motivo`, `autor` y `vence` (máximo un año).
- Además debe indicar qué ignorar (`tema`, `categoria` o `regla`). No existe "ignorar todo un servidor".
- Las entradas vencidas o con errores no se aplican y se avisan en el correo.

```yaml
excepciones:
  - id: deploy-dev-github
    ip: [192.0.2.60, 192.0.2.62]
    tema: salida
    destino: [140.82.112.0/20]        # github.com
    motivo: "Servidores de desarrollo hacen git pull a GitHub por SSH"
    autor: Nombre Apellido
    vence: 2026-04-01
```

Para validar los cambios sin enviar correo, usa `--probar-cruce`.

## Estructura del proyecto

```
.
├── configurar.py           # Asistente web de configuración (paso a paso)
├── monitor.py              # Punto de entrada y orquestación (CLI)
├── sitio.py                # Datos de la organización (sección `sitio` de config.yml)
├── cruce.py                # Patrones P1–P8 firewall × agente, Kill Chain y ATT&CK
├── excepciones.py          # Carga y validación de falsos positivos
├── historial.py            # Señales diarias en SQLite: nuevo / persistente / escalando / resuelto
├── salud.py                # Salud de servidores y calidad de los datos recibidos
├── ia.py                   # Análisis con modelo local (Ollama) y validación de sus respuestas
├── informe.py              # Correo diario y PDF (WeasyPrint)
├── operador.py             # Guía HTML con consultas para Wazuh Dev Tools
├── semanal.py              # Resumen semanal
├── notifier.py             # Envío SMTP, adjuntos y retención de reportes
├── firewall_report.py      # Obtención del resumen del firewall
├── ssh_client.py, checks.py, database.py, state.py, config.py, utils.py
├── wazuh/
│   ├── fw_resumen.py       # Se instala en el clúster del firewall (solo lectura)
│   ├── b_resumen.py        # Se instala en el clúster de agentes (solo lectura)
│   ├── muestra_fw.py       # Muestra anonimizada de alertas, para desarrollo
│   ├── muestra_b.py
│   ├── resumidor_wazuh.example.json  # Datos del sitio (red propia, zonas del firewall)
│   └── sudoers-*           # Plantillas sudoers restringidas
├── assets/                 # Encabezado y fuentes del PDF
├── tests/                  # Pruebas unitarias (unittest)
├── informe_diario.sh       # Script del cron con espera de red y reintentos
├── config.example.yml      # Plantilla de configuración
├── excepciones.example.yml # Plantilla de excepciones
├── .env.example            # Plantilla de credenciales
├── Dockerfile
└── docker-compose.yml      # Servicios monitor + ollama (sin puertos publicados)
```

Directorios que se generan en tiempo de ejecución y **no** se versionan: `database/`,
`reports/`, `logs/`, `exports/` y `ollama/`.

## Seguridad y privacidad

- **Solo lectura en los servidores Wazuh.** La cuenta SSH solo puede ejecutar los dos scripts
  de resumen, sin argumentos. Los scripts no modifican reglas, agentes ni índices.
- **Datos mínimos.** Los scripts envían agregados por IP y regla. Además ocultan usuarios,
  contraseñas, tokens y otros datos personales antes de que salgan del servidor.
- **IA sin salida a internet.** Ollama corre en la red interna de Docker, sin puertos publicados.
  Ningún dato de alertas se envía a servicios externos.
- **Sin datos de la institución en el código.** La red propia y las zonas del firewall se configuran
  por servidor. Las pruebas usan rangos reservados (RFC 2544 / RFC 5737) y nombres ficticios.
- **Secretos fuera del repositorio.** `.env`, `config.yml`, `excepciones.yml`, el historial, los
  reportes y los logs están en `.gitignore`. Solo se versionan plantillas.
- **Trazabilidad.** Cada excepción tiene autor, motivo y vencimiento, y aparece en el informe.

## Pruebas

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python3 -m unittest discover -s tests -v
```

Las pruebas usan datos sintéticos y no necesitan acceso a Wazuh ni a SMTP.

## Autor

**Matías Hernández C.** — Monitoreo y ciberseguridad.
GitHub: [@MatiasHernandezC](https://github.com/MatiasHernandezC)

## Licencia

Distribuido bajo licencia MIT. Ver [LICENSE](LICENSE).
