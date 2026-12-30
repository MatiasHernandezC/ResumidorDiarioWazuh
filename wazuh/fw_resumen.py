#!/usr/bin/env python3
"""Resumen diario de las alertas del firewall del FortiGate en el clúster Wazuh del firewall (reglas v6/v6.1).

Se instala como /usr/local/sbin/fw_resumen.py (root, 0755) y se ejecuta SIN
argumentos vía sudo desde ResumidorDiarioWazuh. Solo lee alertas;
lo único que escribe es el historial de persistentes en /var/lib/fw_resumen.

Imprime un JSON con:
  generado, desde, horas, total, accionables, telemetria, errores,
  casos        accionables agrupados por (regla, sujeto)
  persistentes minería/malware con dias_seguidos
  lateral      equipos con >= LATERAL_MIN destinos administrativos
  por_ip       índice por IP propia (REDES_PROPIAS) (zonas de servidores o con accionables),
               para cruzar con los agentes
  salud        último evento del agente del firewall y alertas de salud

Solo biblioteca estándar. Compatible con Python 3.10.
"""
import gzip
import functools
import ipaddress
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta

ALERTS_DIR = "/var/ossec/logs/alerts"
HISTORIAL = "/var/lib/fw_resumen/historial.json"
HORAS = 24
LATERAL_MIN = 10
MAX_CASOS = 200
MAX_POR_IP = 1500
MIN_SIN_EVENTOS = 30

# --- datos del sitio --------------------------------------------------------
# La red propia y otros datos de la institución NO van en el código: se leen de
# /etc/resumidor_wazuh.json (opcional; ver wazuh/resumidor_wazuh.example.json).
# Sin ese archivo se usan valores de ejemplo (198.18.0.0/15, RFC 2544).
SITIO = "/etc/resumidor_wazuh.json"


def _sitio(ruta=SITIO):
    try:
        with open(ruta, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _prefijo_a_red(prefijo):
    """'172.20.' -> '172.20.0.0/16' (formato antiguo de prefijo de texto)."""
    partes = [p for p in prefijo.split(".") if p]
    return ".".join(partes + ["0"] * (4 - len(partes))) + "/" + str(8 * len(partes))


_S = _sitio()


def _redes_iniciales():
    if _S.get("redes_propias"):
        return _S["redes_propias"]
    if _S.get("prefijo_red"):                       # formato antiguo
        return [_prefijo_a_red(_S["prefijo_red"])]
    return ["198.18.0.0/15"]


REDES_PROPIAS = [ipaddress.ip_network(r, strict=False) for r in _redes_iniciales()]


@functools.lru_cache(maxsize=65536)
def es_propia(ip):
    """IP de la institución (dentro de REDES_PROPIAS)."""
    if not (isinstance(ip, str) and RE_IP.match(ip)):
        return False
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in r for r in REDES_PROPIAS)


MESES = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

AGENTE_FW = str(_S.get("agente_firewall", "003"))   # ID del agente Wazuh que recibe los logs del FortiGate
# interfaces del firewall (srcintf/dstintf) donde viven los servidores
ZONAS_SERVIDORES = set(_S.get("zonas_servidores", ["DMZ", "Servidores", "VLAN_PROD", "VLAN_QA", "VLAN_DEV"]))

# Tema por grupo (el primero que calce gana) y, si no hay, por ID de regla.
TEMAS_GRUPO = [
    ("logcollector_health", "salud"),
    ("fw_intrusion", "intrusion"),
    ("fw_mineria", "mineria"),
    ("fw_malware", "malware"),
    ("fw_acceso_remoto", "acceso_remoto"),
    ("fw_salida", "salida"),
    ("fw_exposicion", "exposicion"),
    ("fw_lateral", "lateral"),
    ("fw_navegacion", "navegacion"),
    ("fw_correo", "correo"),
    ("fw_vpn_interno", "vpn_interno"),
    ("fw_vpn", "vpn"),
    ("fw_auditoria", "auditoria"),
    ("fw_escaneo", "escaneo"),
    ("fw_evasion", "evasion"),
]
TEMAS_REGLA = {
    "100700": "intrusion", "100707": "intrusion",
    "100313": "explotacion", "100314": "ips_origen",
    "100315": "ataque_recibido", "81629": "ataque_recibido",
    "81620": "ataque_recibido", "81635": "ataque_recibido",
    "100316": "malware", "100317": "malware",
    "100330": "malware", "100332": "malware", "81638": "malware",
    "100161": "salud", "100162": "salud",
}
# --- reglas propias de la organización (configurar.py -> /etc/resumidor_wazuh.json) ---------
# temas_regla: {"ID": "tema"}; temas_grupo: [["grupo", "tema"]] (tienen prioridad sobre los de arriba);
# grupo_accionable / nivel_accionable: qué alertas cuentan como accionables; ignorar_reglas_fw: IDs a omitir.
TEMAS_REGLA.update({str(k): str(v) for k, v in (_S.get("temas_regla") or {}).items()})
TEMAS_GRUPO = [(str(g), str(t)) for g, t in (_S.get("temas_grupo") or [])] + TEMAS_GRUPO
GRUPO_ACCIONABLE = str(_S.get("grupo_accionable") or "fw_accionable")
NIVEL_ACCIONABLE = int(_S.get("nivel_accionable") or 0)        # 0 = solo por grupo
IGNORAR_REGLAS_FW = {str(x) for x in _S.get("ignorar_reglas_fw") or []}

# Temas en los que el sujeto es el destino (el servidor atacado o expuesto).
SUJETO_DESTINO = {"intrusion", "exposicion", "ataque_recibido"}
PERSISTENTES = {"mineria", "malware"}
# Temas que no se indexan por IP (no hablan de un servidor).
SIN_INDICE = {"salud", "vpn", "vpn_interno", "auditoria"}
TEMAS_PRIVADOS = {"vpn", "vpn_interno", "auditoria"}

RE_IP = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
# nombre.apellido, correos y "usuario X": se ocultan en temas de VPN/auditoría
RE_USUARIO = re.compile(
    r"(?<![\w.])(?!\d+\.\d+\.\d+\.\d+)[A-Za-z][\w-]*\.[A-Za-z][\w.-]*(?:@[\w.-]+)?"
    r"|(?<=usuario )(?:válido )?\S+|(?<=user )\S+|(?<=Administrator )\S+",
    re.IGNORECASE,
)


def ocultar_usuarios(texto):
    return RE_USUARIO.sub("***", texto or "")


def parse_ts(ts):
    """'2026-12-10T08:51:59.445-0300' -> datetime naive en hora local del log."""
    try:
        return datetime.strptime(ts[:23], "%Y-%m-%dT%H:%M:%S.%f")
    except (TypeError, ValueError):
        return None


def archivos(ahora, alerts_dir=ALERTS_DIR):
    """El .json.gz de ayer más alerts.json (el archivo del día en curso)."""
    ayer = ahora - timedelta(days=1)
    rutas = [
        os.path.join(alerts_dir, str(ayer.year), MESES[ayer.month - 1],
                     "ossec-alerts-%02d.json.gz" % ayer.day),
        os.path.join(alerts_dir, "alerts.json"),
    ]
    return [r for r in rutas if os.path.exists(r)]


def leer(rutas, desde, errores):
    """Genera alertas (dict) con timestamp >= desde."""
    for ruta in rutas:
        abrir = gzip.open if ruta.endswith(".gz") else open
        try:
            with abrir(ruta, "rt", encoding="utf-8", errors="replace") as f:
                for linea in f:
                    try:
                        a = json.loads(linea)
                    except ValueError:
                        errores["lineas_malas"] += 1
                        continue
                    ts = parse_ts(a.get("timestamp"))
                    if ts is None or ts < desde:
                        continue
                    a["_ts"] = ts
                    yield a
        except OSError as e:
            errores["archivos"].append("%s: %s" % (ruta, e))


def tema_de(regla):
    grupos = regla.get("groups") or []
    for grupo, tema in TEMAS_GRUPO:
        if grupo in grupos:
            return tema
    return TEMAS_REGLA.get(str(regla.get("id")), "otro")


def es_158(ip):          # nombre histórico: IP propia de la institución
    return es_propia(ip)


def sujeto_de(tema, d):
    """Devuelve (sujeto, zona): la IP de la que habla la alerta y su interfaz."""
    if tema in SUJETO_DESTINO:
        return d.get("dstip"), d.get("dstintf")
    if tema in ("vpn", "vpn_interno") and not d.get("srcip"):
        return "VPN desde %s" % d.get("srccountry", "?"), "ssl.root"
    if tema == "auditoria":
        return "FortiGate (configuración)", None
    return d.get("srcip") or d.get("dstip"), d.get("srcintf")


def ejemplo(tema, d):
    """Texto corto que describe la alerta, para mostrar hasta 3 por caso."""
    g = d.get
    if tema in ("salida", "correo"):
        return "%s:%s (%s)" % (g("dstip", "?"), g("dstport", "?"), g("dstcountry", "?"))
    if tema == "acceso_remoto":
        return "%s -> %s (%s)" % (g("app", "?"), g("dstip", "?"), g("dstcountry", "?"))
    if tema in ("intrusion", "ataque_recibido", "ips_origen", "explotacion"):
        otro = g("srcip") if tema in ("intrusion", "ataque_recibido") else g("dstip")
        return "%s (%s)" % (g("attack") or g("msg") or "?", otro or "?")
    if tema == "mineria":
        return "%s %s:%s" % (g("app") or "pool", g("dstip", "?"), g("dstport", "?"))
    if tema == "exposicion":
        return "desde %s a :%s (política %s)" % (g("srcip", "?"), g("dstport", "?"), g("policyid", "?"))
    if tema == "navegacion":
        return g("hostname") or g("dstip") or "?"
    if tema == "malware":
        return g("virus") or g("attack") or g("hostname") or g("dstip") or "?"
    if tema == "lateral":
        return "%s:%s" % (g("dstip", "?"), g("dstport", "?"))
    if tema == "auditoria":
        return g("action") or "?"
    if tema in TEMAS_PRIVADOS:
        return "%s (%s)" % (g("action", "?"), g("srccountry", "?"))
    return g("dstip") or g("msg") or "?"


def resumir(alertas, ahora, desde):
    total = accionables = telemetria = 0
    casos = {}
    por_ip = {}
    lateral = defaultdict(lambda: {"destinos": set(), "puertos": Counter(), "zona": None})
    salud = {"ultimo_evento_fw": None, "alertas_salud": 0, "ejemplos_salud": []}

    for a in alertas:
        agente = (a.get("agent") or {}).get("id")
        regla = a.get("rule") or {}
        grupos = regla.get("groups") or []
        tema = tema_de(regla)
        if tema == "salud":
            salud["alertas_salud"] += 1
            salud["ejemplos_salud"].append(
                "%s %s" % (fmt(a["_ts"]), regla.get("description", "")[:200]))
            salud["ejemplos_salud"] = salud["ejemplos_salud"][-5:]
        if agente != AGENTE_FW or str(regla.get("id")) in IGNORAR_REGLAS_FW:
            continue
        ts = a["_ts"]
        if salud["ultimo_evento_fw"] is None or ts > salud["ultimo_evento_fw"]:
            salud["ultimo_evento_fw"] = ts
        total += 1
        es_acc = GRUPO_ACCIONABLE in grupos or (NIVEL_ACCIONABLE > 0 and
                                                 int(regla.get("level") or 0) >= NIVEL_ACCIONABLE)
        if es_acc:
            accionables += 1
        elif "fw_telemetria" in grupos:
            telemetria += 1

        d = a.get("data") or {}
        sujeto, zona = sujeto_de(tema, d)
        ej = ejemplo(tema, d)
        if tema in TEMAS_PRIVADOS:
            ej = ocultar_usuarios(ej)

        if es_acc and sujeto:
            rid = str(regla.get("id"))
            c = casos.get((rid, sujeto))
            if c is None:
                desc = regla.get("description", "")
                if tema in TEMAS_PRIVADOS:
                    desc = ocultar_usuarios(desc)
                c = casos[(rid, sujeto)] = {
                    "regla": rid, "nivel": regla.get("level", 0), "tema": tema,
                    "descripcion": desc[:250], "sujeto": sujeto, "zona": zona,
                    "n": 0, "primera": ts, "ultima": ts, "_ej": Counter(),
                }
            c["n"] += 1
            c["primera"] = min(c["primera"], ts)
            c["ultima"] = max(c["ultima"], ts)
            c["_ej"][ej] += 1

        if tema == "lateral" and d.get("srcip") and d.get("dstip"):
            lat = lateral[d["srcip"]]
            lat["destinos"].add(d["dstip"])
            lat["puertos"][str(d.get("dstport", "?"))] += 1
            lat["zona"] = d.get("srcintf")

        if tema not in SIN_INDICE and es_158(sujeto):
            e = por_ip.get(sujeto)
            if e is None:
                e = por_ip[sujeto] = {"zona": zona, "servidor": zona in ZONAS_SERVIDORES,
                                      "accionables": 0, "temas": {}}
            if es_acc:
                e["accionables"] += 1
            t = e["temas"].get(tema)
            if t is None:
                t = e["temas"][tema] = {"n": 0, "acc": 0, "reglas": Counter(),
                                        "primera": ts, "ultima": ts, "_ej": Counter()}
            t["n"] += 1
            t["acc"] += 1 if es_acc else 0
            t["reglas"][str(regla.get("id"))] += 1
            t["primera"] = min(t["primera"], ts)
            t["ultima"] = max(t["ultima"], ts)
            t["_ej"][ej] += 1

    return {
        "total": total, "accionables": accionables, "telemetria": telemetria,
        "casos": casos, "por_ip": por_ip, "lateral": lateral, "salud": salud,
    }


def dias_seguidos(historial, tema, sujeto, hoy):
    n = 0
    dia = hoy
    while sujeto in historial.get(dia.strftime("%Y-%m-%d"), {}).get(tema, []):
        n += 1
        dia -= timedelta(days=1)
    return n


def persistentes(casos, ruta_historial, hoy, errores):
    actuales = defaultdict(set)
    for c in casos.values():
        if c["tema"] in PERSISTENTES:
            actuales[c["tema"]].add(c["sujeto"])
    try:
        with open(ruta_historial, encoding="utf-8") as f:
            historial = json.load(f)
    except (OSError, ValueError):
        historial = {}
    historial[hoy.strftime("%Y-%m-%d")] = {t: sorted(s) for t, s in actuales.items()}
    limite = (hoy - timedelta(days=60)).strftime("%Y-%m-%d")
    historial = {k: v for k, v in historial.items() if k >= limite}
    try:
        os.makedirs(os.path.dirname(ruta_historial), exist_ok=True)
        tmp = ruta_historial + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(historial, f, sort_keys=True)
        os.replace(tmp, ruta_historial)
    except OSError as e:
        errores["archivos"].append("historial: %s" % e)
    salida = []
    for tema, sujetos in actuales.items():
        for s in sujetos:
            salida.append({"tema": tema, "sujeto": s,
                           "dias_seguidos": dias_seguidos(historial, tema, s, hoy)})
    salida.sort(key=lambda p: (-p["dias_seguidos"], p["tema"], p["sujeto"]))
    return salida


def fmt(ts):
    return ts.strftime("%Y-%m-%d %H:%M") if ts else None


def top(counter, n=3):
    return [k for k, _ in counter.most_common(n)]


def construir(alertas, ahora, desde, ruta_historial, errores):
    r = resumir(alertas, ahora, desde)

    casos = sorted(r["casos"].values(), key=lambda c: (-c["nivel"], -c["n"], c["sujeto"]))
    pers = persistentes(r["casos"], ruta_historial, ahora, errores)
    casos_out = [{
        "regla": c["regla"], "nivel": c["nivel"], "tema": c["tema"],
        "descripcion": c["descripcion"], "sujeto": c["sujeto"], "zona": c["zona"],
        "n": c["n"], "primera": fmt(c["primera"]), "ultima": fmt(c["ultima"]),
        "ejemplos": top(c["_ej"]),
    } for c in casos[:MAX_CASOS]]

    lateral = sorted(
        ({"sujeto": ip, "zona": v["zona"], "destinos": len(v["destinos"]),
          "puertos": top(v["puertos"], 5)}
         for ip, v in r["lateral"].items() if len(v["destinos"]) >= LATERAL_MIN),
        key=lambda x: -x["destinos"])

    def peso(item):
        e = item[1]
        return (-e["accionables"], -sum(t["n"] for t in e["temas"].values()))

    por_ip = {}
    for ip, e in sorted(r["por_ip"].items(), key=peso):
        if not (e["servidor"] or e["accionables"]):
            continue
        if len(por_ip) >= MAX_POR_IP:
            break
        por_ip[ip] = {
            "zona": e["zona"], "servidor": e["servidor"], "accionables": e["accionables"],
            "temas": {t: {"n": v["n"], "acc": v["acc"], "reglas": dict(v["reglas"]),
                          "primera": fmt(v["primera"]), "ultima": fmt(v["ultima"]),
                          "ejemplos": top(v["_ej"])}
                      for t, v in e["temas"].items()},
        }

    ultimo = r["salud"]["ultimo_evento_fw"]
    # max(0, ...): el reloj del agente puede ir unos segundos adelantado
    minutos = max(0, int((ahora - ultimo).total_seconds() // 60)) if ultimo else None
    salud = {
        "ultimo_evento_fw": fmt(ultimo),
        "minutos_sin_eventos": minutos,
        "alertas_salud": r["salud"]["alertas_salud"],
        "ejemplos_salud": r["salud"]["ejemplos_salud"],
        "ok": minutos is not None and minutos <= MIN_SIN_EVENTOS
              and r["salud"]["alertas_salud"] == 0,
    }

    return {
        "version": "v6.1",
        "generado": fmt(ahora), "desde": fmt(desde), "horas": HORAS,
        "total": r["total"], "accionables": r["accionables"], "telemetria": r["telemetria"],
        "errores": errores,
        "casos": casos_out, "casos_total": len(casos),
        "persistentes": pers, "lateral": lateral[:30],
        "por_ip": por_ip, "salud": salud,
    }


def main(argv):
    if len(argv) > 1:
        print("uso: fw_resumen.py (sin argumentos)", file=sys.stderr)
        return 2
    try:
        os.nice(10)  # no competir con wazuh-analysisd
    except OSError:
        pass
    ahora = datetime.now()
    desde = ahora - timedelta(hours=HORAS)
    errores = {"lineas_malas": 0, "archivos": []}
    rutas = archivos(ahora)
    if not rutas:
        errores["archivos"].append("no hay archivos de alertas en %s" % ALERTS_DIR)
    resultado = construir(leer(rutas, desde, errores), ahora, desde, HISTORIAL, errores)
    json.dump(resultado, sys.stdout, ensure_ascii=False, separators=(",", ":"))
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
