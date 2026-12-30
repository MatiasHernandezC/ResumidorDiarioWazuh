#!/usr/bin/env python3
"""Resumen de las alertas de agentes en el clúster Wazuh de agentes para cruzar con el firewall.

Se instala como /usr/local/sbin/b_resumen.py (root, 0755) y se ejecuta SIN
argumentos vía sudo desde ResumidorDiarioWazuh. Solo lee: alertas
(últimas 48 h) e inventario de agentes (global.db en modo solo lectura).

Imprime un JSON con:
  generado, desde, horas, leidas, relevantes, excluidas, errores
  agentes     por IP: nombres, categorías y alertas agrupadas por regla
              (nivel, descripción, n, primera, última, hasta 3 ejemplos)
  inventario  agentes registrados (id, nombre, ip, estado) para medir cobertura

Solo biblioteca estándar. Compatible con Python 3.10.
"""
import gzip
import functools
import ipaddress
import json
import os
import re
import sqlite3
import sys
from collections import Counter
from datetime import datetime, timedelta

ALERTS_DIR = "/var/ossec/logs/alerts"
GLOBAL_DB = "/var/ossec/queue/db/global.db"
HORAS = 48
NIVEL_MIN = 7
MAX_ALERTAS_IP = 15
MAX_SALIDA = 3_000_000          # bytes; si se pasa, se recortan ejemplos y agentes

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

# --- ruido conocido (sección 4 del documento de contexto) -------------------
RUIDO_REGLAS = {
    "31301", "31303", "31120", "31122", "31123", "31162", "31163",   # nginx / 500 / 503
    "2902", "2903", "2904",                                          # dpkg
    "19004", "19005", "19007",                                       # SCA
    "60602", "61061", "61102", "60702", "60775",                     # errores Windows
    "87924", "202",                                                  # docker die / cola 90 %
}
RUIDO_RUTAS = re.compile(r"^(/etc/letsencrypt/|/var/lib/docker/|/snap/|/var/cache/|/var/lib/snapd/)")
RUIDO_SNAP = re.compile(r"snap\.(lxd|certbot|core|snapd)|/snap/", re.I)
# equipos que generan la regla 40112 de forma legítima (p. ej. un SIEM que se autentica en los servidores)
IPS_IGNORAR_40112 = set(_S.get("ips_ignorar_40112", []))

# --- reglas de nivel bajo que igual interesan ------------------------------
BAJO_INTERES = {"554", "5715"}
RUTA_WEB_TMP = re.compile(r"(/var/www/|/srv/|public_html|/htdocs/|/uploads/|^/tmp/|^/dev/shm/|^/var/tmp/)")

# --- categorías ------------------------------------------------------------
CAT_REGLA = {}
for _ids, _cat in [
    ("100200 100201 100202 100210 100613 100620 100621 100623 100624 100625", "webshell"),
    ("100622", "codigo_expuesto"),
    ("100254", "web_exito"),
    ("100626", "wp_login"),
    ("100220 100221 100222 100223 100600 100601 100602 100603 100604 100610 100611 100612",
     "persistencia"),
    ("100252 100253 5902 5901 5904", "usuarios"),
    ("100230 100231 100240 100241 100242 100250", "ransomware"),
    ("100251 100346", "sabotaje"),
    ("100501 100502 100503 100504 100505 100506", "fuga"),
    ("533", "puertos"),
    ("550 553 554", "archivos"),
    ("5715 40112 2502", "login"),
    ("510 521", "rootcheck"),
    ("100330", "vulnerabilidad"),
    ("100332 531 1007", "recursos"),
    ("203 100334", "salud_agente"),
]:
    for _i in _ids.split():
        CAT_REGLA[_i] = _cat
CAT_GRUPO = [("leakwatch", "fuga"), ("suricata", "ids"), ("webshell", "webshell"),
             ("web", "web_ataque"), ("attack", "web_ataque"), ("appsec", "web_ataque"),
             ("syscheck", "archivos"), ("authentication_success", "login")]
SIN_TEXTO = {"fuga"}

# --- reglas propias de la organización (configurar.py -> /etc/resumidor_wazuh.json) ---------
# categorias_regla: {"ID": "categoria"}; categorias_grupo: [["grupo", "categoria"]] (con prioridad);
# ignorar_reglas: IDs que se tratan como ruido; nivel_min: nivel mínimo de alerta a considerar.
CAT_REGLA.update({str(k): str(v) for k, v in (_S.get("categorias_regla") or {}).items()})
CAT_GRUPO = [(str(g), str(c)) for g, c in (_S.get("categorias_grupo") or [])] + CAT_GRUPO
RUIDO_REGLAS |= {str(x) for x in _S.get("ignorar_reglas") or []}
NIVEL_MIN = int(_S.get("nivel_min") or NIVEL_MIN)

RE_NIVEL = re.compile(r'"rule":\s*\{"level":\s*(\d+)')
RE_ID = re.compile(r'"id":\s*"(\d+)"')
RE_IP = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

OCULTAR = [
    (re.compile(r"((?:for|by|user|USER|ruser|logname|acct|account|login)[=: ]+"
                r"(?:invalid user |illegal user |user )?)(\"[^\"]*\"|'[^']*'|[^\s,;)]+)"), r"\1***"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "***@***"),
    (re.compile(r"((?:pass(?:word)?|pwd|token|secret)[=: ]+)\S+", re.I), r"\1***"),
    (re.compile(r"(sudo:\s+)(\S+)(\s+:)"), r"\1***\3"),
    (re.compile(r"(\(to \S+\)\s+)(\S+)"), r"\1***"),
    (re.compile(r"(/home/|/sudoers\.d/|/var/spool/cron/crontabs/)([^/\s'\"]+)"), r"\1***"),
    (re.compile(r"(?<![\d.])\d{1,2}\.?\d{3}\.?\d{3}-[\dkK](?![\w])"), "***RUT***"),
    (re.compile(r"(User:\s*\\?)[^\s-]+(?=\s)"), r"\1***"),
]


def ocultar(texto, largo=240):
    s = texto or ""
    for patron, reemplazo in OCULTAR:
        s = patron.sub(reemplazo, s)
    return s[:largo]


def parse_ts(ts):
    try:
        return datetime.strptime(ts[:23], "%Y-%m-%dT%H:%M:%S.%f")
    except (TypeError, ValueError):
        return None


def fmt(ts):
    return ts.strftime("%Y-%m-%d %H:%M") if ts else None


def es_interna(ip):
    return es_propia(ip)


def es_externa(ip):
    if not (isinstance(ip, str) and RE_IP.match(ip)):
        return False
    a, b = (int(x) for x in ip.split(".")[:2])
    return not (es_propia(ip) or a == 10 or a == 127 or (a == 172 and 16 <= b <= 31)
                or (a == 192 and b == 168))


def archivos(ahora, alerts_dir=ALERTS_DIR):
    rutas = []
    for d in (2, 1):
        dia = ahora - timedelta(days=d)
        rutas.append(os.path.join(alerts_dir, str(dia.year), MESES[dia.month - 1],
                                  "ossec-alerts-%02d.json.gz" % dia.day))
    rutas.append(os.path.join(alerts_dir, "alerts.json"))
    return [r for r in rutas if os.path.exists(r)]


def categoria(rid, grupos):
    if rid in CAT_REGLA:
        return CAT_REGLA[rid]
    for g, cat in CAT_GRUPO:
        if g in grupos:
            return cat
    return "otro"


def puertos_nuevos(full_log):
    """533: líneas de 'netstat' presentes ahora y no antes."""
    if "Previous output:" not in full_log:
        return []
    actual, previo = full_log.split("Previous output:", 1)
    def lineas(txt):
        return {l.strip() for l in txt.splitlines()
                if l.strip().startswith(("tcp", "udp"))}
    return sorted(lineas(actual) - lineas(previo))[:3]


def es_ruido(rid, cat, a):
    """Filtros que necesitan la alerta completa."""
    sc = a.get("syscheck") or {}
    ruta = sc.get("path", "") or ""
    log = a.get("full_log", "") or ""
    if rid == "100222" and RUIDO_SNAP.search(ruta or log):
        return True
    if cat == "rootcheck" and ("/var/lib/docker/" in log or "NTFS Alternate data stream" in log):
        return True
    if cat == "archivos" and RUIDO_RUTAS.search(ruta):
        return True
    if rid == "554" and not RUTA_WEB_TMP.search(ruta):
        return True
    data = a.get("data") or {}
    if rid == "40112" and data.get("srcip") in IPS_IGNORAR_40112:
        return True
    if rid == "5715" and not es_externa(data.get("srcip")):
        return True
    return False


def sujetos(cat, a):
    """IPs a las que se atribuye la alerta: el agente, o la IP interna en IDS."""
    if cat == "ids":
        d = a.get("data") or {}
        ips = [ip for ip in (d.get("dest_ip"), d.get("src_ip"))
               if es_interna(ip) and not ip.endswith((".255", ".0"))]
        return ips[:2]
    ip = (a.get("agent") or {}).get("ip")
    return [ip] if ip and ip != "any" else []


def ejemplo(cat, rid, a):
    if cat in SIN_TEXTO:
        return "<contenido omitido>"
    d = a.get("data") or {}
    sc = a.get("syscheck") or {}
    if cat == "puertos":
        nuevos = puertos_nuevos(a.get("full_log", ""))
        return "nuevos: " + " | ".join(nuevos) if nuevos else "cambio de puertos"
    if sc.get("path"):
        return ocultar("%s %s" % (sc.get("event") or "", sc.get("path")), 200).strip()
    if d.get("url"):
        return ocultar("%s %s %s desde %s" % (d.get("protocol", ""), d.get("url", ""),
                                              d.get("id", ""), d.get("srcip", "?")), 200)
    if cat == "vulnerabilidad":
        v = d.get("vulnerability") or {}
        paquete = (v.get("package") or {}).get("name", "")
        return ocultar("%s %s" % (v.get("cve", ""), paquete), 200).strip() or "vulnerabilidad"
    if cat == "ids":
        return ocultar("%s -> %s:%s" % (d.get("src_ip", "?"), d.get("dest_ip", "?"),
                                        d.get("dest_port", "?")), 200)
    if d.get("srcip"):
        return ocultar("desde %s" % d.get("srcip"), 200)
    return ocultar((a.get("full_log") or "").replace("\n", " "), 200)


def leer(rutas, desde, errores, contadores):
    for ruta in rutas:
        abrir = gzip.open if ruta.endswith(".gz") else open
        try:
            with abrir(ruta, "rt", encoding="utf-8", errors="replace") as f:
                for linea in f:
                    contadores["leidas"] += 1
                    m = RE_NIVEL.search(linea)
                    mid = RE_ID.search(linea)
                    if m and mid:       # prefiltro barato; si el formato no calza, se parsea
                        nivel, rid = int(m.group(1)), mid.group(1)
                        if rid in RUIDO_REGLAS:
                            contadores["excluidas"][rid] += 1
                            continue
                        if nivel < NIVEL_MIN and rid not in BAJO_INTERES:
                            continue
                    else:
                        contadores["sin_prefiltro"] += 1
                    try:
                        a = json.loads(linea)
                    except ValueError:
                        errores["lineas_malas"] += 1
                        continue
                    regla = a.get("rule") or {}
                    if (regla.get("level") or 0) < NIVEL_MIN and str(regla.get("id")) not in BAJO_INTERES:
                        continue
                    if str(regla.get("id")) in RUIDO_REGLAS:
                        contadores["excluidas"][str(regla.get("id"))] += 1
                        continue
                    ts = parse_ts(a.get("timestamp"))
                    if ts is None or ts < desde:
                        continue
                    a["_ts"] = ts
                    yield a
        except OSError as e:
            errores["archivos"].append("%s: %s" % (ruta, e))


def inventario(ruta=GLOBAL_DB):
    try:
        con = sqlite3.connect("file:%s?mode=ro" % ruta, uri=True, timeout=5)
        try:
            filas = con.execute(
                "SELECT id, name, ip, register_ip, connection_status FROM agent WHERE id > 0").fetchall()
        finally:
            con.close()
    except sqlite3.Error as e:
        return None, str(e)
    salida = []
    for aid, nombre, ip, reg, estado in filas:
        salida.append({"id": "%03d" % aid if isinstance(aid, int) else aid, "nombre": nombre,
                       "ip": ip if ip and ip != "any" else (reg if reg and reg != "any" else None),
                       "estado": estado})
    return salida, None


def resumir(alertas, contadores):
    agentes = {}
    for a in alertas:
        regla = a.get("rule") or {}
        rid = str(regla.get("id"))
        grupos = regla.get("groups") or []
        cat = categoria(rid, grupos)
        if es_ruido(rid, cat, a):
            contadores["excluidas"]["%s (filtro)" % rid] += 1
            continue
        nivel = regla.get("level") or 0
        if cat == "otro" and nivel < 10:
            contadores["otros_bajos"] += 1
            continue
        contadores["relevantes"] += 1
        ts = a["_ts"]
        nombre = (a.get("agent") or {}).get("name")
        ej = ejemplo(cat, rid, a)
        for ip in sujetos(cat, a):
            e = agentes.get(ip)
            if e is None:
                e = agentes[ip] = {"nombres": set(), "nivel_max": 0, "n": 0,
                                   "categorias": Counter(), "_alertas": {}}
            if nombre and cat != "ids":
                e["nombres"].add(nombre)
            e["n"] += 1
            e["nivel_max"] = max(e["nivel_max"], nivel)
            e["categorias"][cat] += 1
            al = e["_alertas"].get(rid)
            if al is None:
                desc = regla.get("description", "")
                al = e["_alertas"][rid] = {
                    "regla": rid, "nivel": nivel, "cat": cat,
                    "descripcion": "Alerta de leakwatch" if cat in SIN_TEXTO else ocultar(desc, 200),
                    "n": 0, "primera": ts, "ultima": ts, "_ej": Counter()}
            al["n"] += 1
            al["primera"] = min(al["primera"], ts)
            al["ultima"] = max(al["ultima"], ts)
            al["_ej"][ej] += 1
    return agentes


def nuevos_contadores():
    return {"leidas": 0, "sin_prefiltro": 0, "relevantes": 0, "otros_bajos": 0, "excluidas": Counter()}


def construir(alertas, contadores, ahora, desde, inv, inv_error, errores):
    agentes = resumir(alertas, contadores)

    salida_ag = {}
    for ip, e in sorted(agentes.items(), key=lambda x: (-x[1]["nivel_max"], -x[1]["n"])):
        alertas_ip = sorted(e["_alertas"].values(), key=lambda x: (-x["nivel"], -x["n"]))
        salida_ag[ip] = {
            "nombres": sorted(e["nombres"])[:3], "nivel_max": e["nivel_max"], "n": e["n"],
            "categorias": dict(e["categorias"]),
            "alertas": [{"regla": x["regla"], "nivel": x["nivel"], "cat": x["cat"],
                         "descripcion": x["descripcion"], "n": x["n"],
                         "primera": fmt(x["primera"]), "ultima": fmt(x["ultima"]),
                         "ejemplos": [k for k, _ in x["_ej"].most_common(3)]}
                        for x in alertas_ip[:MAX_ALERTAS_IP]],
            "alertas_total": len(alertas_ip),
        }
    resultado = {
        "version": "1",
        "generado": fmt(ahora), "desde": fmt(desde), "horas": HORAS,
        "leidas": contadores["leidas"], "sin_prefiltro": contadores["sin_prefiltro"],
        "relevantes": contadores["relevantes"],
        "otros_bajos": contadores["otros_bajos"],
        "excluidas": dict(contadores["excluidas"].most_common(25)),
        "errores": dict(errores, inventario=inv_error),
        "agentes": salida_ag,
        "inventario": inv or [],
    }
    return recortar(resultado)


def recortar(r):
    """Respeta MAX_SALIDA: primero quita ejemplos, después agentes de menor nivel."""
    if len(json.dumps(r, ensure_ascii=False)) <= MAX_SALIDA:
        return r
    for e in r["agentes"].values():
        for al in e["alertas"]:
            al["ejemplos"] = al["ejemplos"][:1]
    while len(json.dumps(r, ensure_ascii=False)) > MAX_SALIDA and r["agentes"]:
        ultimo = list(r["agentes"])[-1]
        del r["agentes"][ultimo]
        r["recortado"] = True
    return r


def main(argv):
    if len(argv) > 1:
        print("uso: b_resumen.py (sin argumentos)", file=sys.stderr)
        return 2
    try:
        os.nice(10)
    except OSError:
        pass
    ahora = datetime.now()
    desde = ahora - timedelta(hours=HORAS)
    errores = {"lineas_malas": 0, "archivos": []}
    rutas = archivos(ahora)
    if not rutas:
        errores["archivos"].append("no hay archivos de alertas en %s" % ALERTS_DIR)
    inv, inv_error = inventario()
    contadores = nuevos_contadores()
    resultado = construir(leer(rutas, desde, errores, contadores), contadores,
                          ahora, desde, inv, inv_error, errores)
    json.dump(resultado, sys.stdout, ensure_ascii=False, separators=(",", ":"))
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
