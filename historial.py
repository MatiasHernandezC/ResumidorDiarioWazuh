"""Historial diario de señales por IP: convierte la foto del día en evolución.

Cada corrida guarda, por IP, las señales relevantes (después de aplicar las excepciones):
- fw:<tema>     tema del firewall con alertas accionables,
- b:<categoria> categoría grave del agente,
- p:<patrón>    patrón fuerte del cruce,
cada una con su etapa de la Cyber Kill Chain. Con eso cada hallazgo de hoy queda como:
- nuevo        no se vio en los últimos DIAS días,
- persistente  también estaba en la corrida anterior (con días seguidos),
- recurrente   se vio antes, pero no en la corrida anterior,
- resuelto     estaba en la corrida anterior y hoy no.
Y un servidor está "escalando" si hoy alcanza una etapa ≥ 5 mayor que la máxima de su historial.
"""
import logging
import sqlite3
from datetime import date, datetime, timedelta
from typing import Optional

import cruce as _cruce
import sitio

DIAS = 30            # ventana de comparación
RETENCION = 120      # días que se guardan
ETAPA_MIN_ESCALADA = 5
MIN_ACC_FIRME = 3    # una señal del firewall cuenta para escalar con 3+ alertas accionables


def firme(fuente: str, n) -> bool:
    """Señal que basta para declarar una escalada: agente, patrón, o firewall con varias alertas."""
    return fuente in ("b", "p") or (n is not None and n >= MIN_ACC_FIRME)

# Etapa de la Kill Chain (1-7) de cada señal. Solo señales con valor de seguimiento:
# ni "ataque recibido" ni categorías ruidosas del agente (web_exito, puertos, archivos).
ETAPA_FW = {"exposicion": 3, "intrusion": 4, "malware": 6, "salida": 6, "acceso_remoto": 6,
            "explotacion": 7, "ips_origen": 7, "lateral": 7, "mineria": 7}
ETAPA_B = {"wp_login": 3, "webshell": 5, "persistencia": 5, "usuarios": 5, "ransomware": 7, "fuga": 7}

ESQUEMA = """
CREATE TABLE IF NOT EXISTS senales (
    fecha  TEXT NOT NULL,
    ip     TEXT NOT NULL,
    fuente TEXT NOT NULL,      -- fw | b | p
    clave  TEXT NOT NULL,      -- tema, categoría o id de patrón
    etapa  INTEGER NOT NULL,
    n      INTEGER,            -- fw: alertas accionables; b: alertas; p: vacío
    zona   TEXT,
    tipo   TEXT,               -- servidor | usuario
    agente INTEGER,            -- 1 con agente, 0 sin agente, NULL desconocido
    detalle TEXT,              -- fw: hasta 3 ejemplos (destinos, orígenes) para cruzar entre servidores
    PRIMARY KEY (fecha, ip, fuente, clave)
);
CREATE INDEX IF NOT EXISTS senales_ip ON senales (ip, fecha);
CREATE TABLE IF NOT EXISTS metricas (
    fecha TEXT NOT NULL,
    clave TEXT NOT NULL,
    valor REAL,
    PRIMARY KEY (fecha, clave)
);
"""


def _fecha(fw: Optional[dict]) -> str:
    g = str((fw or {}).get("generado") or "")[:10]
    try:
        return datetime.strptime(g, "%Y-%m-%d").date().isoformat()
    except ValueError:
        return date.today().isoformat()


def senales_del_dia(fw: dict, b: dict, c: dict) -> list:
    """[(ip, fuente, clave, etapa, n)] a partir de los resúmenes ya filtrados y del cruce."""
    por_ip = (fw or {}).get("por_ip") or {}
    agentes = (b or {}).get("agentes") or {}
    sin_agente = {x["ip"] for x in ((c or {}).get("cobertura") or {}).get("sin_agente", [])}

    def meta(ip):
        e = por_ip.get(ip) or {}
        con_agente = 1 if ip in agentes else (0 if ip in sin_agente else None)
        tipo = tipo_de(ip, e.get("servidor") if e else (True if ip in agentes else None))
        return e.get("zona"), tipo, con_agente

    filas = []
    for ip, e in por_ip.items():
        for tema, t in (e.get("temas") or {}).items():
            if tema in ETAPA_FW and (t.get("acc") or 0) > 0 and _cruce._tema_util(tema, t):
                detalle = " | ".join(str(x) for x in t.get("ejemplos", [])[:3])[:300] or None
                filas.append((ip, "fw", tema, ETAPA_FW[tema], t.get("acc"), *meta(ip), detalle))
    for ip, a in agentes.items():
        cuenta = {}
        for al in a.get("alertas", []):
            if al.get("cat") in ETAPA_B:
                cuenta[al["cat"]] = cuenta.get(al["cat"], 0) + (al.get("n") or 1)
        filas += [(ip, "b", cat, ETAPA_B[cat], n, *meta(ip)) for cat, n in cuenta.items()]
    for s in (c or {}).get("servidores", []):
        if s.get("fuerte"):
            for p in s["patrones"]:
                etapas = _cruce.MAPEO.get(p["id"], ([], []))[0] or [5]
                filas.append((s["ip"], "p", p["id"], max(etapas), None, *meta(s["ip"])))
    return filas


def _conectar(ruta: str) -> sqlite3.Connection:
    con = sqlite3.connect(ruta, timeout=30)
    con.executescript(ESQUEMA)
    columnas = {r[1] for r in con.execute("PRAGMA table_info(senales)")}
    for col, tipo in (("zona", "TEXT"), ("tipo", "TEXT"), ("agente", "INTEGER"), ("detalle", "TEXT")):
        if col not in columnas:                       # bases creadas antes de estas columnas
            con.execute(f"ALTER TABLE senales ADD COLUMN {col} {tipo}")
    return con


def tipo_de(ip: str, servidor_fw: Optional[bool] = None) -> str:
    """'usuario' solo para WiFi/VPN (sitio.redes_usuarios); toda otra IP institucional cuenta como servidor
    aunque el firewall no la marque así (backbone, redes de gestión: equipos de la institución)."""
    if servidor_fw:
        return "servidor"
    return "usuario" if sitio.es_usuario(ip) else "servidor"


def guardar(ruta: str, fecha: str, filas: list) -> None:
    """Reemplaza las señales de la fecha (una corrida repetida el mismo día no duplica)."""
    con = _conectar(ruta)
    with con:
        con.execute("DELETE FROM senales WHERE fecha = ?", (fecha,))
        con.executemany("INSERT OR REPLACE INTO senales (fecha, ip, fuente, clave, etapa, n, zona, tipo, agente, "
                        "detalle) VALUES (?,?,?,?,?,?,?,?,?,?)",
                        [(fecha, *f, *([None] * (9 - len(f)))) for f in filas])
        limite = (datetime.strptime(fecha, "%Y-%m-%d") - timedelta(days=RETENCION)).date().isoformat()
        con.execute("DELETE FROM senales WHERE fecha < ?", (limite,))
    con.close()


def metricas_del_dia(fw: dict, c: dict, ev: Optional[dict]) -> dict:
    """Números del día para las tendencias del resumen semanal."""
    m = {}
    if fw and not fw.get("error"):
        m["accionables_fw"] = fw.get("accionables")
        m["casos_fw"] = len(fw.get("casos", []))
    if c and not c.get("error"):
        cob = c.get("cobertura", {})
        m.update({"con_patron": c.get("con_patron"), "senal_debil": c.get("senal_debil"),
                  "cobertura_pct": cob.get("porcentaje"),
                  "sin_agente_con_accionables": cob.get("sin_agente_con_accionables")})
    if ev:
        for k in ("escalando", "nuevos", "persistentes", "resueltos"):
            m[k] = len(ev.get(k, []))
    return {k: v for k, v in m.items() if v is not None}


def guardar_metricas(ruta: str, fecha: str, metricas: dict) -> None:
    con = _conectar(ruta)
    with con:
        con.executemany("INSERT OR REPLACE INTO metricas VALUES (?,?,?)",
                        [(fecha, k, float(v)) for k, v in metricas.items()])
    con.close()


def _etiqueta(fuente: str, clave: str) -> str:
    from informe import TEMAS, CATEGORIAS_B
    if fuente == "fw":
        return TEMAS.get(clave, clave)
    if fuente == "b":
        return CATEGORIAS_B.get(clave, clave)
    nombre = next((p[2] for p in _cruce.PATRONES if p[0] == clave), "")
    return f"{clave} {nombre}".strip()


def evaluar(ruta: str, fecha: str, nombres: Optional[dict] = None) -> dict:
    """Compara la fecha con su historial. Devuelve la sección 'evolucion' del cruce."""
    nombres = nombres or {}
    con = _conectar(ruta)
    desde = (datetime.strptime(fecha, "%Y-%m-%d") - timedelta(days=DIAS)).date().isoformat()
    filas = con.execute("SELECT fecha, ip, fuente, clave, etapa, n FROM senales "
                        "WHERE fecha >= ? AND fecha <= ? ORDER BY fecha", (desde, fecha)).fetchall()
    con.close()
    corridas = sorted({f[0] for f in filas if f[0] < fecha}, reverse=True)   # fechas previas, recientes primero
    anterior = corridas[0] if corridas else None
    hist = {}                      # (ip, fuente, clave) -> set(fechas)
    etapas_previas = {}            # ip -> etapa máxima antes de hoy
    linea = {}                     # ip -> {fecha: [etiquetas]}
    for f, ip, fuente, clave, etapa, _n in filas:
        hist.setdefault((ip, fuente, clave), set()).add(f)
        if f < fecha:
            etapas_previas[ip] = max(etapas_previas.get(ip, 0), etapa)
        if fuente != "p":   # los patrones resumen señales que ya están en la línea
            linea.setdefault(ip, {}).setdefault(f, []).append((etapa, _etiqueta(fuente, clave)))
    hoy = {k: v for k, v in hist.items() if fecha in v}
    etapa_hoy = {}
    for f, ip, fuente, clave, etapa, n in filas:
        if f == fecha and firme(fuente, n):
            etapa_hoy[ip] = max(etapa_hoy.get(ip, 0), etapa)

    def item(k, fechas):
        ip, fuente, clave = k
        seguidos = 1
        for c_ in corridas:
            if c_ in fechas:
                seguidos += 1
            else:
                break
        return {"ip": ip, "nombre": ", ".join(nombres.get(ip, [])), "fuente": fuente, "clave": clave,
                "etiqueta": _etiqueta(fuente, clave), "desde": min(fechas),
                "dias": len(fechas), "seguidos": seguidos}

    nuevos, persistentes, recurrentes = [], [], []
    for k, fechas in hoy.items():
        previas = fechas - {fecha}
        it = item(k, fechas)
        if not previas:
            nuevos.append(it)
        elif anterior in previas:
            persistentes.append(it)
        else:
            recurrentes.append(it)
    resueltos = []
    if anterior:
        for k, fechas in hist.items():
            if anterior in fechas and fecha not in fechas and k[1] in ("fw", "p"):
                resueltos.append(item(k, fechas))

    escalando = []
    for ip, e_hoy in etapa_hoy.items():
        previa = etapas_previas.get(ip, 0)
        if e_hoy >= ETAPA_MIN_ESCALADA and previa >= 3 and e_hoy > previa:
            pasos = [{"fecha": f, "etapa": max(x[0] for x in v),
                      "senales": sorted({x[1] for x in v})} for f, v in sorted(linea.get(ip, {}).items())]
            escalando.append({"ip": ip, "nombre": ", ".join(nombres.get(ip, [])),
                              "etapa_antes": previa, "etapa_hoy": e_hoy, "linea": pasos})

    orden = (lambda x: (-x["seguidos"], -x["dias"], x["ip"]))
    return {
        "fecha": fecha, "corridas_previas": len(corridas), "anterior": anterior, "ventana_dias": DIAS,
        "escalando": sorted(escalando, key=lambda x: (-x["etapa_hoy"], x["ip"])),
        "nuevos": sorted(nuevos, key=lambda x: (x["fuente"] != "p", x["ip"])),
        "persistentes": sorted(persistentes, key=orden),
        "recurrentes": sorted(recurrentes, key=orden),
        "resueltos": sorted(resueltos, key=lambda x: x["ip"]),
    }


def actualizar(ruta: str, fw: dict, b: dict, c: dict) -> Optional[dict]:
    """Guarda las señales de hoy y devuelve la evolución. Nunca interrumpe el informe."""
    log = logging.getLogger("monitor")
    try:
        fecha = _fecha(fw)
        filas = senales_del_dia(fw, b, c)
        guardar(ruta, fecha, filas)
        nombres = {ip: a.get("nombres", []) for ip, a in ((b or {}).get("agentes") or {}).items()}
        ev = evaluar(ruta, fecha, nombres)
        guardar_metricas(ruta, fecha, metricas_del_dia(fw, c, ev))
        log.info(f"Historial: {len(filas)} señales; {len(ev['nuevos'])} nuevas, "
                 f"{len(ev['persistentes'])} persistentes, {len(ev['escalando'])} escalando, "
                 f"{len(ev['resueltos'])} resueltas ({ev['corridas_previas']} días previos)")
        return ev
    except Exception as e:
        log.error(f"Historial no disponible: {e}")
        return None
