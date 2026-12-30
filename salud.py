"""Salud de los servidores según los agentes Wazuh (no seguridad: disponibilidad).

Usa solo lo que ya entrega b_resumen.py (no cambia nada en el Wazuh de agentes):
- memoria agotada (OOM): el kernel mató un proceso para liberar memoria;
- disco lleno: el agente reporta una partición al 100 % o "file system full";
- agente perdiendo eventos: la cola del agente se llenó (hay huecos en el monitoreo);
- agentes desconectados desde el informe anterior: estaban activos y dejaron de reportar
  (servidor caído, agente detenido o alguien lo apagó: T1562.001).

Guarda una foto diaria en database/monitor.db para distinguir lo nuevo de lo que se repite.
"""
import logging
import re
import sqlite3
from datetime import datetime, timedelta
from typing import Optional

RETENCION = 120
VENTANA_HORAS = 24        # el resumen del B cubre 48 h: solo cuenta lo visto en las últimas 24 h

TIPOS = {
    "memoria": ("Memoria agotada", "El kernel mató procesos por falta de memoria."),
    "disco": ("Disco lleno", "Una partición se llenó: servicios y logs pueden dejar de escribir."),
    "eventos": ("Agente perdiendo eventos", "La cola del agente se llenó: hay huecos en el monitoreo."),
    "desconectado": ("Agente desconectado", "Estaba activo en el informe anterior y dejó de reportar."),
}
REGLAS = {"100332": "memoria", "531": "disco", "1007": "disco", "100151": "disco", "203": "eventos"}
_RE_PROCESO = re.compile(r"Killed process \d+ \(([^)]+)\)")
_RE_LOOP = re.compile(r"/dev/loop|squashfs|/snap/", re.I)   # imágenes snap: siempre al 100 %, no es un problema

ESQUEMA = """
CREATE TABLE IF NOT EXISTS salud (
    fecha TEXT NOT NULL, ip TEXT NOT NULL, clave TEXT NOT NULL, n INTEGER,
    PRIMARY KEY (fecha, ip, clave));
CREATE TABLE IF NOT EXISTS agentes_estado (
    fecha TEXT NOT NULL, id TEXT NOT NULL, nombre TEXT, ip TEXT, estado TEXT,
    PRIMARY KEY (fecha, id));
"""


def _hora(texto: str) -> Optional[datetime]:
    try:
        return datetime.strptime(str(texto)[:16], "%Y-%m-%d %H:%M")
    except ValueError:
        return None


def problemas(b: dict) -> list:
    """Problemas de salud vistos en las últimas VENTANA_HORAS, uno por (ip, tipo)."""
    generado = _hora((b or {}).get("generado", "")) or datetime.now()
    desde = generado - timedelta(hours=VENTANA_HORAS)
    out = {}
    for ip, a in ((b or {}).get("agentes") or {}).items():
        for al in a.get("alertas", []):
            clave = REGLAS.get(str(al.get("regla")))
            if not clave:
                continue
            ultima = _hora(al.get("ultima", ""))
            if ultima and ultima < desde:
                continue
            ejemplos = [str(x) for x in al.get("ejemplos", [])]
            if clave == "disco" and str(al.get("regla")) == "531" and ejemplos and all(_RE_LOOP.search(x) for x in ejemplos):
                continue
            x = out.setdefault((ip, clave), {"ip": ip, "clave": clave, "nombre": (a.get("nombres") or ["—"])[0],
                                             "n": 0, "ultima": "", "detalle": set()})
            x["n"] += int(al.get("n") or 0)
            x["ultima"] = max(x["ultima"], str(al.get("ultima", "")))
            if clave == "memoria":
                x["detalle"] |= {m.group(1) for s in ejemplos for m in _RE_PROCESO.finditer(s)}
    for x in out.values():
        x["detalle"] = ", ".join(sorted(x["detalle"]))
    return sorted(out.values(), key=lambda x: (list(TIPOS).index(x["clave"]), -x["n"], x["ip"]))


def calidad_datos(b: Optional[dict], fw: Optional[dict] = None) -> list:
    """Avisos si el resumen del Wazuh de agentes viene vacío, viejo o con errores (el informe quedaría incompleto)."""
    if b is None:
        return []
    if b.get("error"):
        return [f"Wazuh de agentes sin datos ({b['error']}): no hay cruce, cobertura ni salud de agentes"]
    avisos = []
    leidas = int(b.get("leidas") or 0)
    if leidas == 0:
        avisos.append(f"el Wazuh de agentes no leyó alertas en las últimas {b.get('horas', '?')} h (¿se detuvo el registro?)")
    malas = int((b.get("errores") or {}).get("lineas_malas") or 0)
    if leidas and malas > leidas * 0.01:
        avisos.append(f"el Wazuh de agentes tuvo {malas} líneas ilegibles de {leidas}")
    if (b.get("errores") or {}).get("inventario") or not b.get("inventario"):
        avisos.append("inventario de agentes no disponible: cobertura y desconexiones no son confiables")
    gb, gf = _hora(b.get("generado", "")), _hora((fw or {}).get("generado", ""))
    if gb and gf and abs((gf - gb).total_seconds()) > 3 * 3600:
        avisos.append(f"el resumen del Wazuh de agentes es de {b.get('generado')} y el del firewall de {fw.get('generado')}")
    return avisos


def _conectar(ruta: str) -> sqlite3.Connection:
    con = sqlite3.connect(ruta, timeout=30)
    con.executescript(ESQUEMA)
    return con


def _seguidos(con, fecha: str, ip: str, clave: str) -> int:
    """Días seguidos (incluido hoy) en que se vio el mismo problema, según los informes guardados."""
    fechas = [f for (f,) in con.execute("SELECT DISTINCT fecha FROM salud WHERE fecha <= ? "
                                        "ORDER BY fecha DESC", (fecha,))]
    vistos = {f for (f,) in con.execute("SELECT fecha FROM salud WHERE ip=? AND clave=?", (ip, clave))}
    n = 0
    for f in fechas:
        if f not in vistos:
            break
        n += 1
    return max(n, 1)


def resumir(b: dict, ruta: Optional[str] = None, guardar: bool = False) -> dict:
    """Problemas de hoy + agentes recién desconectados; con ruta, marca cuántos días seguidos lleva cada uno."""
    if not b or b.get("error"):
        return {"error": (b or {}).get("error", "sin datos del Wazuh de agentes"), "problemas": [],
                "desconectados_total": None}
    fecha = str(b.get("generado", ""))[:10] or datetime.now().date().isoformat()
    lista = problemas(b)
    inventario = [x for x in b.get("inventario", []) or [] if x.get("id") not in (None, "000")]
    total_desc = sum(1 for x in inventario if x.get("estado") != "active")
    res = {"fecha": fecha, "problemas": lista, "desconectados_total": total_desc, "con_historial": False}
    if not ruta:
        return res
    try:
        con = _conectar(ruta)
        with con:
            previa = con.execute("SELECT MAX(fecha) FROM agentes_estado WHERE fecha < ?", (fecha,)).fetchone()[0]
            if previa:
                antes = {i: e for i, e in con.execute("SELECT id, estado FROM agentes_estado WHERE fecha=?", (previa,))}
                for x in inventario:
                    if antes.get(x["id"]) == "active" and x.get("estado") != "active":
                        lista.append({"ip": x.get("ip") or "—", "clave": "desconectado", "nombre": x.get("nombre") or "—",
                                      "n": 1, "ultima": "", "detalle": x.get("estado", "")})
            if guardar:
                con.execute("DELETE FROM salud WHERE fecha=?", (fecha,))
                con.executemany("INSERT OR REPLACE INTO salud VALUES (?,?,?,?)",
                                [(fecha, x["ip"], x["clave"], x["n"]) for x in lista])
                con.execute("DELETE FROM agentes_estado WHERE fecha=?", (fecha,))
                con.executemany("INSERT OR REPLACE INTO agentes_estado VALUES (?,?,?,?,?)",
                                [(fecha, x["id"], x.get("nombre"), x.get("ip"), x.get("estado")) for x in inventario])
                limite = (datetime.strptime(fecha, "%Y-%m-%d") - timedelta(days=RETENCION)).date().isoformat()
                con.execute("DELETE FROM salud WHERE fecha < ?", (limite,))
                con.execute("DELETE FROM agentes_estado WHERE fecha < ?", (limite,))
            for x in lista:
                x["seguidos"] = _seguidos(con, fecha, x["ip"], x["clave"]) if guardar else 1
        con.close()
        res["con_historial"] = bool(previa)
    except Exception as e:                                   # la salud nunca interrumpe el informe
        logging.getLogger("monitor").error(f"Salud: historial no disponible: {e}")
    return res
