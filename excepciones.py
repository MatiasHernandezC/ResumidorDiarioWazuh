"""Excepciones del cruce: falsos positivos conocidos, revisados por una persona.

Cada excepción quita evidencia ANTES de cruzar (un tema del firewall o alertas del agente
de un servidor). Reglas de diseño:
- Siempre acotada: una IP o red + al menos un tema, categoría o regla. No existe "ignorar todo".
- Siempre con motivo, autor y vencimiento. Las vencidas no se aplican y se avisan.
- Nada se esconde en silencio: el informe lista cada excepción y cuánto suprimió.
- Con "destino", un tema del firewall se suprime solo si TODOS sus ejemplos calzan.
- Determinista: sin IA. El archivo lo edita una persona (o, más adelante, la página interna).
"""
import copy
import ipaddress
import logging
import re
from datetime import date, datetime
from pathlib import Path
from typing import Optional

import yaml

CAMPOS = {"id", "ip", "tema", "categoria", "regla", "destino", "motivo", "autor", "creada", "vence"}
OBLIGATORIOS = ("id", "ip", "motivo", "autor", "vence")
MAX_DIAS = 366          # una excepción no puede durar más de un año
AVISO_DIAS = 14         # se avisa cuando faltan menos de 14 días para vencer


def _fecha(v) -> Optional[date]:
    if isinstance(v, datetime):
        return v.date()
    if isinstance(v, date):
        return v
    try:
        return datetime.strptime(str(v), "%Y-%m-%d").date()
    except (TypeError, ValueError):
        return None


def _lista(v) -> list:
    if v is None:
        return []
    return [str(x) for x in (v if isinstance(v, list) else [v])]


def _red(texto: str):
    try:
        return ipaddress.ip_network(str(texto), strict=False)
    except ValueError:
        return None


def validar(entrada: dict, hoy: date) -> tuple:
    """Devuelve (excepcion_normalizada | None, error | None)."""
    if not isinstance(entrada, dict):
        return None, "entrada que no es un diccionario"
    ident = str(entrada.get("id", "?"))
    extra = set(entrada) - CAMPOS
    if extra:
        return None, f"{ident}: campos desconocidos {sorted(extra)}"
    faltan = [c for c in OBLIGATORIOS if not entrada.get(c)]
    if faltan:
        return None, f"{ident}: faltan {faltan}"
    redes = [_red(x) for x in _lista(entrada["ip"])]
    if not redes or any(r is None for r in redes):
        return None, f"{ident}: 'ip' debe ser una IP o red válida"
    if any(r.prefixlen < 24 for r in redes if r.version == 4):
        return None, f"{ident}: la red es demasiado amplia (mínimo /24)"
    temas, cats, reglas = _lista(entrada.get("tema")), _lista(entrada.get("categoria")), _lista(entrada.get("regla"))
    if not (temas or cats or reglas):
        return None, f"{ident}: indica al menos 'tema', 'categoria' o 'regla' (no se permite ignorar todo)"
    destinos = _lista(entrada.get("destino"))
    if destinos and not temas:
        return None, f"{ident}: 'destino' solo aplica junto a 'tema' (firewall)"
    vence = _fecha(entrada["vence"])
    if vence is None:
        return None, f"{ident}: 'vence' debe ser AAAA-MM-DD"
    if (vence - hoy).days > MAX_DIAS:
        return None, f"{ident}: vence en más de {MAX_DIAS} días"
    return {
        "id": ident, "redes": redes, "temas": set(temas), "categorias": set(cats), "reglas": set(reglas),
        "destinos": destinos, "motivo": str(entrada["motivo"]), "autor": str(entrada["autor"]),
        "vence": vence, "suprimidos": 0, "ips": set(),
    }, None


def cargar(ruta: str, hoy: Optional[date] = None) -> dict:
    """Lee el archivo. Nunca lanza: los problemas quedan en 'errores' para el informe."""
    hoy = hoy or date.today()
    res = {"activas": [], "vencidas": [], "por_vencer": [], "errores": []}
    p = Path(ruta)
    if not p.exists():
        return res
    try:
        datos = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception as e:  # YAML mal formado: no se aplica ninguna, y se avisa
        res["errores"].append(f"no se pudo leer {p.name}: {e}")
        return res
    lista = datos.get("excepciones") if isinstance(datos, dict) else None
    r = cargar_desde(lista or [], hoy)
    r["errores"] = res["errores"] + r["errores"]
    return r


def cargar_desde(entradas: list, hoy: Optional[date] = None) -> dict:
    """Valida y clasifica una lista de excepciones (activas, por vencer, vencidas, errores)."""
    hoy = hoy or date.today()
    res = {"activas": [], "vencidas": [], "por_vencer": [], "errores": []}
    vistas = set()
    for entrada in entradas:
        exc, error = validar(entrada, hoy)
        if error:
            res["errores"].append(error)
            continue
        if exc["id"] in vistas:
            res["errores"].append(f"{exc['id']}: id repetido")
            continue
        vistas.add(exc["id"])
        if exc["vence"] < hoy:
            res["vencidas"].append(exc)
            continue
        if (exc["vence"] - hoy).days <= AVISO_DIAS:
            res["por_vencer"].append(exc)
        res["activas"].append(exc)
    return res


def _ip_en(ip: str, exc: dict) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in r for r in exc["redes"])


_RE_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _calza_destino(ejemplo: str, destinos: list) -> bool:
    """El ejemplo calza si alguna IP que contiene cae en una red de 'destino', o si contiene el texto."""
    texto = str(ejemplo)
    ips = []
    for m in _RE_IP.findall(texto):
        try:
            ips.append(ipaddress.ip_address(m))
        except ValueError:
            pass
    for d in destinos:
        red = _red(d)
        if red is not None:
            if any(ip in red for ip in ips):
                return True
        elif d.lower() in texto.lower():
            return True
    return False


def aplicar(fw: dict, b: dict, exc: dict) -> tuple:
    """Devuelve copias de (fw, b) sin la evidencia exceptuada; cuenta lo suprimido en cada excepción."""
    fw, b = copy.deepcopy(fw), copy.deepcopy(b)
    activas = exc.get("activas", [])
    for ip, e in (fw.get("por_ip") or {}).items():
        for x in activas:
            if not x["temas"] or not _ip_en(ip, x):
                continue
            for tema in list(e.get("temas", {})):
                t = e["temas"][tema]
                if tema not in x["temas"]:
                    continue
                ejemplos = t.get("ejemplos", [])
                if x["destinos"] and not (ejemplos and all(_calza_destino(j, x["destinos"]) for j in ejemplos)):
                    continue   # hay destinos que la excepción no cubre: se conserva
                e["accionables"] = max(0, (e.get("accionables") or 0) - (t.get("acc") or 0))
                del e["temas"][tema]
                x["suprimidos"] += t.get("n") or 1
                x["ips"].add(ip)
    for ip, a in (b.get("agentes") or {}).items():
        for x in activas:
            if not (x["categorias"] or x["reglas"]) or not _ip_en(ip, x):
                continue
            quedan = []
            for al in a.get("alertas", []):
                if al.get("cat") in x["categorias"] or str(al.get("regla")) in x["reglas"]:
                    x["suprimidos"] += al.get("n") or 1
                    x["ips"].add(ip)
                else:
                    quedan.append(al)
            a["alertas"] = quedan
            cats = {al.get("cat") for al in quedan}
            a["categorias"] = {c: n for c, n in (a.get("categorias") or {}).items() if c in cats}
    return fw, b


def resumen(exc: dict) -> dict:
    """Versión serializable para el informe."""
    def fila(x):
        return {"id": x["id"], "motivo": x["motivo"], "autor": x["autor"], "vence": str(x["vence"]),
                "suprimidos": x["suprimidos"], "ips": sorted(x["ips"])}
    return {"activas": [fila(x) for x in exc.get("activas", [])],
            "vencidas": [fila(x) for x in exc.get("vencidas", [])],
            "por_vencer": [fila(x) for x in exc.get("por_vencer", [])],
            "errores": list(exc.get("errores", []))}


def cruzar_con_excepciones(cruce_mod, fw: dict, b: dict, ruta: str, hoy: Optional[date] = None,
                           despues=None) -> dict:
    """Carga, aplica y cruza. Adjunta el resumen de excepciones al resultado.
    'despues(fw, b, c)' recibe los resúmenes ya filtrados (para el historial)."""
    exc = cargar(ruta, hoy)
    log = logging.getLogger("monitor")
    for err in exc["errores"]:
        log.error(f"Excepciones: {err}")
    if fw and not fw.get("error") and b and not b.get("error"):
        fw, b = aplicar(fw, b, exc)
    c = cruce_mod.cruzar(fw, b)
    c["excepciones"] = resumen(exc)
    if despues is not None and not c.get("error"):
        c["evolucion"] = despues(fw, b, c)
    total = sum(x["suprimidos"] for x in exc["activas"])
    log.info(f"Excepciones: {len(exc['activas'])} activas, {total} eventos suprimidos, "
             f"{len(exc['vencidas'])} vencidas, {len(exc['errores'])} con error")
    return c
