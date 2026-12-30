"""Combina los resúmenes de agentes (b_resumen.py) de varios nodos de un mismo clúster Wazuh.

En un clúster Wazuh cada nodo (master y workers) escribe en su propio alerts.json las alertas
de los agentes conectados a él. Para ver todo, b_resumen.py se ejecuta en cada nodo y aquí se
juntan los resultados, como si vinieran de un solo servidor.
"""
from collections import Counter

MAX_ALERTAS_IP = 15


def _fusionar_alertas(listas: list) -> list:
    por_regla = {}
    for alertas in listas:
        for a in alertas:
            x = por_regla.get(a["regla"])
            if x is None:
                por_regla[a["regla"]] = dict(a, ejemplos=list(a.get("ejemplos") or []))
                continue
            x["n"] = x.get("n", 0) + a.get("n", 0)
            x["nivel"] = max(x.get("nivel", 0), a.get("nivel", 0))
            if a.get("primera") and (not x.get("primera") or a["primera"] < x["primera"]):
                x["primera"] = a["primera"]
            if a.get("ultima") and (not x.get("ultima") or a["ultima"] > x["ultima"]):
                x["ultima"] = a["ultima"]
            x["ejemplos"] = list(dict.fromkeys(x["ejemplos"] + list(a.get("ejemplos") or [])))[:3]
    return sorted(por_regla.values(), key=lambda a: (-a.get("nivel", 0), -a.get("n", 0)))


def combinar_agentes(partes: list) -> dict:
    """partes: [(nombre_nodo, resumen)]. Devuelve un resumen con el mismo formato que b_resumen.py."""
    validos = [(n, r) for n, r in partes if r and not r.get("error")]
    fallidos = [(n, (r or {}).get("error", "sin respuesta")) for n, r in partes if not r or r.get("error")]
    if not validos:
        return {"error": "; ".join(f"{n}: {e}" for n, e in fallidos) or "sin nodos"}
    if len(partes) == 1:
        return validos[0][1]

    base = validos[0][1]
    r = {
        "version": base.get("version"),
        "generado": min(x.get("generado") or "" for _, x in validos) or base.get("generado"),
        "desde": min(x.get("desde") or "" for _, x in validos) or base.get("desde"),
        "horas": base.get("horas"),
        "nodos": [n for n, _ in validos],
    }
    for k in ("leidas", "sin_prefiltro", "relevantes", "otros_bajos"):
        r[k] = sum(int(x.get(k) or 0) for _, x in validos)
    excluidas = Counter()
    for _, x in validos:
        excluidas.update(x.get("excluidas") or {})
    r["excluidas"] = dict(excluidas.most_common(25))

    errores = {}
    for n, x in validos:
        for k, v in (x.get("errores") or {}).items():
            if v:
                errores[f"{n}: {k}"] = v
    for n, e in fallidos:
        errores[f"nodo {n}"] = e
    r["errores"] = errores

    agentes = {}
    for _, x in validos:
        for ip, a in (x.get("agentes") or {}).items():
            e = agentes.setdefault(ip, {"nombres": [], "nivel_max": 0, "n": 0, "categorias": Counter(),
                                        "_alertas": [], "alertas_total": 0})
            e["nombres"] = list(dict.fromkeys(e["nombres"] + list(a.get("nombres") or [])))
            e["nivel_max"] = max(e["nivel_max"], int(a.get("nivel_max") or 0))
            e["n"] += int(a.get("n") or 0)
            e["categorias"].update(a.get("categorias") or {})
            e["_alertas"].append(a.get("alertas") or [])
            e["alertas_total"] += int(a.get("alertas_total") or len(a.get("alertas") or []))
    salida = {}
    for ip, e in sorted(agentes.items(), key=lambda kv: (-kv[1]["nivel_max"], -kv[1]["n"])):
        alertas = _fusionar_alertas(e.pop("_alertas"))
        salida[ip] = dict(e, nombres=sorted(e["nombres"])[:3], categorias=dict(e["categorias"]),
                          alertas=alertas[:MAX_ALERTAS_IP], alertas_total=max(e["alertas_total"], len(alertas)))
    r["agentes"] = salida

    inventario = {}
    for _, x in validos:
        for a in x.get("inventario") or []:
            previo = inventario.get(a.get("id"))
            if previo is None or (previo.get("estado") != "active" and a.get("estado") == "active"):
                inventario[a.get("id")] = a
    r["inventario"] = sorted(inventario.values(), key=lambda a: str(a.get("id")))
    return r
