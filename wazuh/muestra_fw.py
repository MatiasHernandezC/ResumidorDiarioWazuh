#!/usr/bin/env python3
"""Saca una muestra anonimizada de alerts.json del clúster del firewall: 1 ejemplo por regla.

Uso (como root): python3 muestra_fw.py [ruta_alerts.json] > /tmp/muestra_fw.json
Solo lee. Oculta campos de usuario (VPN) y recorta textos largos.
"""
import json
import re
import sys
from collections import Counter

RUTA = sys.argv[1] if len(sys.argv) > 1 else "/var/ossec/logs/alerts/alerts.json"
OCULTAR = re.compile(r'((?:user|unauthuser|xauthuser|dstuser|srcuser|login)=)("[^"]*"|\S+)', re.I)


def limpiar(valor):
    if isinstance(valor, dict):
        return {k: ("***" if "user" in k.lower() or k.lower() == "login" else limpiar(v))
                for k, v in valor.items()}
    if isinstance(valor, list):
        return [limpiar(v) for v in valor[:5]]
    if isinstance(valor, str):
        return OCULTAR.sub(r"\1***", valor)[:400]
    return valor


conteo = Counter()
ejemplos = {}
grupos = Counter()
agentes = Counter()
lineas_malas = 0

with open(RUTA, encoding="utf-8", errors="replace") as f:
    for linea in f:
        try:
            a = json.loads(linea)
        except ValueError:
            lineas_malas += 1
            continue
        regla = a.get("rule", {})
        rid = str(regla.get("id"))
        conteo[rid] += 1
        for g in regla.get("groups", []):
            grupos[g] += 1
        agentes[a.get("agent", {}).get("id", "?")] += 1
        if rid not in ejemplos:
            ejemplos[rid] = {
                "timestamp": a.get("timestamp"),
                "rule": {k: regla.get(k) for k in ("id", "level", "description", "groups", "frequency", "firedtimes")},
                "agent": a.get("agent"),
                "decoder": a.get("decoder"),
                "data": limpiar(a.get("data", {})),
                "full_log": limpiar(a.get("full_log", "")),
                "claves_raiz": sorted(a.keys()),
            }

json.dump({
    "archivo": RUTA,
    "total": sum(conteo.values()),
    "lineas_malas": lineas_malas,
    "por_regla": dict(conteo.most_common()),
    "grupos": dict(grupos.most_common()),
    "agentes": dict(agentes),
    "ejemplos": ejemplos,
}, sys.stdout, ensure_ascii=False, indent=1)
print()
