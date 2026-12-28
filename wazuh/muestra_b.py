#!/usr/bin/env python3
"""Muestra anonimizada de alerts.json del clúster de agentes: conteos y 1 ejemplo por regla.

Uso (como root): python3 muestra_b.py [ruta_alerts.json] > /tmp/muestra_b.json
Solo lee. Oculta usuarios, vacía alertas de leakwatch y recorta textos.
"""
import json
import re
import sys
from collections import Counter, defaultdict

RUTA = sys.argv[1] if len(sys.argv) > 1 else "/var/ossec/logs/alerts/alerts.json"
NIVEL_EJEMPLO = 5          # ejemplos solo para reglas de este nivel o más
LEAKWATCH = {str(i) for i in range(100500, 100510)}

OCULTAR_LOG = [
    re.compile(r"((?:for|by|user|USER|ruser|logname|uid|acct|account|login)[=: ]+(?:invalid user |illegal user |user )?)"
               r"(\"[^\"]*\"|'[^']*'|[^\s,;)]+)"),
    re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"),                       # correos
    re.compile(r"((?:pass(?:word)?|pwd|token|secret|key)[=: ]+)\S+", re.I),
    re.compile(r"(sudo:\s+)(\S+)(\s+:)"),                          # sudo: usuario : TTY=
    re.compile(r"(\(to \S+\)\s+)(\S+)"),                          # su: (to root) usuario
    re.compile(r"(/home/|/sudoers\.d/|/var/spool/cron/crontabs/)([^/\s'\"]+)"),
]
CLAVES_PRIVADAS = re.compile(r"user|uname|login|acct|owner|password|pwd|token|secret|email", re.I)


def ocultar_texto(s):
    s = OCULTAR_LOG[0].sub(r"\1***", s)
    s = OCULTAR_LOG[1].sub("***@***", s)
    s = OCULTAR_LOG[2].sub(r"\1***", s)
    s = OCULTAR_LOG[3].sub(r"\1***\3", s)
    s = OCULTAR_LOG[4].sub(r"\1***", s)
    s = OCULTAR_LOG[5].sub(r"\1***", s)
    return s[:300]


def limpiar(v, clave=""):
    if CLAVES_PRIVADAS.search(clave):
        return "***"
    if isinstance(v, dict):
        return {k: limpiar(x, k) for k, x in v.items()}
    if isinstance(v, list):
        return [limpiar(x, clave) for x in v[:5]]
    if isinstance(v, str):
        return ocultar_texto(v)
    return v


def solo_claves(v):
    if isinstance(v, dict):
        return {k: solo_claves(x) for k, x in v.items()}
    return "<omitido>"


conteo = Counter()
niveles = {}
descripciones = {}
agentes_por_regla = defaultdict(set)
grupos = Counter()
ejemplos = {}
nombres_agente = {}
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
        agente = a.get("agent", {})
        conteo[rid] += 1
        niveles[rid] = regla.get("level")
        descripciones[rid] = ocultar_texto(regla.get("description", ""))[:150]
        agentes_por_regla[rid].add(agente.get("id"))
        for g in regla.get("groups", []):
            grupos[g] += 1
        if len(nombres_agente) < 40 and agente.get("id") not in nombres_agente:
            nombres_agente[agente.get("id")] = {"name": agente.get("name"), "ip": agente.get("ip")}
        if rid not in ejemplos and (regla.get("level") or 0) >= NIVEL_EJEMPLO:
            fuga = rid in LEAKWATCH or "leakwatch" in regla.get("groups", [])
            ejemplos[rid] = {
                "timestamp": a.get("timestamp"),
                "rule": {k: regla.get(k) for k in ("id", "level", "description", "groups", "frequency")},
                "agent": {k: agente.get(k) for k in ("id", "name", "ip")},
                "decoder": a.get("decoder"),
                "location": a.get("location"),
                "data": solo_claves(a.get("data", {})) if fuga else limpiar(a.get("data", {})),
                "syscheck": solo_claves(a.get("syscheck", {})) if fuga else limpiar(a.get("syscheck", {})),
                "full_log": "<omitido: leakwatch>" if fuga else ocultar_texto(a.get("full_log", "")),
                "claves_raiz": sorted(a.keys()),
            }

json.dump({
    "archivo": RUTA,
    "total": sum(conteo.values()),
    "lineas_malas": lineas_malas,
    "agentes_distintos": len({x for s in agentes_por_regla.values() for x in s}),
    "por_regla": [
        {"id": r, "nivel": niveles[r], "n": n, "agentes": len(agentes_por_regla[r]),
         "descripcion": descripciones[r]}
        for r, n in conteo.most_common()
    ],
    "grupos": dict(grupos.most_common(60)),
    "nombres_agente": nombres_agente,
    "ejemplos": ejemplos,
}, sys.stdout, ensure_ascii=False, indent=1)
print()
