"""Resumen semanal: tendencias, pendientes, escaladas y MITRE ATT&CK de la semana.

Se arma SOLO con el historial local (database/monitor.db): no consulta los clusters.
Separa SERVIDORES (lo que la unidad corrige) de EQUIPOS DE USUARIOS (WiFi/VPN: se informan
resumidos). Preguntas que responde:
1. En pocas palabras: ¿cómo fue la semana?                  (3-4 frases para jefatura)
2. ¿Mejor o peor que la anterior?                           (comparación)
3. ¿Qué sigue abierto y desde cuándo?                       (pendientes por antigüedad)
4. ¿Algún servidor avanzó en la Kill Chain?                 (escaladas, solo con señales firmes)
5. ¿Qué dejó de verse?                                      (ausentes 2 corridas seguidas)
6. ¿Dónde faltan agentes?                                   (servidores sin agente con alertas)
7. ¿Qué técnicas de ATT&CK hubo?                            (acumulado de la semana)
"""
import ipaddress
import re
from datetime import datetime, timedelta
from html import escape as e
from typing import Optional

import cruce as _cruce
import historial
import informe

# Técnica ATT&CK de cada señal (lo que la señal permite afirmar, no más).
TECNICA_SENAL = {
    ("fw", "exposicion"): "T1133", ("fw", "intrusion"): "T1190", ("fw", "malware"): "T1189",
    ("fw", "salida"): "T1571", ("fw", "acceso_remoto"): "T1219", ("fw", "explotacion"): "T1210",
    ("fw", "ips_origen"): "T1210", ("fw", "lateral"): "T1021", ("fw", "mineria"): "T1496",
    ("b", "wp_login"): "T1078", ("b", "webshell"): "T1505.003", ("b", "persistencia"): "T1053",
    ("b", "usuarios"): "T1136", ("b", "ransomware"): "T1486",
}
TECNICAS_EXTRA = {"T1189": ("Drive-by Compromise (intento bloqueado)", "Acceso inicial"),
                  "T1021": ("Remote Services", "Movimiento lateral")}
# Qué hacer con cada tipo de pendiente (una línea; el detalle lo decide quien revisa).
ACCION = {
    "exposicion": "Restringir en el firewall el acceso desde internet a ese servicio administrativo "
                  "(o limitarlo a IP conocidas).",
    "acceso_remoto": "Confirmar con el responsable si la herramienta está autorizada; si lo está, "
                     "documentarla como excepción.",
    "salida": "Identificar qué proceso abre la conexión y si el destino es conocido.",
    "mineria": "Aislar y revisar el equipo.",
    "malware": "Revisar el equipo: el firewall bloqueó una descarga maliciosa.",
    "explotacion": "Verificar si el servidor reenvía tráfico (proxy, envío de logs) o si está comprometido.",
    "ips_origen": "Verificar si el servidor reenvía tráfico (proxy, envío de logs) o si está comprometido.",
    "lateral": "Confirmar que el acceso administrativo interno está autorizado.",
    "intrusion": "Revisar el servidor: el IPS detectó un ataque que no bloqueó.",
    "webshell": "Revisar los archivos web nuevos o modificados.",
    "persistencia": "Revisar tareas programadas y servicios nuevos.",
    "usuarios": "Revisar cuentas y permisos creados o modificados.",
    "wp_login": "Confirmar el acceso con el administrador del sitio.",
}
_RE_DESTINO = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?(?:\s*\(([^)]+)\))?")

TACTICAS = ["Reconocimiento", "Acceso inicial", "Ejecución", "Persistencia", "Evasión de defensas",
            "Movimiento lateral", "Comando y control", "Impacto"]


def _dias(fin: str, n: int) -> list:
    f = datetime.strptime(fin, "%Y-%m-%d")
    return [(f - timedelta(days=i)).date().isoformat() for i in range(n - 1, -1, -1)]


def _dif(a: str, b: str) -> int:
    return (datetime.strptime(a, "%Y-%m-%d") - datetime.strptime(b, "%Y-%m-%d")).days


def _tecnica(tid: str) -> tuple:
    return _cruce.TECNICAS.get(tid) or TECNICAS_EXTRA.get(tid, (tid, "—"))


def _leer(ruta: str, desde: str, hasta: str) -> tuple:
    con = historial._conectar(ruta)
    filas = con.execute("SELECT fecha, ip, fuente, clave, etapa, n, zona, tipo, agente, detalle FROM senales "
                        "WHERE fecha >= ? AND fecha <= ?", (desde, hasta)).fetchall()
    met = {(f, k): v for f, k, v in con.execute(
        "SELECT fecha, clave, valor FROM metricas WHERE fecha >= ? AND fecha <= ?", (desde, hasta))}
    con.close()
    return filas, met


def _semana(filas: list, dias: list) -> dict:
    """Conjuntos de una semana a partir de las filas del historial (que incluyen días previos)."""
    vistos, info = {}, {}
    for f, ip, fu, cl, et, n, zona, tipo, agente, detalle in filas:
        k = (ip, fu, cl)
        vistos.setdefault(k, set()).add(f)
        i = info.setdefault(k, {"etapa": et, "zona": None, "tipo": None, "agente": None, "detalles": []})
        if detalle and f in dias:
            i["detalles"].append(detalle)
        i["zona"] = zona or i["zona"]
        i["tipo"] = tipo or i["tipo"] or historial.tipo_de(ip)
        if agente is not None:
            i["agente"] = agente if i["agente"] is None else min(i["agente"], agente)
    corridas = sorted({f for fs in vistos.values() for f in fs if f in dias})
    ultima = corridas[-1] if corridas else None
    penultima = corridas[-2] if len(corridas) > 1 else None
    en_semana = {k: fs for k, fs in vistos.items() if fs & set(dias)}

    def item(k):
        ip, fu, cl = k
        fs = vistos[k]
        return dict(info[k], ip=ip, fuente=fu, clave=cl, etiqueta=historial._etiqueta(fu, cl),
                    desde=min(fs), hasta=max(f for f in fs if f <= dias[-1]),
                    dias=len(fs & set(dias)))

    abiertas, resueltas, nuevas = [], [], []
    for k, fs in en_semana.items():
        if k[1] == "p":                       # los patrones resumen señales: no se listan aparte
            continue
        it = item(k)
        if ultima in fs:
            it["antiguedad"] = _dif(dias[-1], it["desde"]) + 1
            abiertas.append(it)
        elif penultima and penultima not in fs:   # ausente en las 2 últimas corridas
            it["duracion"] = _dif(it["hasta"], it["desde"]) + 1
            resueltas.append(it)
        if min(fs) >= dias[0]:
            nuevas.append(it)
    return {"corridas": corridas, "abiertas": abiertas, "resueltas": resueltas, "nuevas": nuevas,
            "en_semana": en_semana, "info": info}


def _servidores(items: list) -> list:
    return [x for x in items if x["tipo"] != "usuario"]


def _usuarios(items: list) -> list:
    return [x for x in items if x["tipo"] == "usuario"]


def _prom(met: dict, dias: list, clave: str, cierre: bool = False) -> Optional[float]:
    v = [met[(f, clave)] for f in dias if (f, clave) in met]
    if not v:
        return None
    return v[-1] if cierre else round(sum(v) / len(v), 1)


def datos(ruta: str, fin: str) -> dict:
    """Todo lo que necesita el resumen de la semana que termina en 'fin' (incluido)."""
    dias = _dias(fin, 7)
    previa = _dias(_dias(fin, 8)[0], 7)
    filas, met = _leer(ruta, _dias(previa[0], historial.DIAS + 1)[0], fin)
    s = _semana(filas, dias)
    sp = _semana([f for f in filas if f[0] <= previa[-1]], previa)

    def ips(items):
        return len({x["ip"] for x in items})

    def usuarios_graves(sem):
        return ips([x for x in _usuarios(sem["abiertas"] + sem["resueltas"]) if x["clave"] in ("mineria", "malware")])

    hay_previa = bool(sp["corridas"])
    indicadores = [
        ("Servidores con señales abiertas (al cierre)", ips(_servidores(s["abiertas"])),
         ips(_servidores(sp["abiertas"])) if hay_previa else None, True),
        ("Señales nuevas en servidores", len(_servidores(s["nuevas"])),
         len(_servidores(sp["nuevas"])) if hay_previa else None, True),
        ("Señales de servidores que dejaron de verse", len(_servidores(s["resueltas"])),
         len(_servidores(sp["resueltas"])) if hay_previa else None, False),
        ("Servidores con patrón fuerte (promedio diario)", _prom(met, dias, "con_patron"),
         _prom(met, previa, "con_patron"), True),
        ("Alertas accionables del firewall (promedio diario)", _prom(met, dias, "accionables_fw"),
         _prom(met, previa, "accionables_fw"), True),
        ("Cobertura de agentes % (al cierre)", _prom(met, dias, "cobertura_pct", True),
         _prom(met, previa, "cobertura_pct", True), False),
        ("Equipos de usuarios con minería o malware", usuarios_graves(s),
         usuarios_graves(sp) if hay_previa else None, True),
    ]

    escaladas = {}
    for f in s["corridas"]:
        for x in historial.evaluar(ruta, f).get("escalando", []):
            if historial.tipo_de(x["ip"]) == "usuario":
                continue
            if x["ip"] not in escaladas or x["etapa_hoy"] > escaladas[x["ip"]]["etapa_hoy"]:
                escaladas[x["ip"]] = dict(x, fecha=f)

    tecnicas = {}
    for (ip, fu, cl), fs in s["en_semana"].items():
        tid = TECNICA_SENAL.get((fu, cl))
        if tid and s["info"][(ip, fu, cl)]["tipo"] != "usuario":
            t = tecnicas.setdefault(tid, {"ips": set(), "dias": set()})
            t["ips"].add(ip)
            t["dias"] |= fs & set(dias)

    sin_agente = {}
    for (ip, fu, cl), fs in s["en_semana"].items():
        i = s["info"][(ip, fu, cl)]
        if i["agente"] == 0 and i["tipo"] != "usuario" and fu == "fw":
            x = sin_agente.setdefault(ip, {"ip": ip, "zona": i["zona"], "dias": set(), "senales": set()})
            x["dias"] |= fs & set(dias)
            x["senales"].add(historial._etiqueta(fu, cl))

    # Destinos externos compartidos: la misma red /24 contactada por 2+ servidores
    redes = {}
    for (ip, fu, cl), fs in s["en_semana"].items():
        i = s["info"][(ip, fu, cl)]
        if fu != "fw" or cl not in ("salida", "acceso_remoto", "mineria", "malware") or i["tipo"] == "usuario":
            continue
        for det in i["detalles"]:
            for m in _RE_DESTINO.finditer(det):
                try:
                    dst = ipaddress.ip_address(m.group(1))
                except ValueError:
                    continue
                if not dst.is_global:
                    continue
                red = str(ipaddress.ip_network(f"{dst}/24", strict=False))
                r = redes.setdefault(red, {"red": red, "servidores": set(), "puertos": set(), "pais": None,
                                           "senales": set()})
                r["servidores"].add(ip)
                r["senales"].add(historial._etiqueta(fu, cl))
                if m.group(2):
                    r["puertos"].add(m.group(2))
                r["pais"] = r["pais"] or m.group(3)
    compartidos = sorted((r for r in redes.values() if len(r["servidores"]) >= 2),
                         key=lambda r: (-len(r["servidores"]), r["red"]))

    usuarios = {}
    for x in _usuarios(s["abiertas"] + s["resueltas"]):
        usuarios.setdefault(x["etiqueta"], set()).add(x["ip"])

    return {
        "semana": (dias[0], dias[-1]), "previa": (previa[0], previa[-1]), "corridas": s["corridas"],
        "indicadores": indicadores,
        "abiertas": sorted(_servidores(s["abiertas"]), key=lambda x: (-x["antiguedad"], -x["dias"], -x["etapa"], x["ip"])),
        "resueltas": sorted(_servidores(s["resueltas"]), key=lambda x: (-x["duracion"], x["ip"])),
        "nuevas": _servidores(s["nuevas"]),
        "escaladas": sorted(escaladas.values(), key=lambda x: (-x["etapa_hoy"], x["ip"])),
        "tecnicas": tecnicas,
        "sin_agente": sorted(sin_agente.values(), key=lambda x: (-len(x["dias"]), x["ip"])),
        "compartidos": compartidos,
        "usuarios": {k: sorted(v) for k, v in sorted(usuarios.items(), key=lambda kv: -len(kv[1]))},
        "por_dia": [(f, {k: met.get((f, k)) for k in ("con_patron", "accionables_fw", "nuevos",
                                                       "persistentes", "cobertura_pct")})
                    for f in dias if any(fk[0] == f for fk in met)],
    }


# ---------------------------------------------------------------- presentación

def _num(v) -> str:
    if v is None:
        return "—"
    return f"{v:.1f}" if isinstance(v, float) and not v.is_integer() else f"{int(v)}"


def _plural(n: int, uno: str, varios: str) -> str:
    return f"{n} {uno if n == 1 else varios}"


def _delta(actual, anterior, sube_malo) -> str:
    if actual is None or anterior is None:
        return "<span class='nota'>sin comparación</span>"
    d = actual - anterior
    if abs(d) < 0.05:
        return "igual"
    color = informe.NARANJO if (d > 0) == sube_malo else "#2e7d32"
    return f"<b style='color:{color}'>{'▲' if d > 0 else '▼'} {_num(abs(d))}</b>"


def _antiguedad(dias: int) -> str:
    return ("más de 30 días" if dias > 30 else "15 a 30 días" if dias > 14
            else "8 a 14 días" if dias > 7 else "hasta 7 días")


def en_pocas_palabras(d: dict) -> list:
    """3-4 frases en lenguaje simple, armadas con los números (sin IA)."""
    frases = []
    a, p = d["indicadores"][0][1], d["indicadores"][0][2]
    comp = "" if p is None else (f" (la semana anterior: {p})" if p != a else " (igual que la semana anterior)")
    abiertas = d["abiertas"]
    if abiertas:
        viejo = abiertas[0]
        frases.append(f"Al cierre de la semana, {_plural(a, 'servidor sigue', 'servidores siguen')} con alertas "
                      f"sin resolver{comp}. Lo más antiguo: {viejo['ip']} con {viejo['etiqueta'].lower()}, "
                      f"desde hace {_plural(viejo['antiguedad'], 'día', 'días')}.")
    else:
        frases.append("Al cierre de la semana no quedan servidores con alertas sin resolver.")
    if d["escaladas"]:
        x = d["escaladas"][0]
        frases.append(f"{_plural(len(d['escaladas']), 'servidor mostró', 'servidores mostraron')} un avance "
                      f"hacia una etapa más grave de un ataque; el principal es {x['ip']} "
                      f"({informe._etapa_nombre(x['etapa_hoy']).lower()}).")
    else:
        frases.append("Ningún servidor mostró avance hacia una etapa más grave de un ataque.")
    if d.get("compartidos"):
        r = d["compartidos"][0]
        frases.append(f"{len(r['servidores'])} servidores distintos se conectaron a la misma red externa "
                      f"({r['red']}{', ' + r['pais'] if r['pais'] else ''}); conviene revisarlos juntos.")
    if d["sin_agente"]:
        frases.append(f"{_plural(len(d['sin_agente']), 'servidor sin agente generó', 'servidores sin agente generaron')} "
                      f"alertas: son los primeros candidatos para instalar agente.")
    usuarios = sum(len(v) for v in d["usuarios"].values())
    if usuarios:
        frases.append(f"En equipos de usuarios (WiFi/VPN) hubo {_plural(usuarios, 'caso', 'casos')} de minería, "
                      f"malware u otros; se tratan aparte.")
    return frases


def seccion_resumen(d: dict) -> str:
    filas = "".join(f"<tr><td>{e(et)}</td><td><b>{_num(a)}</b></td><td>{_num(p)}</td>"
                    f"<td>{_delta(a, p, sm)}</td></tr>" for et, a, p, sm in d["indicadores"])
    nota = (f"<p class='nota'>Semana con {len(d['corridas'])} de 7 informes en el historial.</p>"
            if len(d["corridas"]) < 7 else "")
    return ("<ul>" + "".join(f"<li>{e(f)}</li>" for f in en_pocas_palabras(d)) + "</ul>" + nota
            + "<h2>Comparación con la semana anterior</h2><table class='t'><tr><th>Indicador</th>"
            f"<th>Semana</th><th>Anterior</th><th>Cambio</th></tr>{filas}</table>"
            "<p class='nota'>▲/▼ en naranjo: empeora; en verde: mejora.</p>")


def seccion_abiertas(d: dict) -> str:
    if not d["abiertas"]:
        return "<p>No quedan señales abiertas en servidores al cierre de la semana.</p>"
    grupos = {}
    for x in d["abiertas"]:
        grupos.setdefault(_antiguedad(x["antiguedad"]), []).append(x)
    resumen = " · ".join(f"{k}: <b>{len(v)}</b>" for k, v in grupos.items())
    filas = "".join(
        f"<tr><td class='mono'>{e(x['ip'])}</td><td>{e(x['zona'] or '—')}</td><td>{e(x['etiqueta'])}</td>"
        f"<td>{e(x['desde'])}</td><td><b>{x['antiguedad']}</b></td><td>{x['dias']} de 7</td></tr>"
        for x in d["abiertas"][:30])
    por_clave = {}
    for x in d["abiertas"]:
        por_clave.setdefault(x["clave"], set()).add(x["ip"])
    hacer = "".join(f"<li><b>{e(historial._etiqueta('fw' if k in historial.ETAPA_FW else 'b', k))}</b> "
                    f"({_plural(len(v), 'servidor', 'servidores')}): {e(ACCION[k])}</li>"
                    for k, v in sorted(por_clave.items(), key=lambda kv: -len(kv[1])) if k in ACCION)
    return (f"<p>Señales que siguen apareciendo al cierre, de la más antigua a la más nueva. {resumen}.</p>"
            "<table class='t'><tr><th>IP</th><th>Zona</th><th>Señal</th><th>Desde</th><th>Días abierta</th>"
            f"<th>Días vista</th></tr>{filas}</table>"
            + (f"<h2>Qué hacer</h2><ul>{hacer}</ul>" if hacer else "")
            + "<p class='nota'>Si resulta ser actividad legítima, se documenta como excepción y deja de "
              "aparecer.</p>")


def seccion_escaladas(d: dict) -> str:
    if not d["escaladas"]:
        return ("<p>Ningún servidor avanzó a una etapa más grave de la Kill Chain. Se considera escalada "
                "cuando la nueva etapa la respalda el agente, un patrón del cruce o 3 o más alertas "
                "accionables del firewall.</p>")
    filas = "".join(f"<tr><td class='mono'>{e(x['ip'])}<br><span class='nota'>{e(x['nombre'])}</span></td>"
                    f"<td>{e(x['fecha'])}</td><td>{e(informe._etapa_nombre(x['etapa_antes']))} → "
                    f"<b>{e(informe._etapa_nombre(x['etapa_hoy']))}</b></td>"
                    f"<td>{e(informe._linea_escalada(x))}</td></tr>" for x in d["escaladas"])
    return ("<table class='t'><tr><th>Servidor</th><th>Día</th><th>Etapa</th><th>Línea de tiempo</th></tr>"
            f"{filas}</table>")


def seccion_resueltas(d: dict) -> str:
    r = d["resueltas"]
    if not r:
        return "<p>Ninguna señal de servidores dejó de verse durante dos informes seguidos.</p>"
    prom = sum(x["duracion"] for x in r) / len(r)
    filas = "".join(f"<tr><td class='mono'>{e(x['ip'])}</td><td>{e(x['etiqueta'])}</td>"
                    f"<td>{e(x['desde'])} → {e(x['hasta'])}</td><td>{x['duracion']}</td></tr>" for x in r[:20])
    return (f"<p>{_plural(len(r), 'señal dejó', 'señales dejaron')} de verse durante al menos dos informes "
            f"seguidos; estuvieron presentes <b>{prom:.1f} días</b> en promedio.</p><table class='t'><tr><th>IP</th>"
            f"<th>Señal</th><th>Visto</th><th>Días</th></tr>{filas}</table>"
            "<p class='nota'>Que deje de verse no confirma que se haya corregido.</p>")


def seccion_sin_agente(d: dict) -> str:
    if not d["sin_agente"]:
        return ""
    filas = "".join(f"<tr><td class='mono'>{e(x['ip'])}</td><td>{e(x['zona'] or '—')}</td>"
                    f"<td>{len(x['dias'])}</td><td>{e(', '.join(sorted(x['senales'])))}</td></tr>"
                    for x in d["sin_agente"][:25])
    return ("<p>Servidores sin agente Wazuh que generaron alertas accionables en el firewall. Sin agente no "
            "se puede confirmar qué pasó dentro del equipo: son los primeros candidatos para instalarlo.</p>"
            "<table class='t'><tr><th>IP</th><th>Zona</th><th>Días con alertas</th><th>Señales</th></tr>"
            f"{filas}</table>")


def seccion_compartidos(d: dict) -> str:
    c = d["compartidos"]
    if not c:
        return ""
    filas = "".join(f"<tr><td class='mono'>{e(r['red'])}</td><td>{e(r['pais'] or '—')}</td>"
                    f"<td>{e(', '.join(sorted(r['puertos'], key=int)) or '—')}</td>"
                    f"<td>{e(', '.join(sorted(r['senales'])))}</td>"
                    f"<td class='mono'>{e(', '.join(sorted(r['servidores'])))}</td></tr>" for r in c[:15])
    return ("<p>Redes externas (/24) a las que se conectaron dos o más servidores distintos. Un mismo destino "
            "poco común en varios servidores suele indicar el mismo software instalado en todos (autorizado o "
            "no) o una misma campaña: conviene revisarlos juntos.</p><table class='t'><tr><th>Red de destino"
            "</th><th>País</th><th>Puertos</th><th>Señal</th><th>Servidores</th></tr>"
            f"{filas}</table><p class='nota'>Basado en los ejemplos que guarda cada informe (hasta 3 por señal): "
            "puede haber más servidores.</p>")


def seccion_attack(d: dict) -> str:
    t = d["tecnicas"]
    if not t:
        return ""
    filas = sorted(t.items(), key=lambda kv: (TACTICAS.index(_tecnica(kv[0])[1])
                                              if _tecnica(kv[0])[1] in TACTICAS else 99, -len(kv[1]["ips"])))
    cuerpo = "".join(f"<tr><td>{e(_tecnica(tid)[1])}</td><td><b>{e(tid)}</b> {e(_tecnica(tid)[0])}</td>"
                     f"<td>{len(v['ips'])}</td><td>{len(v['dias'])}</td></tr>" for tid, v in filas)
    return ("<p>Técnicas compatibles con las señales de la semana en servidores, con cuántos equipos y en "
            "cuántos días aparecieron.</p><table class='t'><tr><th>Táctica</th><th>Técnica</th><th>Servidores</th>"
            f"<th>Días</th></tr>{cuerpo}</table>"
            "<p class='nota'>MITRE ATT&amp;CK® (© The MITRE Corporation). Evidencia compatible, no ataque "
            "confirmado.</p>")


def seccion_usuarios(d: dict) -> str:
    if not d["usuarios"]:
        return ""
    filas = "".join(f"<tr><td>{e(k)}</td><td>{len(v)}</td><td class='mono'>{e(', '.join(v[:6]))}"
                    f"{' …' if len(v) > 6 else ''}</td></tr>" for k, v in d["usuarios"].items())
    return ("<p>Equipos personales en WiFi o VPN. No son servidores: la acción es avisar o bloquear al "
            "usuario, no corregir infraestructura.</p><table class='t'><tr><th>Señal</th><th>Equipos</th>"
            f"<th>Ejemplos</th></tr>{filas}</table>")


def seccion_diaria(d: dict) -> str:
    if not d["por_dia"]:
        return ""
    cols = [("con_patron", "Patrón fuerte"), ("accionables_fw", "Accionables FW"), ("nuevos", "Nuevas"),
            ("persistentes", "Persistentes"), ("cobertura_pct", "Cobertura %")]
    filas = "".join("<tr><td>" + e(f) + "</td>" + "".join(f"<td>{_num(m.get(k))}</td>" for k, _ in cols)
                    + "</tr>" for f, m in d["por_dia"])
    return "<table class='t'><tr><th>Día</th>" + "".join(f"<th>{t}</th>" for _, t in cols) + f"</tr>{filas}</table>"


def html_pdf(d: dict, encargados: list) -> str:
    ini, fin = d["semana"]
    secciones = [("Resumen de la semana", seccion_resumen(d)),
                 ("Pendientes en servidores", seccion_abiertas(d)),
                 ("Escaladas en la Kill Chain", seccion_escaladas(d)),
                 ("Destinos compartidos entre servidores", seccion_compartidos(d)),
                 ("Servidores sin agente con alertas", seccion_sin_agente(d)),
                 ("Dejaron de verse", seccion_resueltas(d)),
                 ("MITRE ATT&CK de la semana", seccion_attack(d)),
                 ("Equipos de usuarios (WiFi/VPN)", seccion_usuarios(d)),
                 ("Detalle diario", seccion_diaria(d))]
    return informe.documento_pdf("Resumen semanal de monitoreo y seguridad", f"{ini} a {fin}",
                                 encargados, [s for s in secciones if s[1]])


def html_correo(d: dict) -> str:
    ini, fin = d["semana"]
    servidores_abiertos = d["indicadores"][0][1]
    viejas = [x for x in d["abiertas"] if x["antiguedad"] > 7]
    kpis = (informe._kpi(servidores_abiertos, "servidores con alertas sin resolver", servidores_abiertos > 0)
            + informe._kpi(len({x["ip"] for x in viejas}), "con alertas de más de 7 días", bool(viejas))
            + informe._kpi(len(d["escaladas"]), "servidores que escalaron", bool(d["escaladas"]))
            + informe._kpi(len(d["sin_agente"]), "servidores sin agente con alertas", bool(d["sin_agente"])))
    puntos = [e(f) for f in en_pocas_palabras(d)]
    return informe.marco_correo(f"Resumen semanal · {ini} a {fin}", "Tendencias y pendientes", kpis,
                                "En pocas palabras", puntos, "El detalle va en el PDF adjunto.")
