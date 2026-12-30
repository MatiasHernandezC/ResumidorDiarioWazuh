"""Guía del operador: consultas listas para pegar en Wazuh por cada elemento del informe diario.

Se adjunta al correo como HTML (guia_operador_FECHA.html): se abre en el navegador y cada consulta
tiene un botón "Copiar". No se usa PDF porque al copiar JSON desde un PDF se rompen líneas y comillas.

Dónde pegar cada consulta:
- Indexer (OpenSearch):  dashboard de Wazuh -> menú -> Indexer management -> Dev Tools
    clúster del firewall: alertas del FortiGate (agente 003)
    clúster de agentes:     alertas de los agentes de los servidores
- API de Wazuh:          dashboard del clúster de agentes -> menú -> Server management -> Dev Tools

Los filtros replican los de wazuh/fw_resumen.py y wazuh/b_resumen.py (mismos campos y reglas), y el
rango de tiempo es la ventana del informe en hora de Chile, para ver exactamente lo que se resumió.
"""
import json
from datetime import datetime, timedelta
from html import escape as e
from typing import Optional

import cruce as _cruce
import informe
import sitio

INDICE = "wazuh-alerts-*"
AGENTE_FW = "003"
ZONA_HORARIA = "America/Santiago"
GRUPO_ACCIONABLE = "fw_accionable"
SUJETO_DESTINO = {"intrusion", "exposicion", "ataque_recibido"}   # igual que fw_resumen.py
MAX_SERVIDORES = 15
MAX_CASOS = 10

# Qué agrupar en cada tema del firewall (lo que el operador quiere ver primero)
AGRUPAR_FW = {
    "salida": ["data.dstip", "data.dstport", "data.dstcountry"],
    "acceso_remoto": ["data.app", "data.dstip", "data.dstcountry"],
    "exposicion": ["data.dstport", "data.srcip", "data.policyid"],
    "intrusion": ["data.attack", "data.srcip", "data.action"],
    "ataque_recibido": ["data.attack", "data.srcip", "data.action"],
    "malware": ["data.virus", "data.hostname", "data.url"],
    "mineria": ["data.app", "data.dstip", "data.dstport"],
    "explotacion": ["data.attack", "data.dstip", "data.action"],
    "ips_origen": ["data.attack", "data.dstip", "data.action"],
    "lateral": ["data.dstip", "data.dstport", "data.service"],
}
CAMPOS_FW = ["timestamp", "rule.id", "rule.level", "rule.description", "data.srcip", "data.dstip",
             "data.dstport", "data.action", "data.app", "data.attack", "data.policyid", "data.dstcountry"]
CAMPOS_B = ["timestamp", "agent.name", "rule.id", "rule.level", "rule.description", "full_log"]


# ---------------------------------------------------------------- consultas

def _rango(desde: str, hasta: str) -> dict:
    return {"range": {"timestamp": {"gte": desde, "lte": hasta, "format": "yyyy-MM-dd HH:mm",
                                    "time_zone": ZONA_HORARIA}}}


def _aggs(campos: list) -> dict:
    return {c.replace("data.", "").replace("rule.", "regla_"): {"terms": {"field": c, "size": 10}}
            for c in campos}


def _dsl(filtros: list, campos: list, agrupar: list, size: int = 20) -> dict:
    return {"size": size, "track_total_hits": True, "sort": [{"timestamp": "desc"}],
            "_source": campos, "query": {"bool": {"filter": filtros}}, "aggs": _aggs(agrupar)}


def consulta_fw(ip: str, tema: str, reglas: list, desde: str, hasta: str) -> dict:
    """Eventos del FortiGate de una IP en un tema (mismo criterio que fw_resumen.py)."""
    campo = "data.dstip" if tema in SUJETO_DESTINO else "data.srcip"
    filtros = [{"term": {"agent.id": AGENTE_FW}}, {"term": {campo: ip}}, _rango(desde, hasta)]
    if reglas:
        filtros.append({"terms": {"rule.id": sorted(str(r) for r in reglas)}})
    else:
        filtros.append({"term": {"rule.groups": f"fw_{tema}"}})
    return _dsl(filtros, CAMPOS_FW, AGRUPAR_FW.get(tema, ["rule.id", "data.dstip"]) + ["rule.id"])


def consulta_fw_ip(ip: str, desde: str, hasta: str) -> dict:
    """Todo lo accionable del firewall que involucra la IP (origen o destino)."""
    filtros = [{"term": {"agent.id": AGENTE_FW}}, {"term": {"rule.groups": GRUPO_ACCIONABLE}}, _rango(desde, hasta),
               {"bool": {"should": [{"term": {"data.srcip": ip}}, {"term": {"data.dstip": ip}}],
                         "minimum_should_match": 1}}]
    return _dsl(filtros, CAMPOS_FW, ["rule.description", "data.dstip", "data.dstport", "data.srcip"])


def consulta_b(ip: str, desde: str, hasta: str, reglas: Optional[list] = None, nivel_min: int = 7) -> dict:
    """Lo que vio el agente instalado en la IP (clúster de agentes)."""
    filtros = [{"term": {"agent.ip": ip}}, _rango(desde, hasta)]
    if reglas:
        filtros.append({"terms": {"rule.id": sorted(str(r) for r in reglas)}})
    else:
        filtros.append({"range": {"rule.level": {"gte": nivel_min}}})
    return _dsl(filtros, CAMPOS_B, ["rule.description", "rule.id"])


def _json(obj, nivel: int = 0) -> str:
    """JSON legible y compacto: lo que cabe en una línea (≤ 80 caracteres) va en una línea."""
    plano = json.dumps(obj, ensure_ascii=False)
    simple = isinstance(obj, list) and all(not isinstance(v, (dict, list)) for v in obj)
    if simple or len(plano) + 2 * nivel <= 80 or not isinstance(obj, (dict, list)) or not obj:
        return plano
    pad, pad_in = "  " * nivel, "  " * (nivel + 1)
    if isinstance(obj, dict):
        partes = [f"{pad_in}{json.dumps(k, ensure_ascii=False)}: {_json(v, nivel + 1)}" for k, v in obj.items()]
        return "{\n" + ",\n".join(partes) + f"\n{pad}}}"
    partes = [f"{pad_in}{_json(v, nivel + 1)}" for v in obj]
    return "[\n" + ",\n".join(partes) + f"\n{pad}]"


def texto_indexer(dsl: dict) -> str:
    return f"GET {INDICE}/_search\n" + _json(dsl)


def texto_api_agente(ip: str) -> str:
    return f"GET /agents?ip={ip}&select=id,name,ip,status,lastKeepAlive,os.name,version"


# ---------------------------------------------------------------- elementos del informe

def _ventanas(fw: Optional[dict], b_horas: int = 24) -> tuple:
    """(desde, hasta) del informe, en el formato de los resúmenes ('YYYY-mm-dd HH:MM')."""
    hasta = (fw or {}).get("generado") or datetime.now().strftime("%Y-%m-%d %H:%M")
    desde = (fw or {}).get("desde")
    if not desde:
        desde = (datetime.strptime(hasta, "%Y-%m-%d %H:%M") - timedelta(hours=b_horas)).strftime("%Y-%m-%d %H:%M")
    return desde, hasta


def _reglas_fw(fw: dict, ip: str, tema: str) -> list:
    return list((((fw.get("por_ip") or {}).get(ip) or {}).get("temas", {}).get(tema) or {}).get("reglas", {}))


def elementos(fw: Optional[dict], cruce: Optional[dict]) -> list:
    """Lista ordenada de bloques: {titulo, contexto, consultas:[(donde, etiqueta, texto)]}."""
    fw = fw if fw and not fw.get("error") else {}
    c = cruce if cruce and not cruce.get("error") else {}
    desde, hasta = _ventanas(fw)
    ev = c.get("evolucion") or {}
    bloques, vistos = [], set()

    def con_agente(ip):
        return any(s["ip"] == ip and s.get("tiene_agente") for s in c.get("servidores", []))

    def bloque_ip(ip, titulo, contexto, temas, reglas_b=None, seccion=""):
        cons = []
        for tema in temas:
            cons.append(("Firewall · Indexer", f"Firewall: {informe.TEMAS.get(tema, tema)}",
                         texto_indexer(consulta_fw(ip, tema, _reglas_fw(fw, ip, tema), desde, hasta))))
        if not temas:
            cons.append(("Firewall · Indexer", "Firewall: todo lo accionable de la IP",
                         texto_indexer(consulta_fw_ip(ip, desde, hasta))))
        if reglas_b or con_agente(ip):
            cons.append(("Agentes · Indexer", "Agente: reglas del informe" if reglas_b else "Agente: alertas nivel 7+",
                         texto_indexer(consulta_b(ip, desde, hasta, reglas_b))))
        cons.append(("Agentes · API", "¿Tiene agente y está activo?", texto_api_agente(ip)))
        bloques.append({"seccion": seccion, "titulo": titulo, "contexto": contexto, "consultas": cons})
        vistos.add(ip)

    # 1. Escaladas
    for x in ev.get("escalando", []):
        temas = [t for t in ((fw.get("por_ip") or {}).get(x["ip"]) or {}).get("temas", {}) if t in AGRUPAR_FW]
        bloque_ip(x["ip"], f"{x['ip']} {x.get('nombre') or ''}".strip(),
                  f"Escaló a {informe._etapa_nombre(x['etapa_hoy'])}: {informe._linea_escalada(x)}",
                  temas, seccion="Escaladas en la Kill Chain")
    # 2. Patrones fuertes del cruce
    for s in c.get("servidores", []):
        if not s.get("fuerte") or s["ip"] in vistos:
            continue
        p = s["patrones"][0]
        temas = [x["tema"] for x in p.get("evidencia_fw", [])]
        reglas = [x["regla"] for x in p.get("evidencia_b", [])]
        bloque_ip(s["ip"], f"{s['ip']} {', '.join(s.get('nombres') or []) or 'sin agente'}",
                  f"{p['id']} {p['nombre']}: {p.get('explicacion', '')}", temas, reglas,
                  seccion="Servidores con patrón de ataque")
    # 3. Casos graves del firewall (nivel 12+)
    n = 0
    for caso in fw.get("casos", []):
        ip = str(caso.get("sujeto"))
        if caso.get("nivel", 0) < 12 or ip in vistos or not _cruce.caso_util(caso) or n >= MAX_CASOS:
            continue
        tema = caso.get("tema")
        bloques.append({"seccion": "Casos graves del firewall", "titulo": f"{ip} — {informe.TEMAS.get(tema, tema)}",
                        "contexto": f"Regla {caso.get('regla')} (nivel {caso.get('nivel')}): {caso.get('descripcion')}. "
                                    f"{caso.get('n')} eventos, {caso.get('primera')} → {caso.get('ultima')}.",
                        "consultas": [("Firewall · Indexer", "Firewall: eventos del caso",
                                       texto_indexer(consulta_fw(ip, tema, [caso.get("regla")], desde, hasta)))]})
        n += 1
    # 4. Servidores con alertas accionables hoy (incluye los pendientes que vienen de días anteriores)
    seguidos = {(x["ip"], x["clave"]): x["seguidos"] for x in ev.get("persistentes", []) if x["fuente"] == "fw"}
    candidatos = []
    for ip, info in (fw.get("por_ip") or {}).items():
        if ip in vistos or sitio.es_usuario(ip):
            continue
        temas = [t for t, v in info.get("temas", {}).items()
                 if t in AGRUPAR_FW and (v.get("acc") or 0) > 0 and _cruce._tema_util(t, v)]
        if temas:
            candidatos.append((max(seguidos.get((ip, t), 0) for t in temas), info.get("accionables", 0), ip, temas, info))
    candidatos.sort(key=lambda x: (-x[0], -x[1], x[2]))
    for dias, acc, ip, temas, info in candidatos[:MAX_SERVIDORES]:
        partes = [f"{informe.TEMAS.get(t, t)}" + (f" ({seguidos[(ip, t)]} días seguidos)" if (ip, t) in seguidos else " (hoy)")
                  for t in temas]
        bloque_ip(ip, f"{ip} ({info.get('zona') or '?'})", f"{acc} alertas accionables: " + ", ".join(partes),
                  temas, seccion="Servidores con alertas del firewall")
    # 5. Salud según agentes
    s = c.get("salud") or {}
    import salud as _s
    cola = [x for x in s.get("problemas", []) if x["clave"] == "eventos"]
    for x in s.get("problemas", []):
        if x["clave"] == "eventos":
            continue
        titulo, nota = _s.TIPOS[x["clave"]]
        if x["clave"] == "desconectado":
            cons = [("Agentes · API", "Estado y último keepalive", texto_api_agente(x["ip"]))]
        else:
            reglas = [r for r, k in _s.REGLAS.items() if k == x["clave"]]
            cons = [("Agentes · Indexer", f"Agente: {titulo.lower()}", texto_indexer(consulta_b(x["ip"], desde, hasta, reglas)))]
        bloques.append({"seccion": "Salud de los servidores", "titulo": f"{x['ip']} {x['nombre']} — {titulo}",
                        "contexto": nota + (f" Proceso: {x['detalle']}." if x.get("detalle") and x["clave"] == "memoria" else ""),
                        "consultas": cons})
    if cola:                                                     # todos los agentes con cola llena, juntos
        q = _dsl([{"terms": {"agent.ip": sorted(x["ip"] for x in cola)}}, {"term": {"rule.id": "203"}},
                  _rango(desde, hasta)], CAMPOS_B, ["agent.name"], size=5)
        bloques.append({"seccion": "Salud de los servidores",
                        "titulo": f"{len(cola)} agentes perdiendo eventos",
                        "contexto": _s.TIPOS["eventos"][1] + " " + ", ".join(f"{x['ip']} {x['nombre']}" for x in cola),
                        "consultas": [("Agentes · Indexer", "Cola llena por agente", texto_indexer(q))]})
    return bloques


# ---------------------------------------------------------------- documento

_SCRIPT = """<script>
function copiar(id, btn) {
  var t = document.getElementById(id).innerText;
  function ok() { btn.textContent = 'Copiado'; setTimeout(function(){ btn.textContent = 'Copiar'; }, 1500); }
  if (navigator.clipboard) { navigator.clipboard.writeText(t).then(ok, function(){ viejo(); }); } else { viejo(); }
  function viejo() { var r = document.createRange(); r.selectNode(document.getElementById(id));
    var s = window.getSelection(); s.removeAllRanges(); s.addRange(r); document.execCommand('copy'); s.removeAllRanges(); ok(); }
}
</script>"""

_CSS = """body{font-family:Arial,Helvetica,sans-serif;color:#222;max-width:960px;margin:24px auto;padding:0 16px;
line-height:1.45;font-size:14px}h1{color:#1D4ED8;font-size:22px;margin-bottom:2px}h2{color:#0B1B33;font-size:17px;
border-bottom:2px solid #2563EB;padding-bottom:3px;margin-top:30px}h3{font-size:15px;margin:18px 0 2px}
.ctx{color:#555;margin:0 0 6px}.q{border:1px solid #ddd;border-radius:6px;margin:6px 0 10px;overflow:hidden}
.qh{background:#EEF2F7;padding:5px 10px;font-size:12px;display:flex;justify-content:space-between;align-items:center}
.donde{font-weight:700;color:#0B1B33}pre{margin:0;padding:10px;font-size:12px;overflow-x:auto;background:#fff}
button{font-size:12px;padding:2px 10px;cursor:pointer;border:1px solid #0B1B33;background:#fff;border-radius:4px}
.ayuda{background:#F5F7FB;border-left:3px solid #0B1B33;padding:10px 14px;border-radius:4px}
.ayuda code{background:#fff;padding:0 3px}.indice a{color:#0B1B33}"""


def html_guia(fecha: str, fw: Optional[dict], cruce: Optional[dict]) -> str:
    desde, hasta = _ventanas(fw if fw and not (fw or {}).get("error") else None)
    bloques = elementos(fw, cruce)
    cuerpo, indice, seccion, i = [], [], None, 0
    for b in bloques:
        if b["seccion"] != seccion:
            seccion = b["seccion"]
            ancla = f"s{len(indice)}"
            indice.append(f"<li><a href='#{ancla}'>{e(seccion)}</a> "
                          f"({sum(1 for x in bloques if x['seccion'] == seccion)})</li>")
            cuerpo.append(f"<h2 id='{ancla}'>{e(seccion)}</h2>")
        cuerpo.append(f"<h3>{e(b['titulo'])}</h3><p class='ctx'>{e(b['contexto'])}</p>")
        for donde, etiqueta, texto in b["consultas"]:
            i += 1
            cuerpo.append(f"<div class='q'><div class='qh'><span><span class='donde'>{e(donde)}</span> · {e(etiqueta)}"
                          f"</span><button onclick=\"copiar('q{i}', this)\">Copiar</button></div>"
                          f"<pre id='q{i}'>{e(texto)}</pre></div>")
    if not bloques:
        cuerpo.append("<p>Hoy no hay elementos que requieran consultas.</p>")
    return f"""<!DOCTYPE html><html lang="es"><head><meta charset="utf-8">
<title>Guía del operador · {e(fecha)}</title><style>{_CSS}</style>{_SCRIPT}</head><body>
<h1>Guía del operador · {e(fecha)}</h1>
<p class='ctx'>Consultas para revisar en Wazuh cada elemento del informe diario. Ventana del informe:
<b>{e(desde)} → {e(hasta)}</b> (hora de Chile).</p>
<div class='ayuda'><b>Dónde pegar cada consulta</b><ul>
<li><b>Firewall · Indexer</b>: dashboard del clúster Wazuh del firewall → menú → <i>Indexer management → Dev Tools</i>.
Alertas del FortiGate.</li>
<li><b>Agentes · Indexer</b>: dashboard del clúster Wazuh de agentes → <i>Indexer management → Dev Tools</i>.
Alertas de los agentes.</li>
<li><b>Agentes · API</b>: dashboard del clúster de agentes → <i>Server management → Dev Tools</i> (consola de la API de Wazuh).</li>
</ul>Pegar, ejecutar con ▶ (o Ctrl+Enter). En la respuesta, <code>aggregations</code> resume lo más frecuente
(destinos, puertos, aplicaciones) y <code>hits</code> trae los 20 eventos más recientes.
Para ampliar el período, cambiar el valor de <code>gte</code> (por ejemplo <code>"now-7d"</code>).
Las consultas solo leen.</div>
<p><b>Contenido</b></p><ul class='indice'>{''.join(indice)}</ul>
{''.join(cuerpo)}
<p class='ctx' style='margin-top:30px'>{informe.e(informe.PIE_INSTITUCION)}</p>
</body></html>"""
