"""Presentación del informe diario: correo HTML (resumen) y PDF (completo).

Estilo: franja de encabezado, Montserrat, títulos azules (#1D4ED8), subtítulos y
encabezados de tabla azul marino (#0B1B33) y bordes finos (#CBD5E1). El rojo (#B42318)
se reserva para lo que empeora o requiere acción.

Todo texto que viene de logs o de servidores se escapa con e().
"""
import logging
import re
from html import escape
from pathlib import Path
from typing import Optional

BASE = Path(__file__).parent
ASSETS = BASE / "assets"
# encabezado_propio.png (lo crea configurar.py, no se versiona) reemplaza al genérico; 1654x173 px
ENCABEZADO = next((p for p in (ASSETS / "encabezado_propio.png", ASSETS / "encabezado.png") if p.exists()),
                  ASSETS / "encabezado.png")
CID_ENCABEZADO = "encabezado"
PIE_INSTITUCION = "Unidad de Monitoreo y Ciberseguridad"

AZUL = "#1D4ED8"        # títulos y acentos
MARINO = "#0B1B33"      # subtítulos y encabezados de tabla
ALERTA = "#B42318"      # lo que empeora o requiere acción
BORDE = "#CBD5E1"
TINTE = "#FDECEC"       # filas críticas
FONDO = "#F3F5F9"       # fondo del correo
CAJA = "#F5F7FB"        # tarjetas y recuadros

TEMAS = {
    "intrusion": "Intrusión", "explotacion": "Explotación", "mineria": "Minería",
    "malware": "Malware", "acceso_remoto": "Acceso remoto", "salida": "Salida no estándar",
    "exposicion": "Exposición", "lateral": "Lateral", "navegacion": "Navegación",
    "correo": "Correo", "vpn": "VPN", "vpn_interno": "VPN interna",
    "auditoria": "Config. firewall", "escaneo": "Escaneo", "evasion": "Evasión",
    "salud": "Salud", "ataque_recibido": "Ataque recibido", "ips_origen": "IPS (origen)",
}

CATEGORIAS_B = {
    "webshell": "Webshell / PHP nuevo", "web_exito": "Ataque web con respuesta 200",
    "wp_login": "Login WordPress externo", "codigo_expuesto": "Código expuesto (.git)",
    "persistencia": "Persistencia", "usuarios": "Cuentas / sudo", "ransomware": "Ransomware",
    "sabotaje": "Agente o servicio detenido", "fuga": "Fuga (leakwatch)", "puertos": "Puertos nuevos",
    "archivos": "Archivos modificados", "login": "Login", "rootcheck": "Rootcheck",
    "vulnerabilidad": "Vulnerabilidad", "recursos": "Recursos", "salud_agente": "Salud del agente",
    "ids": "IDS (Suricata)", "web_ataque": "Ataque web", "otro": "Otro",
}

CSS_BASE = f"""
body {{ font-family: Montserrat, Arial, Helvetica, sans-serif; font-size: 10.5pt; color: #222;
       line-height: 1.4; margin: 0; }}
h1 {{ color: {AZUL}; font-size: 14pt; font-weight: 700; margin: 18pt 0 6pt; }}
h2 {{ color: {MARINO}; font-size: 12pt; font-weight: 700; margin: 12pt 0 4pt; }}
p {{ margin: 0 0 6pt; }}
ul {{ margin: 0 0 6pt; padding-left: 16pt; }}
b, strong {{ font-weight: 700; }}
table.t {{ width: 100%; border-collapse: collapse; font-size: 8.5pt; margin: 4pt 0 10pt; }}
table.t th {{ background: {MARINO}; color: #fff; font-weight: 700; text-align: left;
             padding: 4pt 5pt; border: 0.5pt solid {BORDE}; }}
table.t td {{ padding: 4pt 5pt; border: 0.5pt solid {BORDE}; vertical-align: top; }}
table.t tr.crit td {{ background: {TINTE}; }}
.mono {{ font-family: 'Roboto Mono', Consolas, 'DejaVu Sans Mono', monospace; font-size: 7.5pt;
        font-weight: 700; font-style: italic; color: #333; }}
.muted {{ color: #666; }}
.ok {{ color: #2e7d32; font-weight: 700; }}
.mal {{ color: {ALERTA}; font-weight: 700; }}
.nota {{ font-size: 9pt; color: #666; }}
"""

CSS_PDF = f"""
@font-face {{ font-family: Montserrat; src: url('fonts/Montserrat-Regular.ttf'); }}
@font-face {{ font-family: Montserrat; font-weight: 700; src: url('fonts/Montserrat-Bold.ttf'); }}
@font-face {{ font-family: Montserrat; font-style: italic; src: url('fonts/Montserrat-Italic.ttf'); }}
@font-face {{ font-family: 'Roboto Mono'; font-weight: 700; font-style: italic;
              src: url('fonts/RobotoMono-BoldItalic.ttf'); }}
@page {{
  size: A4; margin: 3.1cm 2.2cm 2cm 2.2cm;
  @bottom-right {{ content: "Página " counter(page) " de " counter(pages);
                   font-family: Montserrat, Arial; font-size: 8pt; color: #666; }}
}}
@page portada {{ @bottom-right {{ content: none; }} }}
/* franja de encabezado: fija, se repite en cada página, ocupa el ancho completo de la hoja */
.franja {{ position: fixed; top: -3.1cm; left: -2.2cm; width: 21cm; }}
.franja img {{ width: 21cm; display: block; }}
.portada {{ page: portada; page-break-after: always; text-align: center; padding-top: 7cm; }}
.portada .titulo {{ font-size: 24pt; font-weight: 700; margin-bottom: 6pt; }}
.portada .sub {{ font-size: 13pt; color: #666; margin-bottom: 5cm; }}
.portada .meta {{ text-align: left; font-size: 10.5pt; }}
.indice {{ page-break-after: always; }}
.indice p {{ font-weight: 700; font-size: 10pt; margin: 0 0 3pt; }}
h1 {{ page-break-after: avoid; }}
h2 {{ page-break-after: avoid; }}
table.t tr {{ page-break-inside: avoid; }}
"""


def e(valor) -> str:
    return escape("" if valor is None else str(valor), quote=True)


def _f(valor, fmt="{:.1f}", sufijo=""):
    return (fmt.format(valor) + sufijo) if valor is not None else "N/A"


# ---------------------------------------------------------------- secciones

def resumen_ejecutivo(problemas: list, fw: Optional[dict], cruce: Optional[dict] = None) -> str:
    items = []
    if cruce and not cruce.get("error"):
        cob = cruce["cobertura"]
        items.append(
            f"<li><b>Cruce firewall + agentes:</b> {cruce['con_patron']} servidores con patrón de ataque; "
            f"{cruce.get('senal_debil', 0)} con señal débil; {cruce['ambos']} con señales en ambos lados.</li>")
        ev = cruce.get("evolucion")
        if ev:
            items.append(f"<li><b>Evolución ({ev['corridas_previas']} informes previos):</b> "
                         f"{len(ev['escalando'])} servidores escalando; {len(ev['nuevos'])} señales nuevas; "
                         f"{len(ev['persistentes'])} persistentes; {len(ev['resueltos'])} que hoy no aparecen.</li>")
        x = cruce.get("excepciones") or {}
        if x.get("activas") or x.get("errores") or x.get("vencidas"):
            sup = sum(f["suprimidos"] for f in x.get("activas", []))
            items.append(f"<li><b>Excepciones:</b> {len(x.get('activas', []))} activas, {sup} eventos "
                          f"suprimidos; {len(x.get('vencidas', []))} vencidas; {len(x.get('errores', []))} "
                          f"con error.</li>")
        items.append(
            f"<li><b>Cobertura de agentes:</b> {e(cob['con_agente'])} de {e(cob['servidores_vistos'])} "
            f"servidores vistos por el firewall tienen agente ({e(cob['porcentaje'])} %); "
            f"{e(cob['sin_agente_con_accionables'])} equipos sin agente con alertas accionables.</li>")
    elif cruce and cruce.get("error"):
        items.append(f"<li><b>Cruce firewall + agentes:</b> <span class='mal'>no disponible</span> "
                     f"({e(cruce['error'])}).</li>")
    if problemas:
        nombres = ", ".join(f"{e(s['name'])}" for s in problemas)
        items.append(f"<li><b>Servidores con problemas:</b> {len(problemas)} ({nombres}).</li>")
    else:
        items.append("<li><b>Servidores monitoreados:</b> sin problemas.</li>")
    if fw and not fw.get("error"):
        casos = fw.get("casos", [])
        criticos = sum(1 for c in casos if c.get("nivel", 0) >= 12)
        pers = [p for p in fw.get("persistentes", []) if p.get("dias_seguidos", 0) >= 2]
        salud = fw.get("salud", {})
        flujo = "<span class='ok'>OK</span>" if salud.get("ok") else "<span class='mal'>REVISAR</span>"
        items.append(
            f"<li><b>Firewall perimetral:</b> {e(fw.get('accionables', 0))} alertas accionables "
            f"agrupadas en {e(fw.get('casos_total', len(casos)))} casos; {criticos} de nivel 12 o más.</li>")
        if pers:
            items.append(f"<li><b>Persistentes:</b> {len(pers)} equipos con minería o malware "
                         f"2 o más días seguidos.</li>")
        items.append(f"<li><b>Flujo de logs del firewall:</b> {flujo}.</li>")
    elif fw and fw.get("error"):
        items.append(f"<li><b>Firewall perimetral:</b> <span class='mal'>sin datos</span> "
                     f"({e(fw['error'])}).</li>")
    return "<ul>" + "".join(items) + "</ul>"


def seccion_servidores(problemas: list, estados: list) -> str:
    partes = []
    if problemas:
        partes.append("<h2>Problemas detectados</h2><table class='t'><tr><th>Servidor</th>"
                      "<th>IP</th><th>Problema</th></tr>")
        for s in problemas:
            partes.append(f"<tr class='crit'><td><b>{e(s['name'])}</b></td><td class='mono'>{e(s['host'])}</td>"
                          f"<td>{'<br>'.join(e(p) for p in s['problems'])}</td></tr>")
        partes.append("</table>")
    if estados:
        con_problema = {s["name"] for s in problemas}
        partes.append("<h2>Estado de todos los servidores</h2><table class='t'><tr><th>Servidor</th>"
                      "<th>IP</th><th>RAM</th><th>Disco</th><th>Carga</th><th>Uptime</th></tr>")
        for st in estados:
            if not st.reachable:
                partes.append(f"<tr class='crit'><td><b>{e(st.server_name)}</b></td><td class='mono'>{e(st.host)}</td>"
                              f"<td colspan='4'>INACCESIBLE: {e(st.error_message)}</td></tr>")
                continue
            up = st.uptime_minutes
            uptime = f"{up // 1440} d {(up % 1440) // 60} h" if up is not None else "N/A"
            clase = " class='crit'" if st.server_name in con_problema else ""
            partes.append(
                f"<tr{clase}><td><b>{e(st.server_name)}</b></td><td class='mono'>{e(st.host)}</td>"
                f"<td>{_f(st.memory_percentage, sufijo=' %')}</td><td>{_f(st.disk_percentage, sufijo=' %')}</td>"
                f"<td>{_f(st.load_average, '{:.2f}')}</td><td>{uptime}</td></tr>")
        partes.append("</table>")
    return "".join(partes)


def tabla_casos(casos: list, limite: Optional[int] = None) -> str:
    if not casos:
        return "<p>Sin alertas accionables en la ventana.</p>"
    filas = ["<table class='t'><tr><th>Nivel</th><th>Tema</th><th>Sujeto</th><th>Detalle</th>"
             "<th>N</th><th>Última</th></tr>"]
    for c in casos[:limite] if limite else casos:
        clase = " class='crit'" if c.get("nivel", 0) >= 12 else ""
        ejemplos = "<br>".join(e(x) for x in c.get("ejemplos", []))
        filas.append(
            f"<tr{clase}><td>{e(c.get('nivel'))}</td><td>{e(TEMAS.get(c.get('tema'), c.get('tema')))}</td>"
            f"<td><b class='mono'>{e(c.get('sujeto'))}</b><br><span class='muted'>{e(c.get('zona') or '')}</span></td>"
            f"<td>{e(c.get('descripcion'))}<br><span class='mono'>{ejemplos}</span>"
            f"<br><span class='muted'>regla {e(c.get('regla'))}</span></td>"
            f"<td>{e(c.get('n'))}</td><td>{e(c.get('ultima'))}</td></tr>")
    filas.append("</table>")
    total = len(casos)
    if limite and total > limite:
        filas.append(f"<p class='nota'>… y {total - limite} casos más.</p>")
    return "".join(filas)


def seccion_firewall(fw: Optional[dict], limite_casos: Optional[int] = None) -> str:
    if not fw:
        return ""
    if fw.get("error"):
        return f"<p class='mal'>No se pudo obtener el resumen del firewall: {e(fw['error'])}</p>"
    salud = fw.get("salud", {})
    flujo = "<span class='ok'>OK</span>" if salud.get("ok") else "<span class='mal'>REVISAR</span>"
    partes = [
        "<h2>Flujo de logs</h2>",
        f"<p><b>Ventana:</b> {e(fw.get('desde'))} → {e(fw.get('generado'))}. "
        f"<b>Alertas:</b> {e(fw.get('total', 0))} ({e(fw.get('accionables', 0))} accionables, "
        f"{e(fw.get('telemetria', 0))} telemetría). <b>Estado:</b> {flujo} "
        f"(último evento {e(salud.get('ultimo_evento_fw'))}, hace {e(salud.get('minutos_sin_eventos'))} min).</p>",
    ]
    for ej in salud.get("ejemplos_salud", []):
        partes.append(f"<p class='mal'>⚠ {e(ej)}</p>")
    casos = fw.get("casos", [])
    partes.append("<h2>Casos accionables</h2>")
    partes.append(tabla_casos(casos, limite_casos))
    if fw.get("casos_total", len(casos)) > len(casos):
        partes.append(f"<p class='nota'>El resumen trae {len(casos)} de {e(fw['casos_total'])} casos.</p>")

    pers = [p for p in fw.get("persistentes", []) if p.get("dias_seguidos", 0) >= 2]
    if pers:
        partes.append("<h2>Persistentes (2 o más días seguidos)</h2><table class='t'>"
                      "<tr><th>Equipo</th><th>Tema</th><th>Días seguidos</th></tr>")
        for p in pers:
            partes.append(f"<tr><td class='mono'>{e(p.get('sujeto'))}</td>"
                          f"<td>{e(TEMAS.get(p.get('tema'), p.get('tema')))}</td><td>{e(p.get('dias_seguidos'))}</td></tr>")
        partes.append("</table>")

    lateral = fw.get("lateral", [])
    if lateral:
        partes.append("<h2>Movimiento lateral (10 o más destinos administrativos)</h2><table class='t'>"
                      "<tr><th>Origen</th><th>Zona</th><th>Destinos</th><th>Puertos</th></tr>")
        for l in lateral[:15]:
            partes.append(f"<tr><td class='mono'>{e(l.get('sujeto'))}</td><td>{e(l.get('zona'))}</td>"
                          f"<td>{e(l.get('destinos'))}</td><td class='mono'>{e(', '.join(l.get('puertos', [])))}</td></tr>")
        partes.append("</table>")

    errores = fw.get("errores", {})
    if errores.get("lineas_malas") or errores.get("archivos"):
        partes.append(f"<p class='nota'>Errores de lectura: {e(errores.get('lineas_malas', 0))} líneas inválidas; "
                      f"{e('; '.join(errores.get('archivos', [])))}</p>")
    return "".join(partes)


def consideraciones(umbrales: dict) -> str:
    return (
        "<ul>"
        f"<li><b>Umbrales de servidores:</b> RAM &gt; {e(umbrales.get('ram_percentage', 90))} %, "
        f"disco &gt; {e(umbrales.get('disk_percentage', 85))} %, carga &gt; {e(umbrales.get('cpu_load_avg', 10))}, "
        f"reinicio hace menos de {e(umbrales.get('min_uptime_minutes', 5))} min.</li>"
        "<li><b>Firewall:</b> alertas del agente del FortiGate (clúster Wazuh del firewall) de las últimas 24 h. "
        "Un caso agrupa las alertas de una misma regla y un mismo equipo; se muestran hasta 3 ejemplos.</li>"
        "<li><b>Privacidad:</b> los usuarios de la VPN y los nombres de administradores se ocultan.</li>"
        "<li><b>Destinos aprobados</b> (regla 100704) no generan casos de salida no estándar.</li>"
        "<li><b>Agentes:</b> alertas de nivel 7 o más de las últimas 48 h, sin el ruido "
        "conocido (errores web 500/503, dpkg, SCA, snap, Docker, accesos del propio SIEM). Los usuarios, "
        "RUT y el contenido de leakwatch se ocultan.</li>"
        "</ul>" + definicion_patrones()
    )


# ---------------------------------------------------------------- cruce

def _fw_texto(temas: dict) -> str:
    return "<br>".join(f"{e(TEMAS.get(t, t))} ({e(v.get('n'))})" for t, v in temas.items()) or "—"


def _b_texto(cats: dict) -> str:
    return "<br>".join(f"{e(CATEGORIAS_B.get(c, c))} ({e(n)})" for c, n in cats.items()) or "—"


def seccion_cruce(c: Optional[dict], limite: Optional[int] = None) -> str:
    if not c:
        return ""
    if c.get("error"):
        return f"<p class='mal'>Cruce no disponible: {e(c['error'])}</p>"
    servidores = c.get("servidores", [])
    con_patron = [s for s in servidores if s.get("fuerte")]
    debiles = [s for s in servidores if s["patrones"] and not s.get("fuerte")]
    partes = []
    if not con_patron:
        partes.append("<p>Ningún servidor cumple un patrón de ataque en la ventana.</p>")
    for s in con_patron[:limite] if limite else con_patron:
        nombre = ", ".join(s.get("nombres") or []) or "sin agente"
        partes.append(f"<h2><span class='mono' style='font-size:11pt'>{e(s['ip'])}</span> · {e(nombre)}"
                      f" <span class='muted' style='font-weight:400'>({e(s.get('zona') or '?')})</span></h2>")
        for p in s["patrones"]:
            partes.append(f"<p><b>{e(p['id'])} · {e(p['nombre'])}.</b> {e(p['explicacion'])} "
                          f"<span class='muted'>Kill Chain: {e(p.get('kill_chain'))} · "
                          f"ATT&amp;CK: <span class='mono'>{e(p.get('attack'))}</span></span></p>")
        p0 = s["patrones"][0]
        filas = ["<table class='t'><tr><th>Lado</th><th>Evidencia</th><th>N</th><th>Última</th></tr>"]
        for ev in p0["evidencia_fw"]:
            ej = "<br>".join(e(x) for x in ev.get("ejemplos", []))
            filas.append(f"<tr><td>Firewall</td><td><b>{e(TEMAS.get(ev['tema'], ev['tema']))}</b>"
                         f"<br><span class='mono'>{ej}</span></td><td>{e(ev.get('n'))}</td>"
                         f"<td>{e(ev.get('ultima'))}</td></tr>")
        for ev in p0["evidencia_b"]:
            ej = "<br>".join(e(x) for x in ev.get("ejemplos", []))
            filas.append(f"<tr class='crit'><td>Agente</td><td><b>{e(ev.get('descripcion'))}</b>"
                         f"<br><span class='mono'>{ej}</span><br><span class='muted'>regla {e(ev.get('regla'))}"
                         f", nivel {e(ev.get('nivel'))}</span></td><td>{e(ev.get('n'))}</td>"
                         f"<td>{e(ev.get('ultima'))}</td></tr>")
        filas.append("</table>")
        partes.append("".join(filas))
    if limite and len(con_patron) > limite:
        partes.append(f"<p class='nota'>… y {len(con_patron) - limite} servidores más con patrón.</p>")

    if debiles and not limite:
        partes.append("<h2>Señales débiles</h2><p class='nota'>Coincidencias que no alcanzan a ser patrón "
                      "fuerte: P8 (servidor atacado y petición sospechosa respondida con 200; suele ser "
                      "escaneo o un sitio que responde 200 a rutas inexistentes) o patrones cuyo lado "
                      "firewall es solo telemetría, sin alerta accionable.</p>"
                      "<table class='t'><tr><th>IP</th><th>Agente</th><th>Patrón</th>"
                      "<th>Reglas del agente</th></tr>")
        for s in debiles[:40]:
            reglas = ", ".join(sorted({ev["regla"] for ev in s["patrones"][0]["evidencia_b"]}))
            ids = ", ".join(p["id"] for p in s["patrones"])
            partes.append(f"<tr><td class='mono'>{e(s['ip'])}</td><td>{e(', '.join(s.get('nombres') or []))}</td>"
                          f"<td>{e(ids)}</td><td class='mono'>{e(reglas)}</td></tr>")
        partes.append("</table>")

    resto = [s for s in servidores if not s["patrones"]]
    if resto and not limite:
        partes.append("<h2>Otros servidores con señales graves</h2>"
                      "<p class='nota'>Accionables del firewall o alertas graves del agente que no "
                      "cumplen un patrón. Primero los que tienen señales en ambos lados.</p>"
                      "<table class='t'><tr><th>IP</th><th>Agente</th><th>Firewall</th><th>Agente</th></tr>")
        for s in resto[:60]:
            agente = ", ".join(s.get("nombres") or []) if s["tiene_agente"] else "<span class='mal'>sin agente</span>"
            clase = " class='crit'" if s["ambos"] else ""
            partes.append(f"<tr{clase}><td class='mono'>{e(s['ip'])}</td><td>{agente if not s['tiene_agente'] else e(agente)}</td>"
                          f"<td>{_fw_texto(s['fw'])}</td><td>{_b_texto(s.get('b_categorias', {}))}</td></tr>")
        partes.append("</table>")
        if len(resto) > 60:
            partes.append(f"<p class='nota'>… y {len(resto) - 60} más.</p>")
    return "".join(partes)


def seccion_cobertura(c: Optional[dict]) -> str:
    if not c or c.get("error"):
        return ""
    cob = c["cobertura"]
    partes = [f"<p>De <b>{e(cob['servidores_vistos'])}</b> IP de zonas de servidores que aparecen en el "
              f"firewall, <b>{e(cob['con_agente'])}</b> tienen agente en Wazuh "
              f"(<b>{e(cob['porcentaje'])} %</b>). Agentes registrados: {e(cob['agentes_registrados'])}.</p>"]
    sin = cob.get("sin_agente", [])
    con_acc = [x for x in sin if x["accionables"]]
    if con_acc:
        partes.append("<h2>Sin agente y con alertas accionables</h2><table class='t'>"
                      "<tr><th>IP</th><th>Zona</th><th>Accionables</th><th>Temas</th></tr>")
        for x in con_acc[:40]:
            temas = ", ".join(TEMAS.get(t, t) for t in x["temas"])
            partes.append(f"<tr class='crit'><td class='mono'>{e(x['ip'])}</td><td>{e(x['zona'])}</td>"
                          f"<td>{e(x['accionables'])}</td><td>{e(temas)}</td></tr>")
        partes.append("</table>")
    resto = len(sin) - len(con_acc)
    if resto > 0:
        partes.append(f"<p class='nota'>Además, {resto} IP de zonas de servidores sin agente y sin "
                      f"accionables en la ventana.</p>")
    return "".join(partes)


def definicion_patrones() -> str:
    import cruce as _c
    filas = "".join(f"<li><b>{e(pid)} · {e(nombre)}:</b> {e(expl)} <span class='muted'>"
                    f"(Kill Chain: {e(_c.MARCO[pid][0])}; ATT&amp;CK: {e(_c.MARCO[pid][1])})</span></li>"
                    for pid, _p, nombre, _f, _b, expl in _c.PATRONES)
    return (f"<p><b>Patrones del cruce</b> (firewall y agente a menos de {_c.VENTANA_HORAS} h entre sí; "
            f"unión por IP del servidor):</p><ul>{filas}</ul>")


def seccion_excepciones(cruce: Optional[dict]) -> str:
    """Qué se suprimió y por qué: ninguna excepción esconde evidencia en silencio."""
    x = (cruce or {}).get("excepciones") or {}
    if not (x.get("activas") or x.get("vencidas") or x.get("errores")):
        return ""
    partes = ["<p>Falsos positivos conocidos, revisados por una persona. Cada excepción quita del cruce "
              "solo la evidencia indicada (un tema del firewall o alertas del agente de un servidor). "
              "Las alertas originales siguen en Wazuh.</p>"]
    if x.get("activas"):
        partes.append("<table class='t'><tr><th>Excepción</th><th>Motivo</th><th>Suprimidos hoy</th>"
                      "<th>Vence</th></tr>")
        for f in x["activas"]:
            partes.append(f"<tr><td class='mono'>{e(f['id'])}</td><td>{e(f['motivo'])}<br>"
                          f"<span class='nota'>{e(f['autor'])}</span></td><td>{f['suprimidos']}</td>"
                          f"<td>{e(f['vence'])}</td></tr>")
        partes.append("</table>")
    if x.get("por_vencer"):
        partes.append("<p><b>Por vencer (revisar si siguen vigentes):</b> "
                      + ", ".join(f"{e(f['id'])} ({e(f['vence'])})" for f in x["por_vencer"]) + ".</p>")
    if x.get("vencidas"):
        partes.append("<p><b>Vencidas (ya no se aplican):</b> "
                      + ", ".join(f"{e(f['id'])} ({e(f['vence'])})" for f in x["vencidas"]) + ".</p>")
    if x.get("errores"):
        partes.append("<p><b>Con errores (no se aplican):</b></p><ul>"
                      + "".join(f"<li>{e(m)}</li>" for m in x["errores"]) + "</ul>")
    return "".join(partes)


# ---------------------------------------------------------------- evolución (historial)

def _etapa_nombre(i: int) -> str:
    import cruce as _c
    return _c.KILL_CHAIN[i - 1][0] if 1 <= i <= 7 else "—"


def estado_de(ev: Optional[dict], ip: str, fuente: str, clave: str) -> str:
    """'nuevo', 'día N' o 'reaparece' para un hallazgo de hoy ('' si no hay historial)."""
    if not ev:
        return ""
    for x in ev.get("nuevos", []):
        if (x["ip"], x["fuente"], x["clave"]) == (ip, fuente, clave):
            return "nuevo" if ev.get("corridas_previas") else ""
    for x in ev.get("persistentes", []):
        if (x["ip"], x["fuente"], x["clave"]) == (ip, fuente, clave):
            return f"día {x['seguidos']}"
    for x in ev.get("recurrentes", []):
        if (x["ip"], x["fuente"], x["clave"]) == (ip, fuente, clave):
            return "reaparece"
    return ""


def _chip(texto: str) -> str:
    if not texto:
        return ""
    color = ALERTA if texto == "nuevo" else ("#8A5A00" if texto == "reaparece" else "#666")
    return (f" <span style='font-size:10px;font-weight:700;color:{color};border:1px solid {color};"
            f"border-radius:8px;padding:0 5px;white-space:nowrap'>{e(texto)}</span>")


def _linea_escalada(x: dict) -> str:
    pasos = [f"{p['fecha'][8:10]}-{p['fecha'][5:7]} {', '.join(p['senales'])}" for p in x["linea"]]
    return " → ".join(pasos)


def franja_estados_correo(ev: Optional[dict]) -> str:
    """Cuatro contadores del día en el correo (reemplaza la franja de la Kill Chain)."""
    if not ev:
        return ""
    datos = [("Escalando", len(ev["escalando"]), ALERTA if ev["escalando"] else "#94A3B8"),
             ("Nuevos", len(ev["nuevos"]) if ev.get("corridas_previas") else "—", MARINO),
             ("Persistentes", len(ev["persistentes"]), MARINO),
             ("No aparecen hoy", len(ev["resueltos"]), "#2e7d32")]
    celdas = "".join(
        f"<td width='25%' style='width:25%;padding:0;'><div style='margin:0 3px;background:{CAJA};"
        f"border-radius:6px;text-align:center;padding:7px 2px;font-family:Arial,sans-serif;'>"
        f"<div style='font-size:18px;font-weight:700;color:{color};line-height:1'>{n}</div>"
        f"<div style='font-size:10.5px;color:#555;margin-top:3px'>{nombre}</div></div></td>"
        for nombre, n, color in datos)
    nota = (f"Comparado con los últimos {ev['ventana_dias']} días ({ev['corridas_previas']} informes previos)."
            if ev.get("corridas_previas") else "Primer día de historial: desde mañana se marcan nuevos y persistentes.")
    return ("<table role='presentation' width='100%' cellpadding='0' cellspacing='0' "
            "style='width:100%;table-layout:fixed;border-collapse:collapse;'><tr>" + celdas + "</tr></table>"
            f"<div style='font-size:10px;color:#888;margin:4px 2px 0'>{e(nota)}</div>")


def seccion_evolucion(cruce: Optional[dict]) -> str:
    ev = (cruce or {}).get("evolucion")
    if not ev:
        return ""
    partes = [f"<p>Señales de hoy comparadas con los últimos {ev['ventana_dias']} días "
              f"({ev['corridas_previas']} informes previos). Una señal es un tema del firewall con alertas "
              f"accionables, una categoría grave del agente o un patrón fuerte del cruce. Los ataques suelen "
              f"durar más de un día: lo que importa es qué es nuevo, qué escala y qué sigue sin resolverse.</p>"]
    if ev["escalando"]:
        partes.append("<h2>Escalando</h2><p class='nota'>Servidores que hoy alcanzan una etapa de la Kill "
                      "Chain más avanzada que en todo su historial reciente.</p>"
                      "<table class='t'><tr><th>Servidor</th><th>Etapa</th><th>Línea de tiempo</th></tr>")
        for x in ev["escalando"]:
            partes.append(f"<tr><td class='mono'>{e(x['ip'])}<br><span class='nota'>{e(x['nombre'])}</span></td>"
                          f"<td>{e(_etapa_nombre(x['etapa_antes']))} → <b>{e(_etapa_nombre(x['etapa_hoy']))}</b></td>"
                          f"<td>{e(_linea_escalada(x))}</td></tr>")
        partes.append("</table>")

    def tabla(titulo, nota, filas, cols):
        if not filas:
            return
        partes.append(f"<h2>{titulo}</h2><p class='nota'>{nota}</p><table class='t'><tr>"
                      + "".join(f"<th>{c}</th>" for c in cols) + "</tr>")
        for x in filas[:40]:
            fuente = {"fw": "Firewall", "b": "Agente", "p": "Patrón"}[x["fuente"]]
            fila = [f"<td class='mono'>{e(x['ip'])}</td>", f"<td>{e(x['nombre'])}</td>",
                    f"<td>{fuente}: {e(x['etiqueta'])}</td>"]
            if "Desde" in cols:
                fila += [f"<td>{e(x['desde'])}</td>", f"<td>{x['seguidos']} seguidos ({x['dias']} en total)</td>"]
            partes.append("<tr>" + "".join(fila) + "</tr>")
        if len(filas) > 40:
            partes.append(f"<tr><td colspan='{len(cols)}'>… y {len(filas) - 40} más.</td></tr>")
        partes.append("</table>")

    if ev.get("corridas_previas"):
        tabla("Nuevos", "No aparecían en la ventana.", ev["nuevos"], ["IP", "Agente", "Señal"])
    tabla("Persistentes sin resolver", "También estaban en el informe anterior. Candidatos a ticket con "
          "responsable.", ev["persistentes"], ["IP", "Agente", "Señal", "Desde", "Días"])
    tabla("Reaparecen", "Se vieron antes, desaparecieron y volvieron.", ev["recurrentes"],
          ["IP", "Agente", "Señal", "Desde", "Días"])
    tabla("No aparecen hoy", "Estaban en el informe anterior y hoy no (firewall y patrones). No implica que "
          "estén corregidos: el resumen semanal los da por cerrados tras dos informes sin verse.", ev["resueltos"],
          ["IP", "Agente", "Señal"])
    return "".join(partes)


# ---------------------------------------------------------------- mapa del día

def _color(fuerte: int, debil: int):
    """(fondo, texto) según los servidores que caen en la etapa o técnica."""
    if fuerte >= 2:
        return AZUL, "#fff"
    if fuerte == 1:
        return "#60A5FA", "#fff"
    if debil:
        return "#DBEAFE", "#1E3A8A"
    return "#F1F5F9", "#94A3B8"


def diagrama_kill_chain(cruce: Optional[dict], guia: bool = False) -> str:
    """Franja de las 7 etapas de la Cyber Kill Chain con los servidores del día."""
    import cruce as _c
    if not cruce or cruce.get("error"):
        return ""
    etapas = cruce["mapa"]["etapas"]
    celdas = []
    for i, (nombre, desc) in enumerate(_c.KILL_CHAIN, 1):
        f, d = etapas[i]["fuerte"], etapas[i]["debil"]
        fondo, texto = _color(f, d)
        cifra = f"{f}" + (f" <span style='font-weight:400;font-size:9px'>+{d} débil</span>" if d else "")
        extra = (f"<div style='font-size:8px;line-height:1.25;margin-top:3px;opacity:.85'>{e(desc)}</div>"
                 if guia else "")
        celdas.append(
            f"<td width='14%' style='padding:2px;vertical-align:top;'><div style='background:{fondo};color:{texto};"
            f"border-radius:6px;padding:7px 4px;text-align:center;min-height:{70 if guia else 44}px;'>"
            f"<div style='font-size:9px;font-weight:700;opacity:.8'>{i}</div>"
            f"<div style='font-size:10px;font-weight:700;line-height:1.15'>{e(nombre)}</div>"
            f"<div style='font-size:15px;font-weight:700;margin-top:2px'>{cifra}</div>{extra}</div></td>")
    return ("<table role='presentation' width='100%' cellpadding='0' cellspacing='0' "
            "style='border-collapse:separate;table-layout:fixed;margin:4px 0 8px;'><tr>"
            + "".join(celdas) + "</tr></table>")


CORTOS_KC = ["Recon.", "Prep.", "Entrega", "Explot.", "Instal.", "C2", "Acciones"]


def franja_kill_chain_correo(cruce: Optional[dict]) -> str:
    """Versión para correo: 7 segmentos iguales, nombres cortos, solo patrones fuertes."""
    if not cruce or cruce.get("error"):
        return ""
    etapas = cruce["mapa"]["etapas"]
    celdas = []
    for i, corto in enumerate(CORTOS_KC, 1):
        f, d = etapas[i]["fuerte"], etapas[i]["debil"]
        fondo, texto = _color(f, d)
        celdas.append(
            f"<td width='14%' style='width:14.28%;padding:0;'>"
            f"<div style='background:{fondo};color:{texto};border-radius:6px;height:46px;text-align:center;"
            f"margin:0 2px;"
            f"font-family:Arial,sans-serif;padding-top:7px;box-sizing:border-box;'>"
            f"<div style='font-size:18px;font-weight:700;line-height:1'>{f if f else '&middot;'}</div>"
            f"<div style='font-size:10px;font-weight:700;margin-top:4px;white-space:nowrap'>{i}. {corto}</div>"
            f"</div></td>")
    leyenda = (f"<div style='font-size:10px;color:#888;margin:4px 2px 0'>Número = servidores con patrón. "
               f"<span style='color:{AZUL}'>&#9632;</span> patrón fuerte · "
               f"<span style='color:#93C5FD'>&#9632;</span> solo señal débil. Detalle y ATT&amp;CK en el PDF.</div>")
    return ("<table role='presentation' width='100%' cellpadding='0' cellspacing='0' "
            "style='width:100%;table-layout:fixed;border-collapse:collapse;'><tr>" + "".join(celdas)
            + "</tr></table>" + leyenda)


def matriz_attack(cruce: Optional[dict]) -> str:
    """Mini-matriz MITRE ATT&CK (estilo Navigator) con las técnicas de los patrones."""
    import cruce as _c
    if not cruce or cruce.get("error"):
        return ""
    tec = cruce["mapa"]["tecnicas"]
    columnas = []
    for tactica in _c.TACTICAS:
        filas = []
        for tid, (nombre, tac) in _c.TECNICAS.items():
            if tac != tactica:
                continue
            f, d = tec[tid]["fuerte"], tec[tid]["debil"]
            fondo, texto = _color(f, d)
            n = f" ({f}{'+' + str(d) if d else ''})" if (f or d) else ""
            filas.append(f"<div style='background:{fondo};color:{texto};border:0.5pt solid {BORDE};"
                         f"padding:3px 4px;margin-bottom:3px;font-size:7.5pt;line-height:1.2'>"
                         f"<b>{e(tid)}</b> {e(nombre)}{n}</div>")
        columnas.append(f"<td style='vertical-align:top;padding:0 2px;width:12.5%'>"
                        f"<div style='background:{MARINO};color:#fff;font-size:7.5pt;font-weight:700;"
                        f"padding:4px;margin-bottom:3px;text-align:center'>{e(tactica)}</div>{''.join(filas)}</td>")
    return ("<table width='100%' cellpadding='0' cellspacing='0' style='border-collapse:collapse;"
            "table-layout:fixed;margin:4px 0 6px'><tr>" + "".join(columnas) + "</tr></table>")


def seccion_mapa(cruce: Optional[dict]) -> str:
    if not cruce or cruce.get("error"):
        return ""
    return (
        "<p>Ubicación de los servidores con patrón de hoy en dos marcos de referencia. "
        "El número indica cuántos servidores caen en cada etapa o técnica; el color se intensifica "
        "con los patrones fuertes y las señales débiles se muestran en tono claro.</p>"
        "<h2>Cyber Kill Chain</h2>" + diagrama_kill_chain(cruce, guia=True)
        + "<h2>MITRE ATT&amp;CK</h2>" + matriz_attack(cruce)
        + "<p class='nota'>Marcos: Cyber Kill Chain® de Lockheed Martin y MITRE ATT&amp;CK® "
          "(© The MITRE Corporation). Solo se muestran las técnicas que usan los patrones del cruce.</p>")


# ---------------------------------------------------------------- documentos

def marco_correo(etiqueta: str, titulo: str, kpis: str, subtitulo: str, puntos: list, pie: str) -> str:
    """Correo breve genérico (mismo estilo que el diario): KPIs + lista + pie."""
    lista = ("".join(f"<tr><td style='padding:8px 0;border-bottom:1px solid #eee;font-size:13px;'>{i}</td></tr>"
                     for i in puntos)
             or "<tr><td style='padding:8px 0;font-size:13px;color:#2e7d32;'>Sin pendientes.</td></tr>")
    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<style>{CSS_BASE}</style></head>
<body style="background:{FONDO};margin:0;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:{FONDO};padding:20px 0;"><tr><td align="center">
<table role="presentation" width="640" cellpadding="0" cellspacing="0" style="max-width:640px;width:100%;background:#fff;border-radius:12px;overflow:hidden;">
<tr><td style="background:{MARINO};"><img src="cid:{CID_ENCABEZADO}" alt="Encabezado" width="640"
  style="display:block;width:100%;max-width:640px;height:auto;border:0;"></td></tr>
<tr><td style="padding:22px 26px 6px 26px;">
  <div style="font-size:12px;color:#888;text-transform:uppercase;letter-spacing:.06em;">{e(etiqueta)}</div>
  <div style="font-size:21px;font-weight:700;color:{MARINO};margin-top:2px;">{e(titulo)}</div>
</td></tr>
<tr><td style="padding:8px 20px;"><table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>{kpis}</tr></table></td></tr>
<tr><td style="padding:10px 26px 0 26px;">
  <div style="font-size:15px;font-weight:700;color:{AZUL};margin-bottom:4px;">{e(subtitulo)}</div>
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0">{lista}</table>
</td></tr>
<tr><td style="padding:16px 26px 22px 26px;">
  <div style="font-size:12px;color:#888;margin-top:6px;">{e(pie)}<br>{e(PIE_INSTITUCION)}</div>
</td></tr>
</table></td></tr></table>
</body></html>"""


def _kpi(valor, etiqueta, alerta=False) -> str:
    color = ALERTA if alerta else MARINO
    return (f"<td width='25%' style='padding:6px;'><div style='background:{CAJA};border-radius:10px;"
            f"padding:14px 10px;text-align:center;'><div style='font-size:26px;font-weight:700;color:{color};"
            f"line-height:1.1;'>{e(valor)}</div><div style='font-size:11px;color:#666;margin-top:4px;'>"
            f"{e(etiqueta)}</div></div></td>")


def _conocido(estado: str) -> bool:
    """True si el hallazgo viene de días anteriores sin cambios ('día N'): va resumido, no en detalle."""
    return estado.startswith("día ")


def patrones_nuevos(cruce: Optional[dict]) -> list:
    """Servidores con patrón fuerte que NO vienen de días anteriores (nuevos, reaparecen o sin historial)."""
    if not cruce or cruce.get("error"):
        return []
    ev = cruce.get("evolucion")
    return [s for s in cruce.get("servidores", []) if s.get("fuerte")
            and not _conocido(estado_de(ev, s["ip"], "p", s["patrones"][0]["id"]))]


SALUD_CORREO = ("memoria", "disco", "desconectado")      # "eventos" (cola llena) va solo en el PDF


def salud_nueva(cruce: Optional[dict]) -> list:
    """Problemas de salud de hoy que no venían de días anteriores (los que van en detalle en el correo)."""
    return [x for x in ((cruce or {}).get("salud") or {}).get("problemas", [])
            if x["clave"] in SALUD_CORREO and x.get("seguidos", 1) == 1]


def asunto(fecha: str, problemas: list, fw: Optional[dict], cruce: Optional[dict]) -> str:
    """Asunto según la gravedad real del día: lo que ya se informó ayer no vuelve a alarmar."""
    ev = (cruce or {}).get("evolucion") or {}
    sufijo = " (datos incompletos)" if (cruce or {}).get("avisos_datos") or (cruce or {}).get("error") else ""
    return _asunto(fecha, problemas, fw, cruce, ev) + sufijo


def _asunto(fecha: str, problemas: list, fw: Optional[dict], cruce: Optional[dict], ev: dict) -> str:
    escalando = ev.get("escalando", [])
    nuevos = patrones_nuevos(cruce)
    if escalando:
        return f"ESCALADA: {len(escalando)} SERVIDOR(ES) AVANZARON EN LA KILL CHAIN - {fecha}"
    if nuevos:
        return f"CRUCE: {len(nuevos)} SERVIDOR(ES) CON PATRÓN DE ATAQUE NUEVO - {fecha}"
    if problemas:
        return f"ALERTA MONITOREO{' + REPORTE FIREWALL' if fw else ''} - {fecha}"
    if salud_nueva(cruce):
        n = len({x["ip"] for x in salud_nueva(cruce)})
        return f"SALUD: {n} SERVIDOR(ES) CON PROBLEMAS NUEVOS{' + FIREWALL' if fw else ''} - {fecha}"
    if fw:
        pend = len({x["ip"] for x in ev.get("persistentes", []) if x["fuente"] in ("fw", "p")})
        extra = f" ({pend} pendientes conocidos)" if pend else ""
        return f"REPORTE FIREWALL - sin novedades graves{extra} - {fecha}"
    return f"ALERTA MONITOREO - {fecha}"


def atencion(problemas: list, fw: Optional[dict], cruce: Optional[dict], maximo: int = 6) -> list:
    """Lista corta de lo que requiere atención hoy (texto ya escapado). Solo detalla lo nuevo,
    lo que reaparece o escala; lo que sigue igual que ayer va resumido en una línea."""
    items = [f"<b>Datos incompletos</b> — {e(a)}" for a in (cruce or {}).get("avisos_datos", [])]
    if cruce and cruce.get("error"):
        items.append(f"<b>Cruce</b> — no se pudo calcular ({e(cruce['error'])})")
    ev = (cruce or {}).get("evolucion")
    for x in (ev or {}).get("escalando", []):
        items.append(f"<b class='mono'>{e(x['ip'])}</b> {e(x['nombre'])} — <b>escaló a "
                     f"{e(_etapa_nombre(x['etapa_hoy']))}</b>: {e(_linea_escalada(x))}")
    if cruce and not cruce.get("error"):
        for s in cruce.get("servidores", []):
            if not s.get("fuerte"):
                continue
            p = s["patrones"][0]
            estado = estado_de(ev, s["ip"], "p", p["id"])
            if _conocido(estado):
                continue
            nombre = ", ".join(s.get("nombres") or []) or "sin agente"
            items.append(f"<b class='mono'>{e(s['ip'])}</b> {e(nombre)} — {e(p['id'])} {e(p['nombre'])}"
                         + _chip(estado))
    x = (cruce or {}).get("excepciones") or {}
    if x.get("errores"):
        items.append(f"<b>Excepciones</b> — {len(x['errores'])} con error, no se aplican (ver PDF)")
    if x.get("vencidas") or x.get("por_vencer"):
        items.append(f"<b>Excepciones</b> — {len(x.get('vencidas', []))} vencidas y "
                     f"{len(x.get('por_vencer', []))} por vencer: revisar")
    for s in problemas:
        items.append(f"<b>{e(s['name'])}</b> — {e('; '.join(s['problems']))}")
    if fw and fw.get("error"):
        items.append(f"<b>Firewall</b> — sin datos ({e(fw['error'])})")
    elif fw and not fw.get("salud", {}).get("ok", True):
        items.append("<b>Firewall</b> — revisar el flujo de logs (ver PDF)")
    if fw and not fw.get("error"):
        import cruce as _c
        for c in fw.get("casos", []):
            estado = estado_de(ev, str(c.get("sujeto")), "fw", c.get("tema"))
            if c.get("nivel", 0) >= 12 and len(items) < maximo and _c.caso_util(c) and not _conocido(estado):
                items.append(f"<b class='mono'>{e(c.get('sujeto'))}</b> — "
                             f"{e(TEMAS.get(c.get('tema'), c.get('tema')))} (regla {e(c.get('regla'))})"
                             + _chip(estado))
    items = items[:maximo]
    import salud as _s
    nuevos = {}
    for x in salud_nueva(cruce):
        nuevos.setdefault(x["clave"], []).append(x)
    for clave, xs in nuevos.items():
        lista_ip = ", ".join(f"<span class='mono'>{e(x['ip'])}</span> {e(x['nombre'])}"
                             + (f" ({e(x['detalle'])})" if x.get("detalle") and clave == "memoria" else "")
                             for x in xs[:4])
        items.append(f"<b>{e(_s.TIPOS[clave][0])}</b> — {lista_ip}{f' y {len(xs) - 4} más' if len(xs) > 4 else ''}")
    conocidos = [x for x in ((cruce or {}).get("salud") or {}).get("problemas", [])
                 if x["clave"] in SALUD_CORREO and x.get("seguidos", 1) > 1]
    if conocidos:
        muestra = ", ".join(f"<span class='mono'>{e(x['ip'])}</span> {e(_s.TIPOS[x['clave']][0].lower())} "
                            f"({x['seguidos']} d)" for x in conocidos[:3])
        items.append(f"<span style='color:#666'><b>{len(conocidos)} problemas de salud conocidos</b>: {muestra}"
                     f"{f' y {len(conocidos) - 3} más' if len(conocidos) > 3 else ''}.</span>")
    pers = [x for x in (ev or {}).get("persistentes", []) if x["fuente"] in ("fw", "p")]
    if pers:
        por_ip = {}
        for x in pers:                                    # ya vienen ordenados: más días primero
            por_ip.setdefault(x["ip"], []).append(x)
        muestra = ", ".join(f"<span class='mono'>{e(ip)}</span> {e(v[0]['etiqueta'].lower())} "
                            f"({v[0]['seguidos']} d)" for ip, v in list(por_ip.items())[:4])
        mas = f" y {len(por_ip) - 4} más" if len(por_ip) > 4 else ""
        items.append(f"<span style='color:#666'><b>{len(por_ip)} servidores con pendientes conocidos</b> "
                     f"(siguen igual que ayer): {muestra}{mas}. Lista completa en el PDF.</span>")
    return items


def html_correo(fecha: str, problemas: list, estados: list, fw: Optional[dict],
                umbrales: dict, pdf_adjunto: bool, cruce: Optional[dict] = None,
                analisis_ia: Optional[str] = None) -> str:
    """Correo breve: indicadores, lo que requiere atención y el PDF adjunto.
    Si no hay PDF, agrega el detalle completo debajo."""
    patrones = (cruce or {}).get("con_patron", 0) if cruce and not cruce.get("error") else "—"
    acc = fw.get("accionables", 0) if fw and not fw.get("error") else "—"
    cob = cruce["cobertura"]["porcentaje"] if cruce and not cruce.get("error") else None
    kpis = (_kpi(patrones, "servidores con patrón de ataque", isinstance(patrones, int) and patrones > 0)
            + _kpi(acc, "alertas accionables del firewall")
            + _kpi(len(problemas), "servidores con problemas", len(problemas) > 0)
            + _kpi(f"{cob} %" if cob is not None else "—", "servidores con agente"))
    items = atencion(problemas, fw, cruce)
    lista = ("".join(f"<tr><td style='padding:8px 0;border-bottom:1px solid #eee;font-size:13px;'>{i}</td></tr>"
                     for i in items)
             or "<tr><td style='padding:8px 0;font-size:13px;color:#2e7d32;'>Nada nuevo hoy.</td></tr>")
    ia = ""
    if analisis_ia:
        ia = (f"<div style='margin-top:18px;padding:12px 14px;background:{CAJA};border-left:3px solid {MARINO};"
              f"border-radius:6px;font-size:13px;'><b>Análisis asistido por IA (verificar)</b><br>"
              f"<div style='margin-top:6px'>{md_a_html(analisis_ia, 'font-size:13px')}</div></div>")
    kc = ""
    if cruce and not cruce.get("error") and cruce.get("evolucion"):
        kc = (f"<tr><td style='padding:6px 24px 0 24px;'><div style='font-size:12px;font-weight:700;"
              f"color:{MARINO};margin:0 0 2px 2px;'>Evolución respecto de días anteriores</div>"
              f"{franja_estados_correo(cruce['evolucion'])}</td></tr>")
    pie = ("El detalle completo va en el PDF adjunto." if pdf_adjunto
           else "No se pudo generar el PDF: el detalle va a continuación.")
    detalle = ""
    if not pdf_adjunto:
        detalle = (seccion_cruce(cruce) if cruce else "") + seccion_servidores(problemas, estados) \
            + (seccion_firewall(fw, 40) if fw else "") + "<h2>Consideraciones</h2>" + consideraciones(umbrales)
    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<style>{CSS_BASE}</style></head>
<body style="background:{FONDO};margin:0;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:{FONDO};padding:20px 0;"><tr><td align="center">
<table role="presentation" width="640" cellpadding="0" cellspacing="0" style="max-width:640px;width:100%;background:#fff;border-radius:12px;overflow:hidden;">
<tr><td style="background:{MARINO};"><img src="cid:{CID_ENCABEZADO}" alt="Encabezado" width="640"
  style="display:block;width:100%;max-width:640px;height:auto;border:0;"></td></tr>
<tr><td style="padding:22px 26px 6px 26px;">
  <div style="font-size:12px;color:#888;text-transform:uppercase;letter-spacing:.06em;">Informe diario · {e(fecha)}</div>
  <div style="font-size:21px;font-weight:700;color:{MARINO};margin-top:2px;">Monitoreo y seguridad</div>
</td></tr>
<tr><td style="padding:8px 20px;"><table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>{kpis}</tr></table></td></tr>
{kc}
<tr><td style="padding:10px 26px 0 26px;">
  <div style="font-size:15px;font-weight:700;color:{AZUL};margin-bottom:4px;">Requiere atención</div>
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0">{lista}</table>
  {ia}
</td></tr>
<tr><td style="padding:16px 26px 22px 26px;">{detalle}
  <div style="font-size:12px;color:#888;margin-top:6px;">{pie}<br>{e(PIE_INSTITUCION)}</div>
</td></tr>
</table></td></tr></table>
</body></html>"""


_RE_VINETA = re.compile(r"^(?:[-*•]|\d+[.)])\s+")
_RE_NEGRITA = re.compile(r"\*\*(.+?)\*\*|__(.+?)__")
_RE_CURSIVA = re.compile(r"(?<![*\w])\*(?!\s)(.+?)(?<!\s)\*(?![*\w])")
_RE_CODIGO = re.compile(r"`([^`]+)`")


def _md_linea(texto: str) -> str:
    """Escapa y luego aplica **negrita**, *cursiva* y `código` (nada más)."""
    s = e(texto)
    s = _RE_NEGRITA.sub(lambda m: f"<b>{m.group(1) or m.group(2)}</b>", s)
    s = _RE_CURSIVA.sub(r"<i>\1</i>", s)
    return _RE_CODIGO.sub(r"<span class='mono'>\1</span>", s)


def md_a_html(texto: str, estilo_li: str = "") -> str:
    """Markdown básico del modelo -> HTML seguro: títulos, viñetas, negritas, párrafos."""
    partes, lista = [], []

    def cerrar():
        if lista:
            partes.append(f"<ul style='margin:4px 0 4px;padding-left:18px'>{''.join(lista)}</ul>")
            lista.clear()

    for linea in (texto or "").splitlines():
        l = linea.strip()
        if not l:
            cerrar()
            continue
        if l.startswith("#"):
            cerrar()
            partes.append(f"<p style='margin:6px 0 2px'><b>{_md_linea(l.lstrip('#').strip())}</b></p>")
        elif _RE_VINETA.match(l):
            lista.append(f"<li style='margin:0 0 4px;{estilo_li}'>{_md_linea(_RE_VINETA.sub('', l, 1))}</li>")
        else:
            cerrar()
            partes.append(f"<p style='margin:0 0 6px'>{_md_linea(l)}</p>")
    cerrar()
    return "".join(partes)


def seccion_ia(texto: str) -> str:
    """Texto del modelo de IA en el PDF."""
    cuerpo = md_a_html(texto)
    return ("<p class='nota'>Generado por un modelo de lenguaje a partir del resumen del día y contrastado "
            "con los datos. Son sugerencias: verificar antes de actuar.</p>" + cuerpo)


def seccion_salud(cruce: Optional[dict]) -> str:
    """Disponibilidad según los agentes: memoria, disco, eventos perdidos y desconexiones."""
    import salud as _s
    s = (cruce or {}).get("salud")
    if not s:
        return ""
    if s.get("error"):
        return f"<p>Sin datos de salud: {e(s['error'])}.</p>"
    partes = []
    for clave, (titulo, nota) in _s.TIPOS.items():
        xs = [x for x in s["problemas"] if x["clave"] == clave]
        if not xs:
            continue
        filas = "".join(
            f"<tr><td class='mono'>{e(x['ip'])}</td><td>{e(x['nombre'])}</td><td>{e(x.get('detalle') or '—')}</td>"
            f"<td>{x['n'] if clave != 'desconectado' else '—'}</td><td>{e(x.get('ultima') or '—')}</td>"
            f"<td>{'nuevo' if x.get('seguidos', 1) == 1 else str(x['seguidos']) + ' días'}</td></tr>" for x in xs)
        det = "Proceso terminado" if clave == "memoria" else "Detalle"
        partes.append(f"<h2>{e(titulo)} ({len(xs)})</h2><p class='nota'>{e(nota)}</p><table class='t'><tr>"
                      f"<th>IP</th><th>Servidor</th><th>{det}</th><th>Eventos</th><th>Último</th><th>Estado</th></tr>"
                      f"{filas}</table>")
    total = s.get("desconectados_total")
    pie = (f"<p class='nota'>Agentes registrados que no están activos (total, incluye antiguos): {total}. "
           "Solo se listan arriba los que se desconectaron desde el informe anterior.</p>" if total is not None else "")
    if not partes:
        return "<p>Sin problemas de memoria, disco ni pérdida de eventos en las últimas 24 horas.</p>" + pie
    return "".join(partes) + pie


def html_pdf(fecha: str, problemas: list, estados: list, fw: Optional[dict], umbrales: dict,
             encargados: list, cruce: Optional[dict] = None, analisis_ia: Optional[str] = None) -> str:
    secciones = [("Resumen ejecutivo", resumen_ejecutivo(problemas, fw, cruce))]
    if cruce and not cruce.get("error") and seccion_evolucion(cruce):
        secciones.append(("Evolución: nuevo, escalando y persistente", seccion_evolucion(cruce)))
    if analisis_ia:
        secciones.append(("Análisis asistido por IA", seccion_ia(analisis_ia)))
    if cruce:
        secciones.append(("Servidores con señales en firewall y en agente", seccion_cruce(cruce)))
        if not cruce.get("error"):
            secciones.append(("Cobertura de agentes", seccion_cobertura(cruce)))
        if seccion_excepciones(cruce):
            secciones.append(("Excepciones aplicadas", seccion_excepciones(cruce)))
    secciones.append(("Estado de los servidores", seccion_servidores(problemas, estados)))
    if seccion_salud(cruce):
        secciones.append(("Salud de los servidores (según agentes)", seccion_salud(cruce)))
    if fw:
        secciones.append(("Firewall perimetral", seccion_firewall(fw)))
    if cruce and not cruce.get("error"):
        secciones.append(("Referencia: Kill Chain y MITRE ATT&CK del día", seccion_mapa(cruce)))
    secciones.append(("Consideraciones y limitaciones", consideraciones(umbrales)))

    return documento_pdf("Informe diario de monitoreo y seguridad", fecha, encargados, secciones)


def documento_pdf(titulo: str, subtitulo: str, encargados: list, secciones: list) -> str:
    """Portada + índice + secciones numeradas, con el estilo institucional."""
    indice = "".join(f"<p>{i}. {e(t)}</p>" for i, (t, _) in enumerate(secciones, 1))
    cuerpo = "".join(f"<h1>{i}. {e(t)}</h1>{html}" for i, (t, html) in enumerate(secciones, 1))
    lista = "".join(f"<li>{e(n)}</li>" for n in encargados)
    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><title>{e(titulo)} {e(subtitulo)}</title>
<style>{CSS_BASE}{CSS_PDF}</style></head><body>
<div class="franja"><img src="{ENCABEZADO.name}" alt="Encabezado"></div>
<div class="portada">
  <div class="titulo">{e(titulo)}</div>
  <div class="sub">{e(subtitulo)}</div>
  <div class="meta">Encargados:<ul>{lista}</ul></div>
</div>
<div class="indice"><h2 style="color:#222">Índice</h2>{indice}</div>
{cuerpo}
</body></html>"""


def generar_pdf(html: str) -> Optional[bytes]:
    """HTML -> PDF con WeasyPrint. Devuelve None si no está disponible o falla."""
    try:
        from weasyprint import HTML
    except Exception as ex:  # ImportError o librerías del sistema faltantes
        logging.getLogger("monitor").warning(f"WeasyPrint no disponible, sin PDF: {ex}")
        return None
    try:
        return HTML(string=html, base_url=str(ASSETS)).write_pdf()
    except Exception as ex:
        logging.getLogger("monitor").error(f"Error generando PDF: {ex}")
        return None
