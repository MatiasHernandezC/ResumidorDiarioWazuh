"""Cruce entre el firewall (fw_resumen.py) y los agentes (b_resumen.py).

La unión es por IP del servidor. Los patrones son reglas explícitas: cada
hallazgo dice qué evidencia del firewall y qué evidencia del agente lo activó,
y solo se considera si ambas ocurrieron a menos de VENTANA_HORAS entre sí.
"""
from datetime import datetime, timedelta
from typing import Optional

VENTANA_HORAS = 24

# Temas del firewall que hablan de un servidor concreto
FW_TEMAS = {"intrusion", "explotacion", "mineria", "malware", "acceso_remoto", "salida",
            "exposicion", "navegacion", "correo", "ataque_recibido", "ips_origen", "lateral"}
# Categorías del agente que justifican mirar el firewall (B -> C)
# "sabotaje" (agente detenido) no está: en la práctica son reinicios y actualizaciones de
# agentes (74 IPs en 48 h al 10-12-2026). Solo cuenta dentro del patrón P7.
B_GRAVES = {"webshell", "web_exito", "wp_login", "persistencia", "usuarios", "ransomware", "fuga"}
# Actividad del servidor en el firewall que no es solo "lo atacaron" o "navegó"
FW_ACTIVIDAD = {"intrusion", "explotacion", "mineria", "malware", "acceso_remoto", "salida",
                "exposicion", "correo", "ips_origen", "lateral"}

# (id, prioridad, nombre, temas firewall, categorías agente, explicación)
PATRONES = [
    ("P1", 100, "Intrusión o exposición y artefacto web nuevo",
     {"intrusion", "exposicion"}, {"webshell", "web_exito"},
     "El firewall vio un ataque que el IPS no bloqueó o una conexión aceptada a un servicio "
     "administrativo, y el agente detectó un webshell, un PHP nuevo o un ataque web con respuesta 200."),
    # Sin "sabotaje": al 11-12-2026, 31 de 32 "agente detenido" ocurrieron entre 06:00 y 07:00,
    # la ventana de apt-daily-upgrade (reinicio del agente al actualizar paquetes).
    ("P7", 95, "Ransomware con actividad de red",
     FW_ACTIVIDAD, {"ransomware"},
     "El agente reporta cifrado o borrado masivo de archivos y el firewall vio al servidor "
     "salir de forma anómala, atacar o quedar expuesto."),
    ("P2", 95, "Señales de compromiso y salida anómala",
     {"salida", "acceso_remoto", "mineria", "malware"},   # sin navegación ni correo: apt y envío de mail normales
     {"webshell", "persistencia", "usuarios", "web_exito", "wp_login"},
     "El agente detectó cambios típicos de un compromiso (webshell, persistencia, cuentas) "
     "y el firewall vio al servidor salir a internet de forma anómala."),
    # Sin "web_ataque": son ataques RECIBIDOS (escáneres), no señales de intrusión. Al 14-12-2026
    # el único P3 fuerte de la semana era un sitio que reenvía sus logs (con los ataques dentro)
    # a monitor.citi, y el IPS lo vio como "explotación desde" el sitio.
    ("P3", 90, "Servidor usado como origen de ataques",
     {"explotacion", "ips_origen", "lateral"},
     {"webshell", "web_exito", "persistencia", "usuarios"},
     "El firewall vio ataques que salen desde el servidor y el agente tiene señales de "
     "intrusión: posible pivote."),
    ("P4", 85, "Minería con cambios en el sistema",
     {"mineria"}, {"persistencia", "recursos", "puertos", "archivos", "usuarios"},
     "El firewall vio minería y el agente reporta persistencia, consumo de recursos o "
     "cambios de archivos o puertos."),
    ("P5", 80, "Servicio administrativo expuesto con accesos o cambios",
     {"exposicion"}, {"login", "usuarios", "persistencia", "puertos"},
     "El firewall aceptó conexiones desde internet a un servicio administrativo y el agente "
     "registra logins, cuentas, persistencia o puertos nuevos."),
    ("P8", 60, "Servidor atacado desde internet con artefacto web",
     {"ataque_recibido"}, {"webshell", "web_exito"},
     "El IPS bloqueó ataques hacia el servidor (frecuente en servidores públicos) y el agente "
     "detectó un webshell, un PHP nuevo o un ataque web con respuesta 200: el ataque pudo entrar por otra vía."),
    ("P6", 75, "Acceso remoto y cambios de cuentas o puertos",
     {"acceso_remoto"}, {"usuarios", "persistencia", "puertos", "login"},
     "El servidor usa AnyDesk/TeamViewer u otra herramienta y el agente registra cambios "
     "de cuentas, persistencia, puertos o logins externos."),
]

# Patrones débiles: se informan aparte y no cuentan como "servidor con patrón".
# P8 se basa en reglas de logs de acceso (100254, 100620-100625): intentos respondidos con 200,
# no archivos plantados. Al 10-12-2026 eran 17 de 18 "patrones".
DEBILES = {"P8"}
# Patrones que la organización decidió no evaluar (config.yml -> sitio.patrones_desactivados)
DESACTIVADOS = set()


def _tema_util(tema: str, t: dict) -> bool:
    """Descarta lecturas engañosas del firewall antes de evaluar patrones."""
    if tema == "mineria":
        ej = [str(e) for e in t.get("ejemplos", [])]
        if ej and all(e.endswith(":53") for e in ej):
            return False   # consultas DNS a dominios de pools: el servidor es un resolver, no un minero
    return True


def caso_util(c: dict) -> bool:
    """Lo mismo para los casos del firewall que se listan aparte (atención, IA)."""
    return _tema_util(c.get("tema", ""), c)


def _con_alerta_fw(p: dict) -> bool:
    """Un patrón es fuerte solo si el lado firewall tiene al menos una alerta accionable."""
    return any((e.get("acc") or 0) > 0 for e in p.get("evidencia_fw", []))

# Marcos de referencia: Cyber Kill Chain (Lockheed Martin) y MITRE ATT&CK.
KILL_CHAIN = [
    ("Reconocimiento", "El atacante investiga y escanea el objetivo."),
    ("Preparación", "Arma el ataque: exploit más puerta trasera."),
    ("Entrega", "Hace llegar el ataque: web, correo, USB, servicio expuesto."),
    ("Explotación", "Aprovecha una vulnerabilidad para ejecutar código."),
    ("Instalación", "Deja persistencia: webshell, cuenta, tarea programada."),
    ("Comando y control", "Abre un canal para operar a distancia."),
    ("Acciones sobre objetivos", "Logra su fin: robar, cifrar, minar, pivotar."),
]
TACTICAS = ["Reconocimiento", "Acceso inicial", "Ejecución", "Persistencia", "Evasión de defensas",
            "Movimiento lateral", "Comando y control", "Impacto"]
TECNICAS = {   # id: (nombre, táctica)
    "T1595": ("Active Scanning", "Reconocimiento"),
    "T1190": ("Exploit Public-Facing Application", "Acceso inicial"),
    "T1133": ("External Remote Services", "Acceso inicial"),
    "T1078": ("Valid Accounts", "Acceso inicial"),
    "T1053": ("Scheduled Task/Job", "Ejecución"),
    "T1505.003": ("Web Shell", "Persistencia"),
    "T1136": ("Create Account", "Persistencia"),
    "T1098": ("Account Manipulation", "Persistencia"),
    "T1543": ("Create or Modify System Process", "Persistencia"),
    "T1562.001": ("Disable or Modify Tools", "Evasión de defensas"),
    "T1210": ("Exploitation of Remote Services", "Movimiento lateral"),
    "T1219": ("Remote Access Software", "Comando y control"),
    "T1571": ("Non-Standard Port", "Comando y control"),
    "T1486": ("Data Encrypted for Impact", "Impacto"),
    "T1496": ("Resource Hijacking", "Impacto"),
}
# patrón: (etapas de la Kill Chain, 1-7; técnicas ATT&CK)
MAPEO = {
    "P1": ([4, 5], ["T1190", "T1505.003"]),
    "P2": ([5, 6], ["T1505.003", "T1136", "T1053", "T1219", "T1571"]),
    "P3": ([7], ["T1210"]),
    "P4": ([5, 7], ["T1496", "T1053", "T1543"]),
    "P5": ([3, 4, 5], ["T1133", "T1078"]),
    "P6": ([5, 6], ["T1219", "T1136", "T1098"]),
    "P7": ([7], ["T1486", "T1562.001"]),
    "P8": ([1, 4, 5], ["T1595", "T1190", "T1505.003"]),
}
MARCO = {pid: (" → ".join(KILL_CHAIN[i - 1][0] for i in etapas), ", ".join(tecs))
         for pid, (etapas, tecs) in MAPEO.items()}


def mapa_del_dia(servidores: list) -> dict:
    """Cuántos servidores caen en cada etapa y técnica (fuertes y débiles por separado)."""
    etapas = {i: {"fuerte": 0, "debil": 0} for i in range(1, 8)}
    tecnicas = {t: {"fuerte": 0, "debil": 0} for t in TECNICAS}
    for s in servidores:
        if not s.get("patrones"):
            continue
        clase = "fuerte" if s.get("fuerte") else "debil"
        vistas_e, vistas_t = set(), set()
        for p in s["patrones"]:
            e_, t_ = MAPEO.get(p["id"], ([], []))
            vistas_e.update(e_)
            vistas_t.update(t_)
        for i in vistas_e:
            etapas[i][clase] += 1
        for tec in vistas_t:
            tecnicas[tec][clase] += 1
    return {"etapas": etapas, "tecnicas": tecnicas}


def _ts(texto: Optional[str]) -> Optional[datetime]:
    try:
        return datetime.strptime(texto, "%Y-%m-%d %H:%M")
    except (TypeError, ValueError):
        return None


def cerca(a_ini, a_fin, b_ini, b_fin, horas=VENTANA_HORAS) -> bool:
    """Los intervalos [a] y [b] están a menos de `horas` (o se solapan)."""
    a_ini, a_fin, b_ini, b_fin = (_ts(x) for x in (a_ini, a_fin, b_ini, b_fin))
    if None in (a_ini, a_fin, b_ini, b_fin):
        return True  # sin fechas no se descarta por tiempo
    hueco = max(a_ini, b_ini) - min(a_fin, b_fin)
    return hueco <= timedelta(hours=horas)


def _inventario_ips(b: dict) -> dict:
    ips = {}
    for ag in b.get("inventario", []) or []:
        if ag.get("ip"):
            ips[ag["ip"]] = ag
    return ips


def evaluar_patrones(fw_ip: dict, b_ip: dict) -> list:
    """Patrones que calzan para una IP, con su evidencia."""
    temas = (fw_ip or {}).get("temas", {})
    alertas = (b_ip or {}).get("alertas", [])
    hallados = []
    for pid, prio, nombre, fw_set, b_set, explicacion in PATRONES:
        if pid in DESACTIVADOS:
            continue
        ev_fw, ev_b = [], []
        for tema, t in temas.items():
            if tema not in fw_set or not _tema_util(tema, t):
                continue
            for al in alertas:
                if al.get("cat") in b_set and cerca(t.get("primera"), t.get("ultima"),
                                                    al.get("primera"), al.get("ultima")):
                    if tema not in [x["tema"] for x in ev_fw]:
                        ev_fw.append({"tema": tema, "n": t.get("n"), "acc": t.get("acc", 0),
                                      "ultima": t.get("ultima"), "ejemplos": t.get("ejemplos", [])[:2]})
                    if al.get("regla") not in [x["regla"] for x in ev_b]:
                        ev_b.append({"regla": al.get("regla"), "cat": al.get("cat"),
                                     "nivel": al.get("nivel"), "descripcion": al.get("descripcion"),
                                     "n": al.get("n"), "ultima": al.get("ultima"),
                                     "ejemplos": al.get("ejemplos", [])[:2]})
        if ev_fw and ev_b:
            kc, attck = MARCO.get(pid, ("", ""))
            hallados.append({"id": pid, "prioridad": prio, "nombre": nombre,
                             "explicacion": explicacion, "kill_chain": kc, "attack": attck,
                             "evidencia_fw": ev_fw, "evidencia_b": ev_b})
    hallados.sort(key=lambda h: -h["prioridad"])
    return hallados


def cruzar(fw: Optional[dict], b: Optional[dict]) -> dict:
    """Une ambos resúmenes. Si falta uno, devuelve {'error': ...}."""
    if not fw or fw.get("error"):
        return {"error": "sin resumen del firewall"}
    if not b or b.get("error"):
        return {"error": "sin resumen de agentes" + (f": {b['error']}" if b and b.get("error") else "")}

    por_ip = fw.get("por_ip", {}) or {}
    agentes = b.get("agentes", {}) or {}
    inventario = _inventario_ips(b)

    def tiene_agente(ip):
        return ip in inventario or ip in agentes

    def nombres(ip):
        n = list((agentes.get(ip) or {}).get("nombres", []))
        if not n and ip in inventario and inventario[ip].get("nombre"):
            n = [inventario[ip]["nombre"]]
        return n

    candidatos = set()
    # C -> B: servidores con accionables en el firewall
    for ip, e in por_ip.items():
        if e.get("accionables", 0) > 0 and any(t in FW_TEMAS for t in e.get("temas", {})):
            candidatos.add(ip)
    # B -> C: agentes con alertas graves
    for ip, e in agentes.items():
        if B_GRAVES & set(e.get("categorias", {})):
            candidatos.add(ip)

    servidores = []
    for ip in candidatos:
        fw_ip = por_ip.get(ip) or {}
        b_ip = agentes.get(ip) or {}
        patrones = evaluar_patrones(fw_ip, b_ip)
        fw_temas = {t: v for t, v in fw_ip.get("temas", {}).items() if t in FW_TEMAS}
        b_graves = [a for a in b_ip.get("alertas", []) if a.get("cat") in B_GRAVES]
        ambos = bool(fw_temas) and bool(b_ip.get("alertas"))
        prioridad = (patrones[0]["prioridad"] if patrones else 0) \
            + (20 if ambos else 0) + min(fw_ip.get("accionables", 0), 10) + b_ip.get("nivel_max", 0)
        fuertes = [p for p in patrones if p["id"] not in DEBILES and _con_alerta_fw(p)]
        servidores.append({
            "fuerte": bool(fuertes),
            "ip": ip, "nombres": nombres(ip), "zona": fw_ip.get("zona"),
            "tiene_agente": tiene_agente(ip), "ambos": ambos, "prioridad": prioridad,
            "patrones": fuertes or patrones,
            "fw": {t: {"n": v.get("n"), "acc": v.get("acc", 0), "ultima": v.get("ultima"),
                       "ejemplos": v.get("ejemplos", [])[:2]} for t, v in fw_temas.items()},
            "b": (b_graves or b_ip.get("alertas", []))[:5],
            "b_categorias": b_ip.get("categorias", {}),
        })
    servidores.sort(key=lambda s: (not s["fuerte"], not s["patrones"], not s["ambos"],
                                   -s["prioridad"], s["ip"]))

    # Cobertura: IPs de zonas de servidores vistas por el firewall
    vistos = [ip for ip, e in por_ip.items() if e.get("servidor")]
    con_agente = [ip for ip in vistos if tiene_agente(ip)]
    sin_agente = sorted(
        ({"ip": ip, "zona": e.get("zona"), "servidor": e.get("servidor"),
          "accionables": e.get("accionables", 0), "temas": sorted(e.get("temas", {}))}
         for ip, e in por_ip.items()
         if not tiene_agente(ip) and (e.get("servidor") or e.get("accionables", 0) > 0)),
        key=lambda x: (-x["accionables"], x["ip"]))

    return {
        "ventana_horas": VENTANA_HORAS,
        "servidores": servidores,
        "mapa": mapa_del_dia(servidores),
        "con_patron": sum(1 for s in servidores if s["fuerte"]),
        "senal_debil": sum(1 for s in servidores if s["patrones"] and not s["fuerte"]),
        "ambos": sum(1 for s in servidores if s["ambos"]),
        "cobertura": {
            "servidores_vistos": len(vistos), "con_agente": len(con_agente),
            "porcentaje": round(100 * len(con_agente) / len(vistos), 1) if vistos else None,
            "agentes_registrados": len(inventario),
            "sin_agente": sin_agente,
            "sin_agente_con_accionables": sum(1 for x in sin_agente if x["accionables"]),
        },
    }


def tiene_hallazgos(c: Optional[dict]) -> bool:
    if not c or c.get("error"):
        return False
    return bool(c.get("servidores")) or bool(c["cobertura"].get("sin_agente_con_accionables"))
