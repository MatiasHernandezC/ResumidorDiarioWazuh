#!/usr/bin/env python3
"""Asistente de configuración e instalación: interfaz web local, paso a paso.

Uso:
    python3 configurar.py                 # abre el navegador en http://127.0.0.1:8765/?t=...
    python3 configurar.py --puerto 9000 --sin-navegador

Pide la organización, el correo, los servidores Wazuh (dos instalaciones separadas —p. ej. con
Cross-Cluster Search— o una sola, con o sin nodos workers), las redes, el horario, la IA (local con
recomendación según el equipo, o externa con API key) y, opcionalmente, las reglas propias de la
organización. Luego genera:
    .env                          credenciales SMTP, API key de IA y llave SSH (permisos 600)
    config.yml                    configuración de la app (permisos 600)
    excepciones.yml               vacío, si no existe
    assets/encabezado_propio.png  si se sube un encabezado
    despliegue/                   lo que hay que instalar en los servidores Wazuh y en el cron
y, si se autoriza, hace la instalación: scripts y sudoers en cada servidor Wazuh, contenedores,
modelo de IA, cron y una prueba final.

Seguridad:
    - Solo escucha en 127.0.0.1. En un servidor sin escritorio: ssh -L 8765:127.0.0.1:8765 servidor
    - Cada petición exige un token aleatorio (impide que otra página del navegador la use).
    - Las contraseñas y la API key nunca vuelven al navegador ni se escriben en logs. Las contraseñas
      de administración de los servidores Wazuh no se guardan en ningún archivo.
    - Antes de cambiar algo en un servidor Wazuh se muestra el script exacto y se pide autorización;
      la huella SSH del servidor se confirma antes de conectarse.
    - Antes de sobrescribir .env, config.yml o archivos en los servidores se guarda un respaldo.

Solo usa la biblioteca estándar (no requiere instalar nada).
"""
import argparse
import base64
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import smtplib
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from datetime import datetime
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

BASE = Path(__file__).resolve().parent
LLAVE_CONTENEDOR = "/root/.ssh/id_rsa"        # docker-compose monta la llave elegida en esta ruta
MAX_CUERPO = 4 * 1024 * 1024                  # 4 MB (incluye el encabezado en base64)
MAX_NODOS = 16

RE_CORREO = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
RE_USUARIO = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")              # seguro para sudoers
RE_HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
RE_HORA = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
RE_ZONA_FW = re.compile(r"^[\w.-]{1,40}$")
RE_GRUPO = re.compile(r"^[\w.-]{1,60}$")
RE_TEXTO = re.compile(r"^[^\r\n<>\"]{1,80}$")                       # sin saltos (cabecera From)
RE_MODELO = re.compile(r"^[\w.:/-]{1,80}$")
RE_REGLA = re.compile(r"^\d{1,7}$")
RE_PATRON = re.compile(r"^P\d{1,2}$")

MODELOS_LOCALES = {          # modelo: (RAM libre necesaria en GB, disco en GB, descripción)
    "qwen2.5:3b": (5, 3, "liviano · ~4 GB de RAM"),
    "qwen2.5:7b": (9, 6, "equilibrado · ~8 GB de RAM"),
    "qwen2.5:14b": (18, 11, "mejor redacción · ~14 GB de RAM, lento sin GPU"),
}
MODELOS_ANTHROPIC = ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5"]

DESC_CATEGORIAS = {
    "webshell": "Webshell o PHP nuevo", "web_exito": "Ataque web con respuesta 200",
    "wp_login": "Login WordPress externo", "codigo_expuesto": "Código expuesto (.git)",
    "persistencia": "Persistencia (cron, servicios, llaves)", "usuarios": "Cuentas y sudo",
    "ransomware": "Ransomware", "sabotaje": "Agente o servicio detenido", "fuga": "Fuga de credenciales",
    "puertos": "Puertos nuevos", "archivos": "Archivos modificados", "login": "Inicios de sesión",
    "rootcheck": "Rootcheck", "vulnerabilidad": "Vulnerabilidades", "recursos": "Memoria y disco",
    "salud_agente": "Salud del agente", "ids": "IDS (Suricata)", "web_ataque": "Ataques web recibidos",
}


# ----------------------------------------------------------------- valores por defecto

def por_defecto() -> dict:
    return {
        "organizacion": {"institucion": "Unidad de Monitoreo y Ciberseguridad", "remitente": "Monitor SIEM",
                         "admin_nombre": "", "admin_correo": "", "encargados": []},
        "correo": {"smtp_server": "smtp.gmail.com", "smtp_port": 587, "use_tls": True, "usuario": "",
                   "password": "", "remitente_correo": "", "destinatarios": []},
        "wazuh": {"topologia": "dos", "agente_firewall": "003", "nodos_extra": [],
                  "fw": {"host": "", "usuario": "", "puerto": 22, "servicios": ["wazuh-manager"]},
                  "agentes": {"host": "", "usuario": "", "puerto": 22, "servicios": ["wazuh-manager"]},
                  "llave": str(Path.home() / ".ssh" / "resumidor")},
        "red": {"redes_propias": [], "redes_usuarios": ["10.0.0.0/8"],
                "zonas_servidores": ["DMZ", "Servidores"], "ips_ignorar_40112": []},
        "programacion": {"hora_envio": "08:00", "hasta": "10:00", "zona_horaria": "America/Santiago"},
        "informe": {"pdf": True, "guia_operador": True, "retencion_dias": 180},
        "ia": {"modo": "local", "modelo_local": "qwen2.5:7b", "proveedor": "anthropic",
               "modelo_externo": MODELOS_ANTHROPIC[0], "url": "", "api_key": "",
               "seudonimizar": True, "acepto_envio": False},
        "reglas": {"personalizar": False, "grupo_accionable": "fw_accionable", "nivel_accionable": 0,
                   "fw_temas": {}, "fw_ignorar": [], "nivel_min": 7, "b_categorias": {}, "b_ignorar": [],
                   "patrones_desactivados": []},
    }


def _leer_env(ruta: Path) -> dict:
    datos = {}
    if not ruta.exists():
        return datos
    for linea in ruta.read_text(encoding="utf-8").splitlines():
        linea = linea.strip()
        if not linea or linea.startswith("#") or "=" not in linea:
            continue
        k, v = linea.split("=", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] == "'":
            v = v[1:-1]
        elif len(v) >= 2 and v[0] == v[-1] == '"':
            v = v[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        datos[k.strip()] = v
    return datos


def cargar_existente(base: Path = BASE) -> dict:
    """Valores actuales (config.yml + .env) para precargar el asistente. Nunca incluye secretos."""
    d = por_defecto()
    env = _leer_env(base / ".env")
    d["correo"]["usuario"] = env.get("EMAIL_USERNAME", "")
    d["correo"]["remitente_correo"] = env.get("EMAIL_ADDRESS", "")
    if env.get("SSH_DIR"):
        d["wazuh"]["llave"] = str(Path(env["SSH_DIR"]) / env.get("SSH_KEY", "id_rsa"))
    d["hay_password"] = bool(env.get("EMAIL_PASSWORD"))
    d["hay_api_key"] = bool(env.get("IA_API_KEY"))
    d["existe"] = (base / "config.yml").exists()
    try:
        import yaml
        cfg = yaml.safe_load((base / "config.yml").read_text(encoding="utf-8")) or {}
    except Exception:
        return d
    em, si, rep, ia = (cfg.get(k) or {} for k in ("email", "sitio", "report", "ia"))
    c = d["correo"]
    c["smtp_server"] = em.get("smtp_server", c["smtp_server"])
    c["smtp_port"] = em.get("smtp_port", c["smtp_port"])
    c["destinatarios"] = list(em.get("recipient") or [])
    o = d["organizacion"]
    for k in ("institucion", "remitente", "admin_nombre", "admin_correo"):
        o[k] = si.get(k, o[k])
    o["encargados"] = [x for x in (rep.get("encargados") or []) if x != o["admin_nombre"]]
    d["wazuh"]["agente_firewall"] = str(si.get("agente_firewall", "003"))
    if "redes_usuarios" in si:
        d["red"]["redes_usuarios"] = list(si.get("redes_usuarios") or [])
    for k in ("redes_propias", "zonas_servidores", "ips_ignorar_40112"):
        if si.get(k):
            d["red"][k] = list(si[k])
    p = d["programacion"]
    for k in ("hora_envio", "hasta", "zona_horaria"):
        p[k] = si.get(k, p[k])
    i = d["informe"]
    i["pdf"] = rep.get("pdf", True)
    i["guia_operador"] = rep.get("guia_operador", True)
    i["retencion_dias"] = rep.get("retencion_dias", 180)
    a = d["ia"]
    if not ia.get("enabled", True):
        a["modo"] = "no"
    elif ia.get("proveedor", "ollama") == "ollama":
        a["modo"], a["modelo_local"] = "local", ia.get("modelo", a["modelo_local"])
    else:
        a.update(modo="externa", proveedor=ia["proveedor"], modelo_externo=ia.get("modelo", ""),
                 url=ia.get("url", "") or "", seudonimizar=ia.get("seudonimizar", True), acepto_envio=True)
    if isinstance(cfg.get("reglas"), dict):
        d["reglas"].update(cfg["reglas"])
    servidores = {s.get("name"): s for s in cfg.get("servers") or []}
    for clave, seccion in (("fw", "firewall_report"), ("agentes", "agent_report")):
        s = servidores.get((cfg.get(seccion) or {}).get("server"))
        if s:
            d["wazuh"][clave].update(host=s.get("host", ""), usuario=s.get("user", ""), puerto=s.get("port", 22),
                                     servicios=list(s.get("services") or []))
    ar = cfg.get("agent_report") or {}
    extra = [servidores[n] for n in (ar.get("servers") or [])[1:] if n in servidores]
    d["wazuh"]["nodos_extra"] = [f"{s['host']}:{s.get('port', 22)}" if s.get("port", 22) != 22 else s["host"]
                                 for s in extra]
    fw_srv = (cfg.get("firewall_report") or {}).get("server")
    d["wazuh"]["topologia"] = "uno" if fw_srv and fw_srv == ar.get("server") else "dos"
    return d


# ----------------------------------------------------------------- catálogo de reglas

def catalogo() -> dict:
    """Reglas base que revisa cada script y patrones de correlación, para la configuración avanzada."""
    sys.path.insert(0, str(BASE / "wazuh"))
    sys.path.insert(0, str(BASE))
    import b_resumen as B
    import cruce
    import fw_resumen as F
    import informe

    def agrupar(por_regla: dict, por_grupo: list, nombres: dict) -> list:
        filas = {}
        for rid, k in por_regla.items():
            filas.setdefault(k, {"ids": [], "grupos": []})["ids"].append(rid)
        for g, k in por_grupo:
            filas.setdefault(k, {"ids": [], "grupos": []})["grupos"].append(g)
        return [{"clave": k, "nombre": nombres.get(k, k.replace("_", " ").capitalize()),
                 "ids": sorted(v["ids"], key=int), "grupos": v["grupos"]}
                for k, v in sorted(filas.items(), key=lambda kv: nombres.get(kv[0], kv[0]))]

    temas = agrupar(F.TEMAS_REGLA, F.TEMAS_GRUPO, informe.TEMAS)
    for t in temas:
        t["cruce"] = t["clave"] in cruce.FW_TEMAS
    cats = agrupar(B.CAT_REGLA, B.CAT_GRUPO, {**DESC_CATEGORIAS, **informe.CATEGORIAS_B})
    return {
        "fw_temas": temas,
        "fw_ignorar_base": [],
        "b_categorias": cats,
        "b_ignorar_base": sorted(B.RUIDO_REGLAS, key=int),
        "nivel_min_base": 7,
        "patrones": [{"id": pid, "prioridad": prio, "nombre": nombre, "temas": sorted(fw), "categorias": sorted(b),
                      "explicacion": expl, "debil": pid in cruce.DEBILES}
                     for pid, prio, nombre, fw, b, expl in cruce.PATRONES],
        "nombres_temas": informe.TEMAS, "nombres_categorias": {**DESC_CATEGORIAS, **informe.CATEGORIAS_B},
    }


# ----------------------------------------------------------------- equipo

def detectar_equipo() -> dict:
    """RAM, CPU, disco y GPU de este equipo, y el modelo de IA local recomendado."""
    mem = {}
    try:
        for linea in Path("/proc/meminfo").read_text().splitlines():
            k, v = linea.split(":", 1)
            mem[k] = int(v.split()[0]) / 1024 / 1024
    except (OSError, ValueError):
        pass
    total, libre = round(mem.get("MemTotal", 0), 1), round(mem.get("MemAvailable", 0), 1)
    cpus = os.cpu_count() or 1
    disco = round(shutil.disk_usage(BASE).free / 1024 ** 3, 1)
    gpu = None
    if shutil.which("nvidia-smi"):
        try:
            r = subprocess.run(["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"],
                               capture_output=True, text=True, timeout=8)
            nombre, vram = r.stdout.strip().splitlines()[0].rsplit(",", 1)
            gpu = f"{nombre.strip()} ({round(int(vram) / 1024)} GB)"
        except Exception:
            gpu = None
    recomendado, motivo = None, ""
    for modelo in ("qwen2.5:14b", "qwen2.5:7b", "qwen2.5:3b"):
        ram, disc, _ = MODELOS_LOCALES[modelo]
        if libre >= ram and disco >= disc and (modelo != "qwen2.5:14b" or cpus >= 8):
            recomendado = modelo
            motivo = f"Hay {libre} GB de RAM libre, {cpus} núcleos y {disco} GB de disco: alcanza para {modelo}."
            break
    if not recomendado:
        motivo = (f"Solo hay {libre} GB de RAM libre y {disco} GB de disco: un modelo local sería muy lento o no "
                  "cabría. Conviene una IA externa o desactivar el análisis.")
    avisos = []
    if recomendado and cpus < 4:
        avisos.append("Con menos de 4 núcleos el análisis local puede tardar más de 10 minutos.")
    if gpu:
        avisos.append(f"Se detectó la GPU {gpu}. Para usarla, Ollama necesita el NVIDIA Container Toolkit y "
                      "habilitar la GPU en docker-compose.yml (deploy.resources); sin eso usa la CPU.")
    return {"ram_total": total, "ram_libre": libre, "cpus": cpus, "disco_libre": disco, "gpu": gpu,
            "recomendado": recomendado, "motivo": motivo, "avisos": avisos,
            "modelos": {k: v[2] for k, v in MODELOS_LOCALES.items()}}


def requisitos_locales() -> list:
    """Lo que este equipo necesita, comprobado en vivo: [{nombre, estado: ok|mal|aviso, detalle}]."""
    salida = []

    def item(nombre, estado, detalle):
        salida.append({"nombre": nombre, "estado": estado, "detalle": detalle})
    v = sys.version_info
    item("Python 3.10 o superior", "ok" if v >= (3, 10) else "mal", f"Python {v.major}.{v.minor}.{v.micro}")
    if not shutil.which("docker"):
        item("Docker", "mal", "No está instalado. Ver docs.docker.com/engine/install")
    else:
        dc, sudo = comando_docker()
        hay_compose = any(shutil.which(x) for x in ("docker-compose",)) or subprocess.run(
            ["docker", "compose", "version"], capture_output=True, timeout=15).returncode == 0
        item("Docker y Docker Compose", "ok" if hay_compose else "mal",
             f"Se usará «{dc}»." if hay_compose else "Falta el plugin compose (paquete docker-compose-plugin).")
        if sudo:
            item("Docker sin sudo", "aviso", "Tu usuario no está en el grupo docker: el instalador te mostrará "
                                             "los comandos para ejecutarlos con sudo.")
    faltan = [x for x in ("ssh", "scp", "ssh-keygen", "ssh-keyscan") if not shutil.which(x)]
    item("Cliente OpenSSH", "mal" if faltan else "ok",
         "Faltan: " + ", ".join(faltan) + " (paquete openssh-client)." if faltan else "ssh, scp, ssh-keygen y ssh-keyscan.")
    eq = detectar_equipo()
    item("Memoria para la IA local", "ok" if eq["recomendado"] else "aviso",
         f"{eq['ram_libre']} GB libres de {eq['ram_total']} GB." + ("" if eq["recomendado"] else
         " No alcanza para un modelo local: podrás usar una IA externa o ninguna."))
    item("Espacio en disco", "ok" if eq["disco_libre"] >= 10 else "aviso",
         f"{eq['disco_libre']} GB libres (imagen ~2 GB, modelo de IA 2–9 GB, informes e historial).")
    return salida


# ----------------------------------------------------------------- validación

def _lista(v) -> list:
    if isinstance(v, str):
        v = re.split(r"[,\n]", v)
    return [str(x).strip() for x in (v or []) if str(x).strip()]


def _host_puerto(texto: str) -> tuple:
    texto = texto.strip()
    if texto.count(":") == 1:
        h, p = texto.split(":")
        return h.strip(), p.strip()
    return texto, "22"


def normalizar(datos: dict) -> dict:
    """Mezcla lo recibido sobre los valores por defecto y limpia listas y números."""
    d = por_defecto()
    for sec, val in (datos or {}).items():
        if isinstance(val, dict) and isinstance(d.get(sec), dict):
            for k, v in val.items():
                if isinstance(v, dict) and isinstance(d[sec].get(k), dict):
                    d[sec][k].update(v)
                else:
                    d[sec][k] = v
        elif sec == "encabezado_png":
            d[sec] = val
    o, c, w, r, ia, rg = (d[k] for k in ("organizacion", "correo", "wazuh", "red", "ia", "reglas"))
    o["encargados"] = ([x.strip() for x in o["encargados"].splitlines() if x.strip()]
                       if isinstance(o["encargados"], str) else _lista(o["encargados"]))
    c["destinatarios"] = list(dict.fromkeys(_lista(c["destinatarios"])))
    for k in ("redes_propias", "redes_usuarios", "zonas_servidores", "ips_ignorar_40112"):
        r[k] = _lista(r[k])
    w["nodos_extra"] = _lista(w["nodos_extra"])
    if "mismo_servidor" in w:                                    # formato anterior
        w["topologia"] = "uno" if w.pop("mismo_servidor") else w["topologia"]
    for k in ("fw", "agentes"):
        w[k]["servicios"] = _lista(w[k]["servicios"])
        w[k]["host"] = str(w[k]["host"]).strip()
        w[k]["usuario"] = str(w[k]["usuario"]).strip()
    if w["topologia"] == "uno":
        w["agentes"] = dict(w["fw"])
    w["llave"] = str(w["llave"]).strip()
    for texto in ("institucion", "remitente", "admin_nombre", "admin_correo"):
        o[texto] = str(o[texto]).strip()
    for texto in ("smtp_server", "usuario", "remitente_correo"):
        c[texto] = str(c[texto]).strip()
    if not c["remitente_correo"]:
        c["remitente_correo"] = c["usuario"]
    c["use_tls"] = True                       # la app solo envía con STARTTLS
    for k in ("modelo_externo", "url", "api_key"):
        ia[k] = str(ia.get(k) or "").strip()
    for k in ("fw_ignorar", "b_ignorar", "patrones_desactivados"):
        rg[k] = _lista(rg[k])
    for k in ("fw_temas", "b_categorias"):
        rg[k] = {str(t): _lista(v) for t, v in (rg[k] or {}).items() if _lista(v)}
    rg["grupo_accionable"] = str(rg.get("grupo_accionable") or "").strip()
    return d


def _entero(v, minimo, maximo):
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    return n if minimo <= n <= maximo else None


def _minutos(hhmm: str) -> int:
    return int(hhmm[:2]) * 60 + int(hhmm[3:5])


def _png(texto: str):
    try:
        datos = base64.b64decode(texto.split(",", 1)[-1], validate=True)
    except (ValueError, TypeError):
        return None
    return datos if datos.startswith(b"\x89PNG\r\n\x1a\n") else None


def nodos(d: dict) -> list:
    """Servidores Wazuh a los que se conecta la herramienta: [(clave, etiqueta, datos, scripts)]."""
    w = d["wazuh"]
    if w["topologia"] == "uno":
        lista = [("fw", "Wazuh (firewall y agentes)", w["fw"], ["fw_resumen", "b_resumen"])]
    else:
        lista = [("fw", "Wazuh del firewall", w["fw"], ["fw_resumen"]),
                 ("agentes", "Wazuh de agentes", w["agentes"], ["b_resumen"])]
    base = w["fw"] if w["topologia"] == "uno" else w["agentes"]
    for i, texto in enumerate(w["nodos_extra"], 1):
        host, puerto = _host_puerto(texto)
        lista.append((f"nodo{i}", f"Nodo adicional {i}", {"host": host, "usuario": base["usuario"], "puerto": puerto,
                                                           "servicios": base["servicios"]}, ["b_resumen"]))
    return lista


def validar(d: dict, hay_password: bool = False, hay_api_key: bool = False) -> dict:
    """Errores que impiden guardar: {campo: mensaje}. Vacío si todo está bien. `d` viene de normalizar()."""
    err = {}
    o, c, w, r, p, i, ia, rg = (d[k] for k in ("organizacion", "correo", "wazuh", "red", "programacion",
                                                "informe", "ia", "reglas"))

    # -- organización
    for campo, nombre in (("institucion", "organizacion.institucion"), ("remitente", "organizacion.remitente")):
        if not o[campo]:
            err[nombre] = "Obligatorio."
        elif not RE_TEXTO.match(o[campo]):
            err[nombre] = "Hasta 80 caracteres, sin saltos de línea ni los signos < > \"."
    if len(o["admin_nombre"]) < 3:
        err["organizacion.admin_nombre"] = "Escribe el nombre y apellido del administrador."
    elif not RE_TEXTO.match(o["admin_nombre"]):
        err["organizacion.admin_nombre"] = "Hasta 80 caracteres, sin los signos < > \"."
    if not o["admin_correo"]:
        err["organizacion.admin_correo"] = "Obligatorio: recibe el correo de prueba y el informe."
    elif not RE_CORREO.match(o["admin_correo"]):
        err["organizacion.admin_correo"] = "No es un correo válido (ej. nombre@empresa.com)."
    malos = [x for x in o["encargados"] if not RE_TEXTO.match(x)]
    if malos:
        err["organizacion.encargados"] = "Revisa: " + ", ".join(malos[:3]) + " (hasta 80 caracteres, sin < > \")."

    # -- correo
    if not c["smtp_server"]:
        err["correo.smtp_server"] = "Obligatorio."
    elif not RE_HOST.match(c["smtp_server"]):
        err["correo.smtp_server"] = "Nombre de servidor no válido (ej. smtp.gmail.com)."
    puerto = _entero(c["smtp_port"], 1, 65535)
    if puerto is None:
        err["correo.smtp_port"] = "Número entre 1 y 65535."
    elif puerto == 465:
        err["correo.smtp_port"] = "La app envía con STARTTLS: usa el puerto 587 (el 465 usa otro tipo de cifrado)."
    elif puerto == 25:
        err["correo.smtp_port"] = "El puerto 25 suele estar bloqueado y no garantiza cifrado: usa 587."
    if not c["usuario"]:
        err["correo.usuario"] = "Obligatorio."
    elif not RE_CORREO.match(c["usuario"]):
        err["correo.usuario"] = "Debe ser la dirección completa de la cuenta (ej. alertas@empresa.com)."
    if any(ch in c["password"] for ch in "\r\n"):
        err["correo.password"] = "La contraseña no puede tener saltos de línea."
    elif not c["password"] and not hay_password:
        err["correo.password"] = "Falta la contraseña de aplicación."
    elif c["password"] and len(c["password"].replace(" ", "")) < 8:
        err["correo.password"] = "Demasiado corta para una contraseña de aplicación."
    if not RE_CORREO.match(c["remitente_correo"]):
        err["correo.remitente_correo"] = "No es un correo válido."
    malos = [x for x in c["destinatarios"] if not RE_CORREO.match(x)]
    if malos:
        err["correo.destinatarios"] = "Correos no válidos: " + ", ".join(malos[:5])
    elif not c["destinatarios"]:
        err["correo.destinatarios"] = "Agrega al menos un destinatario."
    elif len(c["destinatarios"]) > 50:
        err["correo.destinatarios"] = "Máximo 50 destinatarios: usa una lista de distribución."

    # -- servidores Wazuh
    if w["topologia"] not in ("dos", "uno"):
        err["wazuh.topologia"] = "Elige cómo está organizado Wazuh."
    for k in (("fw",) if w["topologia"] == "uno" else ("fw", "agentes")):
        s = w[k]
        if not s["host"]:
            err[f"wazuh.{k}.host"] = "Obligatorio."
        elif not RE_HOST.match(s["host"]):
            err[f"wazuh.{k}.host"] = "IP o nombre no válido (ej. 192.0.2.20 o wazuh.empresa.com)."
        if not s["usuario"]:
            err[f"wazuh.{k}.usuario"] = "Obligatorio."
        elif s["usuario"] == "root":
            err[f"wazuh.{k}.usuario"] = "No uses root: crea un usuario dedicado (ej. monitoreo)."
        elif not RE_USUARIO.match(s["usuario"]):
            err[f"wazuh.{k}.usuario"] = "Usuario Linux: minúsculas, números y _ . - (máx. 32, empieza con letra)."
        if _entero(s["puerto"], 1, 65535) is None:
            err[f"wazuh.{k}.puerto"] = "Número entre 1 y 65535."
        if any(not re.match(r"^[\w@.-]{1,80}$", x) for x in s["servicios"]):
            err[f"wazuh.{k}.servicios"] = "Nombres de servicio systemd separados por coma (ej. wazuh-manager)."
    if (w["topologia"] == "dos" and w["fw"]["host"] and w["fw"]["host"] == w["agentes"]["host"]
            and str(w["fw"]["puerto"]) == str(w["agentes"]["puerto"])):
        err["wazuh.agentes.host"] = "Es el mismo servidor que el del firewall: elige “Un solo Wazuh”."
    vistos = {(w["fw"]["host"], str(w["fw"]["puerto"])), (w["agentes"]["host"], str(w["agentes"]["puerto"]))}
    malos = []
    for texto in w["nodos_extra"]:
        h, pt = _host_puerto(texto)
        if not RE_HOST.match(h) or _entero(pt, 1, 65535) is None or (h, pt) in vistos:
            malos.append(texto)
        vistos.add((h, pt))
    if malos:
        err["wazuh.nodos_extra"] = "Revisa: " + ", ".join(malos[:4]) + " (host o host:puerto, sin repetir)."
    elif len(w["nodos_extra"]) > MAX_NODOS:
        err["wazuh.nodos_extra"] = f"Máximo {MAX_NODOS} nodos adicionales."
    if not re.match(r"^\d{3}$", str(w["agente_firewall"])):
        err["wazuh.agente_firewall"] = "ID de 3 dígitos, tal como aparece en Wazuh (ej. 003)."
    llave = Path(os.path.expanduser(w["llave"]))
    if not w["llave"]:
        err["wazuh.llave"] = "Obligatorio."
    elif not llave.name or not re.match(r"^[\w.-]+$", llave.name):
        err["wazuh.llave"] = "El nombre del archivo solo puede tener letras, números y _ . -"
    elif llave.suffix == ".pub":
        err["wazuh.llave"] = "Esa es la llave pública: indica la privada (sin .pub)."
    elif not llave.is_file():
        err["wazuh.llave"] = "No existe en este equipo: usa “Generar llave” o indica otra ruta."
    elif not Path(str(llave) + ".pub").is_file():
        err["wazuh.llave"] = f"Falta la llave pública {llave}.pub junto a la privada."

    # -- redes
    def redes(campo, obligatorio):
        malas, ok = [], []
        for x in r[campo]:
            try:
                n = ipaddress.ip_network(x, strict=False)
            except ValueError:
                malas.append(x)
                continue
            if n.prefixlen == 0:
                err[f"red.{campo}"] = f"{x} abarca todo internet."
            ok.append(n)
        if malas:
            err[f"red.{campo}"] = "No son redes válidas: " + ", ".join(malas[:4]) + " (formato 203.0.113.0/24)."
        elif obligatorio and not r[campo]:
            err[f"red.{campo}"] = "Indica al menos una red (ej. 203.0.113.0/24)."
        return ok
    propias = redes("redes_propias", True)
    usuarios = redes("redes_usuarios", False)
    if not err.get("red.redes_usuarios") and any(u == pr for u in usuarios for pr in propias):
        err["red.redes_usuarios"] = "Una red no puede ser a la vez propia de servidores y de usuarios."
    if not r["zonas_servidores"]:
        err["red.zonas_servidores"] = "Indica al menos una interfaz: sin ella ninguna IP se clasifica como servidor."
    elif any(not RE_ZONA_FW.match(x) for x in r["zonas_servidores"]):
        err["red.zonas_servidores"] = "Nombres de interfaz: letras, números y _ . - (ej. DMZ, VLAN_PROD)."
    malas = []
    for x in r["ips_ignorar_40112"]:
        try:
            ipaddress.ip_address(x)
        except ValueError:
            malas.append(x)
    if malas:
        err["red.ips_ignorar_40112"] = "Solo direcciones IP individuales: " + ", ".join(malas[:4])

    # -- horario e informe
    envio, hasta = str(p["hora_envio"]), str(p["hasta"])
    if not RE_HORA.match(envio):
        err["programacion.hora_envio"] = "Formato HH:MM (ej. 08:00)."
    elif envio < "06:00":
        err["programacion.hora_envio"] = "El cron prepara el informe a las 06:00: elige 06:00 o más tarde."
    if not RE_HORA.match(hasta):
        err["programacion.hasta"] = "Formato HH:MM (ej. 10:00)."
    elif RE_HORA.match(envio) and _minutos(hasta) - _minutos(envio) < 15:
        err["programacion.hasta"] = "Debe ser al menos 15 minutos después de la hora de envío."
    try:
        from zoneinfo import ZoneInfo
        ZoneInfo(str(p["zona_horaria"]))
    except Exception:
        err["programacion.zona_horaria"] = "Zona horaria no válida (formato IANA, ej. America/Santiago)."
    if _entero(i["retencion_dias"], 0, 3650) is None:
        err["informe.retencion_dias"] = "Número entre 0 (no borrar) y 3650."
    png = d.get("encabezado_png")
    if png:
        datos = _png(png)
        if datos is None:
            err["encabezado"] = "El archivo no es una imagen PNG."
        elif len(datos) > 2 * 1024 * 1024:
            err["encabezado"] = "La imagen supera 2 MB."

    # -- IA
    if ia["modo"] not in ("local", "externa", "no"):
        err["ia.modo"] = "Elige una opción."
    elif ia["modo"] == "local" and ia["modelo_local"] not in MODELOS_LOCALES:
        err["ia.modelo_local"] = "Elige uno de los modelos de la lista."
    elif ia["modo"] == "externa":
        if ia["proveedor"] not in ("anthropic", "openai"):
            err["ia.proveedor"] = "Elige el proveedor."
        if not ia["modelo_externo"]:
            err["ia.modelo_externo"] = "Obligatorio (ej. claude-opus-5-5)."
        elif not RE_MODELO.match(ia["modelo_externo"]):
            err["ia.modelo_externo"] = "Nombre de modelo no válido."
        if ia["proveedor"] == "openai":
            u = urlparse(ia["url"] or "https://api.openai.com/v1")
            if u.scheme != "https" and u.hostname not in ("localhost", "127.0.0.1"):
                err["ia.url"] = "Debe ser https:// (la API key viaja en cada petición)."
            elif not u.hostname:
                err["ia.url"] = "URL no válida (ej. https://api.openai.com/v1)."
        if any(ch in ia["api_key"] for ch in "\r\n \t"):
            err["ia.api_key"] = "La API key no puede tener espacios ni saltos de línea."
        elif not ia["api_key"] and not hay_api_key:
            err["ia.api_key"] = "Falta la API key."
        elif ia["api_key"] and len(ia["api_key"]) < 20:
            err["ia.api_key"] = "Parece incompleta: las API keys suelen tener más de 20 caracteres."
        if not ia["acepto_envio"]:
            err["ia.acepto_envio"] = "Debes confirmar que el resumen se enviará al proveedor externo."

    # -- reglas propias
    if rg.get("personalizar"):
        if not RE_GRUPO.match(rg["grupo_accionable"]):
            err["reglas.grupo_accionable"] = "Nombre de grupo de reglas de Wazuh (letras, números y _ . -)."
        if _entero(rg["nivel_accionable"], 0, 16) is None:
            err["reglas.nivel_accionable"] = "Nivel entre 0 (desactivado) y 16."
        if _entero(rg["nivel_min"], 0, 16) is None:
            err["reglas.nivel_min"] = "Nivel entre 0 y 16."
        for clave, campo in (("fw_temas", "reglas.fw_temas"), ("b_categorias", "reglas.b_categorias")):
            usados, malos, dobles = {}, [], []
            for k, ids in rg[clave].items():
                if not re.match(r"^\w{1,40}$", k):
                    malos.append(k)
                for x in ids:
                    if not RE_REGLA.match(x):
                        malos.append(x)
                    elif x in usados and usados[x] != k:
                        dobles.append(x)
                    usados[x] = k
            if malos:
                err[campo] = "IDs de regla no válidos (solo números): " + ", ".join(malos[:5])
            elif dobles:
                err[campo] = "Cada regla puede estar en un solo grupo: " + ", ".join(sorted(set(dobles))[:5])
        for clave in ("fw_ignorar", "b_ignorar"):
            malos = [x for x in rg[clave] if not RE_REGLA.match(x)]
            if malos:
                err[f"reglas.{clave}"] = "IDs de regla no válidos (solo números): " + ", ".join(malos[:5])
        if any(not RE_PATRON.match(x) for x in rg["patrones_desactivados"]):
            err["reglas.patrones_desactivados"] = "Patrón desconocido."
    return err


def advertir(d: dict) -> list:
    """Avisos que no impiden guardar pero conviene revisar: [(campo, mensaje)]."""
    av = []
    o, c, w, r, i, ia, rg = (d[k] for k in ("organizacion", "correo", "wazuh", "red", "informe", "ia", "reglas"))

    def dominio(x):
        return x.rsplit("@", 1)[-1].lower() if "@" in x else ""
    if "gmail" in c["smtp_server"] and c["password"]:
        if not re.fullmatch(r"[A-Za-z]{16}", c["password"].replace(" ", "")):
            av.append(("correo.password", "Las contraseñas de aplicación de Google tienen 16 letras. "
                                          "Si usas la contraseña normal de la cuenta, Gmail la rechazará."))
    if c["remitente_correo"] and c["usuario"] and dominio(c["remitente_correo"]) != dominio(c["usuario"]):
        av.append(("correo.remitente_correo", "El remitente es de otro dominio que la cuenta: el servidor puede "
                                              "reescribirlo o el correo puede llegar como spam."))
    llave = Path(os.path.expanduser(w["llave"]))
    if llave.is_file() and os.stat(llave).st_mode & 0o077:
        av.append(("wazuh.llave", f"La llave tiene permisos abiertos: ejecuta chmod 600 {llave}"))
    propias = []
    for x in r["redes_propias"]:
        try:
            n = ipaddress.ip_network(x, strict=False)
            propias.append(n)
            if str(n) != x:
                av.append(("red.redes_propias", f"{x} se guardará como {n}."))
            if n.version == 4 and n.prefixlen < 8:
                av.append(("red.redes_propias", f"{n} es muy amplia: revisa que no incluya redes de terceros."))
        except ValueError:
            pass
    for x in r["ips_ignorar_40112"]:
        try:
            if propias and not any(ipaddress.ip_address(x) in n for n in propias):
                av.append(("red.ips_ignorar_40112", f"{x} no pertenece a las redes propias."))
        except ValueError:
            pass
    if not r["redes_usuarios"]:
        av.append(("red.redes_usuarios", "Sin redes de usuarios, los equipos de WiFi y VPN se informarán como servidores."))
    if _entero(i["retencion_dias"], 0, 3650) not in (None, 0) and int(i["retencion_dias"]) < 30:
        av.append(("informe.retencion_dias", "Con menos de 30 días se pierde el contexto para el resumen mensual."))
    png = _png(d["encabezado_png"]) if d.get("encabezado_png") else None
    if png and len(png) > 24:
        ancho, alto = int.from_bytes(png[16:20], "big"), int.from_bytes(png[20:24], "big")
        if alto and not 8 <= ancho / alto <= 11:
            av.append(("encabezado", f"La imagen mide {ancho}×{alto} px; se verá deformada. Lo ideal es 1654×173."))
    if not i["pdf"] and not i["guia_operador"]:
        av.append(("informe.pdf", "Sin PDF ni guía, el correo solo tendrá el resumen."))
    if o["admin_correo"] and o["admin_correo"] not in c["destinatarios"]:
        av.append(("correo.destinatarios", "El administrador no está entre los destinatarios."))
    if ia["modo"] == "local":
        eq = detectar_equipo()
        ram = MODELOS_LOCALES.get(ia["modelo_local"], (0,))[0]
        if eq["ram_libre"] and eq["ram_libre"] < ram:
            av.append(("ia.modelo_local", f"{ia['modelo_local']} necesita ~{ram} GB de RAM libre y hay "
                                          f"{eq['ram_libre']} GB: el análisis podría fallar."))
    if ia["modo"] == "externa" and not ia["seudonimizar"]:
        av.append(("ia.seudonimizar", "Sin seudonimizar, las IP y nombres reales de tus servidores saldrán "
                                      "hacia el proveedor externo."))
    if w["topologia"] == "uno" and not w["nodos_extra"]:
        av.append(("wazuh.nodos_extra", "Si tu Wazuh tiene workers, agrégalos: cada nodo guarda solo las "
                                        "alertas de sus propios agentes."))
    if rg.get("personalizar") and "P1" in rg["patrones_desactivados"]:
        av.append(("reglas.patrones_desactivados", "P1 detecta intrusiones con artefacto web: desactívalo solo "
                                                   "si no tienes servidores web."))
    return av


# ----------------------------------------------------------------- generación

def _y(v) -> str:
    """Escalar YAML seguro (JSON es YAML válido)."""
    return json.dumps(v, ensure_ascii=False)


def _env_valor(v: str) -> str:
    if v == "" or re.match(r"^[A-Za-z0-9_./@:+-]+$", v):
        return v
    if "'" not in v:
        return f"'{v}'"
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _servidor(nombre: str, s: dict) -> str:
    return (f"  - name: {_y(nombre)}\n"
            f"    host: {_y(s['host'])}\n"
            f"    user: {_y(s['usuario'])}\n"
            f"    port: {int(s['puerto'])}\n"
            f"    ssh_key_path: {LLAVE_CONTENEDOR}\n"
            f"    timeout: 15\n"
            f"    enabled: true\n"
            f"    services: {_y(s['servicios'])}\n"
            f"    check_logs: true\n")


def sitio_json(d: dict) -> dict:
    """Contenido de /etc/resumidor_wazuh.json (lo leen fw_resumen.py y b_resumen.py)."""
    r, w, rg = d["red"], d["wazuh"], d["reglas"]
    s = {"redes_propias": [str(ipaddress.ip_network(x, strict=False)) for x in r["redes_propias"]],
         "agente_firewall": str(w["agente_firewall"]),
         "zonas_servidores": r["zonas_servidores"],
         "ips_ignorar_40112": r["ips_ignorar_40112"]}
    if rg.get("personalizar"):
        s.update({
            "grupo_accionable": rg["grupo_accionable"],
            "nivel_accionable": int(rg["nivel_accionable"]),
            "temas_regla": {x: t for t, ids in rg["fw_temas"].items() for x in ids},
            "ignorar_reglas_fw": rg["fw_ignorar"],
            "categorias_regla": {x: k for k, ids in rg["b_categorias"].items() for x in ids},
            "ignorar_reglas": rg["b_ignorar"],
            "nivel_min": int(rg["nivel_min"]),
        })
    return s


def comando_docker() -> tuple:
    """(comando de docker compose, necesita sudo). Detecta el plugin o el binario clásico."""
    for cmd in (["docker", "compose"], ["docker-compose"]):
        if not shutil.which(cmd[0]):
            continue
        try:
            if subprocess.run(cmd + ["version"], capture_output=True, timeout=15).returncode != 0:
                continue
            info = subprocess.run(["docker", "info"], capture_output=True, text=True, timeout=20)
            return " ".join(cmd), info.returncode != 0 and "permission denied" in (info.stderr or "").lower()
        except (OSError, subprocess.TimeoutExpired):
            continue
    return "docker-compose", True


def linea_cron(d: dict, dc: str = "sudo docker-compose") -> str:
    c, w, p = d["correo"], d["wazuh"], d["programacion"]
    return (f"0 6 * * * DOCKER_COMPOSE={shlex.quote(dc)} HOST_REF={w['fw']['host']} SMTP={c['smtp_server']} "
            f"HORA_ENVIO={p['hora_envio']} HASTA={p['hasta']} {shlex.quote(str(BASE / 'informe_diario.sh'))}")


def lineas_cron(d: dict, dc: str = "sudo docker-compose") -> list:
    """Corrida diaria de las 06:00 y recuperación al encender y cada hora si el informe aún no salió."""
    diaria = linea_cron(d, dc)
    pendiente = diaria.split(" ", 5)[5] + " --pendiente"
    return [diaria, "# Recuperación si el equipo estaba apagado o suspendido a las 06:00",
            "@reboot sleep 180 && " + pendiente, "5 7-22 * * * " + pendiente]


def generar(d: dict, env_actual: dict = None) -> dict:
    """{ruta relativa: contenido} con todos los archivos. `d` debe venir de normalizar() y validar()."""
    env_actual = env_actual or {}
    o, c, w, r, p, i, ia, rg = (d[k] for k in ("organizacion", "correo", "wazuh", "red", "programacion",
                                                "informe", "ia", "reglas"))
    llave = Path(os.path.expanduser(w["llave"]))
    lista = nodos(d)
    nombres = {"fw": "Wazuh" if w["topologia"] == "uno" else "WazuhFirewall", "agentes": "WazuhAgentes"}
    nombres.update({k: f"WazuhNodo{k[4:]}" for k, *_ in lista if k.startswith("nodo")})
    srv_fw = nombres["fw"]
    srv_ag = srv_fw if w["topologia"] == "uno" else nombres["agentes"]
    nodos_ag = [srv_ag] + [nombres[k] for k, *_ in lista if k.startswith("nodo")]
    encargados = [o["admin_nombre"]] + [x for x in o["encargados"] if x != o["admin_nombre"]]
    password = c["password"] or env_actual.get("EMAIL_PASSWORD", "")
    api_key = ia["api_key"] or env_actual.get("IA_API_KEY", "")
    archivos = {}

    archivos[".env"] = (
        "# Generado por configurar.py el " + datetime.now().strftime("%Y-%m-%d %H:%M") + ". NO subir a git.\n"
        f"EMAIL_USERNAME={_env_valor(c['usuario'])}\n"
        f"EMAIL_PASSWORD={_env_valor(password)}\n"
        f"EMAIL_ADDRESS={_env_valor(c['remitente_correo'])}\n"
        f"SSH_DIR={_env_valor(str(llave.parent))}\n"
        f"SSH_KEY={_env_valor(llave.name)}\n"
        + (f"IA_API_KEY={_env_valor(api_key)}\n" if ia["modo"] == "externa" else ""))

    servidores = "".join(_servidor(nombres[k], s) for k, _, s, _ in lista)
    if ia["modo"] == "externa":
        url = ia["url"] if ia["proveedor"] == "openai" else ""
        bloque_ia = (f"ia:\n  enabled: true\n  proveedor: {_y(ia['proveedor'])}\n  modelo: {_y(ia['modelo_externo'])}\n"
                     f"  url: {_y(url)}\n  api_key: ${{IA_API_KEY}}\n  seudonimizar: {_y(bool(ia['seudonimizar']))}\n"
                     f"  timeout: 180\n")
    else:
        bloque_ia = (f"ia:\n  enabled: {_y(ia['modo'] == 'local')}\n  proveedor: \"ollama\"\n"
                     f"  url: http://ollama:11434\n  modelo: {_y(ia['modelo_local'])}\n  num_ctx: 8192\n  timeout: 900\n")
    reglas = ""
    if rg.get("personalizar"):
        reglas = ("\n# Reglas propias (las usan los scripts en los servidores vía /etc/resumidor_wazuh.json;\n"
                  "# aquí quedan para volver a cargarlas en el asistente)\n"
                  f"reglas: {_y({k: rg[k] for k in ('personalizar', 'grupo_accionable', 'nivel_accionable', 'fw_temas', 'fw_ignorar', 'nivel_min', 'b_categorias', 'b_ignorar', 'patrones_desactivados')})}\n")
    archivos["config.yml"] = f"""# Generado por configurar.py el {datetime.now():%Y-%m-%d %H:%M}.
# Se puede editar a mano; para volver a usar el asistente: python3 configurar.py
# Las credenciales están en .env (${{...}} se reemplaza al cargar).

sitio:
  institucion: {_y(o['institucion'])}
  remitente: {_y(o['remitente'])}
  admin_nombre: {_y(o['admin_nombre'])}
  admin_correo: {_y(o['admin_correo'])}
  agente_firewall: {_y(str(w['agente_firewall']))}
  zona_horaria: {_y(p['zona_horaria'])}
  hora_envio: {_y(p['hora_envio'])}
  hasta: {_y(p['hasta'])}
  redes_propias: {_y(r['redes_propias'])}
  redes_usuarios: {_y(r['redes_usuarios'])}
  zonas_servidores: {_y(r['zonas_servidores'])}
  ips_ignorar_40112: {_y(r['ips_ignorar_40112'])}
  grupo_accionable: {_y(rg['grupo_accionable'] if rg.get('personalizar') else 'fw_accionable')}
  patrones_desactivados: {_y(rg['patrones_desactivados'] if rg.get('personalizar') else [])}

email:
  enabled: true
  smtp_server: {_y(c['smtp_server'])}
  smtp_port: {int(c['smtp_port'])}
  use_tls: true
  username: ${{EMAIL_USERNAME}}
  password: ${{EMAIL_PASSWORD}}
  from_address: ${{EMAIL_ADDRESS}}
  recipient: {_y(c['destinatarios'])}

# Umbrales de salud de los servidores Wazuh revisados por SSH
thresholds:
  ram_percentage: 90
  disk_percentage: 85
  cpu_load_avg: 10
  min_uptime_minutes: 5

servers:
{servidores}
schedule:
  interval_minutes: 5
  retry_on_failure: true
  max_retries: 3

logging:
  level: INFO
  log_file: logs/monitor.log
  max_file_size_mb: 100
  backup_count: 5

database:
  enabled: true
  path: database/monitor.db

notifications:
  slack:
    enabled: false
  teams:
    enabled: false

export:
  json_enabled: false
  json_path: exports/
  daily_report_enabled: false

firewall_report:
  enabled: true
  server: {_y(srv_fw)}
  command: sudo -n /usr/local/sbin/fw_resumen.py
  timeout: 180

# Con varios nodos (master y workers) se lee cada uno y se combinan las alertas
agent_report:
  enabled: true
  server: {_y(srv_ag)}
  servers: {_y(nodos_ag)}
  command: sudo -n /usr/local/sbin/b_resumen.py
  timeout: 240

report:
  pdf: {_y(bool(i['pdf']))}
  retencion_dias: {int(i['retencion_dias'])}
  guia_operador: {_y(bool(i['guia_operador']))}
  encargados: {_y(encargados)}

{bloque_ia}
excepciones:
  archivo: excepciones.yml
{reglas}"""

    archivos["despliegue/resumidor_wazuh.json"] = json.dumps(sitio_json(d), indent=2, ensure_ascii=False) + "\n"
    usuarios = {s["usuario"] for _, _, s, _ in lista}
    for script in ("fw_resumen", "b_resumen"):
        archivos[f"despliegue/sudoers-{script}"] = "".join(
            f"# Permite a {u} ejecutar SOLO {script}.py, sin argumentos. Validar con visudo -cf.\n"
            f"{u} ALL=(root) NOPASSWD: /usr/local/sbin/{script}.py \"\"\n" for u in sorted(usuarios))
    archivos["despliegue/crontab.txt"] = ("# Agregar con: sudo crontab -e\n" + "\n".join(lineas_cron(d)) + "\n")
    archivos["despliegue/PASOS.md"] = _pasos(d)
    if not (BASE / "excepciones.yml").exists():
        archivos["excepciones.yml"] = (BASE / "excepciones.example.yml").read_text(encoding="utf-8")
    return archivos


def _pasos(d: dict) -> str:
    partes = [f"# Pasos para terminar el despliegue (manual)\n\nGenerado el {datetime.now():%Y-%m-%d %H:%M}. "
              "El asistente puede hacer todo esto por ti en el paso «Instalar».\n"]
    n = 1
    for _, etiqueta, s, scripts in nodos(d):
        dest = f"ADMIN@{s['host']}"
        puerto = int(s["puerto"])
        copiar = " ".join([f"wazuh/{x}.py" for x in scripts] + [f"despliegue/sudoers-{x}" for x in scripts]
                          + ["despliegue/resumidor_wazuh.json"])
        partes.append(f"""## {n}. {etiqueta} ({s['host']})

Desde este equipo (ADMIN = una cuenta con sudo en ese servidor):

```bash
scp{f' -P {puerto}' if puerto != 22 else ''} {copiar} {dest}:/tmp/
ssh-copy-id{f' -p {puerto}' if puerto != 22 else ''} -i {d['wazuh']['llave']}.pub {s['usuario']}@{s['host']}
```

En el servidor, como root (`sudo -i`):

```bash
{script_instalacion(s['usuario'], scripts, '/tmp', crear_usuario=True, con_llave=False)}
```
""")
        n += 1
    partes.append(f"""## {n}. Levantar la aplicación

```bash
cd {BASE}
sudo docker-compose up -d --build{chr(10) + 'sudo docker-compose exec -T ollama ollama pull ' + d['ia']['modelo_local'] if d['ia']['modo'] == 'local' else ''}
sudo docker-compose exec -T monitor python monitor.py --probar-cruce
```

## {n + 1}. Programar el informe diario (`sudo crontab -e`)

```
{chr(10).join(lineas_cron(d))}
```
""")
    return "\n".join(partes)


def script_instalacion(usuario: str, scripts: list, dir_: str = '"$D"', crear_usuario: bool = True,
                       con_llave: bool = True) -> str:
    """Script bash (idempotente, con respaldos) que se ejecuta como root en un servidor Wazuh."""
    assert RE_USUARIO.match(usuario) and all(x in ("fw_resumen", "b_resumen") for x in scripts)
    lineas = ["set -euo pipefail"]
    if dir_ == '"$D"':
        lineas.append('D="$(cd "$(dirname "$0")" && pwd)"')
    lineas += [f'U={usuario}', 'F=$(date +%Y%m%d-%H%M%S)',
               'command -v python3 >/dev/null && python3 -c "import sys; sys.exit(sys.version_info < (3, 10))" '
               '|| echo "AVISO: los scripts necesitan Python 3.10 o superior"',
               'if ! id "$U" >/dev/null 2>&1; then']
    lineas.append('  useradd -m -s /bin/bash "$U" && echo "Usuario $U creado"' if crear_usuario else
                  '  echo "ERROR: el usuario $U no existe en este servidor"; exit 1')
    lineas.append('else echo "Usuario $U: ya existía"; fi')
    if con_llave:
        lineas += ['H=$(getent passwd "$U" | cut -d: -f6); G=$(id -gn "$U")',
                   'install -d -m 700 -o "$U" -g "$G" "$H/.ssh"',
                   'touch "$H/.ssh/authorized_keys"',
                   f'if grep -qxF "$(cat {dir_}/llave.pub)" "$H/.ssh/authorized_keys"; then echo "Llave: ya estaba"; '
                   f'else cat {dir_}/llave.pub >> "$H/.ssh/authorized_keys"; echo "Llave agregada a $H/.ssh/authorized_keys"; fi',
                   'chown "$U:$G" "$H/.ssh/authorized_keys"; chmod 600 "$H/.ssh/authorized_keys"']
    for s in scripts:
        lineas += [f'[ -f /usr/local/sbin/{s}.py ] && cp -p /usr/local/sbin/{s}.py /usr/local/sbin/{s}.py.bak-$F '
                   f'&& echo "Respaldo: /usr/local/sbin/{s}.py.bak-$F"',
                   f'install -o root -g root -m 0755 {dir_}/{s}.py /usr/local/sbin/{s}.py && echo "Instalado /usr/local/sbin/{s}.py"',
                   f'visudo -cf {dir_}/sudoers-{s}',
                   f'install -o root -g root -m 0440 {dir_}/sudoers-{s} /etc/sudoers.d/{s} && echo "Instalado /etc/sudoers.d/{s}"']
    lineas += ['[ -f /etc/resumidor_wazuh.json ] && cp -p /etc/resumidor_wazuh.json /etc/resumidor_wazuh.json.bak-$F',
               f'install -o root -g root -m 0600 {dir_}/resumidor_wazuh.json /etc/resumidor_wazuh.json '
               '&& echo "Instalado /etc/resumidor_wazuh.json"']
    for s in scripts:
        lineas.append(f'sudo -u "$U" sudo -n -l /usr/local/sbin/{s}.py >/dev/null && echo "Verificado: $U puede ejecutar {s}.py"')
    return "\n".join(lineas)


def escribir(archivos: dict, base: Path = BASE, encabezado_png: str = None) -> list:
    """Escribe los archivos con respaldo de los que ya existen. Devuelve las rutas escritas."""
    sello = datetime.now().strftime("%Y%m%d-%H%M%S")
    escritos = []
    for rel, contenido in archivos.items():
        destino = base / rel
        destino.parent.mkdir(parents=True, exist_ok=True)
        if destino.exists() and rel in (".env", "config.yml"):
            respaldo = destino.with_name(f"{destino.name}.bak-{sello}")
            shutil.copy2(destino, respaldo)
            os.chmod(respaldo, 0o600)
        privado = rel in (".env", "config.yml") or rel.startswith("despliegue/")
        fd = os.open(destino, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600 if privado else 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(contenido)
        if privado:
            os.chmod(destino, 0o600)
        escritos.append(rel)
    if encabezado_png:
        png = base64.b64decode(encabezado_png.split(",", 1)[-1])
        (base / "assets").mkdir(exist_ok=True)
        (base / "assets" / "encabezado_propio.png").write_bytes(png)
        escritos.append("assets/encabezado_propio.png")
    return escritos


# ----------------------------------------------------------------- acciones locales simples

def generar_llave(ruta: str) -> tuple:
    llave = Path(os.path.expanduser(ruta.strip()))
    if not llave.name or not re.match(r"^[\w.-]+$", llave.name) or llave.suffix == ".pub":
        return False, "Ruta no válida para una llave privada."
    if llave.exists():
        return False, f"Ya existe {llave}: no se sobrescribe."
    if not shutil.which("ssh-keygen"):
        return False, "No se encontró ssh-keygen en este equipo."
    llave.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    r = subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-C", "resumidor-wazuh", "-f", str(llave)],
                       capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        return False, "ssh-keygen falló: " + (r.stderr or r.stdout).strip()[:200]
    return True, f"Llave creada: {llave} (y {llave.name}.pub)."


def probar_correo(d: dict, password: str) -> tuple:
    """Envía un correo de prueba al administrador. Devuelve (ok, mensaje). No registra la contraseña."""
    c, o = d["correo"], d["organizacion"]
    msg = EmailMessage()
    msg["Subject"] = "Prueba de configuración - Resumidor Diario Wazuh"
    msg["From"] = f"{o['remitente']} <{c['remitente_correo']}>"
    msg["To"] = o["admin_correo"]
    msg.set_content("Si recibes este correo, la configuración SMTP del asistente funciona.")
    try:
        with smtplib.SMTP(c["smtp_server"], int(c["smtp_port"]), timeout=20) as srv:
            srv.starttls(context=ssl.create_default_context())     # igual que notifier.py
            srv.login(c["usuario"], password)
            srv.send_message(msg)
        return True, f"Correo de prueba enviado a {o['admin_correo']}."
    except smtplib.SMTPAuthenticationError:
        return False, "El servidor rechazó el usuario o la contraseña (en Gmail se necesita una contraseña de aplicación)."
    except Exception as e:  # noqa: BLE001
        return False, f"No se pudo enviar: {type(e).__name__}: {str(e)[:200]}"


def probar_ia(d: dict, api_key: str) -> tuple:
    """Pide una respuesta mínima al proveedor externo para comprobar la API key y el modelo."""
    ia = d["ia"]
    if ia["proveedor"] == "anthropic":
        url = "https://api.anthropic.com/v1/messages"
        cab = {"x-api-key": api_key, "anthropic-version": "2023-06-01", "content-type": "application/json"}
        cuerpo = {"model": ia["modelo_externo"], "max_tokens": 10,
                  "messages": [{"role": "user", "content": "Responde solo: OK"}]}
    else:
        url = (ia["url"] or "https://api.openai.com/v1").rstrip("/") + "/chat/completions"
        cab = {"Authorization": f"Bearer {api_key}", "content-type": "application/json"}
        cuerpo = {"model": ia["modelo_externo"], "messages": [{"role": "user", "content": "Responde solo: OK"}]}
    req = urllib.request.Request(url, data=json.dumps(cuerpo).encode(), headers=cab, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            json.loads(r.read() or b"{}")
        return True, f"El proveedor respondió correctamente con el modelo {ia['modelo_externo']}."
    except urllib.error.HTTPError as e:
        with e:
            detalle = e.read().decode(errors="replace")[:300]
        motivo = {401: "API key inválida", 403: "la API key no tiene permiso", 404: "modelo o URL no encontrados",
                  429: "límite de uso o saldo agotado"}.get(e.code, f"error {e.code}")
        return False, f"El proveedor rechazó la prueba: {motivo}. {detalle}"
    except Exception as e:  # noqa: BLE001
        return False, f"No se pudo conectar con el proveedor: {type(e).__name__}: {str(e)[:200]}"


def _known_hosts(d: dict) -> Path:
    return Path(os.path.expanduser(d["wazuh"]["llave"])).parent / "known_hosts"


def probar_ssh(d: dict, s: dict, scripts: list) -> tuple:
    """Conecta con la llave de la herramienta (solo lectura) y revisa si sudo permite los scripts."""
    if not shutil.which("ssh"):
        return False, "No se encontró el comando ssh en este equipo."
    llave = os.path.expanduser(d["wazuh"]["llave"])
    if not Path(llave).exists():
        return False, f"No existe la llave {llave}."
    base = ["ssh", "-i", llave, "-p", str(int(s["puerto"])), "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
            "-o", f"UserKnownHostsFile={_known_hosts(d)}", f"{s['usuario']}@{s['host']}"]
    try:
        r = subprocess.run(base + ["true"], capture_output=True, text=True, timeout=20)
    except subprocess.TimeoutExpired:
        return False, "Tiempo de espera agotado al conectar."
    if r.returncode != 0:
        detalle = (r.stderr or "").strip().splitlines()[-1:] or ["sin detalle"]
        if "verification failed" in r.stderr or "known_hosts" in r.stderr or "authenticity" in r.stderr:
            return False, "La huella del servidor aún no está confirmada: confírmala en el paso «Instalar»."
        if "Permission denied" in r.stderr:
            return False, ("El servidor rechazó la llave: aún no está instalada para ese usuario. "
                           "El paso «Instalar» puede hacerlo.")
        return False, f"No se pudo conectar: {detalle[0]}"
    faltan = [x for x in scripts
              if subprocess.run(base + ["sudo", "-n", "-l", f"/usr/local/sbin/{x}.py"],
                                capture_output=True, text=True, timeout=20).returncode != 0]
    if faltan:
        return True, ("Conexión correcta. Falta instalar o permitir: " + ", ".join(f"{x}.py" for x in faltan)
                      + " (lo hace el paso «Instalar»).")
    return True, "Conexión correcta y sudo permite los scripts de resumen."


# ----------------------------------------------------------------- huellas SSH

_HUELLAS = {}          # "host:puerto" -> líneas de known_hosts escaneadas (se confirman después)


def escanear_huella(host: str, puerto: int) -> tuple:
    if not RE_HOST.match(host) or _entero(puerto, 1, 65535) is None:
        return False, "Host o puerto no válido.", []
    if not shutil.which("ssh-keyscan"):
        return False, "No se encontró ssh-keyscan en este equipo.", []
    r = subprocess.run(["ssh-keyscan", "-T", "8", "-p", str(int(puerto)), host], capture_output=True, text=True,
                       timeout=30)
    lineas = [x for x in r.stdout.splitlines() if x and not x.startswith("#")]
    if not lineas:
        return False, "El servidor no respondió por SSH (revisa IP, puerto y firewall).", []
    huellas = []
    for linea in lineas:
        f = subprocess.run(["ssh-keygen", "-lf", "-"], input=linea, capture_output=True, text=True, timeout=10)
        if f.returncode == 0:
            partes = f.stdout.split()
            huellas.append({"tipo": partes[-1].strip("()"), "huella": partes[1]})
    _HUELLAS[f"{host}:{int(puerto)}"] = lineas
    return True, "Compara estas huellas con las del servidor (ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub).", huellas


def confiar_huella(d: dict, host: str, puerto: int) -> tuple:
    lineas = _HUELLAS.get(f"{host}:{int(puerto)}")
    if not lineas:
        return False, "Primero obtén la huella del servidor."
    kh = _known_hosts(d)
    kh.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    actuales = kh.read_text().splitlines() if kh.exists() else []
    nuevas = [x for x in lineas if x not in actuales]
    if nuevas:
        with open(kh, "a", encoding="utf-8") as f:
            f.write("\n".join(nuevas) + "\n")
        os.chmod(kh, 0o644)
    return True, f"Huella registrada en {kh}."


# ----------------------------------------------------------------- instalador (trabajos en segundo plano)

class Trabajo:
    """Ejecuta pasos en un hilo y guarda su salida para que el navegador la consulte."""
    todos = {}

    def __init__(self, titulo: str):
        self.id = secrets.token_hex(8)
        self.titulo = titulo
        self.estado = "ejecutando"
        self.lineas = []
        self.mensaje = ""
        Trabajo.todos[self.id] = self

    def log(self, texto: str):
        for linea in str(texto).splitlines():
            self.lineas.append(linea[:500])
        del self.lineas[:-400]

    def comando(self, args: list, entrada: str = None, env: dict = None, timeout: int = 1800, cwd=None) -> int:
        self.log("$ " + " ".join(shlex.quote(a) for a in args))      # los secretos van por entorno o stdin, nunca en args
        try:
            p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 text=True, env=env, cwd=cwd)
        except OSError as e:
            self.log(f"No se pudo ejecutar: {e}")
            return 127
        if entrada is not None:
            p.stdin.write(entrada)
        p.stdin.close()
        inicio = time.time()
        with p.stdout:
            for linea in p.stdout:
                self.log(linea.rstrip())
                if time.time() - inicio > timeout:
                    p.kill()
                    self.log("Tiempo máximo agotado.")
                    break
        return p.wait()

    def lanzar(self, funcion, *args):
        def correr():
            try:
                ok, msj = funcion(self, *args)
            except Exception as e:  # noqa: BLE001
                ok, msj = False, f"Error inesperado: {type(e).__name__}: {e}"
            self.estado, self.mensaje = ("ok" if ok else "error"), msj
            self.log(msj)
        threading.Thread(target=correr, daemon=True).start()
        return self

    def json(self) -> dict:
        return {"id": self.id, "titulo": self.titulo, "estado": self.estado, "mensaje": self.mensaje,
                "salida": "\n".join(self.lineas)}


def _ssh_admin(d: dict, s: dict, admin: dict, tmpdir: Path) -> tuple:
    """Argumentos de ssh/scp y entorno para la cuenta de administración del servidor."""
    comunes = ["-o", f"UserKnownHostsFile={_known_hosts(d)}", "-o", "StrictHostKeyChecking=yes",
               "-o", "ConnectTimeout=10"]
    env = dict(os.environ)
    if admin.get("metodo") == "password":
        askpass = tmpdir / "askpass.sh"
        askpass.write_text('#!/bin/sh\nprintf "%s\\n" "$RDW_PASS"\n')
        os.chmod(askpass, 0o700)
        env.update(SSH_ASKPASS=str(askpass), SSH_ASKPASS_REQUIRE="force", DISPLAY=env.get("DISPLAY", ":0"),
                   RDW_PASS=admin.get("password", ""))
        comunes += ["-o", "PreferredAuthentications=password,keyboard-interactive", "-o", "PubkeyAuthentication=no",
                    "-o", "NumberOfPasswordPrompts=1"]
    else:
        comunes += ["-i", os.path.expanduser(admin.get("llave") or ""), "-o", "BatchMode=yes"]
    return comunes, env


def validar_admin(admin: dict) -> dict:
    err = {}
    if not RE_USUARIO.match(str(admin.get("usuario") or "")) and admin.get("usuario") != "root":
        err["usuario"] = "Usuario no válido."
    if admin.get("metodo") not in ("llave", "password"):
        err["metodo"] = "Elige cómo autenticarte."
    elif admin["metodo"] == "llave" and not Path(os.path.expanduser(str(admin.get("llave") or ""))).is_file():
        err["llave"] = "No existe esa llave en este equipo."
    elif admin["metodo"] == "password" and not admin.get("password"):
        err["password"] = "Falta la contraseña SSH."
    for k in ("password", "sudo_password"):
        if any(ch in str(admin.get(k) or "") for ch in "\r\n"):
            err[k] = "Sin saltos de línea."
    return err


def instalar_servidor(t: Trabajo, d: dict, clave: str, admin: dict) -> tuple:
    """Copia scripts, sudoers, llave pública y /etc/resumidor_wazuh.json a un servidor Wazuh."""
    nodo = next((n for n in nodos(d) if n[0] == clave), None)
    if not nodo:
        return False, "Servidor desconocido."
    _, etiqueta, s, scripts = nodo
    if f"{s['host']}:{int(s['puerto'])}" not in _HUELLAS and not _known_hosts(d).exists():
        return False, "Confirma primero la huella del servidor."
    llave_pub = Path(os.path.expanduser(d["wazuh"]["llave"]) + ".pub")
    archivos = generar(d)
    with tempfile.TemporaryDirectory(prefix="rdw-") as tmp:
        tmp = Path(tmp)
        local = tmp / "paquete"
        local.mkdir()
        for x in scripts:
            shutil.copy(BASE / "wazuh" / f"{x}.py", local / f"{x}.py")
            (local / f"sudoers-{x}").write_text(
                f"{s['usuario']} ALL=(root) NOPASSWD: /usr/local/sbin/{x}.py \"\"\n")
        (local / "resumidor_wazuh.json").write_text(archivos["despliegue/resumidor_wazuh.json"])
        shutil.copy(llave_pub, local / "llave.pub")
        (local / "instalar.sh").write_text(script_instalacion(s["usuario"], scripts,
                                                              crear_usuario=bool(admin.get("crear_usuario"))))
        opciones, env = _ssh_admin(d, s, admin, tmp)
        destino = f"{admin['usuario']}@{s['host']}"
        puerto = str(int(s["puerto"]))
        t.log(f"== {etiqueta}: {s['host']}")
        remoto = f"/tmp/rdw-{secrets.token_hex(4)}"
        if t.comando(["ssh", "-p", puerto] + opciones + [destino, f"mkdir -m 700 {remoto}"], env=env, timeout=60):
            return False, "No se pudo conectar con la cuenta de administración (revisa usuario, llave o contraseña)."
        try:
            if t.comando(["scp", "-q", "-P", puerto] + opciones + [str(p) for p in local.iterdir()]
                         + [f"{destino}:{remoto}/"], env=env, timeout=120):
                return False, "No se pudieron copiar los archivos."
            sudo = (f"sudo -S -p '' bash {remoto}/instalar.sh" if admin.get("sudo_password")
                    else f"sudo -n bash {remoto}/instalar.sh")
            entrada = (admin.get("sudo_password") + "\n") if admin.get("sudo_password") else ""
            if t.comando(["ssh", "-p", puerto] + opciones + [destino, sudo], entrada=entrada, env=env, timeout=300):
                return False, ("La instalación falló (ver detalle). Si sudo pidió contraseña, indícala en "
                               "«Contraseña de sudo».")
        finally:
            t.comando(["ssh", "-p", puerto] + opciones + [destino, f"rm -rf {remoto}"], env=env, timeout=60)
    ok, msj = probar_ssh(d, s, scripts)
    t.log("Comprobación con la cuenta de la herramienta: " + msj)
    return ok and "Falta" not in msj, (f"{etiqueta} listo." if ok and "Falta" not in msj else
                                       "Se instaló, pero la comprobación final falló: " + msj)


def tarea_local(t: Trabajo, d: dict, tarea: str) -> tuple:
    dc, sudo = comando_docker()
    if tarea in ("docker", "modelo", "prueba") and sudo:
        return False, ("Tu usuario no puede usar Docker sin sudo. Ejecuta en una terminal:\n"
                       f"  cd {BASE} && sudo {dc} up -d --build\n"
                       "o agrega tu usuario al grupo docker (sudo usermod -aG docker $USER) y vuelve a entrar.")
    dc_args = dc.split()
    if tarea == "docker":
        if t.comando(dc_args + ["up", "-d", "--build"], cwd=BASE, timeout=1800):
            return False, "docker compose falló (ver detalle)."
        return True, "Contenedores construidos y en ejecución."
    if tarea == "modelo":
        if d["ia"]["modo"] != "local":
            return True, "No se usa IA local: no hay modelo que descargar."
        if t.comando(dc_args + ["exec", "-T", "ollama", "ollama", "pull", d["ia"]["modelo_local"]], cwd=BASE,
                     timeout=3600):
            return False, "No se pudo descargar el modelo (¿están levantados los contenedores?)."
        return True, f"Modelo {d['ia']['modelo_local']} descargado."
    if tarea == "prueba":
        codigo = t.comando(dc_args + ["exec", "-T", "monitor", "python", "monitor.py", "--probar-cruce"], cwd=BASE,
                           timeout=900)
        return codigo == 0, ("Prueba completa: revisa el resultado del cruce arriba." if codigo == 0 else
                             "La prueba falló (ver detalle).")
    if tarea == "cron":
        linea = linea_cron(d, dc if not sudo else "sudo docker-compose")
        if sudo:
            return False, ("Docker necesita sudo, así que el cron debe ir en el crontab de root. Ejecuta "
                           "«sudo crontab -e» y agrega:\n" + "\n".join(lineas_cron(d)))
        actual = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
        lineas = [x for x in (actual.stdout.splitlines() if actual.returncode == 0 else [])
                  if "informe_diario.sh" not in x and not x.startswith("# Recuperación si el equipo")]
        lineas += ["# Resumidor Diario Wazuh"] + lineas_cron(d, dc)
        r = subprocess.run(["crontab", "-"], input="\n".join(lineas) + "\n", capture_output=True, text=True)
        if r.returncode:
            return False, "crontab falló: " + r.stderr.strip()
        t.log(linea)
        return True, "Informe diario programado en tu crontab (06:00)."
    return False, "Tarea desconocida."


# ----------------------------------------------------------------- servidor web

class Asistente(BaseHTTPRequestHandler):
    token = ""

    def log_message(self, formato, *args):       # sin logs: las peticiones llevan datos sensibles
        pass

    def _responder(self, codigo: int, cuerpo, tipo="application/json"):
        datos = cuerpo if isinstance(cuerpo, bytes) else (
            json.dumps(cuerpo, ensure_ascii=False).encode() if tipo == "application/json" else cuerpo.encode())
        self.send_response(codigo)
        self.send_header("Content-Type", f"{tipo}; charset=utf-8")
        self.send_header("Content-Length", str(len(datos)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:")
        self.end_headers()
        self.wfile.write(datos)

    def _token_ok(self, url) -> bool:
        recibido = self.headers.get("X-Token") or (parse_qs(url.query).get("t") or [""])[0]
        return secrets.compare_digest(recibido, self.token)

    def do_GET(self):
        url = urlparse(self.path)
        if not self._token_ok(url):
            return self._responder(403, "Falta el token: usa la URL que mostró la terminal.", "text/plain")
        if url.path == "/":
            return self._responder(200, PAGINA.replace("__TOKEN__", self.token), "text/html")
        if url.path == "/api/estado":
            return self._responder(200, cargar_existente())
        if url.path == "/api/catalogo":
            return self._responder(200, catalogo())
        if url.path == "/api/requisitos":
            return self._responder(200, requisitos_locales())
        if url.path == "/api/equipo":
            return self._responder(200, detectar_equipo())
        if url.path == "/api/trabajo":
            t = Trabajo.todos.get((parse_qs(url.query).get("id") or [""])[0])
            return self._responder(200 if t else 404, t.json() if t else {"error": "no existe"})
        self._responder(404, {"error": "no existe"})

    def do_POST(self):
        url = urlparse(self.path)
        if not self._token_ok(url) or self.headers.get("Content-Type", "").split(";")[0] != "application/json":
            return self._responder(403, {"error": "petición no autorizada"})
        largo = int(self.headers.get("Content-Length") or 0)
        if largo > MAX_CUERPO:
            return self._responder(413, {"error": "petición demasiado grande"})
        try:
            datos = json.loads(self.rfile.read(largo) or b"{}")
        except ValueError:
            return self._responder(400, {"error": "JSON no válido"})
        env = _leer_env(BASE / ".env")
        hay_pw, hay_key = bool(env.get("EMAIL_PASSWORD")), bool(env.get("IA_API_KEY"))
        d = normalizar(datos)
        ruta = url.path
        if ruta == "/api/validar":
            return self._responder(200, {"errores": validar(d, hay_pw, hay_key), "avisos": advertir(d)})
        if ruta == "/api/generar-llave":
            ok, msj = generar_llave(d["wazuh"]["llave"])
            return self._responder(200, {"ok": ok, "mensaje": msj})
        if ruta == "/api/probar-correo":
            password = d["correo"]["password"] or env.get("EMAIL_PASSWORD", "")
            errores = {k: v for k, v in validar(d, bool(password), True).items()
                       if k.startswith(("correo.", "organizacion.admin_correo", "organizacion.remitente"))}
            if errores:
                return self._responder(200, {"ok": False, "mensaje": "Revisa los campos marcados.", "errores": errores})
            ok, msj = probar_correo(d, password)
            return self._responder(200, {"ok": ok, "mensaje": msj})
        if ruta == "/api/probar-ia":
            api_key = d["ia"]["api_key"] or env.get("IA_API_KEY", "")
            errores = {k: v for k, v in validar(d, True, bool(api_key)).items()
                       if k.startswith("ia.") and k != "ia.acepto_envio"}
            if errores:
                return self._responder(200, {"ok": False, "mensaje": "Revisa los campos marcados.", "errores": errores})
            ok, msj = probar_ia(d, api_key)
            return self._responder(200, {"ok": ok, "mensaje": msj})
        if ruta == "/api/probar-ssh":
            nodo = next((n for n in nodos(d) if n[0] == datos.get("cual")), None)
            if not nodo:
                return self._responder(200, {"ok": False, "mensaje": "Servidor desconocido."})
            errores = {k: v for k, v in validar(d, True, True).items()
                       if k.startswith((f"wazuh.{nodo[0]}.", "wazuh.llave"))}
            if errores:
                return self._responder(200, {"ok": False, "mensaje": "Revisa los campos marcados.", "errores": errores})
            ok, msj = probar_ssh(d, nodo[2], nodo[3])
            return self._responder(200, {"ok": ok, "mensaje": msj})
        if ruta == "/api/generar":
            errores = validar(d, hay_pw, hay_key)
            if errores:
                return self._responder(200, {"ok": False, "errores": errores})
            archivos = generar(d, env)
            escritos = escribir(archivos, BASE, d.get("encabezado_png"))
            return self._responder(200, {"ok": True, "escritos": escritos, "avisos": advertir(d),
                                         "pasos": archivos["despliegue/PASOS.md"],
                                         "nodos": [{"clave": k, "etiqueta": e, "host": s["host"], "puerto": int(s["puerto"]),
                                                    "usuario": s["usuario"], "scripts": sc,
                                                    "script": script_instalacion(s["usuario"], sc)}
                                                   for k, e, s, sc in nodos(d)],
                                         "docker": dict(zip(("comando", "sudo"), comando_docker())),
                                         "cron": " · ".join(x for x in lineas_cron(d) if not x.startswith("#"))})
        # --- instalación: exige una configuración válida
        if validar(d, hay_pw, hay_key):
            return self._responder(200, {"ok": False, "mensaje": "Guarda primero una configuración válida."})
        if ruta == "/api/huella":
            nodo = next((n for n in nodos(d) if n[0] == datos.get("cual")), None)
            if not nodo:
                return self._responder(200, {"ok": False, "mensaje": "Servidor desconocido."})
            if datos.get("confirmar"):
                ok, msj = confiar_huella(d, nodo[2]["host"], nodo[2]["puerto"])
                return self._responder(200, {"ok": ok, "mensaje": msj})
            ok, msj, huellas = escanear_huella(nodo[2]["host"], nodo[2]["puerto"])
            return self._responder(200, {"ok": ok, "mensaje": msj, "huellas": huellas})
        if ruta == "/api/instalar-servidor":
            admin = datos.get("admin") or {}
            errores = validar_admin(admin)
            if not datos.get("autorizo"):
                errores["autorizo"] = "Debes autorizar los cambios en el servidor."
            if errores:
                return self._responder(200, {"ok": False, "errores": errores})
            t = Trabajo(f"Instalar en {datos.get('cual')}").lanzar(instalar_servidor, d, datos.get("cual"), admin)
            return self._responder(200, {"ok": True, "trabajo": t.id})
        if ruta == "/api/tarea-local":
            if datos.get("tarea") not in ("docker", "modelo", "cron", "prueba"):
                return self._responder(200, {"ok": False, "mensaje": "Tarea desconocida."})
            t = Trabajo(datos["tarea"]).lanzar(tarea_local, d, datos["tarea"])
            return self._responder(200, {"ok": True, "trabajo": t.id})
        self._responder(404, {"error": "no existe"})


def main(argv=None):
    ap = argparse.ArgumentParser(description="Asistente de configuración de Resumidor Diario Wazuh")
    ap.add_argument("--puerto", type=int, default=8765)
    ap.add_argument("--sin-navegador", action="store_true", help="no abrir el navegador automáticamente")
    args = ap.parse_args(argv)
    Asistente.token = secrets.token_urlsafe(24)
    srv = ThreadingHTTPServer(("127.0.0.1", args.puerto), Asistente)
    url = f"http://127.0.0.1:{args.puerto}/?t={Asistente.token}"
    print("Asistente de configuración en:\n  " + url)
    print("En un servidor sin escritorio, desde tu equipo:\n"
          f"  ssh -L {args.puerto}:127.0.0.1:{args.puerto} USUARIO@SERVIDOR   y abre la URL anterior.")
    print("Ctrl+C para salir.")
    if not args.sin_navegador:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        print("\nAsistente cerrado.")


# ----------------------------------------------------------------- interfaz (HTML + JS)

PAGINA = r"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Configuración · Resumidor Diario Wazuh</title>
<style>
:root{
  --marino:#0B1B33; --marino-2:#132845; --marino-3:#1E3A5F; --texto-lateral:#9FB3CC;
  --azul:#2563EB; --azul-osc:#1D4ED8; --azul-claro:#EFF4FF; --anillo:rgba(37,99,235,.22);
  --fondo:#F3F5F9; --tarjeta:#FFFFFF; --borde:#D5DCE6; --borde-suave:#E7ECF2;
  --tinta:#0F1E33; --tinta-2:#3E4C61; --tinta-3:#6A7890;
  --ok:#0E8A5F; --ok-fondo:#E9F7F1; --mal:#C9302C; --mal-fondo:#FDF0EF; --aviso:#9A6700; --aviso-fondo:#FFF7E0;
  --radio:10px;
}
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;font-family:"Inter","Segoe UI",system-ui,-apple-system,Roboto,"Helvetica Neue",Arial,sans-serif;
  background:var(--fondo);color:var(--tinta);font-size:14.5px;line-height:1.45;-webkit-font-smoothing:antialiased}
code,.mono{font-family:"JetBrains Mono","SFMono-Regular",Consolas,"Liberation Mono",monospace;font-size:.92em}
code{background:#EEF2F7;border:1px solid var(--borde-suave);border-radius:4px;padding:1px 5px}
.app{display:grid;grid-template-columns:300px 1fr;min-height:100vh}

/* ---------- lateral */
aside{background:linear-gradient(180deg,var(--marino) 0%,var(--marino-2) 100%);color:#fff;padding:26px 22px;
  display:flex;flex-direction:column;position:sticky;top:0;height:100vh}
.marca{display:flex;gap:12px;align-items:center;padding-bottom:22px;border-bottom:1px solid rgba(255,255,255,.08)}
.marca svg{flex-shrink:0}
.marca b{display:block;font-size:15px;letter-spacing:.01em}
.marca span{display:block;color:var(--texto-lateral);font-size:12.5px;margin-top:2px}
.pasos{list-style:none;margin:22px 0 0;padding:0;position:relative}
.pasos li{position:relative;display:flex;gap:14px;padding:10px 10px 18px;border-radius:8px;cursor:pointer;
  transition:background .15s}
.pasos li:not(:last-child)::after{content:"";position:absolute;left:24px;top:40px;bottom:-2px;width:2px;background:var(--marino-3)}
.pasos li:hover:not(.bloqueado){background:rgba(255,255,255,.05)}
.pasos li.bloqueado{cursor:not-allowed;opacity:.55}
.num{width:30px;height:30px;border-radius:50%;flex-shrink:0;display:grid;place-items:center;font-size:13px;font-weight:700;
  background:var(--marino-3);color:var(--texto-lateral);border:2px solid transparent;position:relative;z-index:1;transition:background-color .15s,box-shadow .15s}
.pasos li.activo .num{background:var(--azul);color:#fff;box-shadow:0 0 0 4px rgba(37,99,235,.28)}
.pasos li.hecho .num{background:var(--ok);color:#fff}
.pasos li.hecho:not(:last-child)::after{background:var(--ok)}
.pasos li.error .num{background:var(--mal);color:#fff}
.pasos .t{font-weight:600;font-size:14px;color:#E6EDF7}
.pasos li.activo .t{color:#fff}
.pasos .s{color:var(--texto-lateral);font-size:12.5px;margin-top:2px}
.pie-lateral{margin-top:auto;font-size:12px;color:var(--texto-lateral);display:flex;gap:8px;align-items:flex-start;
  padding-top:18px;border-top:1px solid rgba(255,255,255,.08)}

/* ---------- contenido */
main{padding:34px 48px 48px;max-width:980px;width:100%}
.progreso{display:flex;align-items:center;gap:14px;margin-bottom:20px;color:var(--tinta-3);font-size:13px}
.barra{flex:1;height:6px;background:#E1E7EF;border-radius:99px;overflow:hidden}
.barra i{display:block;height:100%;background:linear-gradient(90deg,var(--azul),#3B82F6);border-radius:99px;transition:width .3s}
.tarjeta{background:var(--tarjeta);border:1px solid var(--borde-suave);border-radius:14px;
  box-shadow:0 1px 2px rgba(15,30,51,.04),0 8px 24px rgba(15,30,51,.05)}
.cuerpo{padding:30px 34px 10px}
h1{font-size:23px;margin:0 0 6px;letter-spacing:-.01em}
.desc{color:var(--tinta-2);margin:0 0 24px;max-width:680px}
h3{font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--tinta-3);margin:26px 0 14px;
  padding-bottom:8px;border-bottom:1px solid var(--borde-suave)}
.grid{display:grid;grid-template-columns:repeat(12,1fr);gap:0 18px}
.c12{grid-column:span 12}.c8{grid-column:span 8}.c6{grid-column:span 6}.c4{grid-column:span 4}.c3{grid-column:span 3}

.campo{margin-bottom:18px}
label.et{display:flex;align-items:center;gap:6px;font-weight:600;font-size:13.5px;margin-bottom:6px;color:var(--tinta)}
.req{color:var(--mal);font-weight:700}
.opc{color:var(--tinta-3);font-weight:400;font-size:12.5px}
.info{width:17px;height:17px;border-radius:50%;display:inline-grid;place-items:center;font-size:11px;font-weight:700;
  font-style:normal;background:#E3E9F2;color:var(--tinta-2);cursor:help;position:relative;outline:none;transition:all .15s}
.info:hover,.info:focus{background:var(--azul);color:#fff}
.info .tip{visibility:hidden;opacity:0;position:absolute;z-index:30;left:50%;bottom:calc(100% + 10px);transform:translateX(-50%) translateY(4px);
  width:310px;background:var(--marino);color:#E6EDF7;font-weight:400;font-size:12.8px;line-height:1.5;text-align:left;
  padding:12px 14px;border-radius:8px;box-shadow:0 10px 30px rgba(11,27,51,.3);transition:all .15s;pointer-events:none}
.info .tip::after{content:"";position:absolute;top:100%;left:50%;margin-left:-6px;border:6px solid transparent;border-top-color:var(--marino)}
.info .tip b{color:#fff}
.info .tip code{background:rgba(255,255,255,.1);border-color:rgba(255,255,255,.15);color:#fff}
.info:hover .tip,.info:focus .tip{visibility:visible;opacity:1;transform:translateX(-50%) translateY(0)}
.ej{display:block;margin-top:6px;color:#9FB3CC}

input[type=text],input[type=email],input[type=password],input[type=number],input[type=time],select,textarea{
  width:100%;height:40px;padding:8px 12px;border:1px solid var(--borde);border-radius:8px;font:inherit;color:var(--tinta);
  background:#fff;transition:border-color .15s,box-shadow .15s}
textarea{height:auto;min-height:84px;resize:vertical;font-family:"JetBrains Mono",Consolas,monospace;font-size:13px;line-height:1.55}
input:hover,select:hover,textarea:hover{border-color:#B4C0D0}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--azul);box-shadow:0 0 0 4px var(--anillo)}
input::placeholder,textarea::placeholder{color:#A3AFC0}
.campo.invalido input,.campo.invalido textarea,.campo.invalido select{border-color:var(--mal);background:var(--mal-fondo)}
.campo.invalido input:focus,.campo.invalido textarea:focus{box-shadow:0 0 0 4px rgba(201,48,44,.15)}
.campo.valido input,.campo.valido textarea{border-color:#9BD3BD}
.nota{color:var(--tinta-3);font-size:12.5px;margin-top:6px}
.msj{display:none;color:var(--mal);font-size:12.5px;margin-top:6px;font-weight:500;gap:6px;align-items:flex-start}
.campo.invalido .msj{display:flex}
.msj::before{content:"!";flex-shrink:0;width:15px;height:15px;border-radius:50%;background:var(--mal);color:#fff;
  font-size:10px;font-weight:800;display:grid;place-items:center;margin-top:1px}
.msj-aviso{display:flex;color:var(--aviso);font-size:12.5px;margin-top:6px;gap:6px}
.msj-aviso::before{content:"⚠";flex-shrink:0}

.interruptor{display:flex;gap:12px;align-items:flex-start;padding:12px 14px;border:1px solid var(--borde-suave);border-radius:9px;
  cursor:pointer;transition:all .15s;margin-bottom:10px}
.interruptor:hover{border-color:#B4C0D0;background:#FAFBFD}
.interruptor input{appearance:none;width:36px;height:20px;border-radius:99px;background:#C9D2DE;position:relative;flex-shrink:0;
  cursor:pointer;transition:background .15s;margin:1px 0 0}
.interruptor input::after{content:"";position:absolute;top:2px;left:2px;width:16px;height:16px;border-radius:50%;background:#fff;
  box-shadow:0 1px 2px rgba(0,0,0,.2);transition:transform .15s}
.interruptor input:checked{background:var(--azul)}
.interruptor input:checked::after{transform:translateX(16px)}
.interruptor input:focus-visible{box-shadow:0 0 0 4px var(--anillo)}
.interruptor b{display:block;font-size:13.5px}
.interruptor span{display:block;color:var(--tinta-3);font-size:12.5px;margin-top:2px}

.bloque{border:1px solid var(--borde-suave);border-radius:12px;padding:18px 20px 4px;margin-bottom:18px;background:#FCFDFE}
.bloque-tit{display:flex;justify-content:space-between;align-items:center;margin-bottom:14px}
.bloque-tit b{font-size:14.5px}
.oculto{display:none!important}

button{font:inherit;font-weight:600;font-size:14px;border-radius:8px;padding:10px 18px;cursor:pointer;border:1px solid transparent;
  transition:background-color .15s,border-color .15s,box-shadow .15s,color .15s;display:inline-flex;align-items:center;gap:8px}
button:focus-visible{outline:none;box-shadow:0 0 0 4px var(--anillo)}
.btn-pri{background:var(--azul);color:#fff}
.btn-pri:hover{background:var(--azul-osc);box-shadow:0 4px 12px rgba(37,99,235,.28)}
.btn-sec{background:#fff;border-color:var(--borde);color:var(--tinta)}
.btn-sec:hover{background:#F5F8FC;border-color:#B4C0D0}
.btn-fan{background:transparent;color:var(--azul);padding:8px 10px}
.btn-fan:hover{background:var(--azul-claro)}
button:disabled{opacity:.6;cursor:progress}
.chips{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:18px}
.chip{background:#fff;border:1px solid var(--borde);color:var(--tinta-2);font-weight:500;font-size:13px;padding:7px 12px;border-radius:99px}
.chip:hover{border-color:var(--azul);color:var(--azul);background:var(--azul-claro)}
.chip.sel{border-color:var(--azul);color:#fff;background:var(--azul)}

.acciones{display:flex;justify-content:space-between;align-items:center;padding:18px 34px;border-top:1px solid var(--borde-suave);
  background:#FAFBFD;border-radius:0 0 14px 14px;position:sticky;bottom:0}
.acciones .izq{color:var(--tinta-3);font-size:12.5px}

.panel{border-radius:10px;padding:14px 16px;margin-bottom:22px;font-size:13.5px;display:flex;gap:12px}
.panel .ico{width:22px;height:22px;border-radius:50%;flex-shrink:0;display:grid;place-items:center;font-weight:800;font-size:12px;color:#fff}
.panel-mal{background:var(--mal-fondo);border:1px solid #F3C9C6;color:#7A1F1C}.panel-mal .ico{background:var(--mal)}
.panel-aviso{background:var(--aviso-fondo);border:1px solid #F0DDA4;color:#6B4A00}.panel-aviso .ico{background:#C58A00}
.panel-info{background:var(--azul-claro);border:1px solid #CFDCFB;color:#1E3A8A}.panel-info .ico{background:var(--azul)}
.panel-ok{background:var(--ok-fondo);border:1px solid #BFE5D3;color:#0B5B3F}.panel-ok .ico{background:var(--ok)}
.panel ul{margin:6px 0 0;padding-left:18px}
.panel li{margin:3px 0}
.panel a{color:inherit;font-weight:600;text-decoration:underline;text-underline-offset:2px;cursor:pointer}
.panel a:hover{text-decoration-thickness:2px}

.resultado{margin-top:12px}
.prueba{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin:4px 0 16px}

.drop{border:1.5px dashed #B9C5D5;border-radius:10px;padding:18px;text-align:center;color:var(--tinta-3);cursor:pointer;
  transition:all .15s;background:#FAFBFD}
.drop:hover,.drop.sobre{border-color:var(--azul);background:var(--azul-claro);color:var(--azul)}
.drop img{max-width:100%;border-radius:6px;margin-top:10px;border:1px solid var(--borde-suave)}

.resumen-grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.rcard{border:1px solid var(--borde-suave);border-radius:12px;padding:16px 18px;background:#FCFDFE}
.rcard-tit{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px}
.rcard-tit b{font-size:13px;text-transform:uppercase;letter-spacing:.05em;color:var(--tinta-3)}
.rcard dl{margin:0;display:grid;grid-template-columns:auto 1fr;gap:6px 14px;font-size:13.5px}
.rcard dt{color:var(--tinta-3)}.rcard dd{margin:0;word-break:break-word}
.falta{color:var(--mal);font-weight:600}

.codigo{position:relative}
.codigo pre{background:#0E1A2E;color:#DCE6F2;border-radius:10px;padding:18px;overflow:auto;font-size:12.5px;line-height:1.6;
  max-height:440px;margin:0;white-space:pre-wrap}
.codigo button{position:absolute;top:10px;right:10px;background:rgba(255,255,255,.1);color:#fff;font-size:12px;padding:6px 10px}
.codigo button:hover{background:rgba(255,255,255,.2)}
.archivos{display:flex;flex-wrap:wrap;gap:6px;margin:6px 0 20px}
.archivos span{background:#EEF2F7;border:1px solid var(--borde-suave);border-radius:6px;padding:3px 8px;font-family:Consolas,monospace;font-size:12.5px}

@media (max-width:900px){.app{grid-template-columns:1fr}aside{position:static;height:auto}.pasos .s{display:none}
  main{padding:22px 16px}.cuerpo{padding:22px 20px 6px}.acciones{padding:14px 20px}
  .c8,.c6,.c4,.c3{grid-column:span 12}.resumen-grid{grid-template-columns:1fr}}

/* ---------- componentes nuevos */
.opciones{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-bottom:20px}
.opcion{position:relative;display:block;border:1.5px solid var(--borde);border-radius:12px;padding:16px 16px 14px 46px;cursor:pointer;
  background:#fff;transition:border-color .15s,background-color .15s,box-shadow .15s}
.opcion:hover{border-color:#9FB2CC;background:#FAFBFD}
.opcion input{position:absolute;left:16px;top:17px;width:18px;height:18px;accent-color:var(--azul);margin:0}
.opcion > b{display:block;font-size:14px;margin-bottom:3px}
.opcion > span:not(.etq){display:block;color:var(--tinta-3);font-size:12.8px;line-height:1.45}
.opcion:has(input:checked){border-color:var(--azul);background:var(--azul-claro);box-shadow:0 0 0 3px var(--anillo)}
.opcion .etq{position:absolute;top:-10px;right:12px;font-size:11px;font-weight:700;color:var(--ok);background:var(--ok-fondo);
  border:1px solid #BFE5D3;border-radius:99px;padding:2px 8px}
.pasos-intro{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:10px 0 0}
.pasos-intro div{background:#fff;border:1px solid #CFDCFB;border-radius:9px;padding:10px 12px;font-size:12.8px;color:#1E3A8A}
.pasos-intro b{display:block;font-size:13px;margin-bottom:2px}
.fila-btn{display:flex;gap:10px;align-items:flex-start}
.fila-btn > input{flex:1}
.fila-btn > button{flex-shrink:0;height:40px}
.equipo{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:14px}
.equipo div{background:#fff;border:1px solid var(--borde-suave);border-radius:10px;padding:10px 12px}
.equipo small{display:block;color:var(--tinta-3);font-size:11.5px;text-transform:uppercase;letter-spacing:.05em}
.equipo b{font-size:16px}
.tabs{display:flex;gap:4px;border-bottom:1px solid var(--borde-suave);margin-bottom:18px}
.tab{background:none;border:none;border-bottom:2px solid transparent;border-radius:0;padding:10px 14px;color:var(--tinta-3);font-weight:600}
.tab:hover{color:var(--tinta);background:#F5F8FC}
.tab.sel{color:var(--azul);border-bottom-color:var(--azul)}
table.reglas{width:100%;border-collapse:collapse;font-size:13px}
table.reglas th{text-align:left;font-size:11.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--tinta-3);font-weight:700;
  padding:8px 10px;border-bottom:1px solid var(--borde-suave);background:#FAFBFD}
table.reglas td{padding:9px 10px;border-bottom:1px solid var(--borde-suave);vertical-align:top}
table.reglas tr:hover td{background:#FAFBFD}
table.reglas td:first-child{width:24%}
table.reglas td:last-child{width:30%}
table.reglas input{height:34px;font-size:13px}
.ids{display:flex;flex-wrap:wrap;gap:4px}
.id{font-family:Consolas,monospace;font-size:11.5px;background:#EEF2F7;border:1px solid var(--borde-suave);border-radius:5px;padding:1px 6px;color:var(--tinta-2)}
.id.g{background:#F1EEFB;border-color:#DDD5F5;color:#4B3A8C}
.badge{display:inline-block;font-size:11px;font-weight:700;border-radius:99px;padding:2px 8px;vertical-align:middle}
.badge.cruce{background:var(--azul-claro);color:var(--azul);border:1px solid #CFDCFB}
.badge.debil{background:var(--aviso-fondo);color:var(--aviso);border:1px solid #F0DDA4}
.patron{border:1px solid var(--borde-suave);border-radius:12px;padding:14px 16px;margin-bottom:10px;background:#fff;transition:opacity .15s}
.patron.off{opacity:.55}
.patron-tit{display:flex;align-items:center;gap:10px;margin-bottom:6px}
.patron-tit b{font-size:14px}
.patron .cruza{display:grid;grid-template-columns:1fr auto 1fr;gap:10px;align-items:start;margin-top:10px}
.patron .x{color:var(--tinta-3);font-weight:700;padding-top:14px}
.patron small{display:block;color:var(--tinta-3);font-size:11.5px;text-transform:uppercase;letter-spacing:.05em;margin-bottom:4px}
.mini{display:inline-flex;align-items:center;gap:8px;cursor:pointer;font-size:12.5px;color:var(--tinta-2);margin-left:auto}
.mini input{appearance:none;width:30px;height:17px;border-radius:99px;background:#C9D2DE;position:relative;cursor:pointer;margin:0;transition:background-color .15s}
.mini input::after{content:"";position:absolute;top:2px;left:2px;width:13px;height:13px;border-radius:50%;background:#fff;transition:transform .15s}
.mini input:checked{background:var(--ok)}
.mini input:checked::after{transform:translateX(13px)}
fieldset.bloqueado{border:none;padding:0;margin:0;min-width:0}
fieldset.bloqueado:disabled input{background:#F5F7FA;color:var(--tinta-3);cursor:not-allowed}
.estado{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:700;border-radius:99px;padding:3px 10px}
.estado.pend{background:#EEF2F7;color:var(--tinta-3)}
.estado.run{background:var(--azul-claro);color:var(--azul)}
.estado.ok{background:var(--ok-fondo);color:var(--ok)}
.estado.mal{background:var(--mal-fondo);color:var(--mal)}
.tarea{border:1px solid var(--borde-suave);border-radius:12px;padding:16px 18px;margin-bottom:12px;background:#fff}
.tarea-tit{display:flex;align-items:center;gap:12px}
.tarea-tit b{font-size:14.5px}
.tarea-tit .host{color:var(--tinta-3);font-size:12.5px;font-family:Consolas,monospace}
.tarea-tit .estado{margin-left:auto}
.tarea .sub{color:var(--tinta-3);font-size:12.8px;margin:4px 0 12px}
.etapa{display:flex;gap:12px;padding:10px 0;border-top:1px dashed var(--borde-suave)}
.etapa .n{width:22px;height:22px;border-radius:50%;background:#EEF2F7;color:var(--tinta-2);font-size:12px;font-weight:700;
  display:grid;place-items:center;flex-shrink:0;margin-top:2px}
.etapa.hecha .n{background:var(--ok);color:#fff}
.etapa > div:last-child{flex:1;min-width:0}
.huellas{font-family:Consolas,monospace;font-size:12px;background:#F6F8FB;border:1px solid var(--borde-suave);border-radius:8px;padding:8px 10px;margin:8px 0}
.log{background:#0E1A2E;color:#DCE6F2;border-radius:9px;padding:12px 14px;font-family:Consolas,monospace;font-size:12px;line-height:1.55;
  max-height:260px;overflow:auto;white-space:pre-wrap;margin-top:10px}
details{border:1px solid var(--borde-suave);border-radius:9px;padding:0 14px;background:#FCFDFE;margin:8px 0}
details summary{cursor:pointer;padding:10px 0;font-weight:600;font-size:13px;color:var(--tinta-2)}
details summary:hover{color:var(--azul)}
details pre{background:#0E1A2E;color:#DCE6F2;border-radius:8px;padding:12px;font-size:12px;overflow:auto;white-space:pre-wrap;max-height:320px}
.seccion-tit{display:flex;align-items:center;gap:10px;margin:26px 0 12px}
.seccion-tit h2{font-size:16px;margin:0}
.req-grid{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-bottom:16px}
.req-card{border:1px solid var(--borde-suave);border-radius:12px;padding:16px 18px;background:#fff}
.req-card h4{margin:0 0 10px;font-size:14px;display:flex;align-items:center;gap:8px}
.req-card h4 .ico-r{width:26px;height:26px;border-radius:7px;background:var(--azul-claro);color:var(--azul);display:grid;place-items:center;font-size:13px}
.req-card ul{margin:0;padding-left:18px;font-size:13px;color:var(--tinta-2);line-height:1.55}
.req-card li{margin-bottom:5px}
.req-card li b{color:var(--tinta)}
.req-card.ancho{grid-column:1 / -1}
.checks{display:grid;gap:8px}
.check{display:flex;gap:10px;align-items:flex-start;font-size:13px;padding:9px 12px;border-radius:9px;background:#FAFBFD;border:1px solid var(--borde-suave)}
.check .m{width:20px;height:20px;border-radius:50%;display:grid;place-items:center;font-size:11px;font-weight:700;color:#fff;flex-shrink:0;margin-top:1px}
.check.ok .m{background:var(--ok)}.check.mal .m{background:var(--mal)}.check.aviso .m{background:var(--aviso)}
.check span{color:var(--tinta-3)}
.tiempo{display:flex;gap:18px;flex-wrap:wrap;font-size:13px;color:var(--tinta-2);margin:4px 0 8px}
.tiempo b{color:var(--tinta)}
.credito{text-align:center;font-size:12.5px;color:var(--tinta-3);margin-top:22px}
.credito a{color:var(--azul);text-decoration:none;font-weight:600}
.credito a:hover{text-decoration:underline}
@media (max-width:900px){.req-grid{grid-template-columns:1fr}.pasos-intro,.equipo{grid-template-columns:1fr 1fr}.patron .cruza{grid-template-columns:1fr}.patron .x{display:none}}
</style></head><body>
<div class="app">
<aside>
  <div class="marca">
    <svg width="38" height="38" viewBox="0 0 38 38" aria-hidden="true"><rect width="38" height="38" rx="9" fill="#2563EB"/>
      <path d="M19 8l9 3.5v6.2c0 5.6-3.8 10.4-9 12.3-5.2-1.9-9-6.7-9-12.3v-6.2L19 8z" fill="none" stroke="#fff" stroke-width="2"/>
      <path d="M14.5 19.2l3.2 3.2 6-6.4" fill="none" stroke="#fff" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>
    <div><b>Resumidor Diario Wazuh</b><span>Configuración e instalación</span></div>
  </div>
  <ol class="pasos" id="menu"></ol>
  <div class="pie-lateral"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="flex-shrink:0;margin-top:1px"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 018 0v4"/></svg>
  <span>Conexión local (127.0.0.1). Nada se guarda hasta «Revisar y guardar», y nada cambia en los servidores sin tu autorización.</span></div>
</aside>

<main>
<div class="progreso"><span id="txt-progreso">Paso 1</span><div class="barra"><i id="barra"></i></div></div>
<div class="tarjeta">

<!-- ============================================================ 1 Organización -->
<section data-titulo="Antes de empezar" data-sub="Requisitos y qué tener a mano">
<div class="cuerpo">
<h1>Antes de empezar</h1>
<p class="desc">Este asistente configura e instala el Resumidor Diario Wazuh: cada mañana cruza las alertas del firewall con las de los agentes Wazuh y envía un correo con PDF. Revisa que tengas todo lo de esta página; sin eso, la instalación quedará a medias.</p>
<div class="tiempo"><div>⏱ Configurar: <b>~15 minutos</b></div><div>Instalar: <b>~10 minutos</b> más la descarga del modelo de IA</div><div>Nada se guarda hasta el paso «Revisar y guardar».</div></div>

<div class="seccion-tit"><h2>Este equipo (comprobado ahora)</h2></div>
<div class="checks" id="checks"><div class="check"><div class="m" style="background:#C9D2DE">…</div><div>Comprobando…</div></div></div>

<div class="seccion-tit"><h2>Qué necesitas</h2></div>
<div class="req-grid">
  <div class="req-card"><h4><span class="ico-r">⌂</span>Equipo donde corre la herramienta</h4><ul>
    <li><b>Linux con Docker y Docker Compose.</b> Puede ser una VM pequeña; debe estar encendida a las 06:00.</li>
    <li><b>RAM:</b> 4 GB libres con IA local liviana, 8 GB con la equilibrada. Con IA externa o sin IA, 2 GB bastan.</li>
    <li><b>Disco:</b> unos 10 GB libres.</li>
    <li><b>Red:</b> salida por SSH (puerto 22 u otro) a los servidores Wazuh y por SMTP (puerto 587) al servidor de correo.</li></ul></div>
  <div class="req-card"><h4><span class="ico-r">⛁</span>Servidores Wazuh</h4><ul>
    <li><b>Wazuh 4.x</b>, en dos instalaciones separadas (p. ej. con Cross-Cluster Search) o en una sola, con o sin workers.</li>
    <li><b>Alertas en JSON</b> activadas (<code>&lt;jsonout_output&gt;yes&lt;/jsonout_output&gt;</code> en <code>ossec.conf</code>, que es lo habitual): se leen de <code>/var/ossec/logs/alerts/</code>.</li>
    <li><b>Python 3.10+</b> en cada servidor (los scripts no instalan paquetes).</li>
    <li><b>Una cuenta con sudo</b> para que el instalador copie los scripts. Solo se usa durante la instalación y no se guarda.</li></ul></div>
  <div class="req-card"><h4><span class="ico-r">⇄</span>Firewall</h4><ul>
    <li><b>FortiGate enviando syslog a Wazuh</b>, decodificado como alertas de un agente (anota su ID, ej. <code>003</code>).</li>
    <li>Los <b>nombres de interfaz o zona</b> donde están tus servidores (ej. <code>DMZ</code>, <code>VLAN_PROD</code>): Network → Interfaces.</li>
    <li>Si tienes <b>reglas propias</b> de Wazuh para el firewall, sus IDs o grupos (se cargan en «Avanzado»).</li></ul></div>
  <div class="req-card"><h4><span class="ico-r">✉</span>Correo</h4><ul>
    <li><b>Una cuenta dedicada</b> para enviar (ej. <code>alertas@empresa.com</code>).</li>
    <li><b>Gmail / Workspace:</b> verificación en 2 pasos y una <b>contraseña de aplicación</b> (16 letras).</li>
    <li><b>Microsoft 365:</b> «SMTP autenticado» habilitado para esa cuenta.</li>
    <li>La lista de <b>destinatarios</b> del informe.</li></ul></div>
  <div class="req-card ancho"><h4><span class="ico-r">✎</span>Datos que conviene tener a mano</h4><ul>
    <li><b>IP o nombre</b> de cada servidor Wazuh (y de sus workers), y su puerto SSH.</li>
    <li><b>Redes de la organización</b> en formato CIDR: las de servidores (públicas y privadas) y las de usuarios (WiFi, VPN).</li>
    <li><b>IP de escáneres o del SIEM</b> que inician sesión en muchos servidores (para no generar ruido).</li>
    <li><b>Opcional:</b> el logo como PNG de 1654×173 px, y una <b>API key</b> de Claude u otro proveedor si no usarás la IA local.</li></ul></div>
</div>
<div class="panel panel-info"><div class="ico">i</div><div><b>¿Qué cambia en tus servidores?</b> Solo al final, y solo si lo autorizas servidor por servidor: un usuario de monitoreo sin privilegios, su llave pública, dos scripts de solo lectura en <code>/usr/local/sbin</code>, una regla <code>sudoers</code> que permite únicamente esos scripts y <code>/etc/resumidor_wazuh.json</code>. Se respalda lo que exista. No se tocan reglas, agentes, índices ni la configuración de Wazuh.</div></div>
</div>
</section>

<section data-titulo="Organización" data-sub="Quién envía y administra">
<div class="cuerpo">
<h1>Organización</h1>
<p class="desc">Identifica a quien envía el informe. El nombre aparece en el pie del correo, en la portada del PDF y en la guía del operador.</p>
<div id="err-1"></div>
<div class="grid">
<div class="campo c12" data-campo="organizacion.institucion">
  <label class="et" for="f-inst">Nombre de la unidad u organización <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Cómo firmará el informe. Puede incluir el área y la empresa.<span class="ej">Ej.: <b>Ciberseguridad · Empresa X</b></span></span></i></label>
  <input type="text" id="f-inst" name="organizacion.institucion" maxlength="80" data-r="req texto" placeholder="Ciberseguridad · Empresa X">
  <div class="msj"></div></div>
<div class="campo c12" data-campo="organizacion.remitente">
  <label class="et" for="f-rem">Nombre visible del remitente <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Nombre que aparece en la bandeja de entrada, antes de la dirección.<span class="ej">Ej.: <b>Monitor SIEM</b> &lt;alertas@empresa.com&gt;</span></span></i></label>
  <input type="text" id="f-rem" name="organizacion.remitente" maxlength="80" data-r="req texto" placeholder="Monitor SIEM">
  <div class="msj"></div></div>
<div class="campo c6" data-campo="organizacion.admin_nombre">
  <label class="et" for="f-adm">Administrador <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Responsable técnico de la herramienta. Aparece primero en la portada del PDF.<span class="ej">Ej.: <b>Ana Pérez</b></span></span></i></label>
  <input type="text" id="f-adm" name="organizacion.admin_nombre" maxlength="80" data-r="req nombre texto" placeholder="Nombre y apellido">
  <div class="msj"></div></div>
<div class="campo c6" data-campo="organizacion.admin_correo">
  <label class="et" for="f-admc">Correo del administrador <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Recibe el correo de prueba y queda siempre como destinatario del informe diario.<span class="ej">Ej.: <b>ana.perez@empresa.com</b></span></span></i></label>
  <input type="email" id="f-admc" name="organizacion.admin_correo" data-r="req correo" placeholder="nombre@empresa.com">
  <div class="msj"></div></div>
<div class="campo c12" data-campo="organizacion.encargados">
  <label class="et" for="f-enc">Otros encargados <span class="opc">(opcional)</span>
  <i class="info" tabindex="0">i<span class="tip">Personas o equipos que aparecen como responsables en la portada del PDF. Uno por línea.<span class="ej">Ej.:<br><b>Equipo SOC</b><br><b>Pérez, Juan</b></span></span></i></label>
  <textarea id="f-enc" name="organizacion.encargados" data-r="lista-texto" placeholder="Uno por línea"></textarea>
  <div class="msj"></div></div>
</div></div>
</section>

<!-- ============================================================ 2 Correo -->
<section data-titulo="Correo" data-sub="Cuenta de envío y destinatarios">
<div class="cuerpo">
<h1>Correo de envío</h1>
<p class="desc">Cuenta desde la que sale el informe. Las credenciales se guardan solo en <code>.env</code>, con permisos 600, y nunca se suben a git. La conexión siempre va cifrada (STARTTLS).</p>
<div id="err-2"></div>
<h3>Proveedor</h3>
<div class="chips" id="presets">
  <button type="button" class="chip" data-preset="gmail">Gmail / Google Workspace</button>
  <button type="button" class="chip" data-preset="office365">Microsoft 365</button>
  <button type="button" class="chip" data-preset="otro">Otro servidor</button>
</div>
<div class="grid">
<div class="campo c8" data-campo="correo.smtp_server">
  <label class="et" for="f-smtp">Servidor SMTP <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Servidor de salida de tu proveedor de correo.<span class="ej">Gmail: <b>smtp.gmail.com</b><br>Microsoft 365: <b>smtp.office365.com</b></span></span></i></label>
  <input type="text" id="f-smtp" name="correo.smtp_server" data-r="req host" placeholder="smtp.empresa.com">
  <div class="msj"></div></div>
<div class="campo c4" data-campo="correo.smtp_port">
  <label class="et" for="f-port">Puerto <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">La app usa STARTTLS, que normalmente es el puerto <b>587</b>. El 465 (SSL directo) y el 25 (sin cifrado garantizado) no se aceptan.</span></i></label>
  <input type="number" id="f-port" name="correo.smtp_port" min="1" max="65535" data-r="req puerto-smtp" placeholder="587">
  <div class="msj"></div></div>
<div class="campo c6" data-campo="correo.usuario">
  <label class="et" for="f-usr">Cuenta (usuario) <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Dirección completa con la que se inicia sesión en el servidor SMTP. Conviene una cuenta dedicada, no la personal.<span class="ej">Ej.: <b>alertas-siem@empresa.com</b></span></span></i></label>
  <input type="email" id="f-usr" name="correo.usuario" autocomplete="off" data-r="req correo" placeholder="alertas@empresa.com">
  <div class="msj"></div></div>
<div class="campo c6" data-campo="correo.password">
  <label class="et" for="f-pass">Contraseña de aplicación <span class="req" id="req-pass">*</span>
  <i class="info" tabindex="0">i<span class="tip"><b>No es la contraseña normal de la cuenta.</b> Es una clave generada para una sola aplicación.<span class="ej">Gmail: Cuenta de Google → Seguridad → Verificación en 2 pasos → <b>Contraseñas de aplicaciones</b>. Son 16 letras, ej. <b>abcd efgh ijkl mnop</b>.</span></span></i></label>
  <input type="password" id="f-pass" name="correo.password" autocomplete="new-password" data-r="password">
  <div class="msj"></div></div>
<div class="campo c12" data-campo="correo.remitente_correo">
  <label class="et" for="f-from">Dirección remitente <span class="opc">(si se deja vacía, se usa la cuenta)</span>
  <i class="info" tabindex="0">i<span class="tip">Dirección que verán los destinatarios. Debe ser la cuenta o un alias autorizado en ella; si no, el servidor puede rechazarla o reescribirla.</span></i></label>
  <input type="email" id="f-from" name="correo.remitente_correo" data-r="correo-opc" placeholder="Igual a la cuenta">
  <div class="msj"></div></div>
<div class="campo c12" data-campo="correo.destinatarios">
  <label class="et" for="f-dest">Destinatarios del informe <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Quiénes reciben el informe diario y el resumen semanal. Uno por línea; el administrador se agrega automáticamente.<span class="ej">Ej.:<br><b>soc@empresa.com</b><br><b>jefe.ti@empresa.com</b></span></span></i></label>
  <textarea id="f-dest" name="correo.destinatarios" data-r="correos" placeholder="Un correo por línea"></textarea>
  <div class="nota">El correo del administrador se incluye siempre.</div>
  <div class="msj"></div></div>
</div>
<div class="prueba"><button type="button" class="btn-sec" id="btn-correo">
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 2L11 13M22 2l-7 20-4-9-9-4 20-7z"/></svg>
  Enviar correo de prueba</button><span class="nota">Se envía al administrador con los datos de este paso.</span></div>
<div id="res-correo" class="resultado"></div>
</div>
</section>

<!-- ============================================================ 3 Servidores Wazuh -->
<section data-titulo="Servidores Wazuh" data-sub="Topología y acceso SSH">
<div class="cuerpo">
<h1>Servidores Wazuh</h1>
<p class="desc">Cómo está organizado tu Wazuh y cómo se conecta la herramienta a él.</p>
<div id="err-3"></div>
<div class="panel panel-info"><div class="ico">i</div><div>
  <b>Antes de empezar: la herramienta necesita una llave SSH.</b> Cada mañana se conecta por SSH a tus servidores Wazuh y ejecuta, con un usuario sin privilegios, solo dos scripts de lectura (<code>fw_resumen.py</code> y <code>b_resumen.py</code>). Para eso usa un par de llaves (ed25519 o RSA):
  <div class="pasos-intro">
    <div><b>1. Llave privada</b>Queda en este equipo y se monta en el contenedor en solo lectura.</div>
    <div><b>2. Llave pública</b>Se instala en <code>authorized_keys</code> del usuario de monitoreo en cada servidor.</div>
    <div><b>3. Permiso acotado</b>Una regla <code>sudoers</code> permite ese script sin argumentos, y nada más.</div>
  </div>
  <div style="margin-top:10px">Si aún no tienes la llave, créala aquí abajo. En el último paso, el instalador puede copiar la llave pública y los scripts a cada servidor por ti.</div>
</div></div>

<h3>Topología</h3>
<div class="campo" data-campo="wazuh.topologia">
<div class="opciones">
  <label class="opcion"><input type="radio" name="wazuh.topologia" value="dos">
    <b>Dos Wazuh separados</b><span>Uno recibe los logs del firewall y otro los agentes de los servidores, por ejemplo dos clústeres unidos con <b>Cross-Cluster Search (CCS)</b>.</span></label>
  <label class="opcion"><input type="radio" name="wazuh.topologia" value="uno">
    <b>Un solo Wazuh</b><span>Firewall y agentes llegan a la misma instalación, ya sea un servidor único o un clúster grande con varios nodos.</span></label>
</div><div class="msj"></div></div>

<div class="bloque" id="bloque-fw">
<div class="bloque-tit"><b id="tit-fw">Wazuh que recibe los logs del firewall</b></div>
<div class="grid">
<div class="campo c8" data-campo="wazuh.fw.host">
  <label class="et">IP o nombre <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Manager de Wazuh donde se generan las alertas del FortiGate. En un clúster, el nodo al que llega el syslog del firewall.<span class="ej">Ej.: <b>192.0.2.20</b> o <b>wazuh-fw.empresa.com</b></span></span></i></label>
  <input type="text" name="wazuh.fw.host" data-r="req host" placeholder="192.0.2.20">
  <div class="msj"></div></div>
<div class="campo c4" data-campo="wazuh.fw.puerto">
  <label class="et">Puerto SSH <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Normalmente <b>22</b>. Cámbialo si el servidor usa otro puerto para SSH.</span></i></label>
  <input type="number" name="wazuh.fw.puerto" min="1" max="65535" data-r="req puerto" placeholder="22">
  <div class="msj"></div></div>
<div class="campo c6" data-campo="wazuh.fw.usuario">
  <label class="et">Usuario de monitoreo <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Usuario dedicado y sin privilegios con el que se conecta la herramienta. Si no existe, el instalador puede crearlo. No uses <b>root</b>.<span class="ej">Ej.: <b>monitoreo</b></span></span></i></label>
  <input type="text" name="wazuh.fw.usuario" data-r="req usuario" placeholder="monitoreo">
  <div class="msj"></div></div>
<div class="campo c6" data-campo="wazuh.fw.servicios">
  <label class="et">Servicios a vigilar <span class="opc">(opcional)</span>
  <i class="info" tabindex="0">i<span class="tip">Servicios systemd que deben estar activos; si alguno cae, el informe lo avisa. Separados por coma.<span class="ej">Ej.: <b>wazuh-manager, wazuh-indexer</b></span></span></i></label>
  <input type="text" name="wazuh.fw.servicios" data-r="servicios" placeholder="wazuh-manager">
  <div class="msj"></div></div>
</div></div>

<div class="bloque" id="bloque-agentes">
<div class="bloque-tit"><b>Wazuh de los agentes de servidores</b></div>
<div class="grid">
<div class="campo c8" data-campo="wazuh.agentes.host">
  <label class="et">IP o nombre <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Manager de Wazuh al que reportan los agentes de tus servidores. En un clúster, el nodo master.<span class="ej">Ej.: <b>192.0.2.14</b></span></span></i></label>
  <input type="text" name="wazuh.agentes.host" data-r="req host" placeholder="192.0.2.14">
  <div class="msj"></div></div>
<div class="campo c4" data-campo="wazuh.agentes.puerto">
  <label class="et">Puerto SSH <span class="req">*</span></label>
  <input type="number" name="wazuh.agentes.puerto" min="1" max="65535" data-r="req puerto" placeholder="22">
  <div class="msj"></div></div>
<div class="campo c6" data-campo="wazuh.agentes.usuario">
  <label class="et">Usuario de monitoreo <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Usuario dedicado y sin privilegios, igual que en el otro servidor.<span class="ej">Ej.: <b>monitoreo</b></span></span></i></label>
  <input type="text" name="wazuh.agentes.usuario" data-r="req usuario" placeholder="monitoreo">
  <div class="msj"></div></div>
<div class="campo c6" data-campo="wazuh.agentes.servicios">
  <label class="et">Servicios a vigilar <span class="opc">(opcional)</span></label>
  <input type="text" name="wazuh.agentes.servicios" data-r="servicios" placeholder="wazuh-manager">
  <div class="msj"></div></div>
</div></div>

<div class="campo" data-campo="wazuh.nodos_extra">
  <label class="et" for="f-nodos">Otros nodos del clúster de agentes (workers) <span class="opc">(opcional)</span>
  <i class="info" tabindex="0">i<span class="tip">En un clúster Wazuh, cada nodo guarda en su propio <code>alerts.json</code> las alertas de los agentes conectados a él. Agrega aquí los workers para leerlos todos; la herramienta combina sus resultados. Usan el mismo usuario de monitoreo.<span class="ej">Uno por línea: <b>192.0.2.15</b> o <b>worker2.empresa.com:2222</b></span></span></i></label>
  <textarea id="f-nodos" name="wazuh.nodos_extra" data-r="nodos" placeholder="192.0.2.15&#10;192.0.2.16"></textarea>
  <div class="msj"></div></div>

<h3>Acceso</h3>
<div class="grid">
<div class="campo c8" data-campo="wazuh.llave">
  <label class="et" for="f-llave">Llave SSH privada (en este equipo) <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Ruta de la llave privada de la herramienta. Junto a ella debe estar la pública (<code>.pub</code>). Conviene una llave exclusiva para esto, no tu llave personal.<span class="ej">Ej.: <b>/home/usuario/.ssh/resumidor</b></span></span></i></label>
  <div class="fila-btn"><input type="text" id="f-llave" name="wazuh.llave" data-r="req ruta" placeholder="/home/usuario/.ssh/resumidor">
  <button type="button" class="btn-sec" id="btn-llave">Generar llave</button></div>
  <div class="msj"></div>
  <div id="res-llave" class="resultado"></div></div>
<div class="campo c4" data-campo="wazuh.agente_firewall">
  <label class="et" for="f-ag">ID del agente del firewall <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Agente de Wazuh que recibe el syslog del FortiGate. Se ve en el dashboard, en <b>Agents</b>, columna ID.<span class="ej">Ej.: <b>003</b> (si los logs llegan directo al manager, suele ser <b>000</b>)</span></span></i></label>
  <input type="text" id="f-ag" name="wazuh.agente_firewall" maxlength="3" data-r="req agente" placeholder="003">
  <div class="msj"></div></div>
</div>
</div>
</section>

<!-- ============================================================ 4 Redes -->
<section data-titulo="Redes" data-sub="Rangos de IP de la organización">
<div class="cuerpo">
<h1>Redes de la organización</h1>
<p class="desc">Con estos datos la herramienta distingue tus equipos de internet, y los servidores de los equipos de usuarios. Las redes van en formato CIDR, una por línea.</p>
<div id="err-4"></div>
<div class="grid">
<div class="campo c6" data-campo="red.redes_propias">
  <label class="et" for="f-rp">Redes propias <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Todas las redes donde la organización tiene servidores o equipos, públicas y privadas. Solo las IP dentro de estas redes se cruzan entre firewall y agentes.<span class="ej">Ej.:<br><b>203.0.113.0/24</b> (bloque público)<br><b>172.20.0.0/16</b> (red interna de servidores)</span></span></i></label>
  <textarea id="f-rp" name="red.redes_propias" data-r="req cidrs" placeholder="203.0.113.0/24&#10;172.20.0.0/16"></textarea>
  <div class="msj"></div></div>
<div class="campo c6" data-campo="red.redes_usuarios">
  <label class="et" for="f-ru">Redes de usuarios <span class="opc">(recomendado)</span>
  <i class="info" tabindex="0">i<span class="tip">Redes de WiFi, VPN y puestos de trabajo. Sus alertas se informan en una sección aparte, sin mezclarlas con los servidores.<span class="ej">Ej.: <b>10.0.0.0/8</b> o <b>192.168.50.0/24</b></span></span></i></label>
  <textarea id="f-ru" name="red.redes_usuarios" data-r="cidrs" placeholder="10.0.0.0/8"></textarea>
  <div class="msj"></div></div>
<div class="campo c12" data-campo="red.zonas_servidores">
  <label class="et" for="f-zon">Interfaces del firewall donde están los servidores <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Nombres de interfaz o zona del FortiGate tal como aparecen en los campos <code>srcintf</code> o <code>dstintf</code> de los logs. Una IP que pasa por estas interfaces se considera servidor.<span class="ej">Ej.: <b>DMZ, VLAN_PROD, Servidores</b></span></span></i></label>
  <input type="text" id="f-zon" name="red.zonas_servidores" data-r="req zonas" placeholder="DMZ, VLAN_PROD">
  <div class="nota">Separadas por coma. En el FortiGate: Network → Interfaces.</div>
  <div class="msj"></div></div>
<div class="campo c12" data-campo="red.ips_ignorar_40112">
  <label class="et" for="f-ign">Equipos que se autentican legítimamente en los servidores <span class="opc">(opcional)</span>
  <i class="info" tabindex="0">i<span class="tip">IP de escáneres de vulnerabilidades, SIEM u orquestadores que inician sesión en muchos servidores. Se ignoran en la regla 40112 de Wazuh para no generar ruido.<span class="ej">Ej.: <b>203.0.113.121, 172.20.5.10</b></span></span></i></label>
  <input type="text" id="f-ign" name="red.ips_ignorar_40112" data-r="ips" placeholder="203.0.113.121">
  <div class="msj"></div></div>
</div></div>
</section>

<!-- ============================================================ 5 Horario e informe -->
<section data-titulo="Horario e informe" data-sub="Envío y contenido">
<div class="cuerpo">
<h1>Horario e informe</h1>
<p class="desc">El cron prepara todo a las 06:00 y el correo sale a la hora indicada. Si falla la red, reintenta cada 15 minutos hasta la hora límite.</p>
<div id="err-5"></div>
<h3>Envío</h3>
<div class="grid">
<div class="campo c3" data-campo="programacion.hora_envio">
  <label class="et" for="f-he">Hora de envío <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Hora local en que sale el correo. Debe ser 06:00 o más tarde, porque el informe se prepara a esa hora.<span class="ej">Ej.: <b>08:00</b>, al inicio de la jornada</span></span></i></label>
  <input type="time" id="f-he" name="programacion.hora_envio" data-r="req hora envio">
  <div class="msj"></div></div>
<div class="campo c3" data-campo="programacion.hasta">
  <label class="et" for="f-ha">Reintentar hasta <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Después de esta hora no se reintenta y el error queda en <code>logs/cron.log</code>. Debe ser al menos 15 minutos después del envío.<span class="ej">Ej.: <b>10:00</b></span></span></i></label>
  <input type="time" id="f-ha" name="programacion.hasta" data-r="req hora hasta">
  <div class="msj"></div></div>
<div class="campo c6" data-campo="programacion.zona_horaria">
  <label class="et" for="f-tz">Zona horaria <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Zona en formato IANA. Se usa en las consultas de la guía del operador para que coincidan con el informe.<span class="ej">Ej.: <b>America/Santiago</b>, <b>America/Bogota</b>, <b>Europe/Madrid</b></span></span></i></label>
  <input type="text" id="f-tz" name="programacion.zona_horaria" list="zonas" data-r="req zona" placeholder="America/Santiago">
  <datalist id="zonas"><option>America/Santiago</option><option>America/Argentina/Buenos_Aires</option><option>America/Bogota</option>
  <option>America/Lima</option><option>America/Mexico_City</option><option>America/Montevideo</option><option>America/New_York</option>
  <option>Europe/Madrid</option><option>UTC</option></datalist>
  <div class="msj"></div></div>
</div>
<h3>Contenido del correo</h3>
<label class="interruptor"><input type="checkbox" name="informe.pdf"><div><b>Adjuntar el PDF con el detalle completo</b>
  <span>Patrones del cruce, casos graves, salud de servidores, Kill Chain y MITRE ATT&amp;CK.</span></div></label>
<label class="interruptor"><input type="checkbox" name="informe.guia_operador"><div><b>Adjuntar la guía del operador</b>
  <span>HTML con una consulta lista para Wazuh Dev Tools por cada elemento del informe.</span></div></label>
<div class="grid" style="margin-top:8px">
<div class="campo c4" data-campo="informe.retencion_dias">
  <label class="et" for="f-ret">Conservar copias (días) <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Días que se guardan los PDF y HTML en la carpeta <code>reports/</code>. Con <b>0</b> no se borran nunca.<span class="ej">Ej.: <b>180</b> (unos 6 meses)</span></span></i></label>
  <input type="number" id="f-ret" name="informe.retencion_dias" min="0" max="3650" data-r="req dias">
  <div class="msj"></div></div>
</div>
<h3>Encabezado <span style="text-transform:none;letter-spacing:0;font-weight:400">(opcional)</span></h3>
<div class="campo" data-campo="encabezado">
  <div class="drop" id="drop" tabindex="0"><b>Arrastra aquí un PNG</b> o haz clic para elegirlo
  <div class="nota">Franja superior del correo y del PDF con el logo de la organización. Ideal: 1654 × 173 px, máximo 2 MB.</div>
  <img id="vista" class="oculto" alt="Vista previa del encabezado"></div>
  <input type="file" accept="image/png" id="archivo" class="oculto">
  <div class="msj"></div></div>
</div>
</section>

<!-- ============================================================ 6 IA -->
<section data-titulo="Inteligencia artificial" data-sub="Local o externa">
<div class="cuerpo">
<h1>Análisis con IA</h1>
<p class="desc">Un modelo de lenguaje redacta, para cada servidor con patrón de ataque, la hipótesis más probable y qué revisar para confirmarla o descartarla. Lo que el modelo diga se contrasta con los datos y se marca lo que no coincide.</p>
<div id="err-6"></div>

<h3>Este equipo</h3>
<div class="equipo" id="equipo"><div><small>RAM libre</small><b>…</b></div><div><small>Núcleos</small><b>…</b></div><div><small>Disco libre</small><b>…</b></div><div><small>GPU</small><b>…</b></div></div>
<div id="recomendacion"></div>

<h3>Dónde se ejecuta</h3>
<div class="campo" data-campo="ia.modo">
<div class="opciones">
  <label class="opcion"><input type="radio" name="ia.modo" value="local"><span class="etq oculto" id="etq-local">Recomendado</span>
    <b>IA local (Ollama)</b><span>Corre en este equipo, dentro de Docker y sin salida a internet. Los datos no salen de la organización.</span></label>
  <label class="opcion"><input type="radio" name="ia.modo" value="externa"><span class="etq oculto" id="etq-externa">Recomendado</span>
    <b>IA externa (API)</b><span>Claude o un proveedor compatible con OpenAI. Mejor redacción y no usa recursos del equipo; requiere una API key.</span></label>
  <label class="opcion"><input type="radio" name="ia.modo" value="no">
    <b>Sin IA</b><span>El informe se envía igual, sin la sección de hipótesis.</span></label>
</div><div class="msj"></div></div>

<div id="ia-local">
<div class="grid"><div class="campo c8" data-campo="ia.modelo_local">
  <label class="et" for="f-modl">Modelo local <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Modelos más grandes redactan mejor pero necesitan más RAM y tardan más. El análisis corre una vez al día, a las 06:00, y libera la memoria al terminar.</span></i></label>
  <select id="f-modl" name="ia.modelo_local"></select>
  <div class="msj"></div></div></div>
</div>

<div id="ia-externa">
<div class="panel panel-aviso"><div class="ico">!</div><div><b>Con una IA externa, el resumen diario sale de la organización.</b> Se envían las fichas de los servidores con patrones (temas del firewall, alertas del agente, técnicas ATT&amp;CK). Con la seudonimización activada, las IP y los nombres de servidores se reemplazan por alias (<code>IP_01</code>, <code>SRV_01</code>) antes de enviar y se restituyen al recibir la respuesta. Revisa que esto cumpla las políticas de tu organización.</div></div>
<div class="campo" data-campo="ia.proveedor">
<label class="et">Proveedor <span class="req">*</span></label>
<div class="chips" id="proveedores">
  <button type="button" class="chip" data-prov="anthropic">Claude (Anthropic)</button>
  <button type="button" class="chip" data-prov="openai">Compatible con OpenAI</button>
</div><input type="hidden" name="ia.proveedor"><div class="msj"></div></div>
<div class="grid">
<div class="campo c6" data-campo="ia.modelo_externo">
  <label class="et" for="f-mode">Modelo <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Nombre exacto del modelo en la API del proveedor.<span class="ej">Claude: <b>claude-opus-5-5</b> (más capaz), <b>claude-sonnet-5-5</b> o <b>claude-haiku-5-5</b> (más económico).<br>Compatible con OpenAI: el nombre que indique tu proveedor.</span></span></i></label>
  <input type="text" id="f-mode" name="ia.modelo_externo" list="modelos-ext" data-r="req modelo" placeholder="claude-opus-5-5">
  <datalist id="modelos-ext"></datalist>
  <div class="msj"></div></div>
<div class="campo c6" data-campo="ia.url" id="campo-url">
  <label class="et" for="f-url">URL base de la API <span class="opc">(vacío = api.openai.com)</span>
  <i class="info" tabindex="0">i<span class="tip">Punto de acceso compatible con OpenAI (se le agrega <code>/chat/completions</code>). Debe usar https.<span class="ej">Ej.: <b>https://api.openai.com/v1</b>, <b>https://openrouter.ai/api/v1</b></span></span></i></label>
  <input type="text" id="f-url" name="ia.url" data-r="url" placeholder="https://api.openai.com/v1">
  <div class="msj"></div></div>
<div class="campo c12" data-campo="ia.api_key">
  <label class="et" for="f-key">API key <span class="req" id="req-key">*</span>
  <i class="info" tabindex="0">i<span class="tip">Se guarda solo en <code>.env</code> (permisos 600) y nunca vuelve a mostrarse. Conviene una llave exclusiva para esta herramienta, con límite de gasto.<span class="ej">Claude: Console → <b>API Keys</b> (empieza con <b>sk-ant-</b>)</span></span></i></label>
  <input type="password" id="f-key" name="ia.api_key" autocomplete="new-password" data-r="apikey">
  <div class="msj"></div></div>
</div>
<label class="interruptor"><input type="checkbox" name="ia.seudonimizar"><div><b>Seudonimizar IP y nombres de servidores</b>
  <span>Recomendado. El proveedor nunca ve las IP ni los nombres reales; el informe los muestra igual.</span></div></label>
<div class="campo" data-campo="ia.acepto_envio">
<label class="interruptor"><input type="checkbox" name="ia.acepto_envio" data-r="marcado"><div><b>Entiendo que el resumen diario se enviará al proveedor elegido</b>
  <span>Obligatorio para usar una IA externa.</span></div></label><div class="msj"></div></div>
<div class="prueba"><button type="button" class="btn-sec" id="btn-ia">Probar la API key</button><span class="nota">Envía una pregunta mínima («Responde solo: OK»), sin datos del informe.</span></div>
<div id="res-ia" class="resultado"></div>
</div>
</div>
</section>

<!-- ============================================================ 7 Avanzado -->
<section data-titulo="Avanzado" data-sub="Reglas y correlación (opcional)">
<div class="cuerpo">
<h1>Configuración avanzada <span class="opc" style="font-size:15px">(opcional)</span></h1>
<p class="desc">Aquí se ve qué reglas de Wazuh revisa cada script y cómo se correlacionan. Si tu organización tiene reglas propias, con otros IDs o grupos, agrégalas aquí para que entren en el cruce.</p>
<div id="err-7"></div>
<label class="interruptor"><input type="checkbox" name="reglas.personalizar" id="f-pers"><div><b>Personalizar las reglas</b>
  <span>Si está apagado, se usan las reglas por defecto. Las tablas igual muestran qué se revisa.</span></div></label>
<div class="tabs" role="tablist">
  <button type="button" class="tab sel" data-tab="t-fw">Firewall</button>
  <button type="button" class="tab" data-tab="t-b">Agentes</button>
  <button type="button" class="tab" data-tab="t-p">Correlación</button>
</div>
<fieldset class="bloqueado" id="fs-reglas">
<div id="t-fw" class="panel-tab">
  <p class="nota" style="margin-top:0">Lo lee <code>fw_resumen.py</code> en el Wazuh del firewall. Cada alerta del agente del firewall se clasifica en un <b>tema</b>, primero por grupo de regla y luego por ID. Los temas marcados con <span class="badge cruce">cruce</span> se correlacionan con los agentes.</p>
  <div class="grid">
  <div class="campo c6" data-campo="reglas.grupo_accionable">
    <label class="et" for="f-ga">Grupo de reglas «accionable»
    <i class="info" tabindex="0">i<span class="tip">Grupo que marca las alertas del firewall que requieren acción (las demás se tratan como telemetría). Debe existir en tus reglas.<span class="ej">Ej.: <b>fw_accionable</b></span></span></i></label>
    <input type="text" id="f-ga" name="reglas.grupo_accionable" data-r="grupo" placeholder="fw_accionable"><div class="msj"></div></div>
  <div class="campo c6" data-campo="reglas.nivel_accionable">
    <label class="et" for="f-na">o desde el nivel
    <i class="info" tabindex="0">i<span class="tip">Si tus reglas no usan ese grupo, cuenta como accionable toda alerta del firewall con nivel mayor o igual. <b>0</b> = solo por grupo.<span class="ej">Ej.: <b>10</b></span></span></i></label>
    <input type="number" id="f-na" name="reglas.nivel_accionable" min="0" max="16" data-r="nivel"><div class="msj"></div></div>
  </div>
  <div class="campo" data-campo="reglas.fw_temas">
  <table class="reglas"><thead><tr><th>Tema</th><th>Reglas y grupos por defecto</th><th>IDs propios</th></tr></thead><tbody id="tb-fw"></tbody></table>
  <div class="msj"></div></div>
  <div class="campo" data-campo="reglas.fw_ignorar">
    <label class="et" for="f-fwi">Reglas del firewall que se ignoran
    <i class="info" tabindex="0">i<span class="tip">IDs que nunca entran al informe, aunque sean del agente del firewall.<span class="ej">Ej.: <b>81606, 81612</b></span></span></i></label>
    <input type="text" id="f-fwi" name="reglas.fw_ignorar" data-r="ids" placeholder="Ninguna"><div class="msj"></div></div>
</div>
<div id="t-b" class="panel-tab oculto">
  <p class="nota" style="margin-top:0">Lo lee <code>b_resumen.py</code> en el Wazuh de agentes (en cada nodo). Cada alerta se clasifica en una <b>categoría</b> por ID y luego por grupo; las categorías alimentan los patrones de correlación.</p>
  <div class="grid"><div class="campo c4" data-campo="reglas.nivel_min">
    <label class="et" for="f-nm">Nivel mínimo
    <i class="info" tabindex="0">i<span class="tip">Las alertas por debajo de este nivel se descartan (salvo algunas de bajo nivel que interesan, como logins SSH).<span class="ej">Por defecto: <b>7</b></span></span></i></label>
    <input type="number" id="f-nm" name="reglas.nivel_min" min="0" max="16" data-r="nivel"><div class="msj"></div></div></div>
  <div class="campo" data-campo="reglas.b_categorias">
  <table class="reglas"><thead><tr><th>Categoría</th><th>Reglas y grupos por defecto</th><th>IDs propios</th></tr></thead><tbody id="tb-b"></tbody></table>
  <div class="msj"></div></div>
  <div class="campo" data-campo="reglas.b_ignorar">
    <label class="et" for="f-bi">Reglas adicionales que se tratan como ruido
    <i class="info" tabindex="0">i<span class="tip">Se suman a las que ya se ignoran por defecto (errores web 500, dpkg, SCA, etc.).</span></i></label>
    <div class="ids" id="ruido-base" style="margin-bottom:8px"></div>
    <input type="text" id="f-bi" name="reglas.b_ignorar" data-r="ids" placeholder="Ninguna"><div class="msj"></div></div>
</div>
<div id="t-p" class="panel-tab oculto">
  <p class="nota" style="margin-top:0">Un patrón se activa cuando, para una misma IP y en menos de 24 h, el firewall ve alguno de sus temas <b>y</b> el agente reporta alguna de sus categorías. Los patrones <span class="badge debil">débil</span> se informan aparte.</p>
  <div class="campo" data-campo="reglas.patrones_desactivados"><div id="lista-patrones"></div><div class="msj"></div></div>
</div>
</fieldset>
</div>
</section>

<!-- ============================================================ 8 Revisar -->
<section data-titulo="Revisar y guardar" data-sub="Confirmar y escribir archivos">
<div class="cuerpo">
<h1>Revisar y guardar</h1>
<p class="desc">Revisa los datos antes de guardar. Se escribirán <code>.env</code>, <code>config.yml</code> y la carpeta <code>despliegue/</code>. Después podrás instalar todo desde el asistente.</p>
<div id="err-8"></div>
<div id="panel-existe" class="panel panel-info oculto"><div class="ico">i</div><div>Ya existe una configuración y se cargaron sus valores. Al guardar se crea un respaldo <code>.bak-FECHA</code> de <code>.env</code> y <code>config.yml</code>.</div></div>
<div id="avisos"></div>
<div class="resumen-grid" id="resumen"></div>
<div style="height:14px"></div>
</div>
</section>

<!-- ============================================================ 9 Instalar -->
<section data-titulo="Instalar" data-sub="Servidores, contenedores y cron">
<div class="cuerpo">
<div class="panel panel-ok"><div class="ico">✓</div><div><b>Configuración guardada.</b> Ahora puedes instalar todo desde aquí, tarea por tarea. Cada una muestra exactamente qué hace antes de ejecutarse.<div class="archivos" id="escritos" style="margin:8px 0 0"></div></div></div>

<div class="seccion-tit"><h2>Servidores Wazuh</h2></div>
<p class="nota" style="margin-top:-6px">Para instalar se necesita una cuenta con <code>sudo</code> en cada servidor. Sus credenciales se usan solo durante la instalación y no se guardan en ningún archivo.</p>
<div class="bloque">
<div class="bloque-tit"><b>Cuenta de administración</b><span class="nota">Se usa en todos los servidores</span></div>
<div class="grid">
<div class="campo c4" data-campo="admin.usuario"><label class="et">Usuario con sudo <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Cuenta con la que normalmente administras los servidores Wazuh.<span class="ej">Ej.: <b>admin</b>, <b>ubuntu</b> o <b>root</b></span></span></i></label>
  <input type="text" id="a-usr" data-r="req usuario-admin" placeholder="admin"><div class="msj"></div></div>
<div class="campo c8" data-campo="admin.metodo"><label class="et">Cómo te autenticas</label>
  <div class="chips" id="metodos" style="margin:0"><button type="button" class="chip sel" data-met="llave">Con mi llave SSH</button>
  <button type="button" class="chip" data-met="password">Con contraseña</button></div></div>
<div class="campo c8" data-campo="admin.llave" id="c-allave"><label class="et">Tu llave privada de administración <span class="req">*</span></label>
  <input type="text" id="a-llave" data-r="req ruta" placeholder="/home/usuario/.ssh/id_ed25519"><div class="msj"></div></div>
<div class="campo c6 oculto" data-campo="admin.password" id="c-apass"><label class="et">Contraseña SSH <span class="req">*</span></label>
  <input type="password" id="a-pass" autocomplete="off" data-r="req"><div class="msj"></div></div>
<div class="campo c6" data-campo="admin.sudo_password"><label class="et">Contraseña de sudo <span class="opc">(si sudo la pide)</span>
  <i class="info" tabindex="0">i<span class="tip">Si la cuenta tiene sudo sin contraseña (NOPASSWD), déjalo vacío.</span></i></label>
  <input type="password" id="a-sudo" autocomplete="off"><div class="msj"></div></div>
</div>
<label class="interruptor"><input type="checkbox" id="a-crear" checked><div><b>Crear el usuario de monitoreo si no existe</b><span>Usuario normal, sin contraseña y sin grupos adicionales; solo podrá entrar con la llave de la herramienta.</span></div></label>
</div>
<div id="tareas-servidores"></div>

<div class="seccion-tit"><h2>Este equipo</h2></div>
<div id="tareas-locales"></div>
<details><summary>Ver los pasos manuales (si prefieres hacerlo a mano)</summary><pre id="pasos"></pre></details>
<div style="height:20px"></div>
</div>
</section>

<div class="acciones">
  <button type="button" class="btn-sec" id="atras">← Atrás</button>
  <span class="izq" id="ayuda-acciones"><span class="req">*</span> campo obligatorio</span>
  <button type="button" class="btn-pri" id="siguiente">Continuar →</button>
</div>
</div>
<div class="credito">Desarrollado por Matías Hernández · <a href="https://www.linkedin.com/in/matias-hernandez-canales" target="_blank" rel="noopener noreferrer">linkedin.com/in/matias-hernandez-canales</a></div>
</main>
</div>

<script>
"use strict";
const TOKEN = "__TOKEN__";
const PRESETS = {gmail: ["smtp.gmail.com", 587], office365: ["smtp.office365.com", 587]};
const MODELOS_ANTHROPIC = ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5"];
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const secciones = $$("section");
const INSTALAR = secciones.length - 1, REVISION = secciones.length - 2;
let paso = 0, maxVisitado = 0, hayPassword = false, hayApiKey = false, encabezado = null, guardado = false;
let catalogo = null, equipo = null, metodoAdmin = "llave", reglasIniciales = {};
const conError = new Set();

// ------------------------------------------------------------------ reglas (espejo de configurar.py)
const RE = {
  correo: /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/,
  host: /^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/,
  usuario: /^[a-z_][a-z0-9_.-]{0,31}$/,
  hora: /^([01]\d|2[0-3]):[0-5]\d$/,
  zona: /^[\w.-]{1,40}$/,
  servicio: /^[\w@.-]{1,80}$/,
  texto: /^[^\r\n<>"]{1,80}$/,
};
const lista = v => String(v || "").split(/[\n,]/).map(x => x.trim()).filter(Boolean);
const lineas = v => String(v || "").split("\n").map(x => x.trim()).filter(Boolean);
function ipv4(x){ const p = x.split("."); return p.length === 4 && p.every(n => /^\d{1,3}$/.test(n) && +n <= 255); }
function ip(x){ return ipv4(x) || (/^[0-9a-fA-F:]+$/.test(x) && x.includes(":")); }
function cidr(x){
  const [dir, pre, ...resto] = x.split("/");
  if (resto.length || !ip(dir)) return false;
  if (pre === undefined) return true;
  const max = dir.includes(":") ? 128 : 32;
  return /^\d{1,3}$/.test(pre) && +pre >= 1 && +pre <= max;
}
const puertoOk = v => /^\d+$/.test(v) && +v >= 1 && +v <= 65535;
const REGLAS = {
  req: (v, el) => (el.type === "checkbox" || String(v).trim()) ? "" : "Este campo es obligatorio.",
  marcado: (v, el) => el.checked ? "" : "Debes confirmarlo para continuar.",
  texto: v => !v || RE.texto.test(v.trim()) ? "" : "Hasta 80 caracteres, sin saltos de línea ni los signos < > \".",
  nombre: v => !v || v.trim().length >= 3 ? "" : "Escribe el nombre y apellido.",
  correo: v => !v || RE.correo.test(v.trim()) ? "" : "No es un correo válido (ej. nombre@empresa.com).",
  "correo-opc": v => !v.trim() || RE.correo.test(v.trim()) ? "" : "No es un correo válido.",
  correos: v => { const m = lista(v).filter(x => !RE.correo.test(x)); return m.length ? "Correos no válidos: " + m.slice(0, 4).join(", ") : ""; },
  "lista-texto": v => lineas(v).some(x => !RE.texto.test(x)) ? "Cada línea: hasta 80 caracteres, sin < > \"." : "",
  host: v => !v || RE.host.test(v.trim()) ? "" : "IP o nombre no válido (ej. 192.0.2.20 o servidor.empresa.com).",
  puerto: v => !v || puertoOk(v) ? "" : "Número entre 1 y 65535.",
  "puerto-smtp": v => !v ? "" : !puertoOk(v) ? "Número entre 1 y 65535." :
     +v === 465 ? "La app envía con STARTTLS: usa el puerto 587." : +v === 25 ? "El puerto 25 no garantiza cifrado: usa 587." : "",
  password: v => { if (/[\r\n]/.test(v)) return "Sin saltos de línea.";
    if (!v && !hayPassword) return "Falta la contraseña de aplicación.";
    if (v && v.replace(/ /g, "").length < 8) return "Demasiado corta para una contraseña de aplicación."; return ""; },
  usuario: v => !v ? "" : v.trim() === "root" ? "No uses root: crea un usuario dedicado (ej. monitoreo)." :
     RE.usuario.test(v.trim()) ? "" : "Minúsculas, números y _ . - (máx. 32, empieza con letra).",
  "usuario-admin": v => !v || RE.usuario.test(v.trim()) ? "" : "Usuario no válido.",
  servicios: v => lista(v).some(x => !RE.servicio.test(x)) ? "Nombres de servicio separados por coma (ej. wazuh-manager)." : "",
  nodos: v => { const m = lineas(v).filter(x => { const [h, p, ...r] = x.split(":"); return r.length || !RE.host.test(h) || (p !== undefined && !puertoOk(p)); });
    return m.length ? "Revisa: " + m.slice(0, 3).join(", ") + " (host o host:puerto)." : ""; },
  ruta: v => !v ? "" : /\.pub$/.test(v.trim()) ? "Esa es la llave pública: indica la privada (sin .pub)." :
     /^[\w.-]+$/.test(v.trim().split("/").pop()) ? "" : "Ruta no válida.",
  agente: v => !v || /^\d{3}$/.test(v.trim()) ? "" : "ID de 3 dígitos (ej. 003).",
  cidrs: v => { const m = lista(v).filter(x => !cidr(x)); return m.length ? "No son redes válidas: " + m.slice(0, 3).join(", ") + " (formato 203.0.113.0/24)." : ""; },
  zonas: v => lista(v).some(x => !RE.zona.test(x)) ? "Solo letras, números y _ . - separados por coma." : "",
  ids: v => { const m = lista(v).filter(x => !(/^\d{1,7}$/.test(x))); return m.length ? "Solo IDs numéricos de regla: " + m.slice(0, 4).join(", ") : ""; },
  ips: v => { const m = lista(v).filter(x => !ip(x)); return m.length ? "No son IP válidas: " + m.slice(0, 3).join(", ") : ""; },
  hora: v => !v || RE.hora.test(v) ? "" : "Formato HH:MM.",
  envio: v => v && RE.hora.test(v) && v < "06:00" ? "El informe se prepara a las 06:00: elige 06:00 o más tarde." : "",
  hasta: v => { const e = $("[name='programacion.hora_envio']").value; if (!v || !e || !RE.hora.test(v) || !RE.hora.test(e)) return "";
    const m = s => +s.slice(0, 2) * 60 + +s.slice(3); return m(v) - m(e) < 15 ? "Debe ser al menos 15 minutos después de la hora de envío." : ""; },
  zona: v => !v || /^[A-Za-z_]+(\/[A-Za-z0-9_+-]+)*$/.test(v.trim()) ? "" : "Formato IANA (ej. America/Santiago).",
  dias: v => v === "" || (/^\d+$/.test(v) && +v <= 3650) ? "" : "Número entre 0 y 3650.",
  nivel: v => v === "" || (/^\d+$/.test(v) && +v <= 16) ? "" : "Nivel entre 0 y 16.",
  grupo: v => !v || /^[\w.-]{1,60}$/.test(v.trim()) ? "" : "Nombre de grupo no válido.",
  modelo: v => !v || /^[\w.:\/-]{1,80}$/.test(v.trim()) ? "" : "Nombre de modelo no válido.",
  url: v => !v.trim() || /^https:\/\/[^\s]+$/.test(v.trim()) || /^http:\/\/(localhost|127\.0\.0\.1)/.test(v.trim()) ? "" : "Debe empezar con https://",
  apikey: v => /\s/.test(v) ? "Sin espacios ni saltos de línea." : (!v && !hayApiKey) ? "Falta la API key." :
     (v && v.length < 20) ? "Parece incompleta." : "",
};

// ------------------------------------------------------------------ utilidades de campos
function campoDe(nombre){ return $(`[data-campo='${nombre}']`); }
function etiqueta(c){
  const l = $("label.et", c); if (l) return l.childNodes[0].textContent.trim();
  return {encabezado: "Encabezado", "wazuh.topologia": "Topología", "ia.modo": "Dónde se ejecuta la IA", "ia.acepto_envio": "Confirmación de envío externo",
          "reglas.fw_temas": "IDs propios del firewall", "reglas.b_categorias": "IDs propios de agentes", "reglas.patrones_desactivados": "Patrones"}[c.dataset.campo] || c.dataset.campo;
}
function visible(el){ return !el.closest(".oculto"); }
function ponerError(c, msj){
  if (!c) return;
  c.classList.toggle("invalido", !!msj); c.classList.toggle("valido", !msj && c.dataset.tocado === "1");
  const m = $(":scope > .msj", c) || $(".msj", c); if (m) m.textContent = msj || "";
}
function validarCampo(c){
  if (!visible(c)) { ponerError(c, ""); return ""; }
  let msj = "";
  const els = $$("[data-r]", c).filter(e => !e.disabled);
  for (const el of els) {
    for (const r of el.dataset.r.split(" ")) { msj = REGLAS[r] ? REGLAS[r](el.value, el) : ""; if (msj) break; }
    if (msj) break;
  }
  if (!msj && c.dataset.campo === "wazuh.topologia" && !$("[name='wazuh.topologia']:checked")) msj = "Elige una opción.";
  if (!msj && c.dataset.campo === "ia.modo" && !$("[name='ia.modo']:checked")) msj = "Elige una opción.";
  if (!msj && c.dataset.campo === "ia.proveedor" && !$("[name='ia.proveedor']").value) msj = "Elige el proveedor.";
  if (!msj && c.dataset.campo === "wazuh.agentes.host" && topologia() === "dos") {
    const fw = $("[name='wazuh.fw.host']").value.trim(), pf = $("[name='wazuh.fw.puerto']").value, pa = $("[name='wazuh.agentes.puerto']").value;
    if (fw && fw === $("[name='wazuh.agentes.host']").value.trim() && pf === pa) msj = "Es el mismo servidor que el del firewall: elige «Un solo Wazuh».";
  }
  ponerError(c, msj); return msj;
}
function camposPaso(i){ return $$("[data-campo]", secciones[i]).filter(c => visible(c) && !c.dataset.campo.startsWith("admin.")); }
function panelErrores(i, errores){
  const caja = $("#err-" + i); if (!caja) return;
  caja.innerHTML = "";
  if (!errores.length) return;
  const p = document.createElement("div"); p.className = "panel panel-mal"; p.setAttribute("role", "alert");
  p.innerHTML = `<div class="ico">!</div><div><b>${errores.length === 1 ? "Falta corregir 1 campo" : `Faltan corregir ${errores.length} campos`} para continuar:</b><ul></ul></div>`;
  errores.forEach(([c, msj]) => { const li = document.createElement("li"); const a = document.createElement("a");
    a.textContent = etiqueta(c); a.onclick = () => { const el = $("input:not([type=hidden]),textarea,select,.drop", c); el && el.focus(); c.scrollIntoView({block: "center", behavior: "smooth"}); };
    li.append(a, document.createTextNode(" — " + msj)); $("ul", p).appendChild(li); });
  caja.appendChild(p);
}
function revisarPaso(i, marcar){
  const errores = [];
  camposPaso(i).forEach(c => { if (marcar) c.dataset.tocado = "1"; const m = validarCampo(c); if (m) errores.push([c, m]); });
  if (marcar) panelErrores(i, errores);
  errores.length ? conError.add(i) : conError.delete(i);
  return errores;
}
function aplicarErroresServidor(errores){
  const porPaso = {};
  for (const [nombre, msj] of Object.entries(errores || {})) {
    const c = campoDe(nombre); if (!c) continue;
    const i = secciones.indexOf(c.closest("section")); c.dataset.tocado = "1"; ponerError(c, msj);
    (porPaso[i] = porPaso[i] || []).push([c, msj]);
  }
  Object.entries(porPaso).forEach(([i, errs]) => { panelErrores(+i, errs); conError.add(+i); });
  return Object.keys(porPaso).map(Number).sort((a, b) => a - b);
}

// ------------------------------------------------------------------ datos
function obtener(o, ruta){ return ruta.split(".").reduce((a, k) => a == null ? a : a[k], o); }
function poner(o, ruta, v){ const k = ruta.split("."); let a = o; k.slice(0, -1).forEach(x => a = a[x] = a[x] || {}); a[k.at(-1)] = v; }
const topologia = () => ($("[name='wazuh.topologia']:checked") || {}).value || "dos";
const modoIA = () => ($("[name='ia.modo']:checked") || {}).value || "local";
function rellenar(d){
  $$("[name]").forEach(el => { const v = obtener(d, el.name); if (v === undefined) return;
    if (el.type === "checkbox") el.checked = !!v;
    else if (el.type === "radio") el.checked = el.value === v;
    else if (Array.isArray(v)) el.value = el.tagName === "TEXTAREA" ? v.join("\n") : v.join(", ");
    else el.value = v ?? ""; });
  const s = $("[name='correo.smtp_server']").value;
  $$("#presets .chip").forEach(b => b.classList.toggle("sel", b.dataset.preset === (s.includes("gmail") ? "gmail" : s.includes("office365") ? "office365" : "otro")));
  elegirProveedor(d.ia.proveedor || "anthropic", false);
  actualizarVisibilidad();
}
function recoger(){
  const d = {};
  $$("[name]").forEach(el => { if (el.type === "radio") { if (el.checked) poner(d, el.name, el.value); return; }
    poner(d, el.name, el.type === "checkbox" ? el.checked : el.value); });
  if (encabezado) d.encabezado_png = encabezado;
  const admin = (d.organizacion.admin_correo || "").trim();
  const dest = lista(d.correo.destinatarios);
  if (admin && !dest.includes(admin)) dest.unshift(admin);
  d.correo.destinatarios = dest;
  d.reglas = d.reglas || {};
  if (catalogo) d.reglas.patrones_desactivados = $$("#lista-patrones input[data-patron]").filter(x => !x.checked).map(x => x.dataset.patron);
  else for (const k of ["fw_temas", "b_categorias", "patrones_desactivados"]) d.reglas[k] = reglasIniciales[k] || (k === "patrones_desactivados" ? [] : {});
  return d;
}
function api(ruta, cuerpo){
  return fetch(ruta, {method: cuerpo ? "POST" : "GET", headers: {"X-Token": TOKEN, "Content-Type": "application/json"},
                      body: cuerpo ? JSON.stringify(cuerpo) : undefined})
    .then(r => { if (!r.ok) throw new Error("respuesta " + r.status); return r.json(); });
}
function resultado(destino, ok, msj){
  const caja = typeof destino === "string" ? $("#" + destino) : destino;
  caja.innerHTML = `<div class="panel ${ok === null ? "panel-info" : ok ? "panel-ok" : "panel-mal"}"><div class="ico">${ok === null ? "…" : ok ? "✓" : "!"}</div><div style="white-space:pre-wrap"></div></div>`;
  $(".panel > div:last-child", caja).textContent = msj;
}

// ------------------------------------------------------------------ navegación
const menu = $("#menu");
secciones.forEach((s, i) => {
  const li = document.createElement("li");
  li.innerHTML = `<div class="num">${i + 1}</div><div><div class="t"></div><div class="s"></div></div>`;
  $(".t", li).textContent = s.dataset.titulo; $(".s", li).textContent = s.dataset.sub;
  li.onclick = () => { if (i <= maxVisitado && (i !== INSTALAR || guardado)) ir(i); };
  menu.appendChild(li);
});
function pintarMenu(){
  [...menu.children].forEach((li, i) => {
    const bloqueado = i > maxVisitado || (i === INSTALAR && !guardado);
    li.className = i === paso ? "activo" : conError.has(i) ? "error" : bloqueado ? "bloqueado" : i < maxVisitado || guardado ? "hecho" : "";
    li.title = bloqueado ? (i === INSTALAR ? "Disponible al guardar la configuración" : "Completa los pasos anteriores") : "";
    $(".num", li).textContent = li.className === "hecho" ? "✓" : li.className === "error" ? "!" : i === 0 ? "i" : i;
  });
  $("#txt-progreso").textContent = paso === INSTALAR ? "Instalación" : paso === 0 ? "Antes de empezar" : `Paso ${paso} de ${REVISION}`;
  $("#barra").style.width = (paso === INSTALAR ? 100 : (paso / REVISION) * 100 + 2) + "%";
}
function ir(n){
  if (n < 0 || n > INSTALAR) return;
  paso = n; maxVisitado = Math.max(maxVisitado, n);
  secciones.forEach((s, i) => s.classList.toggle("oculto", i !== n));
  $("#atras").style.visibility = n === 0 ? "hidden" : "visible";
  $("#siguiente").classList.toggle("oculto", n === INSTALAR);
  $("#ayuda-acciones").classList.toggle("oculto", n >= REVISION || n === 0);
  $("#siguiente").textContent = n === REVISION ? "Guardar configuración" : n === 0 ? "Tengo todo, comenzar →" : "Continuar →";
  if (n === REVISION) revisar();
  if (secciones[n].dataset.titulo === "Inteligencia artificial") cargarEquipo();
  if (secciones[n].dataset.titulo === "Avanzado") cargarCatalogo();
  pintarMenu(); window.scrollTo({top: 0});
}
async function siguiente(){
  const btn = $("#siguiente");
  if (paso === REVISION) return guardar(btn);
  const errores = revisarPaso(paso, true);
  if (errores.length) { pintarMenu(); $("#err-" + paso).scrollIntoView({behavior: "smooth", block: "center"}); return; }
  btn.disabled = true;
  try {
    const r = await api("/api/validar", recoger());
    const propios = Object.entries(r.errores || {}).filter(([k]) => { const c = campoDe(k); return c && secciones.indexOf(c.closest("section")) === paso; });
    if (propios.length) { aplicarErroresServidor(Object.fromEntries(propios)); pintarMenu(); return; }
    panelErrores(paso, []); conError.delete(paso); ir(paso + 1);
  } catch (e) { panelErrores(paso, [[secciones[paso], "No se pudo validar: " + e.message]]); }
  finally { btn.disabled = false; }
}

// ------------------------------------------------------------------ requisitos
async function cargarRequisitos(){
  let lista_; try { lista_ = await api("/api/requisitos"); } catch (e) { return; }
  const cont = $("#checks"); cont.innerHTML = "";
  lista_.forEach(r => { const d = document.createElement("div"); d.className = "check " + r.estado;
    d.innerHTML = `<div class="m">${r.estado === "ok" ? "✓" : "!"}</div><div><b></b> <span></span></div>`;
    $("b", d).textContent = r.nombre; $("span", d).textContent = "— " + r.detalle; cont.appendChild(d); });
}

// ------------------------------------------------------------------ IA y equipo
async function cargarEquipo(){
  if (equipo) return;
  try { equipo = await api("/api/equipo"); } catch (e) { return; }
  const c = $$("#equipo b");
  c[0].textContent = `${equipo.ram_libre} / ${equipo.ram_total} GB`; c[1].textContent = equipo.cpus;
  c[2].textContent = `${equipo.disco_libre} GB`; c[3].textContent = equipo.gpu || "No detectada";
  const sel = $("#f-modl"), actual = sel.dataset.valor;
  sel.innerHTML = "";
  for (const [m, desc] of Object.entries(equipo.modelos)) {
    const o = document.createElement("option"); o.value = m; o.textContent = `${m} · ${desc}${m === equipo.recomendado ? " · recomendado para este equipo" : ""}`; sel.appendChild(o);
  }
  sel.value = actual || equipo.recomendado || "qwen2.5:7b";
  const rec = $("#recomendacion"); rec.innerHTML = "";
  const p = document.createElement("div"); p.className = "panel " + (equipo.recomendado ? "panel-ok" : "panel-aviso");
  p.innerHTML = `<div class="ico">${equipo.recomendado ? "✓" : "!"}</div><div><b></b> <span></span><ul></ul></div>`;
  $("b", p).textContent = equipo.recomendado ? `Recomendado: IA local con ${equipo.recomendado}.` : "Recomendado: IA externa o sin IA.";
  $("span", p).textContent = equipo.motivo;
  equipo.avisos.forEach(a => { const li = document.createElement("li"); li.textContent = a; $("ul", p).appendChild(li); });
  if (equipo.recomendado) { const b = document.createElement("button"); b.type = "button"; b.className = "btn-fan"; b.textContent = "Usar la recomendación";
    b.onclick = () => { $("[name='ia.modo'][value='local']").checked = true; sel.value = equipo.recomendado; actualizarVisibilidad(); }; $("div:last-child", p).appendChild(b); }
  rec.appendChild(p);
  $("#etq-local").classList.toggle("oculto", !equipo.recomendado); $("#etq-externa").classList.toggle("oculto", !!equipo.recomendado);
}
function elegirProveedor(prov, limpiar = true){
  $("[name='ia.proveedor']").value = prov;
  $$("#proveedores .chip").forEach(b => b.classList.toggle("sel", b.dataset.prov === prov));
  const dl = $("#modelos-ext"); dl.innerHTML = "";
  (prov === "anthropic" ? MODELOS_ANTHROPIC : []).forEach(m => { const o = document.createElement("option"); o.value = m; dl.appendChild(o); });
  const mod = $("[name='ia.modelo_externo']");
  if (limpiar) mod.value = prov === "anthropic" ? MODELOS_ANTHROPIC[0] : "";
  mod.placeholder = prov === "anthropic" ? "claude-opus-5-5" : "nombre del modelo";
  $("#campo-url").classList.toggle("oculto", prov !== "openai");
  const c = campoDe("ia.proveedor"); if (c.dataset.tocado) validarCampo(c);
}
$$("#proveedores .chip").forEach(b => b.onclick = () => elegirProveedor(b.dataset.prov));

// ------------------------------------------------------------------ avanzado
async function cargarCatalogo(){
  if (catalogo) return;
  try { catalogo = await api("/api/catalogo"); } catch (e) { return; }
  const actual = reglasIniciales;
  const chips = (ids, grupos) => { const d = document.createElement("div"); d.className = "ids";
    ids.forEach(x => { const s = document.createElement("span"); s.className = "id"; s.textContent = x; d.appendChild(s); });
    grupos.forEach(x => { const s = document.createElement("span"); s.className = "id g"; s.textContent = "grupo " + x; s.title = "Grupo de reglas"; d.appendChild(s); });
    if (!ids.length && !grupos.length) { const s = document.createElement("span"); s.className = "nota"; s.textContent = "ninguna"; d.appendChild(s); }
    return d; };
  const fila = (tb, item, campo, extra, badge) => {
    const tr = document.createElement("tr");
    const a = document.createElement("td"); a.innerHTML = "<b></b> "; $("b", a).textContent = item.nombre;
    if (badge) { const s = document.createElement("span"); s.className = "badge cruce"; s.textContent = "cruce"; a.append(" ", s); }
    const k = document.createElement("div"); k.className = "nota"; k.style.marginTop = "2px"; k.textContent = item.clave; a.appendChild(k);
    const b = document.createElement("td"); b.appendChild(chips(item.ids, item.grupos));
    const c = document.createElement("td"); const inp = document.createElement("input"); inp.type = "text"; inp.name = `${campo}.${item.clave}`;
    inp.placeholder = "ej. 200100, 200101"; inp.value = (extra[item.clave] || []).join(", "); inp.dataset.r = "ids"; c.appendChild(inp);
    tr.append(a, b, c); tb.appendChild(tr);
  };
  catalogo.fw_temas.forEach(t => fila($("#tb-fw"), t, "reglas.fw_temas", actual.fw_temas || {}, t.cruce));
  catalogo.b_categorias.forEach(t => fila($("#tb-b"), t, "reglas.b_categorias", actual.b_categorias || {}, false));
  const rb = $("#ruido-base"); rb.appendChild(document.createTextNode("Por defecto: "));
  catalogo.b_ignorar_base.forEach(x => { const s = document.createElement("span"); s.className = "id"; s.textContent = x; rb.appendChild(s); });
  const desact = new Set(actual.patrones_desactivados || []), lp = $("#lista-patrones");
  catalogo.patrones.forEach(p => {
    const div = document.createElement("div"); div.className = "patron" + (desact.has(p.id) ? " off" : "");
    div.innerHTML = `<div class="patron-tit"><span class="id"></span><b></b></div><div class="nota"></div>
      <div class="cruza"><div><small>Firewall ve…</small><div class="ids f"></div></div><div class="x">+</div><div><small>…y el agente reporta</small><div class="ids a"></div></div></div>`;
    $(".id", div).textContent = p.id; $("b", div).textContent = p.nombre; $(".nota", div).textContent = p.explicacion;
    if (p.debil) { const s = document.createElement("span"); s.className = "badge debil"; s.textContent = "débil"; $(".patron-tit", div).appendChild(s); }
    const sw = document.createElement("label"); sw.className = "mini"; sw.innerHTML = `<input type="checkbox"> <span>Activo</span>`;
    const ck = $("input", sw); ck.dataset.patron = p.id; ck.checked = !desact.has(p.id);
    ck.onchange = () => div.classList.toggle("off", !ck.checked); $(".patron-tit", div).appendChild(sw);
    p.temas.forEach(t => { const s = document.createElement("span"); s.className = "id"; s.textContent = catalogo.nombres_temas[t] || t; $(".f", div).appendChild(s); });
    p.categorias.forEach(t => { const s = document.createElement("span"); s.className = "id"; s.textContent = catalogo.nombres_categorias[t] || t; $(".a", div).appendChild(s); });
    lp.appendChild(div);
  });
  $$("#tb-fw input, #tb-b input").forEach(enlazar);
  bloquearReglas();
}
function bloquearReglas(){ $("#fs-reglas").disabled = !$("#f-pers").checked; }
$("#f-pers").onchange = bloquearReglas;
$$(".tab").forEach(b => b.onclick = () => { $$(".tab").forEach(x => x.classList.toggle("sel", x === b));
  $$(".panel-tab").forEach(p => p.classList.toggle("oculto", p.id !== b.dataset.tab)); });

// ------------------------------------------------------------------ revisión y guardado
function tarjeta(titulo, paso_, filas){
  const card = document.createElement("div"); card.className = "rcard";
  card.innerHTML = `<div class="rcard-tit"><b></b><button type="button" class="btn-fan">Editar</button></div><dl></dl>`;
  $("b", card).textContent = titulo; $("button", card).onclick = () => ir(paso_);
  filas.forEach(([t, v]) => { const dt = document.createElement("dt"); dt.textContent = t; const dd = document.createElement("dd");
    if (v === null) { dd.textContent = "falta"; dd.className = "falta"; } else dd.textContent = v; $("dl", card).append(dt, dd); });
  return card;
}
async function revisar(){
  const d = recoger(), w = d.wazuh, cont = $("#resumen"); cont.innerHTML = "";
  const o = d.organizacion, c = d.correo, r = d.red, p = d.programacion, inf = d.informe, ia = d.ia, rg = d.reglas;
  const v = x => (x && String(x).trim()) ? x : null;
  const srv = s => s.host ? `${s.usuario}@${s.host}:${s.puerto}` : null;
  const nodosExtra = lineas(w.nodos_extra);
  cont.append(
    tarjeta("Organización", 1, [["Nombre", v(o.institucion)], ["Remitente", v(o.remitente)],
      ["Administrador", o.admin_nombre ? `${o.admin_nombre} · ${o.admin_correo}` : null], ["Encargados", lineas(o.encargados).join(", ") || "—"]]),
    tarjeta("Correo", 2, [["Servidor", c.smtp_server ? `${c.smtp_server}:${c.smtp_port} · STARTTLS` : null], ["Cuenta", v(c.usuario)],
      ["Contraseña", c.password ? "nueva" : hayPassword ? "se mantiene la actual" : null], ["Destinatarios", c.destinatarios.join(", ") || null]]),
    tarjeta("Servidores Wazuh", 3, [["Topología", w.topologia === "uno" ? "Un solo Wazuh" : "Dos Wazuh separados (CCS)"],
      [w.topologia === "uno" ? "Servidor" : "Firewall", srv(w.fw)], ...(w.topologia === "uno" ? [] : [["Agentes", srv(w.agentes)]]),
      ["Nodos adicionales", nodosExtra.length ? nodosExtra.join(", ") : "—"], ["Llave", v(w.llave)], ["Agente firewall", v(w.agente_firewall)]]),
    tarjeta("Redes", 4, [["Propias", lista(r.redes_propias).join(", ") || null], ["Usuarios", lista(r.redes_usuarios).join(", ") || "ninguna"],
      ["Interfaces", lista(r.zonas_servidores).join(", ") || null], ["Ignoradas (40112)", lista(r.ips_ignorar_40112).join(", ") || "—"]]),
    tarjeta("Horario e informe", 5, [["Envío", p.hora_envio ? `${p.hora_envio} (reintenta hasta ${p.hasta})` : null], ["Zona horaria", v(p.zona_horaria)],
      ["Adjuntos", [inf.pdf && "PDF", inf.guia_operador && "guía del operador"].filter(Boolean).join(" y ") || "ninguno"],
      ["Retención", inf.retencion_dias === "0" ? "sin límite" : `${inf.retencion_dias} días`], ["Encabezado", encabezado ? "personalizado" : "genérico"]]),
    tarjeta("Inteligencia artificial", 6, ia.modo === "local" ? [["Modo", "Local (Ollama)"], ["Modelo", v(ia.modelo_local)]] :
      ia.modo === "externa" ? [["Modo", "Externa"], ["Proveedor", ia.proveedor === "anthropic" ? "Claude (Anthropic)" : "Compatible con OpenAI"],
        ["Modelo", v(ia.modelo_externo)], ["API key", ia.api_key ? "nueva" : hayApiKey ? "se mantiene la actual" : null],
        ["Seudonimizar", ia.seudonimizar ? "sí" : "no"]] : [["Modo", "Sin IA"]]),
    tarjeta("Avanzado", 7, rg.personalizar ? [["Reglas", "personalizadas"],
      ["IDs propios", `${Object.values(rg.fw_temas || {}).flatMap(lista).length} del firewall, ${Object.values(rg.b_categorias || {}).flatMap(lista).length} de agentes`],
      ["Patrones desactivados", rg.patrones_desactivados.join(", ") || "ninguno"]] : [["Reglas", "por defecto"]]));
  const caja = $("#avisos"); caja.innerHTML = "";
  try {
    const res = await api("/api/validar", d);
    if (Object.keys(res.errores || {}).length) {
      const pasos = aplicarErroresServidor(res.errores); pintarMenu();
      const p_ = document.createElement("div"); p_.className = "panel panel-mal";
      p_.innerHTML = `<div class="ico">!</div><div><b>No se puede guardar todavía.</b> Hay datos por corregir en: <span></span></div>`;
      pasos.forEach((i, k) => { const a = document.createElement("a"); a.textContent = secciones[i].dataset.titulo; a.onclick = () => ir(i);
        $("span", p_).append(a); if (k < pasos.length - 1) $("span", p_).append(", "); });
      caja.appendChild(p_);
    }
    if ((res.avisos || []).length) {
      const p_ = document.createElement("div"); p_.className = "panel panel-aviso";
      p_.innerHTML = `<div class="ico">!</div><div><b>Conviene revisar (no impide guardar):</b><ul></ul></div>`;
      res.avisos.forEach(([campo, msj]) => { const li = document.createElement("li"); li.textContent = msj; $("ul", p_).appendChild(li); });
      caja.appendChild(p_);
    }
  } catch (e) { caja.innerHTML = `<div class="panel panel-mal"><div class="ico">!</div><div>No se pudo validar: ${e.message}</div></div>`; }
}
async function guardar(btn){
  btn.disabled = true;
  try {
    const r = await api("/api/generar", recoger());
    if (!r.ok) { await revisar(); return; }
    guardado = true;
    const esc = $("#escritos"); esc.innerHTML = "";
    r.escritos.forEach(x => { const s = document.createElement("span"); s.textContent = x; esc.appendChild(s); });
    $("#pasos").textContent = r.pasos;
    armarInstalador(r);
    maxVisitado = INSTALAR; ir(INSTALAR);
  } catch (e) { $("#avisos").innerHTML = `<div class="panel panel-mal"><div class="ico">!</div><div>Error al guardar: ${e.message}</div></div>`; }
  finally { btn.disabled = false; }
}

// ------------------------------------------------------------------ instalador
function estado(el, clase, texto){ el.className = "estado " + clase; el.textContent = texto; }
function seguir(id, logEl, estEl, alTerminar){
  const tick = async () => {
    let t; try { t = await api("/api/trabajo?id=" + id); } catch (e) { setTimeout(tick, 1500); return; }
    logEl.classList.remove("oculto"); logEl.textContent = t.salida; logEl.scrollTop = logEl.scrollHeight;
    if (t.estado === "ejecutando") { setTimeout(tick, 1000); return; }
    estado(estEl, t.estado === "ok" ? "ok" : "mal", t.estado === "ok" ? "Listo" : "Falló"); alTerminar && alTerminar(t);
  };
  tick();
}
function admin(){
  return {usuario: $("#a-usr").value.trim(), metodo: metodoAdmin, llave: $("#a-llave").value.trim(), password: $("#a-pass").value,
          sudo_password: $("#a-sudo").value, crear_usuario: $("#a-crear").checked};
}
$$("#metodos .chip").forEach(b => b.onclick = () => { metodoAdmin = b.dataset.met; $$("#metodos .chip").forEach(x => x.classList.toggle("sel", x === b));
  $("#c-allave").classList.toggle("oculto", metodoAdmin !== "llave"); $("#c-apass").classList.toggle("oculto", metodoAdmin !== "password"); });
function validarAdmin(){
  const campos = ["admin.usuario", metodoAdmin === "llave" ? "admin.llave" : "admin.password"].map(campoDe);
  return campos.map(c => { c.dataset.tocado = "1"; return validarCampo(c); }).filter(Boolean).length === 0;
}
function armarInstalador(r){
  const cont = $("#tareas-servidores"); cont.innerHTML = "";
  r.nodos.forEach(n => {
    const div = document.createElement("div"); div.className = "tarea";
    div.innerHTML = `<div class="tarea-tit"><b></b><span class="host"></span><span class="estado pend">Pendiente</span></div>
      <div class="sub"></div>
      <div class="etapa e1"><div class="n">1</div><div><b>Confirmar la huella SSH del servidor</b>
        <div class="nota">Evita conectarse a un equipo que se hace pasar por tu servidor. Compárala en el servidor con <code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code>.</div>
        <div class="h"></div><div class="prueba" style="margin:8px 0 0"><button type="button" class="btn-sec b-huella">Obtener huella</button>
        <button type="button" class="btn-sec b-confiar oculto">La huella es correcta</button></div></div></div>
      <div class="etapa e2"><div class="n">2</div><div><b>Revisar qué se va a hacer</b>
        <details><summary>Script que se ejecutará como root (con respaldo de lo que exista)</summary><pre class="scr"></pre></details>
        <label class="interruptor" style="margin-top:8px"><input type="checkbox" class="autorizo"><div><b>Autorizo estos cambios en este servidor</b>
        <span>Usuario de monitoreo, llave pública, scripts en /usr/local/sbin, reglas sudoers y /etc/resumidor_wazuh.json.</span></div></label></div></div>
      <div class="etapa e3"><div class="n">3</div><div><button type="button" class="btn-pri b-inst">Instalar en este servidor</button>
        <div class="res"></div><div class="log oculto"></div></div></div>`;
    $("b", div).textContent = n.etiqueta; $(".host", div).textContent = `${n.usuario}@${n.host}:${n.puerto}`;
    $(".sub", div).textContent = "Instala " + n.scripts.map(x => x + ".py").join(" y ") + ", la llave pública de la herramienta y su permiso sudo.";
    $(".scr", div).textContent = n.script;
    const est = $(".estado", div), log = $(".log", div), res = $(".res", div);
    $(".b-huella", div).onclick = async e => {
      e.currentTarget.disabled = true;
      try { const h = await api("/api/huella", Object.assign(recoger(), {cual: n.clave}));
        const caja = $(".h", div); caja.innerHTML = "";
        if (!h.ok) { resultado(caja, false, h.mensaje); return; }
        const pre = document.createElement("div"); pre.className = "huellas"; pre.textContent = h.huellas.map(x => `${x.tipo.padEnd(8)} ${x.huella}`).join("\n");
        caja.appendChild(pre); $(".b-confiar", div).classList.remove("oculto"); }
      finally { e.currentTarget.disabled = false; }
    };
    $(".b-confiar", div).onclick = async e => {
      const h = await api("/api/huella", Object.assign(recoger(), {cual: n.clave, confirmar: true}));
      resultado($(".h", div), h.ok, h.mensaje); if (h.ok) { $(".e1", div).classList.add("hecha"); e.currentTarget.classList.add("oculto"); }
    };
    $(".autorizo", div).onchange = e => $(".e2", div).classList.toggle("hecha", e.target.checked);
    $(".b-inst", div).onclick = async e => {
      res.innerHTML = "";
      if (!$(".e1", div).classList.contains("hecha")) return resultado(res, false, "Confirma primero la huella del servidor (etapa 1).");
      if (!$(".autorizo", div).checked) return resultado(res, false, "Marca «Autorizo estos cambios» (etapa 2).");
      if (!validarAdmin()) { $("#a-usr").scrollIntoView({block: "center", behavior: "smooth"}); return resultado(res, false, "Completa la cuenta de administración (arriba)."); }
      const btn = e.currentTarget; btn.disabled = true; estado(est, "run", "Instalando…");
      try {
        const r2 = await api("/api/instalar-servidor", Object.assign(recoger(), {cual: n.clave, admin: admin(), autorizo: true}));
        if (!r2.ok) { estado(est, "mal", "Falló"); btn.disabled = false; return resultado(res, false, r2.mensaje || Object.values(r2.errores || {}).join(" ")); }
        seguir(r2.trabajo, log, est, t => { btn.disabled = false; resultado(res, t.estado === "ok", t.mensaje); if (t.estado === "ok") $(".e3", div).classList.add("hecha"); });
      } catch (err) { btn.disabled = false; estado(est, "mal", "Falló"); resultado(res, false, err.message); }
    };
    cont.appendChild(div);
  });
  const locales = [
    ["docker", "Construir y levantar los contenedores", `Ejecuta «${r.docker.comando} up -d --build» en la carpeta del proyecto. Tarda unos minutos la primera vez.`],
    ...(recoger().ia.modo === "local" ? [["modelo", "Descargar el modelo de IA local", `Descarga ${recoger().ia.modelo_local} dentro del contenedor de Ollama (varios GB).`]] : []),
    ["cron", "Programar el informe diario", "Agrega a tu crontab: " + r.cron],
    ["prueba", "Prueba final con datos reales", "Calcula el cruce y lo muestra aquí, sin enviar correo ni usar la IA."],
  ];
  const cl = $("#tareas-locales"); cl.innerHTML = "";
  if (r.docker.sudo) { const p = document.createElement("div"); p.className = "panel panel-aviso";
    p.innerHTML = `<div class="ico">!</div><div><b>Tu usuario no puede usar Docker sin sudo.</b> Ejecuta estas tareas en una terminal o agrega tu usuario al grupo docker (<code>sudo usermod -aG docker $USER</code>) y vuelve a abrir el asistente.</div>`; cl.appendChild(p); }
  locales.forEach(([clave, titulo, sub]) => {
    const div = document.createElement("div"); div.className = "tarea";
    div.innerHTML = `<div class="tarea-tit"><b></b><span class="estado pend">Pendiente</span></div><div class="sub"></div>
      <button type="button" class="btn-sec b-run">Ejecutar</button><div class="res"></div><div class="log oculto"></div>`;
    $("b", div).textContent = titulo; $(".sub", div).textContent = sub;
    const est = $(".estado", div), log = $(".log", div), res = $(".res", div);
    $(".b-run", div).onclick = async e => {
      const btn = e.currentTarget; btn.disabled = true; estado(est, "run", "Ejecutando…"); res.innerHTML = "";
      try { const r2 = await api("/api/tarea-local", Object.assign(recoger(), {tarea: clave}));
        if (!r2.ok) { btn.disabled = false; estado(est, "mal", "Falló"); return resultado(res, false, r2.mensaje); }
        seguir(r2.trabajo, log, est, t => { btn.disabled = false; resultado(res, t.estado === "ok", t.mensaje); }); }
      catch (err) { btn.disabled = false; estado(est, "mal", "Falló"); resultado(res, false, err.message); }
    };
    cl.appendChild(div);
  });
}

// ------------------------------------------------------------------ pruebas en vivo
async function probar(btn, ruta, cuerpo, destino, campos){
  const errs = campos.map(campoDe).filter(Boolean).map(c => { c.dataset.tocado = "1"; return validarCampo(c); }).filter(Boolean);
  if (errs.length) return resultado(destino, false, "Corrige primero los campos marcados en rojo.");
  btn.disabled = true; resultado(destino, null, "Probando…");
  try { const r = await api(ruta, cuerpo); if (r.errores) aplicarErroresServidor(r.errores); resultado(destino, r.ok, r.mensaje); }
  catch (e) { resultado(destino, false, "Error: " + e.message); }
  finally { btn.disabled = false; }
}
$("#btn-correo").onclick = e => probar(e.currentTarget, "/api/probar-correo", recoger(), "res-correo",
  ["correo.smtp_server", "correo.smtp_port", "correo.usuario", "correo.password", "correo.remitente_correo", "organizacion.admin_correo"]);
$("#btn-ia").onclick = e => probar(e.currentTarget, "/api/probar-ia", recoger(), "res-ia", ["ia.proveedor", "ia.modelo_externo", "ia.url", "ia.api_key"]);
$("#btn-llave").onclick = async e => {
  const c = campoDe("wazuh.llave"); c.dataset.tocado = "1";
  const el = $("#f-llave"); const m = REGLAS.ruta(el.value) || REGLAS.req(el.value, el);
  if (m) return ponerError(c, m);
  e.currentTarget.disabled = true;
  try { const r = await api("/api/generar-llave", recoger()); resultado("res-llave", r.ok, r.mensaje); if (r.ok) ponerError(c, ""); }
  finally { e.currentTarget.disabled = false; }
};

// ------------------------------------------------------------------ eventos
function actualizarVisibilidad(){
  const uno = topologia() === "uno";
  $("#bloque-agentes").classList.toggle("oculto", uno);
  $("#tit-fw").textContent = uno ? "Servidor Wazuh (manager o nodo master)" : "Wazuh que recibe los logs del firewall";
  $("label[for='f-nodos']").childNodes[0].textContent = uno ? "Otros nodos del clúster (workers) " : "Otros nodos del clúster de agentes (workers) ";
  const m = modoIA();
  $("#ia-local").classList.toggle("oculto", m !== "local"); $("#ia-externa").classList.toggle("oculto", m !== "externa");
}
$$("[name='wazuh.topologia'], [name='ia.modo']").forEach(r => r.onchange = () => { actualizarVisibilidad();
  [campoDe("wazuh.topologia"), campoDe("ia.modo")].forEach(c => c.dataset.tocado && validarCampo(c)); });
$$("#presets .chip").forEach(b => b.onclick = () => {
  $$("#presets .chip").forEach(x => x.classList.toggle("sel", x === b));
  const p = PRESETS[b.dataset.preset];
  if (p) { $("[name='correo.smtp_server']").value = p[0]; $("[name='correo.smtp_port']").value = p[1]; }
  else { $("[name='correo.smtp_server']").value = ""; $("[name='correo.smtp_server']").focus(); }
  ["correo.smtp_server", "correo.smtp_port"].forEach(n => { const c = campoDe(n); if (c.dataset.tocado) validarCampo(c); });
});
function enlazar(el){
  const c = el.closest("[data-campo]"); if (!c) return;
  el.addEventListener("blur", () => { if (el.value !== "" || c.dataset.tocado) { c.dataset.tocado = "1"; validarCampo(c); } });
  el.addEventListener("input", () => {
    if (c.dataset.tocado) { validarCampo(c); if (!camposPaso(paso).some(x => x.classList.contains("invalido"))) { panelErrores(paso, []); conError.delete(paso); pintarMenu(); } } });
  el.addEventListener("change", () => { if (el.type === "checkbox") { c.dataset.tocado = "1"; validarCampo(c); } });
}
$$("[data-campo] input, [data-campo] textarea, [data-campo] select").forEach(enlazar);
$("[name='programacion.hora_envio']").addEventListener("input", () => { const c = campoDe("programacion.hasta"); if (c.dataset.tocado) validarCampo(c); });
const drop = $("#drop"), archivo = $("#archivo");
drop.onclick = () => archivo.click();
drop.onkeydown = e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); archivo.click(); } };
drop.ondragover = e => { e.preventDefault(); drop.classList.add("sobre"); };
drop.ondragleave = () => drop.classList.remove("sobre");
drop.ondrop = e => { e.preventDefault(); drop.classList.remove("sobre"); cargar(e.dataTransfer.files[0]); };
archivo.onchange = () => cargar(archivo.files[0]);
function cargar(f){
  const c = campoDe("encabezado");
  if (!f) return;
  if (f.type !== "image/png") return ponerError(c, "Debe ser una imagen PNG.");
  if (f.size > 2 * 1024 * 1024) return ponerError(c, "La imagen supera 2 MB.");
  const r = new FileReader();
  r.onload = () => { encabezado = r.result; const img = $("#vista"); img.src = r.result; img.classList.remove("oculto"); ponerError(c, ""); };
  r.readAsDataURL(f);
}
$("#atras").onclick = () => ir(paso - 1);
$("#siguiente").onclick = siguiente;
document.addEventListener("keydown", e => { if (e.key === "Enter" && e.target.tagName === "INPUT" && !["checkbox", "radio"].includes(e.target.type)
  && !e.target.closest("section:last-of-type") && !e.target.closest("table")) { e.preventDefault(); siguiente(); } });

// ------------------------------------------------------------------ inicio
api("/api/estado").then(d => {
  hayPassword = !!d.hay_password; hayApiKey = !!d.hay_api_key; reglasIniciales = d.reglas || {};
  if (d.existe) $("#f-modl").dataset.valor = d.ia.modelo_local;     // sin config previa se propone el recomendado
  const o = document.createElement("option"); o.value = d.ia.modelo_local; o.textContent = d.ia.modelo_local; $("#f-modl").appendChild(o);
  rellenar(d);
  if (hayPassword) { $("#f-pass").placeholder = "•••••••• (se mantiene la actual)"; $("#req-pass").classList.add("oculto"); }
  if (hayApiKey) { $("#f-key").placeholder = "•••••••• (se mantiene la actual)"; $("#req-key").classList.add("oculto"); }
  if (d.existe) $("#panel-existe").classList.remove("oculto");
  const h = location.hash.slice(1), n = parseInt(h, 10);   // #3 abre el paso 3; #3v además muestra la validación
  if (n >= 1 && n <= REVISION) { maxVisitado = n; ir(n); if (h.endsWith("v")) { revisarPaso(n, true); pintarMenu(); } }
  else ir(0);
  cargarRequisitos();
}).catch(e => { document.body.innerHTML = `<p style="padding:40px;font-family:sans-serif">No se pudo cargar el asistente: ${e.message}</p>`; });
</script>
</body></html>
"""

if __name__ == "__main__":
    main()
