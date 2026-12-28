#!/usr/bin/env python3
"""Asistente de configuración: interfaz web local, paso a paso, para desplegar la herramienta.

Uso:
    python3 configurar.py                 # abre el navegador en http://127.0.0.1:8765/?t=...
    python3 configurar.py --puerto 9000 --sin-navegador

Pide los datos de la organización, el correo, los servidores Wazuh, las redes y el horario, y
genera:
    .env                          credenciales SMTP y llave SSH (permisos 600)
    config.yml                    configuración de la app (permisos 600)
    excepciones.yml               vacío, si no existe
    assets/encabezado_propio.png  si se sube un encabezado
    despliegue/                   lo que hay que instalar en los servidores Wazuh y en el cron

Seguridad:
    - Solo escucha en 127.0.0.1. En un servidor sin escritorio: ssh -L 8765:127.0.0.1:8765 servidor
    - Cada petición exige un token aleatorio (impide que otra página del navegador la use).
    - La contraseña del correo nunca se devuelve al navegador ni se escribe en logs.
    - Antes de sobrescribir .env o config.yml se guarda un respaldo con fecha.

Solo usa la biblioteca estándar (no requiere instalar nada).
"""
import argparse
import base64
import ipaddress
import json
import os
import re
import secrets
import shutil
import smtplib
import ssl
import subprocess
import sys
import threading
import webbrowser
from datetime import datetime
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

BASE = Path(__file__).resolve().parent
LLAVE_CONTENEDOR = "/root/.ssh/id_rsa"        # docker-compose monta la llave elegida en esta ruta
MAX_CUERPO = 4 * 1024 * 1024                  # 4 MB (incluye el encabezado en base64)

RE_CORREO = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
RE_USUARIO = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")              # seguro para sudoers
RE_HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
RE_HORA = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
RE_ZONA_FW = re.compile(r"^[\w.-]{1,40}$")
RE_TEXTO = re.compile(r"^[^\r\n<>\"]{1,80}$")                       # sin saltos (cabecera From)
RE_MODELO = re.compile(r"^[\w.:-]{1,60}$")

PRESETS_SMTP = {
    "gmail": ("smtp.gmail.com", 587),
    "office365": ("smtp.office365.com", 587),
}

# ----------------------------------------------------------------- valores por defecto

def por_defecto() -> dict:
    return {
        "organizacion": {"institucion": "Unidad de Monitoreo y Ciberseguridad", "remitente": "Monitor SIEM",
                         "admin_nombre": "", "admin_correo": "", "encargados": []},
        "correo": {"smtp_server": "smtp.gmail.com", "smtp_port": 587, "use_tls": True, "usuario": "",
                   "password": "", "remitente_correo": "", "destinatarios": []},
        "wazuh": {"mismo_servidor": False, "agente_firewall": "003",
                  "fw": {"host": "", "usuario": "", "puerto": 22, "servicios": ["wazuh-manager"]},
                  "agentes": {"host": "", "usuario": "", "puerto": 22, "servicios": ["wazuh-manager"]},
                  "llave": str(Path.home() / ".ssh" / "id_rsa")},
        "red": {"redes_propias": [], "redes_usuarios": ["10.0.0.0/8"],
                "zonas_servidores": ["DMZ", "Servidores"], "ips_ignorar_40112": []},
        "programacion": {"hora_envio": "08:00", "hasta": "10:00", "zona_horaria": "America/Santiago"},
        "informe": {"pdf": True, "guia_operador": True, "retencion_dias": 180,
                    "ia": True, "modelo": "qwen2.5:7b"},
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
    """Valores actuales (config.yml + .env) para precargar el asistente. Nunca incluye la contraseña."""
    d = por_defecto()
    env = _leer_env(base / ".env")
    d["correo"]["usuario"] = env.get("EMAIL_USERNAME", "")
    d["correo"]["remitente_correo"] = env.get("EMAIL_ADDRESS", "")
    if env.get("SSH_DIR"):
        d["wazuh"]["llave"] = str(Path(env["SSH_DIR"]) / env.get("SSH_KEY", "id_rsa"))
    d["hay_password"] = bool(env.get("EMAIL_PASSWORD"))
    try:
        import yaml
        cfg = yaml.safe_load((base / "config.yml").read_text(encoding="utf-8")) or {}
    except Exception:
        return d
    em, si, rep, ia = (cfg.get(k) or {} for k in ("email", "sitio", "report", "ia"))
    c = d["correo"]
    c["smtp_server"] = em.get("smtp_server", c["smtp_server"])
    c["smtp_port"] = em.get("smtp_port", c["smtp_port"])
    c["use_tls"] = em.get("use_tls", c["use_tls"])
    c["destinatarios"] = list(em.get("recipient") or [])
    o = d["organizacion"]
    o["institucion"] = si.get("institucion", o["institucion"])
    o["remitente"] = si.get("remitente", o["remitente"])
    o["admin_nombre"] = si.get("admin_nombre", "")
    o["admin_correo"] = si.get("admin_correo", "")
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
    i["ia"] = ia.get("enabled", True)
    i["modelo"] = ia.get("modelo", i["modelo"])
    servidores = {s.get("name"): s for s in cfg.get("servers") or []}
    for clave, seccion in (("fw", "firewall_report"), ("agentes", "agent_report")):
        s = servidores.get((cfg.get(seccion) or {}).get("server"))
        if s:
            d["wazuh"][clave].update(host=s.get("host", ""), usuario=s.get("user", ""), puerto=s.get("port", 22),
                                     servicios=list(s.get("services") or []))
    fw_srv = (cfg.get("firewall_report") or {}).get("server")
    d["wazuh"]["mismo_servidor"] = bool(fw_srv) and fw_srv == (cfg.get("agent_report") or {}).get("server")
    return d


# ----------------------------------------------------------------- validación

def _lista(v) -> list:
    if isinstance(v, str):
        v = re.split(r"[,\n]", v)
    return [str(x).strip() for x in (v or []) if str(x).strip()]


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
    o, c, w, r = d["organizacion"], d["correo"], d["wazuh"], d["red"]
    o["encargados"] = ([x.strip() for x in o["encargados"].splitlines() if x.strip()]
                       if isinstance(o["encargados"], str) else _lista(o["encargados"]))
    c["destinatarios"] = _lista(c["destinatarios"])
    for k in ("redes_propias", "redes_usuarios", "zonas_servidores", "ips_ignorar_40112"):
        r[k] = _lista(r[k])
    for k in ("fw", "agentes"):
        w[k]["servicios"] = _lista(w[k]["servicios"])
        w[k]["host"] = str(w[k]["host"]).strip()
        w[k]["usuario"] = str(w[k]["usuario"]).strip()
    for texto in ("institucion", "remitente", "admin_nombre", "admin_correo"):
        o[texto] = str(o[texto]).strip()
    for texto in ("smtp_server", "usuario", "remitente_correo"):
        c[texto] = str(c[texto]).strip()
    if w["mismo_servidor"]:
        w["agentes"] = dict(w["fw"])
    if not c["remitente_correo"]:
        c["remitente_correo"] = c["usuario"]
    c["use_tls"] = True                       # la app solo envía con STARTTLS
    return d


def _entero(v, minimo, maximo):
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    return n if minimo <= n <= maximo else None


def validar(d: dict, hay_password: bool = False) -> dict:
    """Errores que impiden guardar: {campo: mensaje}. Vacío si todo está bien. `d` viene de normalizar()."""
    err = {}
    o, c, w, r, p, i = (d[k] for k in ("organizacion", "correo", "wazuh", "red", "programacion", "informe"))

    # -- organización
    if not o["institucion"]:
        err["organizacion.institucion"] = "Obligatorio."
    elif not RE_TEXTO.match(o["institucion"]):
        err["organizacion.institucion"] = "Hasta 80 caracteres, sin saltos de línea ni los signos < > \"."
    if not o["remitente"]:
        err["organizacion.remitente"] = "Obligatorio."
    elif not RE_TEXTO.match(o["remitente"]):
        err["organizacion.remitente"] = "Hasta 80 caracteres, sin saltos de línea ni los signos < > \"."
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
    claves = ("fw",) if w["mismo_servidor"] else ("fw", "agentes")
    for k in claves:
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
    if (not w["mismo_servidor"] and w["fw"]["host"] and w["fw"]["host"] == w["agentes"]["host"]
            and str(w["fw"]["puerto"]) == str(w["agentes"]["puerto"])):
        err["wazuh.agentes.host"] = "Es el mismo servidor que el del firewall: marca “están en el mismo servidor”."
    if not re.match(r"^\d{3}$", str(w["agente_firewall"])):
        err["wazuh.agente_firewall"] = "ID de 3 dígitos, tal como aparece en Wazuh (ej. 003)."
    llave = Path(os.path.expanduser(str(w["llave"]).strip()))
    if not str(w["llave"]).strip():
        err["wazuh.llave"] = "Obligatorio."
    elif not llave.name or not re.match(r"^[\w.-]+$", llave.name):
        err["wazuh.llave"] = "El nombre del archivo solo puede tener letras, números y _ . -"
    elif llave.suffix == ".pub":
        err["wazuh.llave"] = "Esa es la llave pública: indica la privada (sin .pub)."
    elif not llave.is_file():
        err["wazuh.llave"] = f"No existe {llave} en este equipo."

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
    if i["ia"] and not RE_MODELO.match(str(i["modelo"])):
        err["informe.modelo"] = "Nombre de modelo de Ollama no válido."
    png = d.get("encabezado_png")
    if png:
        datos = _png(png)
        if datos is None:
            err["encabezado"] = "El archivo no es una imagen PNG."
        elif len(datos) > 2 * 1024 * 1024:
            err["encabezado"] = "La imagen supera 2 MB."
    return err


def _minutos(hhmm: str) -> int:
    return int(hhmm[:2]) * 60 + int(hhmm[3:5])


def _png(texto: str):
    try:
        datos = base64.b64decode(texto.split(",", 1)[-1], validate=True)
    except (ValueError, TypeError):
        return None
    return datos if datos.startswith(b"\x89PNG\r\n\x1a\n") else None


def advertir(d: dict) -> list:
    """Avisos que no impiden guardar pero conviene revisar: [(campo, mensaje)]."""
    av = []
    o, c, w, r, i = (d[k] for k in ("organizacion", "correo", "wazuh", "red", "informe"))
    dom = lambda x: x.rsplit("@", 1)[-1].lower() if "@" in x else ""  # noqa: E731
    if "gmail" in c["smtp_server"] and c["password"]:
        if not re.fullmatch(r"[A-Za-z]{16}", c["password"].replace(" ", "")):
            av.append(("correo.password", "Las contraseñas de aplicación de Google tienen 16 letras. "
                                          "Si usas la contraseña normal de la cuenta, Gmail la rechazará."))
    if c["remitente_correo"] and c["usuario"] and dom(c["remitente_correo"]) != dom(c["usuario"]):
        av.append(("correo.remitente_correo", "El remitente es de otro dominio que la cuenta: el servidor puede "
                                              "reescribirlo o el correo puede llegar como spam."))
    llave = Path(os.path.expanduser(str(w["llave"]).strip()))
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


def generar(d: dict, env_actual: dict = None) -> dict:
    """{ruta relativa: contenido} con todos los archivos. `d` debe venir de normalizar() y validar()."""
    env_actual = env_actual or {}
    o, c, w, r, p, i = (d[k] for k in ("organizacion", "correo", "wazuh", "red", "programacion", "informe"))
    llave = Path(os.path.expanduser(str(w["llave"])))
    mismo = bool(w["mismo_servidor"])
    srv_fw = "WazuhFirewall" if not mismo else "Wazuh"
    srv_ag = "WazuhAgentes" if not mismo else "Wazuh"
    encargados = [o["admin_nombre"]] + [x for x in o["encargados"] if x != o["admin_nombre"]]
    destinatarios = list(dict.fromkeys(c["destinatarios"]))
    password = c["password"] or env_actual.get("EMAIL_PASSWORD", "")
    archivos = {}

    archivos[".env"] = (
        "# Generado por configurar.py el " + datetime.now().strftime("%Y-%m-%d %H:%M") + ". NO subir a git.\n"
        f"EMAIL_USERNAME={_env_valor(c['usuario'])}\n"
        f"EMAIL_PASSWORD={_env_valor(password)}\n"
        f"EMAIL_ADDRESS={_env_valor(c['remitente_correo'])}\n"
        f"SSH_DIR={_env_valor(str(llave.parent))}\n"
        f"SSH_KEY={_env_valor(llave.name)}\n")

    servidores = _servidor(srv_fw, w["fw"]) + ("" if mismo else _servidor(srv_ag, w["agentes"]))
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

email:
  enabled: true
  smtp_server: {_y(c['smtp_server'])}
  smtp_port: {int(c['smtp_port'])}
  use_tls: {_y(bool(c['use_tls']))}
  username: ${{EMAIL_USERNAME}}
  password: ${{EMAIL_PASSWORD}}
  from_address: ${{EMAIL_ADDRESS}}
  recipient: {_y(destinatarios)}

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

agent_report:
  enabled: true
  server: {_y(srv_ag)}
  command: sudo -n /usr/local/sbin/b_resumen.py
  timeout: 240

report:
  pdf: {_y(bool(i['pdf']))}
  retencion_dias: {int(i['retencion_dias'])}
  guia_operador: {_y(bool(i['guia_operador']))}
  encargados: {_y(encargados)}

ia:
  enabled: {_y(bool(i['ia']))}
  url: http://ollama:11434
  modelo: {_y(str(i['modelo']))}
  num_ctx: 8192
  timeout: 900

excepciones:
  archivo: excepciones.yml
"""

    archivos["despliegue/resumidor_wazuh.json"] = json.dumps({
        "redes_propias": r["redes_propias"],
        "agente_firewall": str(w["agente_firewall"]),
        "zonas_servidores": r["zonas_servidores"],
        "ips_ignorar_40112": r["ips_ignorar_40112"],
    }, indent=2, ensure_ascii=False) + "\n"
    for script, clave in (("fw_resumen", "fw"), ("b_resumen", "agentes")):
        archivos[f"despliegue/sudoers-{script}"] = (
            f"# Permite a la herramienta ejecutar SOLO {script}.py, sin argumentos. Validar con visudo -cf.\n"
            f"{w[clave]['usuario']} ALL=(root) NOPASSWD: /usr/local/sbin/{script}.py \"\"\n")

    ruta = BASE
    archivos["despliegue/crontab.txt"] = (
        "# Agregar con: sudo crontab -e   (el script usa sudo docker-compose)\n"
        f"0 6 * * * HOST_REF={w['fw']['host']} SMTP={c['smtp_server']} HORA_ENVIO={p['hora_envio']} "
        f"HASTA={p['hasta']} {ruta}/informe_diario.sh\n")

    archivos["despliegue/PASOS.md"] = _pasos(d, mismo)
    if not (BASE / "excepciones.yml").exists():
        archivos["excepciones.yml"] = (BASE / "excepciones.example.yml").read_text(encoding="utf-8")
    return archivos


def _pasos(d: dict, mismo: bool) -> str:
    w, i = d["wazuh"], d["informe"]
    clusteres = ([("servidor Wazuh", w["fw"], ["fw_resumen", "b_resumen"])] if mismo else
                 [("Wazuh del firewall", w["fw"], ["fw_resumen"]), ("Wazuh de agentes", w["agentes"], ["b_resumen"])])
    partes = [f"# Pasos para terminar el despliegue\n\nGenerado el {datetime.now():%Y-%m-%d %H:%M}.\n"]
    n = 1
    for nombre, s, scripts in clusteres:
        dest = f"{s['usuario']}@{s['host']}"
        puerto = f" -P {int(s['puerto'])}" if int(s["puerto"]) != 22 else ""
        copiar = " ".join([f"wazuh/{x}.py" for x in scripts] + [f"despliegue/sudoers-{x}" for x in scripts]
                          + ["despliegue/resumidor_wazuh.json"])
        instalar = "\n".join(
            [f"install -o root -g root -m 0755 /tmp/{x}.py /usr/local/sbin/{x}.py" for x in scripts]
            + [f"visudo -cf /tmp/sudoers-{x} && install -o root -g root -m 0440 /tmp/sudoers-{x} /etc/sudoers.d/{x}"
               for x in scripts]
            + ["install -o root -g root -m 0600 /tmp/resumidor_wazuh.json /etc/resumidor_wazuh.json"])
        partes.append(f"""## {n}. Instalar en el {nombre} ({s['host']})

Desde este equipo:

```bash
scp{puerto} {copiar} {dest}:/tmp/
```

En el servidor, como root (`sudo -i`):

```bash
{instalar}
```

Comprobar desde este equipo (debe imprimir JSON):

```bash
ssh{puerto.replace('-P', '-p')} {dest} sudo -n /usr/local/sbin/{scripts[0]}.py | head -c 300
```
""")
        n += 1
    modelo = f"\nsudo docker-compose exec ollama ollama pull {i['modelo']}" if i["ia"] else ""
    partes.append(f"""## {n}. Levantar la aplicación

```bash
cd {BASE}
sudo docker-compose up -d --build{modelo}
sudo docker-compose exec -T monitor python monitor.py --probar-cruce    # ver el cruce sin enviar
```

## {n + 1}. Programar el informe diario

```bash
sudo crontab -e      # pegar la línea de despliegue/crontab.txt
```

## {n + 2}. Primera prueba real (envía el correo ahora)

```bash
sudo docker-compose exec -T monitor python monitor.py --run-once
```
""")
    return "\n".join(partes)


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


# ----------------------------------------------------------------- pruebas en vivo

def probar_correo(d: dict, password: str) -> tuple:
    """Envía un correo de prueba al administrador. Devuelve (ok, mensaje). No registra la contraseña."""
    c, o = d["correo"], d["organizacion"]
    msg = EmailMessage()
    msg["Subject"] = "Prueba de configuración - Resumidor Diario Wazuh"
    msg["From"] = f"{o['remitente']} <{c['remitente_correo']}>"
    msg["To"] = o["admin_correo"]
    msg.set_content("Si recibes este correo, la configuración SMTP del asistente funciona.")
    try:
        srv = smtplib.SMTP(c["smtp_server"], int(c["smtp_port"]), timeout=20)
        with srv:
            srv.starttls(context=ssl.create_default_context())     # igual que notifier.py
            srv.login(c["usuario"], password)
            srv.send_message(msg)
        return True, f"Correo de prueba enviado a {o['admin_correo']}."
    except smtplib.SMTPAuthenticationError:
        return False, "El servidor rechazó el usuario o la contraseña (en Gmail se necesita una contraseña de aplicación)."
    except Exception as e:  # noqa: BLE001
        return False, f"No se pudo enviar: {type(e).__name__}: {str(e)[:200]}"


def probar_ssh(s: dict, llave: str, scripts: list) -> tuple:
    """Conecta por SSH (solo lectura) y revisa si sudo permite los scripts. Devuelve (ok, mensaje)."""
    if not shutil.which("ssh"):
        return False, "No se encontró el comando ssh en este equipo."
    llave = os.path.expanduser(llave)
    if not Path(llave).exists():
        return False, f"No existe la llave {llave}."
    base = ["ssh", "-i", llave, "-p", str(int(s["puerto"])), "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
            f"{s['usuario']}@{s['host']}"]
    try:
        r = subprocess.run(base + ["true"], capture_output=True, text=True, timeout=20)
    except subprocess.TimeoutExpired:
        return False, "Tiempo de espera agotado al conectar."
    if r.returncode != 0:
        detalle = (r.stderr or "").strip().splitlines()[-1:] or ["sin detalle"]
        pista = (" Agrega la huella del servidor con ssh-keyscan o conectándote una vez a mano."
                 if "verification failed" in r.stderr or "known_hosts" in r.stderr else "")
        return False, f"No se pudo conectar: {detalle[0]}.{pista}"
    faltan = []
    for x in scripts:
        q = subprocess.run(base + ["sudo", "-n", "-l", f"/usr/local/sbin/{x}.py"],
                           capture_output=True, text=True, timeout=20)
        if q.returncode != 0:
            faltan.append(x)
    if faltan:
        return True, ("Conexión SSH correcta. Aún no está instalado o permitido por sudo: "
                      + ", ".join(f"{x}.py" for x in faltan) + " (ver despliegue/PASOS.md).")
    return True, "Conexión SSH correcta y sudo permite los scripts de resumen."


# ----------------------------------------------------------------- servidor web

class Asistente(BaseHTTPRequestHandler):
    token = ""
    terminado = None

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
        d = normalizar(datos)
        if url.path == "/api/validar":
            return self._responder(200, {"errores": validar(d, bool(env.get("EMAIL_PASSWORD"))),
                                         "avisos": advertir(d)})
        if url.path == "/api/probar-correo":
            password = d["correo"]["password"] or env.get("EMAIL_PASSWORD", "")
            errores = {k: v for k, v in validar(d, bool(password)).items()
                       if k.startswith(("correo.", "organizacion.admin_correo", "organizacion.remitente"))}
            if errores:
                return self._responder(200, {"ok": False, "mensaje": "Revisa los campos marcados.", "errores": errores})
            ok, msj = probar_correo(d, password)
            return self._responder(200, {"ok": ok, "mensaje": msj})
        if url.path == "/api/probar-ssh":
            clave = "agentes" if datos.get("cual") == "agentes" else "fw"
            errores = {k: v for k, v in validar(d, True).items() if k.startswith(f"wazuh.{clave}.")}
            if errores:
                return self._responder(200, {"ok": False, "mensaje": "Revisa los campos marcados.", "errores": errores})
            scripts = (["fw_resumen", "b_resumen"] if d["wazuh"]["mismo_servidor"] else
                       ["fw_resumen"] if clave == "fw" else ["b_resumen"])
            ok, msj = probar_ssh(d["wazuh"][clave], d["wazuh"]["llave"], scripts)
            return self._responder(200, {"ok": ok, "mensaje": msj})
        if url.path == "/api/generar":
            errores = validar(d, bool(env.get("EMAIL_PASSWORD")))
            if errores:
                return self._responder(200, {"ok": False, "errores": errores})
            archivos = generar(d, env)
            escritos = escribir(archivos, BASE, d.get("encabezado_png"))
            return self._responder(200, {"ok": True, "escritos": escritos, "avisos": advertir(d),
                                         "pasos": archivos["despliegue/PASOS.md"],
                                         "crontab": archivos["despliegue/crontab.txt"]})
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
</style></head><body>
<div class="app">
<aside>
  <div class="marca">
    <svg width="38" height="38" viewBox="0 0 38 38" aria-hidden="true"><rect width="38" height="38" rx="9" fill="#2563EB"/>
      <path d="M19 8l9 3.5v6.2c0 5.6-3.8 10.4-9 12.3-5.2-1.9-9-6.7-9-12.3v-6.2L19 8z" fill="none" stroke="#fff" stroke-width="2"/>
      <path d="M14.5 19.2l3.2 3.2 6-6.4" fill="none" stroke="#fff" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>
    <div><b>Resumidor Diario Wazuh</b><span>Asistente de configuración</span></div>
  </div>
  <ol class="pasos" id="menu"></ol>
  <div class="pie-lateral"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="flex-shrink:0;margin-top:1px"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 018 0v4"/></svg>
  <span>Conexión local (127.0.0.1). Nada se guarda hasta el último paso y los archivos existentes se respaldan.</span></div>
</aside>

<main>
<div class="progreso"><span id="txt-progreso">Paso 1 de 6</span><div class="barra"><i id="barra"></i></div></div>
<div class="tarjeta">

<!-- ============================================================ 1 -->
<section data-titulo="Organización" data-sub="Quién envía y administra">
<div class="cuerpo">
<h1>Organización</h1>
<p class="desc">Identifica a quien envía el informe. El nombre aparece en el pie del correo, en la portada del PDF y en la guía del operador.</p>
<div id="err-0"></div>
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
  <i class="info" tabindex="0">i<span class="tip">Personas o equipos que aparecen como responsables en la portada del PDF. Uno por línea.<span class="ej">Ej.:<br><b>Equipo SOC</b><br><b>Juan Soto</b></span></span></i></label>
  <textarea id="f-enc" name="organizacion.encargados" data-r="lista-texto" placeholder="Uno por línea"></textarea>
  <div class="msj"></div></div>
</div></div>
</section>

<!-- ============================================================ 2 -->
<section data-titulo="Correo" data-sub="Cuenta de envío y destinatarios">
<div class="cuerpo">
<h1>Correo de envío</h1>
<p class="desc">Cuenta desde la que sale el informe. Las credenciales se guardan solo en <code>.env</code>, con permisos 600, y nunca se suben a git. La conexión siempre va cifrada (STARTTLS).</p>
<div id="err-1"></div>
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
  <label class="et" for="f-pass"><span id="et-pass">Contraseña de aplicación</span> <span class="req" id="req-pass">*</span>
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

<!-- ============================================================ 3 -->
<section data-titulo="Servidores Wazuh" data-sub="Conexión SSH de solo lectura">
<div class="cuerpo">
<h1>Servidores Wazuh</h1>
<p class="desc">La herramienta se conecta por SSH con una llave y ejecuta solo dos scripts de lectura (<code>fw_resumen.py</code> y <code>b_resumen.py</code>). No modifica reglas, agentes ni índices.</p>
<div id="err-2"></div>
<label class="interruptor"><input type="checkbox" name="wazuh.mismo_servidor" id="f-mismo">
  <div><b>Firewall y agentes están en el mismo servidor Wazuh</b><span>Actívalo si los logs del FortiGate y los agentes de los servidores llegan a la misma instalación.</span></div></label>

<div class="bloque" id="bloque-fw">
<div class="bloque-tit"><b id="tit-fw">Wazuh que recibe los logs del firewall</b></div>
<div class="grid">
<div class="campo c8" data-campo="wazuh.fw.host">
  <label class="et">IP o nombre <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Dirección del servidor Wazuh (manager) que recibe el syslog del FortiGate.<span class="ej">Ej.: <b>192.0.2.20</b> o <b>wazuh-fw.empresa.com</b></span></span></i></label>
  <input type="text" name="wazuh.fw.host" data-r="req host" placeholder="192.0.2.20">
  <div class="msj"></div></div>
<div class="campo c4" data-campo="wazuh.fw.puerto">
  <label class="et">Puerto SSH <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Normalmente <b>22</b>. Cámbialo si el servidor usa otro puerto para SSH.</span></i></label>
  <input type="number" name="wazuh.fw.puerto" min="1" max="65535" data-r="req puerto" placeholder="22">
  <div class="msj"></div></div>
<div class="campo c6" data-campo="wazuh.fw.usuario">
  <label class="et">Usuario SSH <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Usuario dedicado sin privilegios. Solo podrá ejecutar el script de resumen vía <code>sudo</code>, sin argumentos. No uses <b>root</b>.<span class="ej">Ej.: <b>monitoreo</b></span></span></i></label>
  <input type="text" name="wazuh.fw.usuario" data-r="req usuario" placeholder="monitoreo">
  <div class="msj"></div></div>
<div class="campo c6" data-campo="wazuh.fw.servicios">
  <label class="et">Servicios a vigilar <span class="opc">(opcional)</span>
  <i class="info" tabindex="0">i<span class="tip">Servicios systemd que deben estar activos; si alguno cae, el informe lo avisa. Separados por coma.<span class="ej">Ej.: <b>wazuh-manager, wazuh-indexer</b></span></span></i></label>
  <input type="text" name="wazuh.fw.servicios" data-r="servicios" placeholder="wazuh-manager">
  <div class="msj"></div></div>
</div>
<div class="prueba"><button type="button" class="btn-sec" data-ssh="fw">
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M5 12h14M13 6l6 6-6 6"/></svg>
  Probar conexión</button><span class="nota">Conecta por SSH y revisa si <code>sudo</code> ya permite el script. No ejecuta nada.</span></div>
<div id="res-ssh-fw" class="resultado"></div>
</div>

<div class="bloque" id="bloque-agentes">
<div class="bloque-tit"><b>Wazuh de los agentes de servidores</b></div>
<div class="grid">
<div class="campo c8" data-campo="wazuh.agentes.host">
  <label class="et">IP o nombre <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Servidor Wazuh (manager) al que reportan los agentes instalados en tus servidores.<span class="ej">Ej.: <b>192.0.2.14</b></span></span></i></label>
  <input type="text" name="wazuh.agentes.host" data-r="req host" placeholder="192.0.2.14">
  <div class="msj"></div></div>
<div class="campo c4" data-campo="wazuh.agentes.puerto">
  <label class="et">Puerto SSH <span class="req">*</span></label>
  <input type="number" name="wazuh.agentes.puerto" min="1" max="65535" data-r="req puerto" placeholder="22">
  <div class="msj"></div></div>
<div class="campo c6" data-campo="wazuh.agentes.usuario">
  <label class="et">Usuario SSH <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Usuario dedicado sin privilegios, igual que en el otro servidor.<span class="ej">Ej.: <b>monitoreo</b></span></span></i></label>
  <input type="text" name="wazuh.agentes.usuario" data-r="req usuario" placeholder="monitoreo">
  <div class="msj"></div></div>
<div class="campo c6" data-campo="wazuh.agentes.servicios">
  <label class="et">Servicios a vigilar <span class="opc">(opcional)</span></label>
  <input type="text" name="wazuh.agentes.servicios" data-r="servicios" placeholder="wazuh-manager">
  <div class="msj"></div></div>
</div>
<div class="prueba"><button type="button" class="btn-sec" data-ssh="agentes">
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M5 12h14M13 6l6 6-6 6"/></svg>
  Probar conexión</button></div>
<div id="res-ssh-agentes" class="resultado"></div>
</div>

<div class="grid">
<div class="campo c8" data-campo="wazuh.llave">
  <label class="et" for="f-llave">Llave SSH privada (en este equipo) <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Ruta de la llave privada con la que el contenedor se conecta. Se monta en solo lectura. Su llave pública (<code>.pub</code>) debe estar en <code>authorized_keys</code> del usuario en cada servidor.<span class="ej">Crear una: <b>ssh-keygen -t ed25519 -f ~/.ssh/resumidor</b></span></span></i></label>
  <input type="text" id="f-llave" name="wazuh.llave" data-r="req ruta" placeholder="/home/usuario/.ssh/resumidor">
  <div class="msj"></div></div>
<div class="campo c4" data-campo="wazuh.agente_firewall">
  <label class="et" for="f-ag">ID del agente del firewall <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Agente de Wazuh que recibe el syslog del FortiGate. Se ve en el dashboard, en <b>Agents</b>, columna ID.<span class="ej">Ej.: <b>003</b> (si los logs llegan al manager directamente, suele ser <b>000</b>)</span></span></i></label>
  <input type="text" id="f-ag" name="wazuh.agente_firewall" maxlength="3" data-r="req agente" placeholder="003">
  <div class="msj"></div></div>
</div>
</div>
</section>

<!-- ============================================================ 4 -->
<section data-titulo="Redes" data-sub="Rangos de IP de la organización">
<div class="cuerpo">
<h1>Redes de la organización</h1>
<p class="desc">Con estos datos la herramienta distingue tus equipos de internet, y los servidores de los equipos de usuarios. Las redes van en formato CIDR, una por línea.</p>
<div id="err-3"></div>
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

<!-- ============================================================ 5 -->
<section data-titulo="Horario e informe" data-sub="Envío, contenido e IA">
<div class="cuerpo">
<h1>Horario e informe</h1>
<p class="desc">El cron prepara todo a las 06:00 y el correo sale a la hora indicada. Si falla la red, reintenta cada 15 minutos hasta la hora límite.</p>
<div id="err-4"></div>
<h3>Envío</h3>
<div class="grid">
<div class="campo c3" data-campo="programacion.hora_envio">
  <label class="et" for="f-he">Hora de envío <span class="req">*</span>
  <i class="info" tabindex="0">i<span class="tip">Hora local en que sale el correo. Debe ser 06:00 o más tarde, porque el informe se prepara a esa hora.<span class="ej">Ej.: <b>08:00</b>, al inicio de la jornada</span></span></i></label>
  <input type="time" id="f-he" name="programacion.hora_envio" data-r="req hora">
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
<h3>Análisis con IA local</h3>
<label class="interruptor"><input type="checkbox" name="informe.ia" id="f-ia"><div><b>Redactar hipótesis con un modelo local (Ollama)</b>
  <span>Corre dentro de Docker, sin salida a internet. Sus conclusiones se validan contra los datos antes de incluirse.</span></div></label>
<div class="grid" id="campo-modelo"><div class="campo c6" data-campo="informe.modelo">
  <label class="et" for="f-mod">Modelo
  <i class="info" tabindex="0">i<span class="tip">El modelo de 7B redacta mejor pero necesita unos 8 GB de RAM libres; el de 3B funciona con unos 4 GB.</span></i></label>
  <select id="f-mod" name="informe.modelo"><option value="qwen2.5:7b">qwen2.5:7b · recomendado · ~8 GB RAM</option>
  <option value="qwen2.5:3b">qwen2.5:3b · liviano · ~4 GB RAM</option></select>
  <div class="msj"></div></div></div>
<h3>Encabezado <span style="text-transform:none;letter-spacing:0;font-weight:400">(opcional)</span></h3>
<div class="campo" data-campo="encabezado">
  <div class="drop" id="drop" tabindex="0"><b>Arrastra aquí un PNG</b> o haz clic para elegirlo
  <div class="nota">Franja superior del correo y del PDF con el logo de la organización. Ideal: 1654 × 173 px, máximo 2 MB.</div>
  <img id="vista" class="oculto" alt="Vista previa del encabezado"></div>
  <input type="file" accept="image/png" id="archivo" class="oculto">
  <div class="msj"></div></div>
</div>
</section>

<!-- ============================================================ 6 -->
<section data-titulo="Revisar y guardar" data-sub="Confirmar y escribir archivos">
<div class="cuerpo">
<h1>Revisar y guardar</h1>
<p class="desc">Revisa los datos antes de guardar. Se escribirán <code>.env</code>, <code>config.yml</code> y la carpeta <code>despliegue/</code>, con los archivos para instalar en los servidores Wazuh y la línea del cron.</p>
<div id="err-5"></div>
<div id="panel-existe" class="panel panel-info oculto"><div class="ico">i</div><div>Ya existe una configuración y se cargaron sus valores. Al guardar se crea un respaldo <code>.bak-FECHA</code> de <code>.env</code> y <code>config.yml</code>.</div></div>
<div id="avisos"></div>
<div class="resumen-grid" id="resumen"></div>
<div style="height:14px"></div>
</div>
</section>

<!-- ============================================================ 7 -->
<section data-titulo="Listo" data-sub="Siguientes pasos">
<div class="cuerpo">
<div class="panel panel-ok"><div class="ico">✓</div><div><b>Configuración guardada.</b> Faltan los pasos en los servidores, que también quedaron en <code>despliegue/PASOS.md</code>.</div></div>
<b style="font-size:13px">Archivos escritos</b>
<div class="archivos" id="escritos"></div>
<div class="codigo"><button type="button" id="copiar-pasos">Copiar</button><pre id="pasos"></pre></div>
<div style="height:24px"></div>
</div>
</section>

<div class="acciones">
  <button type="button" class="btn-sec" id="atras">← Atrás</button>
  <span class="izq" id="ayuda-acciones"><span class="req">*</span> campo obligatorio</span>
  <button type="button" class="btn-pri" id="siguiente">Continuar →</button>
</div>
</div>
</main>
</div>

<script>
"use strict";
const TOKEN = "__TOKEN__";
const PRESETS = {gmail: ["smtp.gmail.com", 587], office365: ["smtp.office365.com", 587]};
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const secciones = $$("section");
const ULTIMO = secciones.length - 1;          // "Listo"
const REVISION = secciones.length - 2;
let paso = 0, maxVisitado = 0, hayPassword = false, encabezado = null;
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
const lista = v => v.split(/[\n,]/).map(x => x.trim()).filter(Boolean);
function ipv4(x){ const p = x.split("."); return p.length === 4 && p.every(n => /^\d{1,3}$/.test(n) && +n <= 255); }
function ip(x){ return ipv4(x) || (/^[0-9a-fA-F:]+$/.test(x) && x.includes(":")); }
function cidr(x){
  const [dir, pre, ...resto] = x.split("/");
  if (resto.length || !ip(dir)) return false;
  if (pre === undefined) return true;
  const max = dir.includes(":") ? 128 : 32;
  return /^\d{1,3}$/.test(pre) && +pre >= 1 && +pre <= max;
}
const REGLAS = {
  req: (v, el) => (el.type === "checkbox" || String(v).trim()) ? "" : "Este campo es obligatorio.",
  texto: v => !v || RE.texto.test(v.trim()) ? "" : "Hasta 80 caracteres, sin saltos de línea ni los signos < > \".",
  nombre: v => !v || v.trim().length >= 3 ? "" : "Escribe el nombre y apellido.",
  correo: v => !v || RE.correo.test(v.trim()) ? "" : "No es un correo válido (ej. nombre@empresa.com).",
  "correo-opc": v => !v.trim() || RE.correo.test(v.trim()) ? "" : "No es un correo válido.",
  correos: v => { const m = lista(v).filter(x => !RE.correo.test(x));
    return m.length ? "Correos no válidos: " + m.slice(0, 4).join(", ") : ""; },
  "lista-texto": v => v.split("\n").map(x => x.trim()).filter(Boolean).some(x => !RE.texto.test(x)) ? "Cada línea: hasta 80 caracteres, sin < > \"." : "",
  host: v => !v || RE.host.test(v.trim()) ? "" : "IP o nombre no válido (ej. 192.0.2.20 o servidor.empresa.com).",
  puerto: v => !v || (/^\d+$/.test(v) && +v >= 1 && +v <= 65535) ? "" : "Número entre 1 y 65535.",
  "puerto-smtp": v => !v ? "" : !(/^\d+$/.test(v) && +v >= 1 && +v <= 65535) ? "Número entre 1 y 65535." :
     +v === 465 ? "La app envía con STARTTLS: usa el puerto 587." : +v === 25 ? "El puerto 25 no garantiza cifrado: usa 587." : "",
  password: v => { if (/[\r\n]/.test(v)) return "Sin saltos de línea.";
    if (!v && !hayPassword) return "Falta la contraseña de aplicación.";
    if (v && v.replace(/ /g, "").length < 8) return "Demasiado corta para una contraseña de aplicación."; return ""; },
  usuario: v => !v ? "" : v.trim() === "root" ? "No uses root: crea un usuario dedicado (ej. monitoreo)." :
     RE.usuario.test(v.trim()) ? "" : "Minúsculas, números y _ . - (máx. 32, empieza con letra).",
  servicios: v => lista(v).some(x => !RE.servicio.test(x)) ? "Nombres de servicio separados por coma (ej. wazuh-manager)." : "",
  ruta: v => !v ? "" : /\.pub$/.test(v.trim()) ? "Esa es la llave pública: indica la privada (sin .pub)." :
     /^[\w.-]+$/.test(v.trim().split("/").pop()) ? "" : "Ruta no válida.",
  agente: v => !v || /^\d{3}$/.test(v.trim()) ? "" : "ID de 3 dígitos (ej. 003).",
  cidrs: v => { const m = lista(v).filter(x => !cidr(x));
    return m.length ? "No son redes válidas: " + m.slice(0, 3).join(", ") + " (formato 203.0.113.0/24)." : ""; },
  zonas: v => lista(v).some(x => !RE.zona.test(x)) ? "Solo letras, números y _ . - separados por coma." : "",
  ips: v => { const m = lista(v).filter(x => !ip(x)); return m.length ? "No son IP válidas: " + m.slice(0, 3).join(", ") : ""; },
  hora: v => !v || RE.hora.test(v) ? "" : "Formato HH:MM.",
  hasta: v => { const e = $("[name='programacion.hora_envio']").value; if (!v || !e || !RE.hora.test(v) || !RE.hora.test(e)) return "";
    const m = s => +s.slice(0, 2) * 60 + +s.slice(3); return m(v) - m(e) < 15 ? "Debe ser al menos 15 minutos después de la hora de envío." : ""; },
  zona: v => !v || /^[A-Za-z_]+(\/[A-Za-z0-9_+-]+)*$/.test(v.trim()) ? "" : "Formato IANA (ej. America/Santiago).",
  dias: v => v === "" || (/^\d+$/.test(v) && +v <= 3650) ? "" : "Número entre 0 y 3650.",
};
const ENVIO = v => v && RE.hora.test(v) && v < "06:00" ? "El informe se prepara a las 06:00: elige 06:00 o más tarde." : "";

// ------------------------------------------------------------------ utilidades de campos
function campoDe(nombre){ return $(`[data-campo='${nombre}']`); }
function etiqueta(c){ const l = $("label.et", c); return l ? l.childNodes[0].textContent.trim() : (c.dataset.campo === "encabezado" ? "Encabezado" : c.dataset.campo); }
function visible(el){ return !el.closest(".oculto"); }
function ponerError(c, msj){
  if (!c) return;
  c.classList.toggle("invalido", !!msj); c.classList.toggle("valido", !msj && c.dataset.tocado === "1");
  const m = $(".msj", c); if (m) m.textContent = msj || "";
}
function validarCampo(c){
  const el = $("[name]", c) || $("#archivo", c); if (!el || !el.dataset.r || !visible(c)) { ponerError(c, ""); return ""; }
  let msj = "";
  for (const r of el.dataset.r.split(" ")) { msj = REGLAS[r] ? REGLAS[r](el.value, el) : ""; if (msj) break; }
  if (!msj && el.name === "programacion.hora_envio") msj = ENVIO(el.value);
  if (!msj && el.name === "wazuh.agentes.host" && !$("#f-mismo").checked) {
    const fw = $("[name='wazuh.fw.host']").value.trim(), pf = $("[name='wazuh.fw.puerto']").value, pa = $("[name='wazuh.agentes.puerto']").value;
    if (fw && fw === el.value.trim() && pf === pa) msj = "Es el mismo servidor que el del firewall: activa “están en el mismo servidor”.";
  }
  ponerError(c, msj); return msj;
}
function camposPaso(i){ return $$("[data-campo]", secciones[i]).filter(visible); }

function panelErrores(i, errores){
  const caja = $("#err-" + i); if (!caja) return;
  if (!errores.length) { caja.innerHTML = ""; return; }
  caja.innerHTML = "";
  const p = document.createElement("div"); p.className = "panel panel-mal"; p.setAttribute("role", "alert");
  p.innerHTML = `<div class="ico">!</div><div><b>${errores.length === 1 ? "Falta corregir 1 campo" : `Faltan corregir ${errores.length} campos`} para continuar:</b><ul></ul></div>`;
  const ul = $("ul", p);
  errores.forEach(([c, msj]) => { const li = document.createElement("li"); const a = document.createElement("a");
    a.textContent = etiqueta(c); a.onclick = () => { const el = $("input,textarea,select,.drop", c); el && el.focus(); c.scrollIntoView({block: "center", behavior: "smooth"}); };
    li.append(a, document.createTextNode(" — " + msj)); ul.appendChild(li); });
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
function rellenar(d){
  $$("[name]").forEach(el => { const v = obtener(d, el.name); if (v === undefined) return;
    if (el.type === "checkbox") el.checked = !!v;
    else if (Array.isArray(v)) el.value = el.tagName === "TEXTAREA" ? v.join("\n") : v.join(", ");
    else el.value = v ?? ""; });
  const s = $("[name='correo.smtp_server']").value;
  $$("#presets .chip").forEach(b => b.classList.toggle("sel", b.dataset.preset === (s.includes("gmail") ? "gmail" : s.includes("office365") ? "office365" : "otro")));
  actualizarVisibilidad();
}
function recoger(){
  const d = {};
  $$("[name]").forEach(el => poner(d, el.name, el.type === "checkbox" ? el.checked : el.value));
  if (encabezado) d.encabezado_png = encabezado;
  const admin = (d.organizacion.admin_correo || "").trim();
  const dest = lista(d.correo.destinatarios);
  if (admin && !dest.includes(admin)) dest.unshift(admin);
  d.correo.destinatarios = dest;
  return d;
}
function api(ruta, cuerpo){
  return fetch(ruta, {method: cuerpo ? "POST" : "GET", headers: {"X-Token": TOKEN, "Content-Type": "application/json"},
                      body: cuerpo ? JSON.stringify(cuerpo) : undefined})
    .then(r => { if (!r.ok) throw new Error("respuesta " + r.status); return r.json(); });
}

// ------------------------------------------------------------------ navegación
const menu = $("#menu");
secciones.forEach((s, i) => {
  const li = document.createElement("li");
  li.innerHTML = `<div class="num">${i + 1}</div><div><div class="t"></div><div class="s"></div></div>`;
  $(".t", li).textContent = s.dataset.titulo; $(".s", li).textContent = s.dataset.sub;
  li.onclick = () => { if (i <= maxVisitado && i !== ULTIMO) ir(i); };
  li.title = "";
  menu.appendChild(li);
});
function pintarMenu(){
  [...menu.children].forEach((li, i) => {
    li.className = i === paso ? "activo" : conError.has(i) ? "error" : i < maxVisitado || (i <= maxVisitado && i < paso) ? "hecho" : i > maxVisitado ? "bloqueado" : "";
    li.title = i > maxVisitado ? "Completa los pasos anteriores" : "";
    $(".num", li).textContent = li.className === "hecho" ? "✓" : li.className === "error" ? "!" : i + 1;
  });
  const total = REVISION + 1;
  $("#txt-progreso").textContent = paso === ULTIMO ? "Completado" : `Paso ${paso + 1} de ${total}`;
  $("#barra").style.width = (paso === ULTIMO ? 100 : (paso / total) * 100 + 4) + "%";
}
function ir(n){
  if (n < 0 || n > ULTIMO) return;
  paso = n; maxVisitado = Math.max(maxVisitado, n);
  secciones.forEach((s, i) => s.classList.toggle("oculto", i !== n));
  $("#atras").style.visibility = n === 0 || n === ULTIMO ? "hidden" : "visible";
  $("#siguiente").classList.toggle("oculto", n === ULTIMO);
  $("#ayuda-acciones").classList.toggle("oculto", n >= REVISION);
  $("#siguiente").textContent = n === REVISION ? "Guardar configuración" : "Continuar →";
  if (n === REVISION) revisar();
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

// ------------------------------------------------------------------ revisión
function tarjeta(titulo, paso_, filas){
  const card = document.createElement("div"); card.className = "rcard";
  card.innerHTML = `<div class="rcard-tit"><b></b><button type="button" class="btn-fan">Editar</button></div><dl></dl>`;
  $("b", card).textContent = titulo; $("button", card).onclick = () => ir(paso_);
  const dl = $("dl", card);
  filas.forEach(([t, v]) => { const dt = document.createElement("dt"); dt.textContent = t; const dd = document.createElement("dd");
    if (v === null) { dd.textContent = "falta"; dd.className = "falta"; } else dd.textContent = v; dl.append(dt, dd); });
  return card;
}
async function revisar(){
  const d = recoger(), w = d.wazuh, cont = $("#resumen"); cont.innerHTML = "";
  const o = d.organizacion, c = d.correo, r = d.red, p = d.programacion, inf = d.informe;
  const v = x => (x && String(x).trim()) ? x : null;
  cont.append(
    tarjeta("Organización", 0, [["Nombre", v(o.institucion)], ["Remitente", v(o.remitente)],
      ["Administrador", o.admin_nombre ? `${o.admin_nombre} · ${o.admin_correo}` : null], ["Encargados", o.encargados.split("\n").map(x => x.trim()).filter(Boolean).join(", ") || "—"]]),
    tarjeta("Correo", 1, [["Servidor", c.smtp_server ? `${c.smtp_server}:${c.smtp_port} · STARTTLS` : null], ["Cuenta", v(c.usuario)],
      ["Contraseña", c.password ? "nueva" : hayPassword ? "se mantiene la actual" : null], ["Destinatarios", c.destinatarios.join(", ") || null]]),
    tarjeta("Servidores Wazuh", 2, [[w.mismo_servidor ? "Servidor" : "Firewall", w.fw.host ? `${w.fw.usuario}@${w.fw.host}:${w.fw.puerto}` : null],
      ...(w.mismo_servidor ? [] : [["Agentes", w.agentes.host ? `${w.agentes.usuario}@${w.agentes.host}:${w.agentes.puerto}` : null]]),
      ["Llave", v(w.llave)], ["Agente firewall", v(w.agente_firewall)]]),
    tarjeta("Redes", 3, [["Propias", lista(r.redes_propias).join(", ") || null], ["Usuarios", lista(r.redes_usuarios).join(", ") || "ninguna"],
      ["Interfaces", lista(r.zonas_servidores).join(", ") || null], ["Ignoradas (40112)", lista(r.ips_ignorar_40112).join(", ") || "—"]]),
    tarjeta("Horario", 4, [["Envío", p.hora_envio ? `${p.hora_envio} (reintenta hasta ${p.hasta})` : null], ["Zona horaria", v(p.zona_horaria)]]),
    tarjeta("Informe", 4, [["Adjuntos", [inf.pdf && "PDF", inf.guia_operador && "guía del operador"].filter(Boolean).join(" y ") || "ninguno"],
      ["Retención", inf.retencion_dias === "0" ? "sin límite" : `${inf.retencion_dias} días`], ["IA local", inf.ia ? inf.modelo : "desactivada"],
      ["Encabezado", encabezado ? "personalizado" : "genérico"]]));
  const caja = $("#avisos"); caja.innerHTML = "";
  try {
    const res = await api("/api/validar", d);
    const errores = res.errores || {};
    if (Object.keys(errores).length) {
      const pasos = aplicarErroresServidor(errores); pintarMenu();
      const p_ = document.createElement("div"); p_.className = "panel panel-mal";
      p_.innerHTML = `<div class="ico">!</div><div><b>No se puede guardar todavía.</b> Hay datos por corregir en: <span></span></div>`;
      const sp = $("span", p_);
      pasos.forEach((i, k) => { const a = document.createElement("a"); a.textContent = secciones[i].dataset.titulo; a.onclick = () => ir(i);
        sp.append(a); if (k < pasos.length - 1) sp.append(", "); });
      caja.appendChild(p_);
    }
    if ((res.avisos || []).length) {
      const p_ = document.createElement("div"); p_.className = "panel panel-aviso";
      p_.innerHTML = `<div class="ico">!</div><div><b>Conviene revisar (no impide guardar):</b><ul></ul></div>`;
      res.avisos.forEach(([campo, msj]) => { const li = document.createElement("li"); li.textContent = msj; $("ul", p_).appendChild(li);
        const cc = campoDe(campo); if (cc && !$(".msj-aviso", cc)) { const m = document.createElement("div"); m.className = "msj-aviso"; m.textContent = msj; cc.appendChild(m); } });
      caja.appendChild(p_);
    }
  } catch (e) { caja.innerHTML = `<div class="panel panel-mal"><div class="ico">!</div><div>No se pudo validar: ${e.message}</div></div>`; }
}
async function guardar(btn){
  btn.disabled = true;
  try {
    const r = await api("/api/generar", recoger());
    if (!r.ok) { await revisar(); return; }
    const esc = $("#escritos"); esc.innerHTML = "";
    r.escritos.forEach(x => { const s = document.createElement("span"); s.textContent = x; esc.appendChild(s); });
    $("#pasos").textContent = r.pasos;
    maxVisitado = ULTIMO; ir(ULTIMO);
    [...menu.children].forEach(li => { li.className = "hecho"; $(".num", li).textContent = "✓"; });
  } catch (e) { $("#avisos").innerHTML = `<div class="panel panel-mal"><div class="ico">!</div><div>Error al guardar: ${e.message}</div></div>`; }
  finally { btn.disabled = false; }
}

// ------------------------------------------------------------------ pruebas en vivo
function resultado(destino, ok, msj){
  const caja = $("#" + destino);
  caja.innerHTML = `<div class="panel ${ok === null ? "panel-info" : ok ? "panel-ok" : "panel-mal"}"><div class="ico">${ok === null ? "…" : ok ? "✓" : "!"}</div><div></div></div>`;
  $(".panel > div:last-child", caja).textContent = msj;
}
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
$$("[data-ssh]").forEach(b => b.onclick = e => { const cual = b.dataset.ssh, d = recoger(); d.cual = cual;
  probar(e.currentTarget, "/api/probar-ssh", d, "res-ssh-" + cual, [`wazuh.${cual}.host`, `wazuh.${cual}.usuario`, `wazuh.${cual}.puerto`, "wazuh.llave"]); });

// ------------------------------------------------------------------ eventos
function actualizarVisibilidad(){
  const m = $("#f-mismo").checked;
  $("#bloque-agentes").classList.toggle("oculto", m);
  $("#tit-fw").textContent = m ? "Servidor Wazuh (firewall y agentes)" : "Wazuh que recibe los logs del firewall";
  $("#campo-modelo").classList.toggle("oculto", !$("#f-ia").checked);
}
$("#f-mismo").onchange = actualizarVisibilidad; $("#f-ia").onchange = actualizarVisibilidad;
$$("#presets .chip").forEach(b => b.onclick = () => {
  $$("#presets .chip").forEach(x => x.classList.toggle("sel", x === b));
  const p = PRESETS[b.dataset.preset];
  if (p) { $("[name='correo.smtp_server']").value = p[0]; $("[name='correo.smtp_port']").value = p[1]; }
  else { $("[name='correo.smtp_server']").value = ""; $("[name='correo.smtp_server']").focus(); }
  ["correo.smtp_server", "correo.smtp_port"].forEach(n => { const c = campoDe(n); if (c.dataset.tocado) validarCampo(c); });
});
$$("[data-campo]").forEach(c => {
  const el = $("input[name],textarea[name],select[name]", c); if (!el) return;
  el.addEventListener("blur", () => { if (el.value !== "" || c.dataset.tocado) { c.dataset.tocado = "1"; validarCampo(c); } });
  el.addEventListener("input", () => { $$(".msj-aviso", c).forEach(x => x.remove());
    if (c.dataset.tocado) { validarCampo(c); const errs = camposPaso(paso).filter(x => x.classList.contains("invalido"));
      if (!errs.length) { panelErrores(paso, []); conError.delete(paso); pintarMenu(); } } });
});
$("[name='programacion.hora_envio']").addEventListener("input", () => { const c = campoDe("programacion.hasta"); if (c.dataset.tocado) validarCampo(c); });
// encabezado: clic o arrastrar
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
$("#copiar-pasos").onclick = e => { navigator.clipboard.writeText($("#pasos").textContent).then(() => { e.target.textContent = "Copiado"; setTimeout(() => e.target.textContent = "Copiar", 1500); }); };
$("#atras").onclick = () => ir(paso - 1);
$("#siguiente").onclick = siguiente;
document.addEventListener("keydown", e => { if (e.key === "Enter" && e.target.tagName === "INPUT" && e.target.type !== "checkbox") { e.preventDefault(); siguiente(); } });

// ------------------------------------------------------------------ inicio
api("/api/estado").then(d => {
  hayPassword = !!d.hay_password; rellenar(d);
  if (hayPassword) { $("#f-pass").placeholder = "•••••••• (se mantiene la actual)"; $("#req-pass").classList.add("oculto"); }
  if (d.correo.usuario || (d.correo.destinatarios || []).length) $("#panel-existe").classList.remove("oculto");
  const h = location.hash.slice(1), n = parseInt(h, 10);   // #3 abre el paso 3; #3v además muestra la validación
  if (n >= 1 && n <= REVISION + 1) { maxVisitado = n - 1; ir(n - 1); if (h.endsWith("v")) revisarPaso(n - 1, true), pintarMenu(); }
  else ir(0);
}).catch(e => { document.body.innerHTML = `<p style="padding:40px;font-family:sans-serif">No se pudo cargar el asistente: ${e.message}</p>`; });
</script>
</body></html>
"""

if __name__ == "__main__":
    main()
