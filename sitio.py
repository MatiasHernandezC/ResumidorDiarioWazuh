"""Datos propios de la organización que despliega la herramienta.

Se leen de la sección `sitio:` de config.yml (la genera `configurar.py`). Todo tiene un valor por
defecto, así que un config.yml sin esa sección sigue funcionando igual que antes.

    sitio:
      institucion: Unidad de Monitoreo y Ciberseguridad   # pie del correo, PDF y guía
      remitente: Monitor SIEM                             # nombre visible del remitente
      redes_usuarios: [10.0.0.0/8]                        # WiFi/VPN: se informan aparte
      agente_firewall: "003"                              # agente Wazuh que recibe el FortiGate
      zona_horaria: America/Santiago                      # para las consultas de la guía
      grupo_accionable: fw_accionable                     # grupo de reglas del firewall "accionable"
      patrones_desactivados: []                           # p. ej. [P8]
"""
import ipaddress
from functools import lru_cache

INSTITUCION = "Unidad de Monitoreo y Ciberseguridad"
REMITENTE = "Monitor SIEM"
AGENTE_FW = "003"
ZONA_HORARIA = "America/Santiago"
REDES_USUARIOS = (ipaddress.ip_network("10.0.0.0/8"),)


def _redes(valores) -> tuple:
    redes = []
    for v in valores or []:
        try:
            redes.append(ipaddress.ip_network(str(v).strip(), strict=False))
        except ValueError:
            continue
    return tuple(redes)


def aplicar(config: dict) -> None:
    """Carga la sección `sitio` de la configuración en los módulos que la usan."""
    global INSTITUCION, REMITENTE, AGENTE_FW, ZONA_HORARIA, REDES_USUARIOS
    s = (config or {}).get("sitio") or {}
    INSTITUCION = str(s.get("institucion") or INSTITUCION)
    REMITENTE = str(s.get("remitente") or REMITENTE)
    AGENTE_FW = str(s.get("agente_firewall") or AGENTE_FW)
    ZONA_HORARIA = str(s.get("zona_horaria") or ZONA_HORARIA)
    if "redes_usuarios" in s:
        REDES_USUARIOS = _redes(s.get("redes_usuarios"))
    es_usuario.cache_clear()

    import cruce
    import informe
    import operador
    informe.PIE_INSTITUCION = INSTITUCION
    operador.AGENTE_FW = AGENTE_FW
    operador.ZONA_HORARIA = ZONA_HORARIA
    operador.GRUPO_ACCIONABLE = str(s.get("grupo_accionable") or "fw_accionable")
    cruce.DESACTIVADOS = {str(x) for x in s.get("patrones_desactivados") or []}


@lru_cache(maxsize=65536)
def es_usuario(ip: str) -> bool:
    """IP de equipos de usuarios (WiFi/VPN), que el informe separa de los servidores."""
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return any(a in r for r in REDES_USUARIOS)
