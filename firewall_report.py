"""Resumen diario del firewall (Cluster C) para el correo de monitoreo.

Ejecuta /usr/local/sbin/fw_resumen.py en el clúster Wazuh del firewall vía SSH + `sudo -n` y convierte
el JSON en una sección HTML. Todo texto que viene de los logs se escapa: URLs,
hostnames y firmas pueden venir de un atacante.
"""
import json
import logging
from typing import Optional

from ssh_client import SSHClient

COMANDO = "sudo -n /usr/local/sbin/fw_resumen.py"
class FirewallReport:
    """Obtiene y presenta el resumen de fw_resumen.py."""

    def __init__(self, server: dict, command: str = COMANDO, timeout: int = 180):
        self.server = server
        self.command = command
        self.timeout = timeout
        self.logger = logging.getLogger("monitor")

    def fetch(self) -> dict:
        """Devuelve el resumen, o {"error": "..."} si no se pudo obtener."""
        s = self.server
        ssh = SSHClient(s["host"], s["user"], s.get("ssh_key_path", "~/.ssh/id_rsa"),
                        s.get("port", 22), self.timeout)
        if not ssh.connect():
            return {"error": f"No se pudo conectar por SSH a {s['host']}"}
        try:
            salida = ssh.execute_command(self.command)
        finally:
            ssh.close()
        return self.parse(salida)

    @staticmethod
    def parse(salida: Optional[str]) -> dict:
        if not salida:
            return {"error": "fw_resumen.py no devolvió datos (¿instalado y con sudoers?)"}
        try:
            datos = json.loads(salida.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return {"error": "La salida de fw_resumen.py no es JSON válido"}
        if not isinstance(datos, dict):
            return {"error": "La salida de fw_resumen.py no tiene el formato esperado"}
        return datos

    @staticmethod
    def has_findings(resumen: Optional[dict]) -> bool:
        if not resumen:
            return False
        if resumen.get("error"):
            return True
        if resumen.get("casos") or resumen.get("lateral"):
            return True
        if any(p.get("dias_seguidos", 0) >= 2 for p in resumen.get("persistentes", [])):
            return True
        return not resumen.get("salud", {}).get("ok", True)

    @staticmethod
    def to_html(resumen: Optional[dict], max_casos: int = 40) -> str:
        """Sección HTML del firewall con el estilo del informe (ver informe.py)."""
        import informe
        return informe.seccion_firewall(resumen, max_casos)
