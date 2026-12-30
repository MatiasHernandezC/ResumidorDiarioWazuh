#!/usr/bin/env python3
"""
Server Health Monitor - SSH-based monitoring tool for Linux servers.

This tool connects to multiple Linux servers via SSH and monitors their health,
sending alerts via email when issues are detected.
"""

import warnings
# paramiko aún referencia TripleDES; la advertencia de cryptography no afecta el funcionamiento
warnings.filterwarnings("ignore", message=".*TripleDES.*")

import logging  # noqa: E402
import time  # noqa: E402
import signal  # noqa: E402
import schedule
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Optional

from config import Config
from ssh_client import SSHClient
from checks import HealthChecker
from notifier import Notifier
from firewall_report import FirewallReport
import nodos
import cruce
import excepciones
import historial
import salud
from state import AlertState
from database import Database
from utils import setup_logging, format_alert_timestamp


class ServerMonitor:
    """Main monitoring orchestrator."""

    def __init__(self, config_file: str = "config.yml"):
        """
        Initialize server monitor.

        Args:
            config_file: Path to configuration file
        """
        self.config = Config(config_file)

        if not self.config.validate():
            raise ValueError("Invalid configuration")

        logging_config = self.config.get_logging_config()
        self.logger = setup_logging(
            logging_config.get("log_file", "logs/monitor.log"),
            logging_config.get("level", "INFO"),
            logging_config.get("max_file_size_mb", 100) * 1024 * 1024,
            logging_config.get("backup_count", 5),
        )

        self.alert_state = AlertState()

        db_config = self.config.get_database_config()
        if db_config.get("enabled", True):
            self.database = Database(db_config.get("path", "database/monitor.db"))
        else:
            self.database = None

        self.notifier = Notifier(self.config._config, self.alert_state)

        self.running = True
        self.logger.info("ServerMonitor initialized")

    def run_once(self) -> None:
        """Execute a single monitoring cycle."""
        self.logger.info("Starting monitoring cycle")
        start_time = time.time()

        servers = self.config.get_servers()
        thresholds = self.config.get_thresholds()
        all_statuses = []

        with ThreadPoolExecutor(max_workers=len(servers)) as executor:
            futures = {
                executor.submit(self._monitor_server, server, thresholds): server["name"]
                for server in servers
            }

            for future in as_completed(futures):
                server_name = futures[future]
                try:
                    status = future.result()
                    if status:
                        all_statuses.append(status)
                except Exception as e:
                    self.logger.error(f"Error monitoring {server_name}: {e}")

        elapsed = time.time() - start_time
        self.logger.info(f"Monitoring cycle completed in {elapsed:.2f}s")

        firewall_summary = self._resumen_remoto(
            "firewall_report", "WazuhC", "sudo -n /usr/local/sbin/fw_resumen.py")
        agentes_summary = self._resumen_remoto(
            "agent_report", "WazuhB", "sudo -n /usr/local/sbin/b_resumen.py")
        cruce_summary = None
        if firewall_summary is not None and agentes_summary is not None:
            cruce_summary = self._cruzar(firewall_summary, agentes_summary, guardar_historial=True)
            if not cruce_summary.get("error"):
                cob = cruce_summary["cobertura"]
                self.logger.info(
                    f"Cruce: {len(cruce_summary['servidores'])} servidores, "
                    f"{cruce_summary['con_patron']} con patrón; cobertura {cob['porcentaje']} %"
                )

        if all_statuses or firewall_summary:
            self.notifier.send_consolidated_report(all_statuses, thresholds, firewall_summary,
                                                   cruce_summary)

    def _resumen_remoto(self, clave: str, servidor_defecto: str, comando_defecto: str) -> Optional[dict]:
        """Ejecuta un script de resumen (fw_resumen.py / b_resumen.py) por SSH, si está habilitado."""
        cfg = self.config.get(clave, {}) or {}
        if not cfg.get("enabled", False):
            return None
        # "servers" (lista) = varios nodos del mismo clúster; solo para el resumen de agentes
        nombres = cfg.get("servers") if clave == "agent_report" and cfg.get("servers") else \
            [cfg.get("server", servidor_defecto)]
        partes = []
        for nombre in nombres:
            server = next((s for s in self.config.get_servers() if s.get("name") == nombre), None)
            if server is None:
                partes.append((nombre, {"error": f"{clave}: '{nombre}' no está en servers"}))
                continue
            try:
                parte = FirewallReport(server, cfg.get("command", comando_defecto),
                                       cfg.get("timeout", 180)).fetch()
            except Exception as e:
                self.logger.error(f"Error obteniendo {clave} de {nombre}: {e}")
                parte = {"error": str(e)}
            partes.append((nombre, parte))
        if len(partes) == 1:
            resumen = partes[0][1]
        else:
            resumen = nodos.combinar_agentes(partes)
            self.logger.info(f"{clave}: {len(resumen.get('nodos', []))} de {len(partes)} nodos respondieron")
        if resumen.get("error"):
            self.logger.error(f"{clave}: {resumen['error']}")
        elif clave == "firewall_report":
            self.logger.info(
                f"Resumen del firewall: {resumen.get('accionables', 0)} accionables, "
                f"{len(resumen.get('casos', []))} casos"
            )
        else:
            self.logger.info(
                f"Resumen de agentes: {resumen.get('relevantes', 0)} alertas relevantes en "
                f"{len(resumen.get('agentes', {}))} IPs"
            )
        return resumen

    def _monitor_server(self, server_config: dict, thresholds: dict) -> Optional:
        """
        Monitor a single server.

        Args:
            server_config: Server configuration dictionary
            thresholds: Threshold values

        Returns:
            HealthStatus object or None if connection failed
        """
        server_name = server_config.get("name")
        host = server_config.get("host")
        user = server_config.get("user")
        ssh_key = server_config.get("ssh_key_path", "~/.ssh/id_rsa")
        port = server_config.get("port", 22)
        timeout = server_config.get("timeout", 10)
        services = server_config.get("services", [])

        ssh_client = SSHClient(host, user, ssh_key, port, timeout)

        if not ssh_client.connect():
            from checks import HealthStatus
            status = HealthStatus(
                server_name=server_name,
                host=host,
                reachable=False,
                error_message="Failed to connect via SSH"
            )
            self.logger.error(f"Could not connect to {server_name} ({host})")
            return status

        try:
            checker = HealthChecker(ssh_client, server_name, host)
            status = checker.check_all(services)

            if self.database:
                self.database.record_health_check(status)

            if status.reachable:
                self._export_json(status)

            return status

        finally:
            ssh_client.close()

    def _export_json(self, status) -> None:
        """Export health status to JSON file (optional)."""
        try:
            export_config = self.config.get("export", {})
            if not export_config.get("json_enabled", False):
                return

            export_path = Path(export_config.get("json_path", "exports/"))
            export_path.mkdir(parents=True, exist_ok=True)

            data = {
                "timestamp": datetime.now().isoformat(),
                "server_name": status.server_name,
                "host": status.host,
                "reachable": status.reachable,
                "memory_percentage": status.memory_percentage,
                "disk_percentage": status.disk_percentage,
                "load_average": status.load_average,
                "uptime_minutes": status.uptime_minutes,
                "os_release": status.os_release,
                "services_status": status.services_status,
            }

            file_path = export_path / f"{status.server_name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            with open(file_path, "w") as f:
                json.dump(data, f, indent=2)

        except Exception as e:
            self.logger.error(f"Failed to export JSON: {e}")

    def schedule_monitoring(self) -> None:
        """Schedule monitoring to run at regular intervals."""
        schedule_config = self.config.get_schedule()
        interval = schedule_config.get("interval_minutes", 5)

        schedule.every(interval).minutes.do(self.run_once)

        self.logger.info(f"Monitoring scheduled every {interval} minutes")

        while self.running:
            try:
                schedule.run_pending()
                time.sleep(1)
            except KeyboardInterrupt:
                self.logger.info("Monitoring stopped by user")
                self.running = False
            except Exception as e:
                self.logger.error(f"Error in scheduling loop: {e}")
                time.sleep(5)

    def _cruzar(self, fw: dict, b: dict, guardar_historial: bool = False) -> dict:
        """Cruce aplicando antes el archivo de excepciones (falsos positivos conocidos).
        Con guardar_historial, registra las señales del día y adjunta su evolución."""
        ruta = (self.config.get("excepciones", {}) or {}).get("archivo", "excepciones.yml")
        db = (self.config.get("database", {}) or {}).get("path", "database/monitor.db")
        despues = None
        if guardar_historial:
            despues = lambda f, b_, c: historial.actualizar(db, f, b_, c)  # noqa: E731
        c = excepciones.cruzar_con_excepciones(cruce, fw, b, ruta, despues=despues)
        c["salud"] = salud.resumir(b, db, guardar=guardar_historial)
        c["avisos_datos"] = salud.calidad_datos(b, fw)
        for a in c["avisos_datos"]:
            self.logger.warning(f"Datos incompletos: {a}")
        s = c["salud"]
        self.logger.info(f"Salud: {len(s['problemas'])} problemas "
                         f"({sum(1 for x in s['problemas'] if x.get('seguidos', 1) == 1)} nuevos); "
                         f"{s.get('desconectados_total')} agentes no activos en total")
        return c

    def probar_cruce(self) -> None:
        """Calcula el cruce con los datos reales y lo imprime. No envía correo ni llama a la IA."""
        fw = self._resumen_remoto("firewall_report", "WazuhC", "sudo -n /usr/local/sbin/fw_resumen.py")
        b = self._resumen_remoto("agent_report", "WazuhB", "sudo -n /usr/local/sbin/b_resumen.py")
        if fw is None or b is None:
            print("No se pudo obtener uno de los resúmenes (ver log).")
            return
        c = self._cruzar(fw, b)
        x = c.get("excepciones", {})
        print(f"Excepciones: {len(x.get('activas', []))} activas, {len(x.get('vencidas', []))} vencidas, "
              f"{len(x.get('errores', []))} con error")
        for f in x.get("activas", []):
            print(f"   {f['id']}: {f['suprimidos']} eventos suprimidos")
        for m in x.get("errores", []):
            print(f"   ERROR {m}")
        if c.get("error"):
            print("Cruce con error:", c["error"])
            return
        cuenta = {}
        for s in c["servidores"]:
            for p in s["patrones"]:
                clave = (p["id"], "fuerte" if s["fuerte"] else "débil")
                cuenta[clave] = cuenta.get(clave, 0) + 1
        print(f"Servidores en el cruce: {len(c['servidores'])} | fuertes: {c['con_patron']} | "
              f"débiles: {c['senal_debil']} | cobertura: {c['cobertura']['porcentaje']} %")
        print("Patrones:", ", ".join(f"{k[0]} {k[1]}={v}" for k, v in sorted(cuenta.items())) or "ninguno")
        for s in c["servidores"]:
            if not s["fuerte"]:
                continue
            print(f"\nFUERTE {s['ip']} {', '.join(s['nombres'])} -> {', '.join(p['id'] for p in s['patrones'])}")
            for p in s["patrones"]:
                for e in p["evidencia_fw"]:
                    print(f"   firewall: {e['tema']} n={e['n']} accionables={e['acc']} ej={e.get('ejemplos', [])[:2]}")
                for e in p["evidencia_b"][:3]:
                    print(f"   agente:   regla {e['regla']} ({e['cat']}) n={e['n']} ej={e.get('ejemplos', [])[:1]}")

    def run_once_cli(self) -> None:
        """Run monitoring once and exit (for cron jobs)."""
        try:
            self.run_once()
            self.logger.info("Single monitoring cycle completed successfully")
        except Exception as e:
            self.logger.error(f"Error in single monitoring cycle: {e}")
            raise

    def generate_report(self, server_name: str = None) -> str:
        """
        Generate a monitoring report.

        Args:
            server_name: Optional server name for specific report

        Returns:
            Report as string
        """
        if not self.database:
            return "Database not enabled"

        lines = [
            f"=== Server Monitoring Report ===",
            f"Generated: {format_alert_timestamp()}",
            "",
        ]

        if server_name:
            servers = [server_name]
        else:
            servers = [s["name"] for s in self.config.get_servers()]

        for srv in servers:
            stats = self.database.get_server_statistics(srv, hours=24)
            if stats:
                lines.append(f"Server: {srv}")
                lines.append(
                    f"  Checks: {stats.get('check_count', 0)} in last 24h"
                )
                lines.append(
                    f"  Avg Memory: {stats.get('avg_memory', 0):.1f}% "
                    f"(Max: {stats.get('max_memory', 0):.1f}%)"
                )
                lines.append(
                    f"  Avg Disk: {stats.get('avg_disk', 0):.1f}% "
                    f"(Max: {stats.get('max_disk', 0):.1f}%)"
                )
                lines.append("")

        recent_alerts = self.database.get_recent_alerts(server_name, hours=24)
        if recent_alerts:
            lines.append("Recent Alerts (24h):")
            for alert in recent_alerts[:10]:
                lines.append(
                    f"  [{alert['timestamp']}] {alert['server_name']}: "
                    f"{alert['alert_type']} ({alert['severity']})"
                )

        return "\n".join(lines)


def main():
    """Main entry point."""
    import argparse

    parser = argparse.ArgumentParser(
        description="SSH-based Linux Server Health Monitor"
    )
    parser.add_argument(
        "--config",
        default="config.yml",
        help="Path to configuration file (default: config.yml)",
    )
    parser.add_argument(
        "--run-once",
        action="store_true",
        help="Run monitoring once and exit (for cron jobs)",
    )
    parser.add_argument(
        "--report",
        action="store_true",
        help="Generate and print monitoring report",
    )
    parser.add_argument(
        "--probar-cruce",
        action="store_true",
        help="Calcula el cruce con datos reales y lo imprime (sin correo ni IA)",
    )
    parser.add_argument(
        "--semanal",
        action="store_true",
        help="Envía el resumen semanal desde el historial local",
    )
    parser.add_argument(
        "--fin",
        help="Último día del resumen semanal (AAAA-MM-DD); por defecto, el último del historial",
    )
    parser.add_argument(
        "--server",
        help="Specific server name for report",
    )

    args = parser.parse_args()

    try:
        monitor = ServerMonitor(args.config)

        if args.semanal:
            db = (monitor.config.get("database", {}) or {}).get("path", "database/monitor.db")
            if not monitor.notifier.send_weekly_report(db, args.fin):
                exit(1)
        elif args.probar_cruce:
            monitor.probar_cruce()
        elif args.report:
            report = monitor.generate_report(args.server)
            print(report)
        elif args.run_once:
            monitor.run_once_cli()
        else:
            monitor.schedule_monitoring()

    except KeyboardInterrupt:
        print("\nMonitoring stopped")
    except Exception as e:
        print(f"Error: {e}")
        exit(1)


if __name__ == "__main__":
    main()
