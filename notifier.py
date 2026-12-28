import logging
import smtplib
import json
import requests
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.image import MIMEImage
from email.mime.application import MIMEApplication
from typing import Optional, List
from datetime import timedelta
import os
import time


def esperar_hora_envio(logger=None) -> None:
    """Si ENVIO_EPOCH (segundos Unix, lo calcula informe_diario.sh en hora local) está en el
    futuro, espera hasta ese momento. Así el informe se prepara temprano y sale a la hora fijada."""
    try:
        objetivo = int(os.environ.get("ENVIO_EPOCH", "0"))
    except ValueError:
        return
    falta = objetivo - time.time()
    if falta > 0:
        if logger:
            logger.info(f"Informe listo; espero {int(falta // 60)} min para enviarlo a la hora fijada")
        time.sleep(falta)
from checks import HealthStatus
from state import AlertState
from utils import format_alert_timestamp
from firewall_report import FirewallReport
import informe
import operador
import sitio
import ia
import cruce
from pathlib import Path


class Notifier:
    """Handles notifications via email and other channels."""

    def __init__(self, config: dict, alert_state: AlertState):
        """
        Initialize notifier.

        Args:
            config: Configuration dictionary
            alert_state: AlertState instance for managing alert states
        """
        self.config = config
        self.alert_state = alert_state
        self.logger = logging.getLogger("monitor")
        self.email_config = config.get("email", {})
        self.notifications_config = config.get("notifications", {})
        sitio.aplicar(config)

    def notify_problems(self, status: HealthStatus, thresholds: dict) -> None:
        """
        Evaluate health status against thresholds and send alerts if needed.

        Args:
            status: HealthStatus object
            thresholds: Dictionary with threshold values
        """
        if not status.reachable:
            self._handle_unreachable_server(status)
            return

        alerts = self._evaluate_checks(status, thresholds)

        for alert_type, details in alerts.items():
            if self.alert_state.should_send_alert(status.server_name, alert_type, True):
                pass

        self._check_recovery(status)

    def send_consolidated_report(self, all_statuses: list, thresholds: dict, firewall_summary: dict = None,
                                 cruce_summary: dict = None) -> None:
        """
        Send a single consolidated email with all problems found.

        Args:
            all_statuses: List of all HealthStatus objects
            thresholds: Dictionary with threshold values
        """
        servers_with_problems = []
        servers_ok = []

        for status in all_statuses:
            if not status.reachable:
                servers_with_problems.append({
                    "name": status.server_name,
                    "host": status.host,
                    "problems": [f"Inaccesible: {status.error_message}"]
                })
            else:
                alerts = self._evaluate_checks(status, thresholds)
                if alerts:
                    problems = []
                    if "memory" in alerts:
                        problems.append(f"RAM: {alerts['memory']['value']:.1f} % (umbral {alerts['memory']['threshold']} %)")
                    if "disk" in alerts:
                        problems.append(f"Disco: {alerts['disk']['value']:.1f} % (umbral {alerts['disk']['threshold']} %)")
                    if "cpu_load" in alerts:
                        problems.append(f"Carga CPU: {alerts['cpu_load']['value']:.2f} (umbral {alerts['cpu_load']['threshold']})")
                    if "recent_reboot" in alerts:
                        problems.append(f"Reinicio reciente: hace {alerts['recent_reboot']['value']} min")
                    if "services" in alerts:
                        stopped = alerts['services'].get('stopped', [])
                        problems.append(f"Servicios detenidos: {', '.join(stopped)}")

                    servers_with_problems.append({
                        "name": status.server_name,
                        "host": status.host,
                        "problems": problems
                    })
                else:
                    servers_ok.append(status.server_name)

        fw_findings = FirewallReport.has_findings(firewall_summary) or cruce.tiene_hallazgos(cruce_summary)

        if servers_with_problems or fw_findings:
            self.logger.info(
                f"Found problems on {len(servers_with_problems)} server(s), "
                f"firewall findings: {fw_findings}, sending alert email"
            )
            self._send_consolidated_email(servers_with_problems, servers_ok, all_statuses,
                                          firewall_summary if fw_findings else None,
                                          cruce_summary if fw_findings else None)
        else:
            self.logger.info(
                "No problems detected on any server - skipping email (no alert needed)"
            )

    def _send_consolidated_email(self, servers_with_problems: list, servers_ok: list, all_statuses: list = None,
                                 firewall_summary: dict = None, cruce_summary: dict = None) -> bool:
        """
        Envía el informe: correo HTML con resumen y, si hay informe de firewall,
        el PDF completo adjunto (si no se puede generar, el detalle va en el correo).

        Returns:
            True if the email was confirmed sent, False otherwise
        """
        try:
            fecha = format_alert_timestamp().split()[0]
            umbrales = self.config.get("thresholds", {})
            estados = all_statuses or []
            reporte_cfg = self.config.get("report", {}) or {}

            analisis_ia = ia.analizar(self.config.get("ia", {}) or {}, servers_with_problems,
                                      firewall_summary, cruce_summary)

            pdf = None
            if firewall_summary and reporte_cfg.get("pdf", True):
                encargados = reporte_cfg.get("encargados") or [informe.PIE_INSTITUCION]
                pdf = informe.generar_pdf(informe.html_pdf(
                    fecha, servers_with_problems, estados, firewall_summary, umbrales, encargados,
                    cruce_summary, analisis_ia))

            html_body = informe.html_correo(fecha, servers_with_problems, estados, firewall_summary,
                                            umbrales, pdf_adjunto=pdf is not None, cruce=cruce_summary,
                                            analisis_ia=analisis_ia)

            subject = informe.asunto(fecha, servers_with_problems, firewall_summary, cruce_summary)

            nombre_pdf = f"informe_diario_{fecha}.pdf"
            self._save_report(html_body, fecha, pdf, nombre_pdf)
            recipients = self.email_config.get("recipient", [])

            if not recipients:
                self.logger.warning("No recipients configured - email not sent")
                return False

            adjuntos = [(nombre_pdf, pdf)] if pdf else []
            if reporte_cfg.get("guia_operador", True):
                try:
                    guia = operador.html_guia(fecha, firewall_summary, cruce_summary).encode("utf-8")
                    nombre_guia = f"guia_operador_{fecha}.html"
                    adjuntos.append((nombre_guia, guia))
                    carpeta = Path(self.config.get("reports_dir", "reports"))
                    (carpeta / nombre_guia).write_bytes(guia)
                except Exception as e:                 # la guía nunca impide el envío del informe
                    self.logger.error(f"Guía del operador no generada: {e}")
            return self._send_html_email(subject, html_body, recipients, adjuntos)

        except Exception as e:
            self.logger.error(f"Failed to send consolidated report: {e}")
            return False

    def send_weekly_report(self, db_path: str, fin: str = None) -> bool:
        """Resumen semanal desde el historial local (no consulta los clusters)."""
        import semanal
        import sqlite3
        if not fin:
            con = sqlite3.connect(db_path)
            try:
                fin = con.execute("SELECT MAX(fecha) FROM senales").fetchone()[0]
            except sqlite3.Error:
                fin = None
            con.close()
        if not fin:
            self.logger.error("Resumen semanal: el historial está vacío")
            return False
        d = semanal.datos(db_path, fin)
        ini = d["semana"][0]
        encargados = (self.config.get("report", {}) or {}).get("encargados") or [informe.PIE_INSTITUCION]
        pdf = informe.generar_pdf(semanal.html_pdf(d, encargados))
        html_body = semanal.html_correo(d)
        nombre_pdf = f"resumen_semanal_{ini}_{fin}.pdf"
        self._save_report(html_body, f"semanal_{fin}", pdf, nombre_pdf)
        self.logger.info(f"Resumen semanal {ini} a {fin}: {len(d['abiertas'])} abiertas, "
                         f"{len(d['resueltas'])} resueltas, {len(d['escaladas'])} escaladas")
        recipients = self.email_config.get("recipient", [])
        if not recipients:
            self.logger.warning("No recipients configured - email not sent")
            return False
        return self._send_html_email(f"RESUMEN SEMANAL - {ini} a {fin}", html_body, recipients,
                                     [(nombre_pdf, pdf)] if pdf else [])

    def _save_report(self, html_body: str, fecha: str, pdf: bytes = None, nombre_pdf: str = None) -> None:
        """Guarda una copia del correo (y del PDF) en reports/."""
        try:
            carpeta = Path(self.config.get("reports_dir", "reports"))
            carpeta.mkdir(parents=True, exist_ok=True)
            (carpeta / f"reporte_{fecha}.html").write_text(html_body, encoding="utf-8")
            if pdf:
                (carpeta / nombre_pdf).write_bytes(pdf)
            self._limpiar_reportes(carpeta)
        except Exception as e:
            self.logger.error(f"Failed to save report copy: {e}")

    def _limpiar_reportes(self, carpeta: Path) -> None:
        """Borra copias de informes más antiguas que report.retencion_dias (por defecto 180)."""
        dias = int((self.config.get("report", {}) or {}).get("retencion_dias", 180) or 0)
        if dias <= 0:
            return
        limite = time.time() - dias * 86400
        borrados = 0
        for patron in ("reporte_*.html", "informe_diario_*.pdf", "resumen_semanal_*.pdf", "guia_operador_*.html"):
            for f in carpeta.glob(patron):
                if f.stat().st_mtime < limite:
                    f.unlink()
                    borrados += 1
        if borrados:
            self.logger.info(f"Retención: {borrados} informes de más de {dias} días borrados de {carpeta}")

    def _send_html_email(self, subject: str, html_body: str, recipients: List[str],
                         adjuntos: list = None) -> bool:
        """
        Send HTML formatted email and verify delivery when possible.

        The SMTP server confirms acceptance of the message for each recipient.
        This isn't a guarantee of inbox delivery (no protocol offers that),
        but it confirms the server accepted it instead of just "no exception raised".

        Returns:
            True if the server confirmed acceptance for all recipients, False otherwise
        """
        try:
            msg = MIMEMultipart("mixed")
            from_address = self.email_config.get("from_address", "")
            msg["From"] = f"{sitio.REMITENTE} <{from_address}>"
            msg["To"] = ", ".join(recipients)
            msg["Subject"] = subject

            relacionado = MIMEMultipart("related")
            relacionado.attach(MIMEText(html_body, "html", "utf-8"))
            if informe.CID_ENCABEZADO in html_body and informe.ENCABEZADO.exists():
                imagen = MIMEImage(informe.ENCABEZADO.read_bytes(), "png")
                imagen.add_header("Content-ID", f"<{informe.CID_ENCABEZADO}>")
                imagen.add_header("Content-Disposition", "inline", filename="encabezado.png")
                relacionado.attach(imagen)
            msg.attach(relacionado)

            for nombre, datos in adjuntos or []:
                if nombre.endswith(".html"):
                    parte = MIMEText(datos.decode("utf-8"), "html", "utf-8")
                else:
                    parte = MIMEApplication(datos, "pdf")
                parte.add_header("Content-Disposition", "attachment", filename=nombre)
                msg.attach(parte)

            esperar_hora_envio(self.logger)
            with smtplib.SMTP(
                self.email_config.get("smtp_server"),
                self.email_config.get("smtp_port", 587),
            ) as server:
                if self.email_config.get("use_tls", True):
                    server.starttls()

                server.login(
                    self.email_config.get("username"),
                    self.email_config.get("password"),
                )
                refused = server.send_message(msg)

            if refused:
                self.logger.error(
                    f"SMTP server refused delivery for: {refused}"
                )
                return False

            self.logger.info(
                f"Email confirmed sent by SMTP server to {', '.join(recipients)}: {subject}"
            )
            return True

        except Exception as e:
            self.logger.error(f"Failed to send HTML email: {e}")
            return False

    def _evaluate_checks(self, status: HealthStatus, thresholds: dict) -> dict:
        """
        Evaluate all checks and return active problems.

        Args:
            status: HealthStatus object
            thresholds: Threshold values

        Returns:
            Dictionary of alerts {alert_type: details}
        """
        alerts = {}

        if (
            status.memory_percentage is not None
            and status.memory_percentage > thresholds.get("ram_percentage", 90)
        ):
            alerts["memory"] = {
                "value": status.memory_percentage,
                "threshold": thresholds.get("ram_percentage", 90),
            }

        if (
            status.disk_percentage is not None
            and status.disk_percentage > thresholds.get("disk_percentage", 85)
        ):
            alerts["disk"] = {
                "value": status.disk_percentage,
                "threshold": thresholds.get("disk_percentage", 85),
            }

        if (
            status.load_average is not None
            and status.load_average > thresholds.get("cpu_load_avg", 10)
        ):
            alerts["cpu_load"] = {
                "value": status.load_average,
                "threshold": thresholds.get("cpu_load_avg", 10),
            }

        min_uptime = thresholds.get("min_uptime_minutes", 5)
        if status.uptime_minutes is not None and status.uptime_minutes < min_uptime:
            alerts["recent_reboot"] = {
                "value": status.uptime_minutes,
                "threshold": min_uptime,
            }

        stopped_services = [
            name
            for name, is_active in status.services_status.items()
            if not is_active
        ]
        if stopped_services:
            alerts["services"] = {"stopped": stopped_services}

        return alerts

    def _check_recovery(self, status: HealthStatus) -> None:
        """
        Check if any previously-alert checks have recovered.

        Args:
            status: HealthStatus object
        """
        alert_types = ["memory", "disk", "cpu_load", "recent_reboot"]
        for check_type in alert_types:
            if self.alert_state.is_alert_active(status.server_name, check_type):
                self.alert_state.set_alert_active(status.server_name, check_type, False)
                self._send_recovery_notification(status, check_type)

        for service in status.services_status.keys():
            service_key = f"service_{service}"
            if status.services_status[service]:
                if self.alert_state.is_alert_active(status.server_name, service_key):
                    self.alert_state.set_alert_active(
                        status.server_name, service_key, False
                    )
                    self._send_recovery_notification(status, f"service {service}")

    def _handle_unreachable_server(self, status: HealthStatus) -> None:
        """Handle unreachable server."""
        if self.alert_state.should_send_alert(status.server_name, "unreachable", True):
            self._send_unreachable_alert(status)

    def _send_alert(self, status: HealthStatus, alert_type: str, details: dict) -> None:
        """
        Send alert via configured channels.

        Args:
            status: HealthStatus object
            alert_type: Type of alert
            details: Alert details
        """
        message = self._build_alert_message(status, alert_type, details)

        if self.email_config.get("enabled", False):
            self._send_email_alert(status.server_name, message)

        if self.notifications_config.get("slack", {}).get("enabled", False):
            self._send_slack_alert(message)

        if self.notifications_config.get("teams", {}).get("enabled", False):
            self._send_teams_alert(message)

    def _send_recovery_notification(self, status: HealthStatus, check_type: str) -> None:
        """Send recovery notification."""
        message = f"✓ RECOVERY - {status.server_name} ({status.host})\nCheck: {check_type}\nTime: {format_alert_timestamp()}"

        if self.email_config.get("enabled", False):
            subject = f"RECOVERY - {status.server_name}"
            recipients = self.email_config.get("recipient", [])
            if recipients:
                self._send_email(subject, message, recipients)

        if self.notifications_config.get("slack", {}).get("enabled", False):
            self._send_slack_message(message, color="#36a64b")

    def _send_unreachable_alert(self, status: HealthStatus) -> None:
        """Send alert for unreachable server."""
        message = f"⚠ SERVER UNREACHABLE - {status.server_name} ({status.host})\nError: {status.error_message}\nTime: {format_alert_timestamp()}"

        if self.email_config.get("enabled", False):
            recipients = self.email_config.get("recipient", [])
            if recipients:
                self._send_email(f"ALERT - Server Unreachable: {status.server_name}", message, recipients)

        if self.notifications_config.get("slack", {}).get("enabled", False):
            self._send_slack_message(message, color="#ff0000")

    def _send_email_alert(self, server_name: str, message: str) -> None:
        """
        Send alert via email.

        Args:
            server_name: Name of the server
            message: Alert message
        """
        subject = f"ALERT - {server_name}"
        recipients = self.email_config.get("recipient", [])
        self._send_email(subject, message, recipients)

    def _send_email(self, subject: str, body: str, recipients: List[str]) -> None:
        """
        Send email.

        Args:
            subject: Email subject
            body: Email body
            recipients: List of recipient email addresses
        """
        try:
            msg = MIMEMultipart()
            from_address = self.email_config.get("from_address", "")
            msg["From"] = f"{sitio.REMITENTE} <{from_address}>"
            msg["To"] = ", ".join(recipients)
            msg["Subject"] = subject

            msg.attach(MIMEText(body, "plain"))

            with smtplib.SMTP(
                self.email_config.get("smtp_server"),
                self.email_config.get("smtp_port", 587),
            ) as server:
                if self.email_config.get("use_tls", True):
                    server.starttls()

                server.login(
                    self.email_config.get("username"),
                    self.email_config.get("password"),
                )
                server.send_message(msg)

            self.logger.info(f"Email sent to {', '.join(recipients)}: {subject}")

        except Exception as e:
            self.logger.error(f"Failed to send email: {e}")

    def _send_slack_alert(self, message: str) -> None:
        """Send alert to Slack."""
        self._send_slack_message(message, color="#dd0000")

    def _send_slack_message(
        self, text: str, color: str = "#0099dd"
    ) -> None:
        """
        Send message to Slack.

        Args:
            text: Message text
            color: Message color (hex)
        """
        try:
            webhook_url = self.notifications_config.get("slack", {}).get(
                "webhook_url", ""
            )
            if not webhook_url:
                return

            payload = {
                "text": text,
                "attachments": [{"color": color, "text": text}],
            }

            response = requests.post(webhook_url, json=payload, timeout=5)
            response.raise_for_status()
            self.logger.info("Slack notification sent")

        except Exception as e:
            self.logger.error(f"Failed to send Slack notification: {e}")

    def _send_teams_alert(self, message: str) -> None:
        """Send alert to Microsoft Teams."""
        try:
            webhook_url = self.notifications_config.get("teams", {}).get(
                "webhook_url", ""
            )
            if not webhook_url:
                return

            payload = {
                "@type": "MessageCard",
                "@context": "https://schema.org/extensions",
                "summary": message.split("\n")[0],
                "themeColor": "dd0000",
                "sections": [{"activityTitle": "Server Alert", "text": message}],
            }

            response = requests.post(webhook_url, json=payload, timeout=5)
            response.raise_for_status()
            self.logger.info("Teams notification sent")

        except Exception as e:
            self.logger.error(f"Failed to send Teams notification: {e}")

    def _build_alert_message(self, status: HealthStatus, alert_type: str, details: dict) -> str:
        """Build a detailed alert message."""
        lines = [
            f"⚠ ALERT - {status.server_name}",
            f"Host: {status.host}",
            f"Time: {format_alert_timestamp()}",
            "",
        ]

        if alert_type == "memory":
            lines.append(
                f"Memory: {details['value']:.1f}% (threshold: {details['threshold']}%)"
            )
        elif alert_type == "disk":
            lines.append(
                f"Disk: {details['value']:.1f}% (threshold: {details['threshold']}%)"
            )
        elif alert_type == "cpu_load":
            lines.append(
                f"CPU Load: {details['value']:.2f} (threshold: {details['threshold']})"
            )
        elif alert_type == "recent_reboot":
            hours = details["value"] // 60
            mins = details["value"] % 60
            lines.append(f"Recent Reboot: {hours}h {mins}m ago (min: {details['threshold']}min)")
        elif alert_type == "services":
            stopped = details.get("stopped", [])
            lines.append(f"Stopped Services: {', '.join(stopped)}")

        return "\n".join(lines)
