import logging
from dataclasses import dataclass
from typing import Optional
from ssh_client import SSHClient
from utils import (
    parse_memory,
    parse_disk,
    parse_load_average,
    parse_uptime,
    calculate_percentage,
)


@dataclass
class HealthStatus:
    """Contains health check results for a server."""

    server_name: str
    host: str
    reachable: bool
    error_message: Optional[str] = None

    memory_total_mb: Optional[int] = None
    memory_used_mb: Optional[int] = None
    memory_percentage: Optional[float] = None

    disk_total_kb: Optional[int] = None
    disk_used_kb: Optional[int] = None
    disk_percentage: Optional[float] = None

    load_average: Optional[float] = None
    uptime_minutes: Optional[int] = None

    os_release: Optional[str] = None
    services_status: dict[str, bool] = None
    top_memory_processes: list[str] = None
    top_cpu_processes: list[str] = None

    log_usage_mb: Optional[float] = None

    def __post_init__(self):
        if self.services_status is None:
            self.services_status = {}
        if self.top_memory_processes is None:
            self.top_memory_processes = []
        if self.top_cpu_processes is None:
            self.top_cpu_processes = []


class HealthChecker:
    """Performs health checks on remote Linux servers via SSH."""

    def __init__(self, ssh_client: SSHClient, server_name: str, host: str):
        """
        Initialize health checker.

        Args:
            ssh_client: Connected SSHClient instance
            server_name: Friendly name of the server
            host: Server hostname or IP
        """
        self.ssh = ssh_client
        self.server_name = server_name
        self.host = host
        self.logger = logging.getLogger("monitor")

    def check_all(self, services: list[str] = None) -> HealthStatus:
        """
        Perform all health checks on the remote server.

        Args:
            services: List of service names to check

        Returns:
            HealthStatus object with all check results
        """
        if services is None:
            services = []

        status = HealthStatus(
            server_name=self.server_name,
            host=self.host,
            reachable=False,
        )

        if not self.ssh.client:
            status.error_message = "SSH client not connected"
            self.logger.error(f"Health check failed for {self.server_name}: client not connected")
            return status

        try:
            self._check_memory(status)
            self._check_disk(status)
            self._check_cpu(status)
            self._check_uptime(status)
            self._check_os_release(status)
            self._check_services(status, services)
            self._check_top_processes(status)
            self._check_log_usage(status)

            status.reachable = True
            self.logger.info(f"Health check completed for {self.server_name}")

        except Exception as e:
            status.reachable = False
            status.error_message = str(e)
            self.logger.error(f"Health check failed for {self.server_name}: {e}")

        return status

    def _check_memory(self, status: HealthStatus) -> None:
        """Check memory usage via 'free' command."""
        output = self.ssh.execute_command("free -m")
        if output:
            try:
                total, used = parse_memory(output)
                status.memory_total_mb = total
                status.memory_used_mb = used
                status.memory_percentage = calculate_percentage(used, total)
                self.logger.debug(
                    f"{self.server_name}: Memory {status.memory_percentage:.1f}% "
                    f"({used}/{total}MB)"
                )
            except ValueError as e:
                self.logger.warning(
                    f"Failed to parse memory output for {self.server_name}: {e}"
                )

    def _check_disk(self, status: HealthStatus) -> None:
        """Check disk usage via 'df -P' command."""
        output = self.ssh.execute_command("df -P /")
        if output:
            try:
                total, used = parse_disk(output)
                status.disk_total_kb = total
                status.disk_used_kb = used
                status.disk_percentage = calculate_percentage(used, total)
                self.logger.debug(
                    f"{self.server_name}: Disk {status.disk_percentage:.1f}% "
                    f"({used}/{total}KB)"
                )
            except ValueError as e:
                self.logger.warning(
                    f"Failed to parse disk output for {self.server_name}: {e}"
                )

    def _check_cpu(self, status: HealthStatus) -> None:
        """Check load average via /proc/loadavg."""
        output = self.ssh.execute_command("cat /proc/loadavg")
        if output:
            try:
                status.load_average = parse_load_average(output)
                self.logger.debug(
                    f"{self.server_name}: Load average {status.load_average:.2f}"
                )
            except ValueError as e:
                self.logger.warning(
                    f"Failed to parse load average for {self.server_name}: {e}"
                )

    def _check_uptime(self, status: HealthStatus) -> None:
        """Check uptime via 'uptime -p' command."""
        output = self.ssh.execute_command("uptime -p")
        if output:
            try:
                minutes = parse_uptime(output)
                status.uptime_minutes = minutes
                if minutes:
                    hours = minutes // 60
                    mins = minutes % 60
                    self.logger.debug(
                        f"{self.server_name}: Uptime {hours}h {mins}m"
                    )
            except ValueError as e:
                self.logger.warning(
                    f"Failed to parse uptime for {self.server_name}: {e}"
                )

    def _check_os_release(self, status: HealthStatus) -> None:
        """Check OS release info via /etc/os-release."""
        output = self.ssh.execute_command("cat /etc/os-release | grep PRETTY_NAME")
        if output:
            try:
                status.os_release = output.split("=")[1].strip().strip('"')
                self.logger.debug(f"{self.server_name}: OS {status.os_release}")
            except (IndexError, ValueError):
                self.logger.warning(
                    f"Failed to parse OS release for {self.server_name}"
                )

    def _check_services(self, status: HealthStatus, services: list[str]) -> None:
        """Check if configured services are running."""
        for service in services:
            output = self.ssh.execute_command(f"systemctl is-active {service}")
            # "inactive" contiene "active": comparar la palabra exacta
            is_active = bool(output) and output.strip().lower() == "active"
            status.services_status[service] = is_active
            self.logger.debug(
                f"{self.server_name}: Service {service} "
                f"{'running' if is_active else 'STOPPED'}"
            )

    def _check_top_processes(self, status: HealthStatus) -> None:
        """Get top processes by memory and CPU usage."""
        cmd_memory = "ps aux --sort=-%mem | head -6 | tail -5"
        output = self.ssh.execute_command(cmd_memory)
        if output:
            status.top_memory_processes = output.split("\n")

        cmd_cpu = "ps aux --sort=-%cpu | head -6 | tail -5"
        output = self.ssh.execute_command(cmd_cpu)
        if output:
            status.top_cpu_processes = output.split("\n")

    def _check_log_usage(self, status: HealthStatus) -> None:
        """Check disk usage of /var/log directory."""
        output = self.ssh.execute_command("du -sh /var/log")
        if output:
            try:
                size_str = output.split()[0]
                status.log_usage_mb = self._parse_du_output(size_str)
                self.logger.debug(
                    f"{self.server_name}: Log usage {status.log_usage_mb:.1f}MB"
                )
            except (IndexError, ValueError) as e:
                self.logger.warning(
                    f"Failed to parse log usage for {self.server_name}: {e}"
                )

    @staticmethod
    def _parse_du_output(size_str: str) -> float:
        """Convert du output (e.g., '1.2G', '500M', '1,2G') to MB."""
        size_str = size_str.strip()
        size_str = size_str.replace(",", ".")
        multipliers = {"K": 1 / 1024, "M": 1, "G": 1024, "T": 1024 * 1024}

        for unit, multiplier in multipliers.items():
            if size_str.endswith(unit):
                try:
                    value = float(size_str[:-1])
                    return value * multiplier
                except ValueError:
                    raise ValueError(f"Invalid size format: {size_str}")

        try:
            return float(size_str)
        except ValueError:
            raise ValueError(f"Invalid size format: {size_str}")
