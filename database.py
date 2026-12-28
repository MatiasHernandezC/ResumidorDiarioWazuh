import sqlite3
import logging
from pathlib import Path
from datetime import datetime
from checks import HealthStatus


class Database:
    """Manages SQLite database for historical monitoring data."""

    def __init__(self, db_path: str = "database/monitor.db"):
        """
        Initialize database connection.

        Args:
            db_path: Path to SQLite database file
        """
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.logger = logging.getLogger("monitor")
        self._init_database()

    def _init_database(self) -> None:
        """Initialize database schema."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()

                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS health_checks (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        server_name TEXT NOT NULL,
                        host TEXT NOT NULL,
                        reachable INTEGER NOT NULL,
                        memory_percentage REAL,
                        disk_percentage REAL,
                        load_average REAL,
                        uptime_minutes INTEGER,
                        os_release TEXT,
                        log_usage_mb REAL
                    )
                    """
                )

                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS alerts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        server_name TEXT NOT NULL,
                        alert_type TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        message TEXT NOT NULL,
                        resolved INTEGER DEFAULT 0,
                        resolved_at TEXT
                    )
                    """
                )

                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS service_status (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        server_name TEXT NOT NULL,
                        service_name TEXT NOT NULL,
                        is_active INTEGER NOT NULL
                    )
                    """
                )

                conn.commit()
                self.logger.info(f"Database initialized at {self.db_path}")

        except Exception as e:
            self.logger.error(f"Failed to initialize database: {e}")

    def record_health_check(self, status: HealthStatus) -> None:
        """
        Record a health check in the database.

        Args:
            status: HealthStatus object
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute(
                    """
                    INSERT INTO health_checks
                    (timestamp, server_name, host, reachable, memory_percentage,
                     disk_percentage, load_average, uptime_minutes, os_release, log_usage_mb)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        datetime.now().isoformat(),
                        status.server_name,
                        status.host,
                        1 if status.reachable else 0,
                        status.memory_percentage,
                        status.disk_percentage,
                        status.load_average,
                        status.uptime_minutes,
                        status.os_release,
                        status.log_usage_mb,
                    ),
                )
                conn.commit()

        except Exception as e:
            self.logger.error(f"Failed to record health check: {e}")

    def record_alert(
        self, server_name: str, alert_type: str, severity: str, message: str
    ) -> None:
        """
        Record an alert in the database.

        Args:
            server_name: Name of the server
            alert_type: Type of alert (e.g., 'memory', 'disk')
            severity: Severity level (e.g., 'warning', 'critical')
            message: Alert message
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute(
                    """
                    INSERT INTO alerts
                    (timestamp, server_name, alert_type, severity, message)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        datetime.now().isoformat(),
                        server_name,
                        alert_type,
                        severity,
                        message,
                    ),
                )
                conn.commit()

        except Exception as e:
            self.logger.error(f"Failed to record alert: {e}")

    def record_service_status(
        self, server_name: str, service_name: str, is_active: bool
    ) -> None:
        """
        Record service status in the database.

        Args:
            server_name: Name of the server
            service_name: Name of the service
            is_active: Whether the service is active
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute(
                    """
                    INSERT INTO service_status
                    (timestamp, server_name, service_name, is_active)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        datetime.now().isoformat(),
                        server_name,
                        service_name,
                        1 if is_active else 0,
                    ),
                )
                conn.commit()

        except Exception as e:
            self.logger.error(f"Failed to record service status: {e}")

    def get_latest_check(self, server_name: str) -> dict | None:
        """
        Get the latest health check for a server.

        Args:
            server_name: Name of the server

        Returns:
            Dictionary with check data, or None if no check found
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                cursor.execute(
                    """
                    SELECT * FROM health_checks
                    WHERE server_name = ?
                    ORDER BY timestamp DESC
                    LIMIT 1
                    """,
                    (server_name,),
                )
                row = cursor.fetchone()
                return dict(row) if row else None

        except Exception as e:
            self.logger.error(f"Failed to get latest check: {e}")
            return None

    def get_recent_alerts(self, server_name: str = None, hours: int = 24) -> list:
        """
        Get recent alerts.

        Args:
            server_name: Optional server name to filter
            hours: Number of hours to look back

        Returns:
            List of alerts
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()

                query = """
                    SELECT * FROM alerts
                    WHERE datetime(timestamp) > datetime('now', '-' || ? || ' hours')
                """
                params = [hours]

                if server_name:
                    query += " AND server_name = ?"
                    params.append(server_name)

                query += " ORDER BY timestamp DESC"

                cursor.execute(query, params)
                return [dict(row) for row in cursor.fetchall()]

        except Exception as e:
            self.logger.error(f"Failed to get recent alerts: {e}")
            return []

    def get_server_statistics(self, server_name: str, hours: int = 24) -> dict:
        """
        Get statistics for a server over a time period.

        Args:
            server_name: Name of the server
            hours: Number of hours to look back

        Returns:
            Dictionary with statistics
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()

                query = """
                    SELECT
                        COUNT(*) as check_count,
                        AVG(memory_percentage) as avg_memory,
                        MAX(memory_percentage) as max_memory,
                        AVG(disk_percentage) as avg_disk,
                        MAX(disk_percentage) as max_disk,
                        AVG(load_average) as avg_load,
                        MAX(load_average) as max_load
                    FROM health_checks
                    WHERE server_name = ?
                    AND datetime(timestamp) > datetime('now', '-' || ? || ' hours')
                """

                cursor.execute(query, (server_name, hours))
                row = cursor.fetchone()

                if row:
                    return {
                        "check_count": row[0],
                        "avg_memory": row[1],
                        "max_memory": row[2],
                        "avg_disk": row[3],
                        "max_disk": row[4],
                        "avg_load": row[5],
                        "max_load": row[6],
                    }

        except Exception as e:
            self.logger.error(f"Failed to get statistics: {e}")

        return {}
