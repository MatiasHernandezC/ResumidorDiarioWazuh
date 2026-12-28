import json
import logging
from pathlib import Path
from typing import Optional
from datetime import datetime, timedelta


class AlertState:
    """Manages alert states to prevent alert spam."""

    def __init__(self, state_file: str = ".alert_state.json"):
        """
        Initialize alert state manager.

        Args:
            state_file: Path to the JSON file storing alert states
        """
        self.state_file = Path(state_file)
        self.logger = logging.getLogger("monitor")
        self.states: dict = {}
        self._load_state()

    def _load_state(self) -> None:
        """Load alert states from file."""
        if self.state_file.exists():
            try:
                with open(self.state_file, "r") as f:
                    self.states = json.load(f)
                self.logger.debug(f"Loaded alert states from {self.state_file}")
            except Exception as e:
                self.logger.error(f"Failed to load alert state: {e}")
                self.states = {}

    def _save_state(self) -> None:
        """Save alert states to file."""
        try:
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            with open(self.state_file, "w") as f:
                json.dump(self.states, f, indent=2)
        except Exception as e:
            self.logger.error(f"Failed to save alert state: {e}")

    def _get_key(self, server: str, check_type: str) -> str:
        """Generate a unique key for a server and check type."""
        return f"{server}:{check_type}"

    def is_alert_active(self, server: str, check_type: str) -> bool:
        """
        Check if an alert for a given server and check type is currently active.

        Args:
            server: Server name
            check_type: Type of check (e.g., 'memory', 'disk', 'service_service_name')

        Returns:
            True if alert is active, False otherwise
        """
        key = self._get_key(server, check_type)
        return key in self.states and self.states[key].get("active", False)

    def set_alert_active(self, server: str, check_type: str, active: bool) -> None:
        """
        Set alert state for a server and check type.

        Args:
            server: Server name
            check_type: Type of check
            active: Whether the alert is active
        """
        key = self._get_key(server, check_type)

        if active:
            if key not in self.states:
                self.states[key] = {
                    "active": True,
                    "started_at": datetime.now().isoformat(),
                    "last_triggered": datetime.now().isoformat(),
                }
                self.logger.info(f"Alert activated for {server}:{check_type}")
            else:
                self.states[key]["last_triggered"] = datetime.now().isoformat()
        else:
            if key in self.states and self.states[key].get("active", False):
                self.states[key]["active"] = False
                self.states[key]["recovered_at"] = datetime.now().isoformat()
                self.logger.info(f"Alert recovered for {server}:{check_type}")
            elif key not in self.states:
                self.states[key] = {"active": False}

        self._save_state()

    def should_send_alert(self, server: str, check_type: str, is_problematic: bool) -> bool:
        """
        Determine whether an alert should be sent based on current state and problem status.

        Args:
            server: Server name
            check_type: Type of check
            is_problematic: Whether the check detected a problem

        Returns:
            True if alert should be sent, False otherwise
        """
        is_currently_active = self.is_alert_active(server, check_type)

        if is_problematic:
            if not is_currently_active:
                self.set_alert_active(server, check_type, True)
                return True
            return False

        else:
            if is_currently_active:
                self.set_alert_active(server, check_type, False)
                return True
            return False

    def get_alert_duration(self, server: str, check_type: str) -> Optional[timedelta]:
        """
        Get how long an alert has been active.

        Args:
            server: Server name
            check_type: Type of check

        Returns:
            timedelta if alert is active, None otherwise
        """
        key = self._get_key(server, check_type)

        if key not in self.states or not self.states[key].get("active", False):
            return None

        try:
            started = datetime.fromisoformat(self.states[key]["started_at"])
            return datetime.now() - started
        except (KeyError, ValueError):
            return None

    def clear_state(self) -> None:
        """Clear all alert states."""
        self.states = {}
        self._save_state()
        self.logger.info("Alert states cleared")

    def get_summary(self) -> dict:
        """
        Get a summary of all active alerts.

        Returns:
            Dictionary with active alerts grouped by server
        """
        summary = {}
        for key, state in self.states.items():
            if state.get("active", False):
                server, check_type = key.split(":", 1)
                if server not in summary:
                    summary[server] = []
                summary[server].append(check_type)

        return summary
