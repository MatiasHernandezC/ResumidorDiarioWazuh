import os
import yaml
import logging
from pathlib import Path
from typing import Any
from dotenv import load_dotenv
from utils import substitute_env_vars


class Config:
    """Loads and manages configuration from YAML file and environment variables."""

    def __init__(self, config_file: str = "config.yml", env_file: str = ".env"):
        """
        Initialize configuration.

        Args:
            config_file: Path to YAML configuration file
            env_file: Path to .env file (optional)
        """
        self.logger = logging.getLogger("monitor")
        self._config: dict = {}

        load_dotenv(env_file)

        self._load_config(config_file)

    def _load_config(self, config_file: str) -> None:
        """
        Load configuration from YAML file.

        Args:
            config_file: Path to YAML configuration file
        """
        try:
            with open(config_file, "r") as f:
                self._config = yaml.safe_load(f) or {}

            self._substitute_env_vars()
            self.logger.info(f"Configuration loaded from {config_file}")

        except FileNotFoundError:
            self.logger.error(f"Configuration file not found: {config_file}")
            raise
        except yaml.YAMLError as e:
            self.logger.error(f"Error parsing YAML configuration: {e}")
            raise
        except Exception as e:
            self.logger.error(f"Error loading configuration: {e}")
            raise

    def _substitute_env_vars(self) -> None:
        """Recursively substitute environment variables in configuration."""
        self._config = self._substitute_in_dict(self._config)

    def _substitute_in_dict(self, obj: Any) -> Any:
        """Recursively substitute environment variables in a dictionary."""
        if isinstance(obj, dict):
            return {k: self._substitute_in_dict(v) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [self._substitute_in_dict(item) for item in obj]
        elif isinstance(obj, str):
            return substitute_env_vars(obj)
        return obj

    def get(self, key: str, default: Any = None) -> Any:
        """
        Get configuration value by dot-notation key.

        Args:
            key: Configuration key (e.g., 'email.smtp_server')
            default: Default value if key not found

        Returns:
            Configuration value or default
        """
        keys = key.split(".")
        value = self._config

        for k in keys:
            if isinstance(value, dict):
                value = value.get(k)
                if value is None:
                    return default
            else:
                return default

        return value if value is not None else default

    def get_email_config(self) -> dict:
        """Get email configuration."""
        return self._config.get("email", {})

    def get_thresholds(self) -> dict:
        """Get threshold configuration."""
        return self._config.get("thresholds", {})

    def get_servers(self) -> list:
        """Get servers configuration."""
        servers = self._config.get("servers", [])
        return [s for s in servers if s.get("enabled", True)]

    def get_schedule(self) -> dict:
        """Get schedule configuration."""
        return self._config.get("schedule", {"interval_minutes": 5})

    def get_logging_config(self) -> dict:
        """Get logging configuration."""
        return self._config.get("logging", {})

    def get_database_config(self) -> dict:
        """Get database configuration."""
        return self._config.get("database", {})

    def get_notifications_config(self) -> dict:
        """Get notifications configuration."""
        return self._config.get("notifications", {})

    def validate(self) -> bool:
        """
        Validate configuration.

        Returns:
            True if configuration is valid, False otherwise
        """
        required_keys = ["servers", "thresholds", "email"]

        for key in required_keys:
            if key not in self._config or not self._config[key]:
                self.logger.error(f"Missing required configuration: {key}")
                return False

        email_config = self.get_email_config()
        if email_config.get("enabled", False):
            if not email_config.get("smtp_server"):
                self.logger.error("Email enabled but SMTP server not configured")
                return False

        servers = self.get_servers()
        if not servers:
            self.logger.error("No servers configured")
            return False

        for server in servers:
            if not server.get("host"):
                self.logger.error(f"Server missing host: {server.get('name')}")
                return False
            if not server.get("user"):
                self.logger.error(f"Server missing user: {server.get('name')}")
                return False

        return True
