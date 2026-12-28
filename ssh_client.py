import logging
from typing import Optional
import paramiko
from utils import expand_path


class SSHClient:
    """Handles SSH connections to remote servers."""

    def __init__(
        self,
        host: str,
        user: str,
        ssh_key_path: str,
        port: int = 22,
        timeout: int = 10,
    ):
        """
        Initialize SSH client.

        Args:
            host: Remote hostname or IP
            user: Remote username
            ssh_key_path: Path to SSH private key
            port: SSH port (default: 22)
            timeout: Connection timeout in seconds
        """
        self.host = host
        self.user = user
        self.port = port
        self.timeout = timeout
        self.ssh_key_path = expand_path(ssh_key_path)
        self.client: Optional[paramiko.SSHClient] = None
        self.logger = logging.getLogger("monitor")

    def connect(self) -> bool:
        """
        Establish SSH connection.

        Returns:
            True if connection successful, False otherwise
        """
        try:
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

            self.client.connect(
                self.host,
                port=self.port,
                username=self.user,
                key_filename=self.ssh_key_path,
                timeout=self.timeout,
            )

            self.logger.info(
                f"Successfully connected to {self.user}@{self.host}:{self.port}"
            )
            return True

        except paramiko.ssh_exception.NoValidConnectionsError as e:
            self.logger.error(
                f"Cannot reach {self.host}: {e}",
            )
            return False
        except paramiko.ssh_exception.AuthenticationException as e:
            self.logger.error(
                f"Authentication failed for {self.user}@{self.host}: {e}"
            )
            return False
        except Exception as e:
            self.logger.error(
                f"SSH connection error for {self.host}: {e}",
            )
            return False

    def execute_command(self, command: str) -> Optional[str]:
        """
        Execute a command on the remote server.

        Args:
            command: Command to execute

        Returns:
            Command output as string, or None if execution fails
        """
        if not self.client:
            self.logger.warning(f"SSH client not connected for {self.host}")
            return None

        try:
            stdin, stdout, stderr = self.client.exec_command(command, timeout=self.timeout)
            output = stdout.read().decode("utf-8", errors="ignore").strip()
            error = stderr.read().decode("utf-8", errors="ignore").strip()

            if error:
                self.logger.warning(
                    f"Command '{command}' on {self.host} returned error: {error}"
                )

            self.logger.debug(f"Executed on {self.host}: {command}")
            return output

        except paramiko.ssh_exception.SSHException as e:
            self.logger.error(
                f"SSH error executing '{command}' on {self.host}: {e}"
            )
            return None
        except Exception as e:
            self.logger.error(
                f"Error executing '{command}' on {self.host}: {e}",
            )
            return None

    def close(self) -> None:
        """Close SSH connection."""
        if self.client:
            try:
                self.client.close()
                self.logger.debug(f"Closed connection to {self.host}")
            except Exception as e:
                self.logger.error(f"Error closing connection to {self.host}: {e}")
            finally:
                self.client = None

    def __enter__(self):
        """Context manager entry."""
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        self.close()
