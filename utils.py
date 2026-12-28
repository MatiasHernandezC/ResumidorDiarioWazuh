import os
import logging
from pathlib import Path
from datetime import datetime
from typing import Optional
from logging.handlers import RotatingFileHandler


def setup_logging(
    log_file: str,
    level: str = "INFO",
    max_bytes: int = 104857600,
    backup_count: int = 5,
) -> logging.Logger:
    """
    Configure and return a logger with file rotation.

    Args:
        log_file: Path to the log file
        level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        max_bytes: Maximum size of log file before rotation (default: 100MB)
        backup_count: Number of backup files to keep

    Returns:
        Configured logger instance
    """
    Path(log_file).parent.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("monitor")
    logger.setLevel(level)

    if logger.handlers:
        return logger

    formatter = logging.Formatter(
        "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    file_handler = RotatingFileHandler(
        log_file, maxBytes=max_bytes, backupCount=backup_count
    )
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    return logger


def substitute_env_vars(value: str) -> str:
    """
    Replace environment variables in the format ${VAR_NAME} with their values.

    Args:
        value: String that may contain ${VAR_NAME} placeholders

    Returns:
        String with environment variables substituted
    """
    import re

    pattern = r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}"
    return re.sub(pattern, lambda m: os.getenv(m.group(1), m.group(0)), value)


def expand_path(path: str) -> str:
    """
    Expand ~ and environment variables in a path.

    Args:
        path: Path string

    Returns:
        Expanded path
    """
    return os.path.expanduser(os.path.expandvars(path))


def parse_memory(output: str) -> tuple[int, int]:
    """
    Parse 'free' command output to get total and used memory in MB.

    Args:
        output: Output from 'free -m' command

    Returns:
        Tuple of (total_mb, used_mb)
    """
    lines = output.strip().split("\n")
    if len(lines) < 2:
        raise ValueError("Invalid memory output format")

    parts = lines[1].split()
    total = int(parts[1])
    used = int(parts[2])
    return total, used


def parse_disk(output: str) -> tuple[int, int]:
    """
    Parse 'df -P' command output to get total and used disk space in KB.

    Args:
        output: Output from 'df -P /' command

    Returns:
        Tuple of (total_kb, used_kb)
    """
    lines = output.strip().split("\n")
    if len(lines) < 2:
        raise ValueError("Invalid disk output format")

    parts = lines[1].split()
    total = int(parts[1])
    used = int(parts[2])
    return total, used


def parse_load_average(output: str) -> float:
    """
    Extract 1-minute load average from uptime or /proc/loadavg.

    Args:
        output: Output from 'uptime' or 'cat /proc/loadavg'

    Returns:
        1-minute load average as float
    """
    import re

    output = output.strip()

    if "load average:" in output.lower():
        match = re.search(r"load averages?:\s*(\d+[.,]\d+)", output, re.IGNORECASE)
        if match:
            value = match.group(1).replace(",", ".")
            return float(value)

    if "proc/loadavg" in output.lower() or re.match(r"^\d+[\.,]\d+", output):
        parts = output.split()
        if parts:
            value = parts[0].replace(",", ".")
            return float(value)

    raise ValueError("Invalid load average format")


def parse_uptime(output: str) -> Optional[int]:
    """
    Extract uptime in minutes from 'uptime -p' output.

    Args:
        output: Output from 'uptime -p' command

    Returns:
        Minutes of uptime, or None if unable to parse
    """
    output = output.strip()

    import re

    total_minutes = 0

    weeks = re.search(r"(\d+)\s+week", output)
    if weeks:
        total_minutes += int(weeks.group(1)) * 7 * 24 * 60

    days = re.search(r"(\d+)\s+day", output)
    if days:
        total_minutes += int(days.group(1)) * 24 * 60

    hours = re.search(r"(\d+)\s+hour", output)
    if hours:
        total_minutes += int(hours.group(1)) * 60

    minutes = re.search(r"(\d+)\s+min", output)
    if minutes:
        total_minutes += int(minutes.group(1))

    return total_minutes if total_minutes > 0 else None


def get_timestamp() -> str:
    """Get current timestamp in ISO format."""
    return datetime.now().isoformat()


def format_alert_timestamp() -> str:
    """Get formatted timestamp for alert messages."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def calculate_percentage(used: int, total: int) -> float:
    """
    Calculate percentage used.

    Args:
        used: Used amount
        total: Total amount

    Returns:
        Percentage as float (0-100)
    """
    if total == 0:
        return 0.0
    return (used / total) * 100
