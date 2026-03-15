"""
AeroAudit Structured Logging

Provides a centralized logging configuration with:
- Console output with colored formatting (via rich)
- File output for persistent audit trails
- Custom AUDIT log level for security-relevant events
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from typing import Optional

# ---------------------------------------------------------------------------
# Custom AUDIT log level (between WARNING and ERROR)
# ---------------------------------------------------------------------------
AUDIT_LEVEL = 35
logging.addLevelName(AUDIT_LEVEL, "AUDIT")


def audit(self: logging.Logger, message: str, *args, **kwargs) -> None:
    """Log a message at the custom AUDIT level."""
    if self.isEnabledFor(AUDIT_LEVEL):
        self._log(AUDIT_LEVEL, message, args, **kwargs)


# Monkey-patch the Logger class to support logger.audit()
logging.Logger.audit = audit  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# Logging Setup
# ---------------------------------------------------------------------------

_configured = False


def setup_logging(
    log_dir: str = "logs",
    console_level: int = logging.INFO,
    file_level: int = logging.DEBUG,
    log_filename: Optional[str] = None,
) -> logging.Logger:
    """
    Configure the AeroAudit logging system.

    Args:
        log_dir: Directory for log files.
        console_level: Minimum level for console output.
        file_level: Minimum level for file output.
        log_filename: Custom log filename. Defaults to timestamped name.

    Returns:
        Configured root logger for AeroAudit.
    """
    global _configured

    logger = logging.getLogger("aeroaudit")

    if _configured:
        return logger

    logger.setLevel(logging.DEBUG)

    # --- Console Handler ---
    console_handler = logging.StreamHandler()
    console_handler.setLevel(console_level)
    console_fmt = logging.Formatter(
        fmt="[%(asctime)s] [%(levelname)-8s] %(name)s :: %(message)s",
        datefmt="%H:%M:%S",
    )
    console_handler.setFormatter(console_fmt)
    logger.addHandler(console_handler)

    # --- File Handler ---
    os.makedirs(log_dir, exist_ok=True)
    if log_filename is None:
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        log_filename = f"aeroaudit_{timestamp}.log"
    log_path = os.path.join(log_dir, log_filename)

    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setLevel(file_level)
    file_fmt = logging.Formatter(
        fmt="[%(asctime)s] [%(levelname)-8s] [%(name)s.%(funcName)s:%(lineno)d] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    file_handler.setFormatter(file_fmt)
    logger.addHandler(file_handler)

    _configured = True
    logger.info("AeroAudit logging initialized — file: %s", log_path)

    return logger


def get_logger(name: str = "aeroaudit") -> logging.Logger:
    """
    Get a child logger for a specific module.

    Usage:
        from utils.logger import get_logger
        log = get_logger(__name__)
        log.info("Parser started")
        log.audit("Geofence violation detected at WP#11")
    """
    return logging.getLogger(name)


def reset_logging() -> None:
    """Reset logging configuration. Primarily used in tests."""
    global _configured
    logger = logging.getLogger("aeroaudit")
    logger.handlers.clear()
    _configured = False
