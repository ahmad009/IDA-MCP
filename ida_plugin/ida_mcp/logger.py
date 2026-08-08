"""Rotating file/console logging. Tokens are redacted."""

from __future__ import annotations

import logging
import re
from logging.handlers import RotatingFileHandler
from typing import Optional

from .config import default_log_path, get_config

_LOGGER_NAME = "ida_mcp"
_CONFIGURED = False

_SECRET_PATTERNS = [
    re.compile(r'(?i)("token"\s*:\s*")([^"]*)(")'),
    re.compile(r"(?i)(Authorization:\s*Bearer\s+)(\S+)"),
    re.compile(r"(?i)(IDA_MCP_TOKEN\s*=\s*)(\S+)"),
]


class _RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:
            return True
        redacted = msg
        for pat in _SECRET_PATTERNS:
            redacted = pat.sub(r"\1***\3" if pat.groups == 3 else r"\1***", redacted)
        if redacted != msg:
            record.msg = redacted
            record.args = ()
        return True


def get_logger(name: Optional[str] = None) -> logging.Logger:
    configure_logging()
    if name:
        return logging.getLogger(f"{_LOGGER_NAME}.{name}")
    return logging.getLogger(_LOGGER_NAME)


def configure_logging(force: bool = False) -> logging.Logger:
    global _CONFIGURED
    logger = logging.getLogger(_LOGGER_NAME)
    if _CONFIGURED and not force:
        return logger

    cfg = get_config()
    logger.setLevel(getattr(logging, cfg.log_level, logging.INFO))
    logger.handlers.clear()
    logger.propagate = False

    formatter = logging.Formatter(
        fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    redactor = _RedactingFilter()

    log_path = cfg.log_path or str(default_log_path())
    try:
        file_handler = RotatingFileHandler(
            log_path,
            maxBytes=5 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        file_handler.addFilter(redactor)
        logger.addHandler(file_handler)
    except OSError:
        # Fall back to stderr-only if the log file cannot be created.
        pass

    stream = logging.StreamHandler()
    stream.setFormatter(formatter)
    stream.addFilter(redactor)
    logger.addHandler(stream)

    _CONFIGURED = True
    return logger
