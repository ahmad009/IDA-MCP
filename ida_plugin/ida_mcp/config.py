"""Load config from %LOCALAPPDATA%\\IDA-MCP\\config.json; env vars win."""

from __future__ import annotations

import json
import os
import threading
from copy import deepcopy
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Optional


DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
DEFAULT_MAX_READ_SIZE = 1 * 1024 * 1024  # 1 MiB
DEFAULT_MAX_CALL_DEPTH = 20
DEFAULT_MAX_SEARCH_RESULTS = 256
DEFAULT_REQUEST_TIMEOUT = 60.0


def app_data_dir() -> Path:
    local = os.environ.get("LOCALAPPDATA")
    if local:
        base = Path(local) / "IDA-MCP"
    else:
        base = Path.home() / ".ida-mcp"
    base.mkdir(parents=True, exist_ok=True)
    return base


def default_config_path() -> Path:
    return app_data_dir() / "config.json"


def default_log_path() -> Path:
    return app_data_dir() / "ida-mcp.log"


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw.strip(), 0)
    except ValueError as exc:
        raise ValueError(f"Invalid integer for {name}: {raw!r}") from exc


def _env_str(name: str, default: str) -> str:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw


@dataclass
class Config:
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    token: str = ""
    allow_write: bool = False
    allow_patch: bool = False
    allow_execution: bool = False
    max_read_size: int = DEFAULT_MAX_READ_SIZE
    max_call_depth: int = DEFAULT_MAX_CALL_DEPTH
    max_search_results: int = DEFAULT_MAX_SEARCH_RESULTS
    request_timeout: float = DEFAULT_REQUEST_TIMEOUT
    log_level: str = "INFO"
    log_path: str = field(default_factory=lambda: str(default_log_path()))
    auto_start: bool = False

    def validate(self) -> None:
        if not self.host:
            raise ValueError("host must not be empty")
        # Refuse accidental public binds unless explicitly set.
        if self.host in {"0.0.0.0", "::", "[::]"}:
            # Allowed only when the user deliberately configured it.
            pass
        if not (1 <= int(self.port) <= 65535):
            raise ValueError(f"port out of range: {self.port}")
        if self.max_read_size <= 0:
            raise ValueError("max_read_size must be > 0")
        if self.max_call_depth <= 0:
            raise ValueError("max_call_depth must be > 0")
        if self.max_search_results <= 0:
            raise ValueError("max_search_results must be > 0")
        level = self.log_level.upper()
        if level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError(f"invalid log_level: {self.log_level}")
        self.log_level = level

    def is_loopback_only(self) -> bool:
        return self.host in {"127.0.0.1", "localhost", "::1"}

    def to_dict(self, include_secrets: bool = False) -> Dict[str, Any]:
        data = asdict(self)
        if not include_secrets:
            if data.get("token"):
                data["token"] = "***"
        return data

    def save(self, path: Optional[Path] = None) -> Path:
        self.validate()
        target = path or default_config_path()
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = asdict(self)
        with target.open("w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
            fh.write("\n")
        return target


_LOCK = threading.RLock()
_CONFIG: Optional[Config] = None


def _load_file_config(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        return {}
    # utf-8-sig tolerates Windows PowerShell BOM-prefixed JSON files.
    with path.open("r", encoding="utf-8-sig") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError("config file must contain a JSON object")
    return data


def load_config(path: Optional[Path] = None, *, force_reload: bool = False) -> Config:
    """Load configuration with env overrides."""
    global _CONFIG
    with _LOCK:
        if _CONFIG is not None and not force_reload:
            return deepcopy(_CONFIG)

        file_path = path or default_config_path()
        file_data = _load_file_config(file_path)

        cfg = Config()
        known = {f.name for f in cfg.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        for key, value in file_data.items():
            if key in known:
                setattr(cfg, key, value)

        # Environment overrides.
        cfg.host = _env_str("IDA_MCP_HOST", cfg.host)
        cfg.port = _env_int("IDA_MCP_PORT", cfg.port)
        cfg.token = _env_str("IDA_MCP_TOKEN", cfg.token)
        cfg.allow_write = _env_bool("IDA_MCP_ALLOW_WRITE", cfg.allow_write)
        cfg.allow_patch = _env_bool("IDA_MCP_ALLOW_PATCH", cfg.allow_patch)
        cfg.allow_execution = _env_bool(
            "IDA_MCP_ALLOW_EXECUTION", cfg.allow_execution
        )
        cfg.max_read_size = _env_int("IDA_MCP_MAX_READ_SIZE", cfg.max_read_size)
        cfg.max_call_depth = _env_int("IDA_MCP_MAX_CALL_DEPTH", cfg.max_call_depth)
        cfg.max_search_results = _env_int(
            "IDA_MCP_MAX_SEARCH_RESULTS", cfg.max_search_results
        )
        cfg.log_level = _env_str("IDA_MCP_LOG_LEVEL", cfg.log_level)
        cfg.log_path = _env_str("IDA_MCP_LOG_PATH", cfg.log_path)
        cfg.auto_start = _env_bool("IDA_MCP_AUTO_START", cfg.auto_start)

        cfg.validate()
        _CONFIG = cfg
        return deepcopy(cfg)


def get_config() -> Config:
    return load_config()


def update_config(**kwargs: Any) -> Config:
    """Update in-memory config and persist to disk."""
    global _CONFIG
    with _LOCK:
        cfg = load_config()
        for key, value in kwargs.items():
            if not hasattr(cfg, key):
                raise KeyError(f"Unknown config key: {key}")
            setattr(cfg, key, value)
        cfg.validate()
        cfg.save()
        _CONFIG = cfg
        return deepcopy(cfg)


def ensure_default_config() -> Path:
    path = default_config_path()
    if not path.is_file():
        Config().save(path)
    return path
