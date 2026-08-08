"""Permission checks for write / patch / execution operations."""

from __future__ import annotations

from .config import load_config
from .errors import ToolError
from .logger import get_logger

log = get_logger("permissions")


def _cfg():
    # Re-read config.json so menu "Reload config" / file edits apply live.
    return load_config(force_reload=True)


def require_write(action: str = "write") -> None:
    cfg = _cfg()
    if not cfg.allow_write:
        log.warning("Permission denied for write action: %s", action)
        raise ToolError(
            "PERMISSION_DENIED",
            f"Write operations are disabled. Enable IDA_MCP_ALLOW_WRITE or "
            f"set allow_write=true to permit: {action}",
            {"action": action},
        )


def require_patch(action: str = "patch") -> None:
    cfg = _cfg()
    if not cfg.allow_patch:
        log.warning("Permission denied for patch action: %s", action)
        raise ToolError(
            "PERMISSION_DENIED",
            f"Patching is disabled. Enable IDA_MCP_ALLOW_PATCH or set "
            f"allow_patch=true to permit: {action}",
            {"action": action},
        )


def require_execution(action: str = "execute_idapython") -> None:
    cfg = _cfg()
    if not cfg.allow_execution:
        log.warning("Permission denied for execution: %s", action)
        raise ToolError(
            "PERMISSION_DENIED",
            "Arbitrary IDAPython execution is disabled by default. "
            "Set IDA_MCP_ALLOW_EXECUTION=true only if you fully trust the MCP client.",
            {"action": action},
        )
    if not cfg.token:
        raise ToolError(
            "PERMISSION_DENIED",
            "execute_idapython requires IDA_MCP_TOKEN to be configured "
            "in addition to allow_execution=true",
            {"action": action},
        )


def permission_status() -> dict:
    cfg = _cfg()
    return {
        "allow_write": cfg.allow_write,
        "allow_patch": cfg.allow_patch,
        "allow_execution": cfg.allow_execution,
        "auth_required": bool(cfg.token),
        "host": cfg.host,
        "port": cfg.port,
    }
