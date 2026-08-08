"""IDA UI actions / menu for starting and stopping the MCP server."""

from __future__ import annotations

from typing import Optional

from .config import default_config_path, ensure_default_config, get_config, update_config
from .logger import get_logger
from .server import get_server

log = get_logger("ui")

_HOOKS_INSTALLED = False


def _msg(text: str) -> None:
    try:
        import ida_kernwin

        ida_kernwin.msg(text if text.endswith("\n") else text + "\n")
    except Exception:
        print(text)


def _info(title: str, text: str) -> None:
    try:
        import ida_kernwin

        ida_kernwin.info(f"{title}\n\n{text}")
    except Exception:
        _msg(f"{title}: {text}")


def _ask_yn(text: str) -> bool:
    try:
        import ida_kernwin

        return ida_kernwin.ask_yn(ida_kernwin.ASKBTN_YES, text) == ida_kernwin.ASKBTN_YES
    except Exception:
        return True


def start_server_action() -> None:
    server = get_server()
    try:
        status = server.start()
        _info(
            "IDA MCP Server",
            f"RUNNING\nHost: {status['host']}\nPort: {status['port']}\n"
            f"Endpoint: {status['endpoint']}",
        )
        _msg(f"[IDA-MCP] Server started at {status['endpoint']}")
    except Exception as exc:  # noqa: BLE001
        log.exception("Failed to start server")
        _info("IDA MCP Server", f"Failed to start: {exc}")


def stop_server_action() -> None:
    server = get_server()
    server.stop()
    _info("IDA MCP Server", "STOPPED")
    _msg("[IDA-MCP] Server stopped")


def status_action() -> None:
    status = get_server().status()
    cfg = get_config()
    state = "RUNNING" if status["running"] else "STOPPED"
    perms = status.get("permissions") or {}
    _info(
        "IDA MCP Server Status",
        f"IDA MCP: {state}\n"
        f"Host: {status.get('host')}\n"
        f"Port: {status.get('port')}\n"
        f"Endpoint: {status.get('endpoint')}\n"
        f"Auth required: {perms.get('auth_required')}\n"
        f"allow_write: {perms.get('allow_write')}\n"
        f"allow_patch: {perms.get('allow_patch')}\n"
        f"allow_execution: {perms.get('allow_execution')}\n"
        f"Config: {default_config_path()}\n"
        f"Log: {cfg.log_path}",
    )


def open_config_action() -> None:
    path = ensure_default_config()
    try:
        import ida_kernwin

        # Show path; user can edit externally.
        if _ask_yn(
            f"Configuration file:\n{path}\n\n"
            "Open folder in Explorer?"
        ):
            import os
            import subprocess

            subprocess.Popen(["explorer", "/select,", str(path)])  # noqa: S603
        else:
            ida_kernwin.info(str(path))
    except Exception:
        _info("IDA MCP Configuration", str(path))


def install_menu() -> None:
    """Register Edit/Plugins/IDA MCP Server menu actions."""
    global _HOOKS_INSTALLED
    if _HOOKS_INSTALLED:
        return
    try:
        import ida_kernwin
        import idaapi
    except ImportError:
        return

    class _ActionHandler(idaapi.action_handler_t):
        def __init__(self, callback):
            idaapi.action_handler_t.__init__(self)
            self._callback = callback

        def activate(self, ctx):
            self._callback()
            return 1

        def update(self, ctx):
            return idaapi.AST_ENABLE_ALWAYS

    actions = [
        ("ida_mcp:start", "Start MCP Server", start_server_action),
        ("ida_mcp:stop", "Stop MCP Server", stop_server_action),
        ("ida_mcp:status", "Server Status", status_action),
        ("ida_mcp:config", "Open Configuration", open_config_action),
    ]

    for action_id, label, cb in actions:
        desc = idaapi.action_desc_t(
            action_id,
            label,
            _ActionHandler(cb),
            "",
            label,
            -1,
        )
        idaapi.register_action(desc)
        idaapi.attach_action_to_menu(
            "Edit/Plugins/IDA MCP Server/",
            action_id,
            idaapi.SETMENU_APP,
        )

    _HOOKS_INSTALLED = True
    log.info("IDA MCP menu installed")


def uninstall_menu() -> None:
    global _HOOKS_INSTALLED
    try:
        import idaapi

        for action_id in (
            "ida_mcp:start",
            "ida_mcp:stop",
            "ida_mcp:status",
            "ida_mcp:config",
        ):
            try:
                idaapi.detach_action_from_menu(
                    "Edit/Plugins/IDA MCP Server/", action_id
                )
            except Exception:
                pass
            try:
                idaapi.unregister_action(action_id)
            except Exception:
                pass
    except Exception:
        pass
    _HOOKS_INSTALLED = False
