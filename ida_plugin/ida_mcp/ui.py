"""IDA menu actions for starting and stopping the MCP server."""

from __future__ import annotations

from .config import default_config_path, ensure_default_config, get_config, load_config
from .logger import get_logger
from .server import get_server

log = get_logger("ui")

_HOOKS_INSTALLED = False
_MENU_PATH = "Edit/Plugins/IDA-MCP/"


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
    if server.is_running:
        status_action()
        return
    try:
        # Pick up config.json changes (allow_patch, etc.) on each start.
        load_config(force_reload=True)
        status = server.start()
        _info(
            "IDA MCP",
            f"RUNNING\n"
            f"Host: {status['host']}\n"
            f"Port: {status['port']}\n"
            f"Endpoint: {status['endpoint']}\n\n"
            f"Stop via: Edit → Plugins → IDA-MCP → Stop",
        )
        _msg(f"[IDA-MCP] started {status['endpoint']}")
    except Exception as exc:  # noqa: BLE001
        log.exception("Failed to start server")
        _info("IDA MCP", f"Failed to start:\n{exc}")


def stop_server_action() -> None:
    server = get_server()
    if not server.is_running:
        _info("IDA MCP", "Server is already stopped.")
        _msg("[IDA-MCP] already stopped")
        return
    server.stop()
    _info("IDA MCP", "STOPPED")
    _msg("[IDA-MCP] stopped")


def toggle_server_action() -> None:
    if get_server().is_running:
        stop_server_action()
    else:
        start_server_action()


def status_action() -> None:
    # Refresh permissions from disk so Status matches config.json.
    try:
        load_config(force_reload=True)
    except Exception:
        pass
    status = get_server().status()
    cfg = get_config()
    state = "RUNNING" if status["running"] else "STOPPED"
    perms = status.get("permissions") or {}
    _info(
        "IDA MCP Status",
        f"State: {state}\n"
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

        if _ask_yn(f"Config file:\n{path}\n\nOpen in Explorer?"):
            import subprocess

            subprocess.Popen(["explorer", "/select,", str(path)])  # noqa: S603
        else:
            ida_kernwin.info(str(path))
    except Exception:
        _info("IDA MCP Config", str(path))


def reload_config_action() -> None:
    try:
        cfg = load_config(force_reload=True)
        _info(
            "IDA MCP",
            "Config reloaded from disk.\n\n"
            f"allow_write={cfg.allow_write}\n"
            f"allow_patch={cfg.allow_patch}\n"
            f"allow_execution={cfg.allow_execution}\n"
            f"{cfg.host}:{cfg.port}",
        )
        _msg("[IDA-MCP] config reloaded")
    except Exception as exc:  # noqa: BLE001
        _info("IDA MCP", f"Reload failed:\n{exc}")


def install_menu() -> None:
    """Register Edit → Plugins → IDA-MCP → …"""
    global _HOOKS_INSTALLED
    if _HOOKS_INSTALLED:
        return
    try:
        import idaapi
    except ImportError:
        return

    class _AlwaysHandler(idaapi.action_handler_t):
        def __init__(self, callback):
            idaapi.action_handler_t.__init__(self)
            self._callback = callback

        def activate(self, ctx):  # noqa: ARG002
            self._callback()
            return 1

        def update(self, ctx):  # noqa: ARG002
            return idaapi.AST_ENABLE_ALWAYS

    class _StartHandler(idaapi.action_handler_t):
        def __init__(self):
            idaapi.action_handler_t.__init__(self)

        def activate(self, ctx):  # noqa: ARG002
            start_server_action()
            return 1

        def update(self, ctx):  # noqa: ARG002
            # Grey out Start while the server is already up.
            if get_server().is_running:
                return idaapi.AST_DISABLE
            return idaapi.AST_ENABLE_ALWAYS

    class _StopHandler(idaapi.action_handler_t):
        def __init__(self):
            idaapi.action_handler_t.__init__(self)

        def activate(self, ctx):  # noqa: ARG002
            stop_server_action()
            return 1

        def update(self, ctx):  # noqa: ARG002
            # Only enable Stop while running.
            if get_server().is_running:
                return idaapi.AST_ENABLE_ALWAYS
            return idaapi.AST_DISABLE

    specs = [
        ("ida_mcp:start", "Start", _StartHandler(), "Start the MCP HTTP server"),
        ("ida_mcp:stop", "Stop", _StopHandler(), "Stop the MCP HTTP server"),
        ("ida_mcp:toggle", "Toggle", _AlwaysHandler(toggle_server_action), "Start or stop"),
        ("ida_mcp:status", "Status", _AlwaysHandler(status_action), "Show server status"),
        ("ida_mcp:reload_config", "Reload config", _AlwaysHandler(reload_config_action), "Reload config.json"),
        ("ida_mcp:config", "Open config folder", _AlwaysHandler(open_config_action), "Open config.json"),
    ]

    for action_id, label, handler, tooltip in specs:
        # Re-register cleanly if a previous load left stubs behind.
        try:
            idaapi.unregister_action(action_id)
        except Exception:
            pass
        desc = idaapi.action_desc_t(action_id, label, handler, "", tooltip, -1)
        if not idaapi.register_action(desc):
            log.warning("Failed to register action %s", action_id)
            continue
        idaapi.attach_action_to_menu(_MENU_PATH, action_id, idaapi.SETMENU_APP)

    _HOOKS_INSTALLED = True
    log.info("IDA-MCP menu installed under %s", _MENU_PATH)
    _msg("[IDA-MCP] menu: Edit → Plugins → IDA-MCP → Start / Stop")


def uninstall_menu() -> None:
    global _HOOKS_INSTALLED
    try:
        import idaapi

        for action_id in (
            "ida_mcp:start",
            "ida_mcp:stop",
            "ida_mcp:toggle",
            "ida_mcp:status",
            "ida_mcp:reload_config",
            "ida_mcp:config",
        ):
            try:
                idaapi.detach_action_from_menu(_MENU_PATH, action_id)
            except Exception:
                pass
            try:
                idaapi.unregister_action(action_id)
            except Exception:
                pass
    except Exception:
        pass
    _HOOKS_INSTALLED = False
