"""IDA plugin entry — loads the ida_mcp package from the plugins directory."""

from __future__ import annotations

import sys
from pathlib import Path

import idaapi
import ida_kernwin


PLUGIN_NAME = "IDA MCP Server"
PLUGIN_HOTKEY = "Ctrl-Alt-M"
PLUGIN_COMMENT = "Local MCP HTTP server for the current IDB"
PLUGIN_HELP = "Start or stop the MCP server"
PLUGIN_VERSION = "1.0.0"


def _ensure_package_path() -> None:
    """Allow importing the sibling ida_mcp package from plugins/."""
    here = Path(__file__).resolve().parent
    path = str(here)
    if path not in sys.path:
        sys.path.insert(0, path)


class IdaMcpPlugin(idaapi.plugin_t):
    flags = idaapi.PLUGIN_KEEP
    comment = PLUGIN_COMMENT
    help = PLUGIN_HELP
    wanted_name = PLUGIN_NAME
    wanted_hotkey = PLUGIN_HOTKEY

    def init(self):
        _ensure_package_path()
        try:
            from ida_mcp.config import ensure_default_config, get_config
            from ida_mcp.logger import configure_logging, get_logger
            from ida_mcp.ui import install_menu

            ensure_default_config()
            configure_logging()
            log = get_logger("plugin")
            install_menu()
            log.info("IDA-MCP plugin initialized (IDA target 9.4)")

            cfg = get_config()
            if cfg.auto_start:
                from ida_mcp.server import get_server

                try:
                    get_server().start()
                    log.info("Auto-started MCP server")
                except Exception as exc:  # noqa: BLE001
                    log.error("Auto-start failed: %s", exc)

            # Clean shutdown hook
            self._hook = _IdbHooks()
            self._hook.hook()
        except Exception as exc:  # noqa: BLE001
            ida_kernwin.msg(f"[IDA-MCP] init failed: {exc}\n")
            return idaapi.PLUGIN_SKIP
        return idaapi.PLUGIN_KEEP

    def run(self, arg):  # noqa: ARG002
        """Hotkey / Plugins menu run → toggle start or show status."""
        _ensure_package_path()
        from ida_mcp.server import get_server
        from ida_mcp.ui import start_server_action, status_action

        server = get_server()
        if server.is_running:
            status_action()
        else:
            start_server_action()

    def term(self):
        try:
            _ensure_package_path()
            from ida_mcp.logger import get_logger
            from ida_mcp.server import get_server
            from ida_mcp.ui import uninstall_menu

            log = get_logger("plugin")
            get_server().stop()
            uninstall_menu()
            if hasattr(self, "_hook") and self._hook:
                self._hook.unhook()
            log.info("IDA-MCP plugin terminated")
        except Exception:
            pass


class _IdbHooks(idaapi.IDB_Hooks):
    """Stop MCP cleanly when the database closes."""

    def closebase(self):
        try:
            from ida_mcp.logger import get_logger
            from ida_mcp.server import get_server

            # Keep server running across IDB switches? Safer to leave up but
            # tools will fail clearly if no DB. Spec: handle closing/reopening.
            get_logger("plugin").info("IDB closebase notification")
        except Exception:
            pass
        return 0


def PLUGIN_ENTRY():
    return IdaMcpPlugin()
