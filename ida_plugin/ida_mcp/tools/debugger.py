"""Read-only debugger status."""

from __future__ import annotations

from typing import Any, Dict, List

from ..address import format_address
from ..errors import ToolError
from ..ida_bridge import execute_in_ida_thread
from .registry import ToolRegistry, ToolSpec
from ._ida_util import ensure_ida


def _debugger_status(_args: Dict[str, Any]) -> Dict[str, Any]:
    def work() -> Dict[str, Any]:
        ensure_ida()
        import ida_dbg
        import ida_idd

        try:
            is_busy = bool(ida_dbg.is_debugger_busy()) if hasattr(ida_dbg, "is_debugger_busy") else False
        except Exception:
            is_busy = False
        try:
            is_on = bool(ida_dbg.is_debugger_on()) if hasattr(ida_dbg, "is_debugger_on") else False
        except Exception:
            is_on = False

        ip = None
        try:
            if is_on:
                ea = ida_dbg.get_ip_val() if hasattr(ida_dbg, "get_ip_val") else None
                if ea is not None:
                    ip = format_address(int(ea))
        except Exception:
            pass

        regs: List[Dict[str, Any]] = []
        # Keep lightweight â€” register enumeration varies; skip deep dump unless on.
        return {
            "debugger_on": is_on,
            "busy": is_busy,
            "instruction_pointer": ip,
            "registers": regs,
            "note": "No debugger control from MCP; status only.",
        }

    return execute_in_ida_thread(work, mode="read")


def register_tools(registry: ToolRegistry) -> None:
    registry.register(
        ToolSpec(
            name="get_debugger_status",
            description="Read-only debugger status (on/busy/IP). No execution control.",
            input_schema={"type": "object", "properties": {}, "additionalProperties": False},
            handler=_debugger_status,
            annotations={"readOnlyHint": True},
        )
    )
