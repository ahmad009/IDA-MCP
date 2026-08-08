"""Database information tools."""

from __future__ import annotations

from typing import Any, Dict, List

from ..address import format_address
from ..ida_bridge import execute_in_ida_thread
from .registry import ToolRegistry, ToolSpec
from ._ida_util import compiler_name, ensure_ida, filetype_name


def _get_database_info(_args: Dict[str, Any]) -> Dict[str, Any]:
    def work() -> Dict[str, Any]:
        ensure_ida()
        import ida_entry
        import ida_ida
        import ida_loader
        import ida_nalt

        entries: List[Dict[str, Any]] = []
        qty = ida_entry.get_entry_qty()
        for i in range(qty):
            ordinal = ida_entry.get_entry_ordinal(i)
            ea = ida_entry.get_entry(ordinal)
            name = ida_entry.get_entry_name(ordinal) or ""
            entries.append(
                {
                    "ordinal": int(ordinal),
                    "address": format_address(int(ea)),
                    "name": name,
                }
            )

        bitness = 64 if ida_ida.inf_is_64bit() else (32 if ida_ida.inf_is_32bit_exactly() else 16)
        input_file = ida_nalt.get_input_file_path() or ""
        # Prefer basename only in structured summary? Spec asks for input_file â€”
        # return full path as IDA knows it (local RE workflow).
        idb_path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB) or ""

        return {
            "input_file": input_file,
            "database_path": idb_path,
            "processor": ida_ida.inf_get_procname() or "",
            "bitness": bitness,
            "min_ea": format_address(int(ida_ida.inf_get_min_ea())),
            "max_ea": format_address(int(ida_ida.inf_get_max_ea())),
            "image_base": format_address(int(ida_nalt.get_imagebase())),
            "entry_points": entries,
            "compiler": compiler_name(),
            "file_type": filetype_name(),
            "is_dll": bool(ida_ida.inf_is_dll()),
        }

    return execute_in_ida_thread(work, mode="read")


def _get_entry_points(_args: Dict[str, Any]) -> Dict[str, Any]:
    info = _get_database_info({})
    return {"entry_points": info.get("entry_points", [])}


def register_tools(registry: ToolRegistry) -> None:
    registry.register(
        ToolSpec(
            name="get_database_info",
            description="Return metadata about the currently open IDA database (processor, ranges, entry points).",
            input_schema={"type": "object", "properties": {}, "additionalProperties": False},
            handler=_get_database_info,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="get_entry_points",
            description="List program entry points (address, name, ordinal).",
            input_schema={"type": "object", "properties": {}, "additionalProperties": False},
            handler=_get_entry_points,
            annotations={"readOnlyHint": True},
        )
    )
