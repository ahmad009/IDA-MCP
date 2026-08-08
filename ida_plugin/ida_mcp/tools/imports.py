"""Import enumeration tools."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ..address import format_address, parse_address
from ..errors import ToolError
from ..ida_bridge import execute_in_ida_thread
from .registry import ToolRegistry, ToolSpec
from ..validation import clamp_limit, optional_int, optional_str
from ._ida_util import collect_xrefs_to, ensure_ida


def _enumerate_imports() -> List[Dict[str, Any]]:
    import ida_nalt

    results: List[Dict[str, Any]] = []
    qty = ida_nalt.get_import_module_qty()
    for mod_index in range(qty):
        dll = ida_nalt.get_import_module_name(mod_index) or f"module_{mod_index}"

        def callback(ea, name, ordinal):
            results.append(
                {
                    "dll": dll,
                    "name": name or "",
                    "ordinal": int(ordinal) if ordinal else 0,
                    "address": format_address(int(ea)),
                }
            )
            return True

        ida_nalt.enum_import_names(mod_index, callback)
    return results


def _list_imports(args: Dict[str, Any]) -> Dict[str, Any]:
    offset = optional_int(args, "offset", 0) or 0
    limit = clamp_limit(optional_int(args, "limit", 200), default=200, maximum=10000)
    dll_filter = optional_str(args, "dll")
    name_filter = optional_str(args, "name_filter")

    def work() -> Dict[str, Any]:
        ensure_ida()
        items = _enumerate_imports()
        if dll_filter:
            dl = dll_filter.lower()
            items = [i for i in items if dl in i["dll"].lower()]
        if name_filter:
            nf = name_filter.lower()
            items = [i for i in items if nf in (i["name"] or "").lower()]
        total = len(items)
        return {
            "total": total,
            "offset": offset,
            "limit": limit,
            "imports": items[offset : offset + limit],
        }

    return execute_in_ida_thread(work, mode="read")


def _find_import(args: Dict[str, Any]) -> Dict[str, Any]:
    name = optional_str(args, "name")
    if not name:
        raise ToolError("VALIDATION_ERROR", "name is required")
    dll = optional_str(args, "dll")

    def work() -> Dict[str, Any]:
        ensure_ida()
        items = _enumerate_imports()
        nl = name.lower()
        matches = []
        for i in items:
            if i["name"].lower() != nl and nl not in i["name"].lower():
                continue
            if dll and dll.lower() not in i["dll"].lower():
                continue
            matches.append(i)
        if not matches:
            raise ToolError("IMPORT_NOT_FOUND", f"Import not found: {name}")
        return {"count": len(matches), "imports": matches}

    return execute_in_ida_thread(work, mode="read")


def _get_import_xrefs(args: Dict[str, Any]) -> Dict[str, Any]:
    name = optional_str(args, "name")
    address = args.get("address")

    def work() -> Dict[str, Any]:
        ensure_ida()
        target_ea: Optional[int] = None
        imp_info: Optional[Dict[str, Any]] = None
        if address is not None:
            target_ea = parse_address(address)
        elif name:
            items = _enumerate_imports()
            nl = name.lower()
            for i in items:
                if i["name"].lower() == nl:
                    target_ea = parse_address(i["address"])
                    imp_info = i
                    break
            if target_ea is None:
                raise ToolError("IMPORT_NOT_FOUND", f"Import not found: {name}")
        else:
            raise ToolError("VALIDATION_ERROR", "Provide name or address")

        refs = collect_xrefs_to(target_ea)
        return {
            "import": imp_info or {"address": format_address(target_ea), "name": name or ""},
            "references": refs,
            "count": len(refs),
        }

    return execute_in_ida_thread(work, mode="read")


def register_tools(registry: ToolRegistry) -> None:
    registry.register(
        ToolSpec(
            name="list_imports",
            description="List imported functions (DLL, name, ordinal, address).",
            input_schema={
                "type": "object",
                "properties": {
                    "offset": {"type": "integer", "minimum": 0},
                    "limit": {"type": "integer", "minimum": 0},
                    "dll": {"type": "string"},
                    "name_filter": {"type": "string"},
                },
                "additionalProperties": False,
            },
            handler=_list_imports,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="find_import",
            description="Find an import by name (exact or substring) and optional DLL filter.",
            input_schema={
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "dll": {"type": "string"},
                },
                "required": ["name"],
                "additionalProperties": False,
            },
            handler=_find_import,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="get_import_xrefs",
            description="Get cross-references to an imported symbol (by name or address).",
            input_schema={
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "address": {"type": "string"},
                },
                "additionalProperties": False,
            },
            handler=_get_import_xrefs,
            annotations={"readOnlyHint": True},
        )
    )
