"""Function listing and lookup tools."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..address import format_address, parse_address, parse_optional_address
from ..errors import ToolError
from ..ida_bridge import execute_in_ida_thread
from .registry import ToolRegistry, ToolSpec
from ..validation import clamp_limit, optional_int, optional_str
from ._ida_util import ensure_ida, function_dict, get_func_or_raise


def _list_functions(args: Dict[str, Any]) -> Dict[str, Any]:
    offset = optional_int(args, "offset", 0) or 0
    limit = clamp_limit(optional_int(args, "limit", 100), default=100, maximum=5000)
    name_filter = optional_str(args, "name_filter")
    start_address = parse_optional_address(args.get("start_address"), field="start_address")
    end_address = parse_optional_address(args.get("end_address"), field="end_address")

    def work() -> Dict[str, Any]:
        ensure_ida()
        import ida_funcs
        import idautils

        items: List[Dict[str, Any]] = []
        for ea in idautils.Functions():
            pfn = ida_funcs.get_func(ea)
            if not pfn:
                continue
            if start_address is not None and int(pfn.end_ea) <= start_address:
                continue
            if end_address is not None and int(pfn.start_ea) >= end_address:
                continue
            info = function_dict(pfn)
            if name_filter and name_filter.lower() not in info["name"].lower():
                continue
            items.append(info)

        total = len(items)
        page = items[offset : offset + limit]
        return {
            "total": total,
            "offset": offset,
            "limit": limit,
            "functions": page,
        }

    return execute_in_ida_thread(work, mode="read")


def _get_function(args: Dict[str, Any]) -> Dict[str, Any]:
    # Accept address or name.
    if "address" in args and args["address"] is not None:
        return _get_function_by_address(args)
    if "name" in args and args["name"] is not None:
        return _get_function_by_name(args)
    raise ToolError("VALIDATION_ERROR", "Provide either 'address' or 'name'")


def _get_function_by_address(args: Dict[str, Any]) -> Dict[str, Any]:
    ea = parse_address(args["address"])

    def work() -> Dict[str, Any]:
        pfn = get_func_or_raise(ea)
        return function_dict(pfn)

    return execute_in_ida_thread(work, mode="read")


def _get_function_by_name(args: Dict[str, Any]) -> Dict[str, Any]:
    name = args.get("name")
    if not isinstance(name, str) or not name:
        raise ToolError("VALIDATION_ERROR", "name must be a non-empty string")

    def work() -> Dict[str, Any]:
        ensure_ida()
        import ida_name

        ea = ida_name.get_name_ea(0, name)
        from ._ida_util import badaddr, is_bad_addr

        if is_bad_addr(int(ea)):
            # Case-insensitive scan fallback.
            import ida_funcs
            import idautils

            needle = name.lower()
            for fea in idautils.Functions():
                fname = ida_funcs.get_func_name(fea) or ""
                if fname.lower() == needle:
                    return function_dict(ida_funcs.get_func(fea))
            raise ToolError("FUNCTION_NOT_FOUND", f"No function named {name!r}")
        pfn = get_func_or_raise(int(ea))
        return function_dict(pfn)

    return execute_in_ida_thread(work, mode="read")


def register_tools(registry: ToolRegistry) -> None:
    addr_prop = {"type": "string", "description": "Address (0x... / hex / decimal)"}
    registry.register(
        ToolSpec(
            name="list_functions",
            description="List functions with optional pagination and filters.",
            input_schema={
                "type": "object",
                "properties": {
                    "offset": {"type": "integer", "minimum": 0},
                    "limit": {"type": "integer", "minimum": 0},
                    "name_filter": {"type": "string"},
                    "start_address": addr_prop,
                    "end_address": addr_prop,
                },
                "additionalProperties": False,
            },
            handler=_list_functions,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="get_function",
            description="Get a function by address or name.",
            input_schema={
                "type": "object",
                "properties": {
                    "address": addr_prop,
                    "name": {"type": "string"},
                },
                "additionalProperties": False,
            },
            handler=_get_function,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="get_function_by_name",
            description="Look up a function by exact (or case-insensitive) name.",
            input_schema={
                "type": "object",
                "properties": {"name": {"type": "string"}},
                "required": ["name"],
                "additionalProperties": False,
            },
            handler=_get_function_by_name,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="get_function_by_address",
            description="Look up the function containing the given address.",
            input_schema={
                "type": "object",
                "properties": {"address": addr_prop},
                "required": ["address"],
                "additionalProperties": False,
            },
            handler=_get_function_by_address,
            annotations={"readOnlyHint": True},
        )
    )
