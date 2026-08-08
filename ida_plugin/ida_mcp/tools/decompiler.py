"""Hex-Rays decompiler tools."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..address import format_address, parse_address
from ..errors import ToolError
from ..ida_bridge import execute_in_ida_thread
from .registry import ToolRegistry, ToolSpec
from ._ida_util import ensure_ida, function_dict, get_func_or_raise


def _hexrays_available() -> bool:
    try:
        import ida_hexrays

        return bool(ida_hexrays.init_hexrays_plugin())
    except Exception:
        return False


def _decompile_function(args: Dict[str, Any]) -> Dict[str, Any]:
    ea = parse_address(args["address"])

    def work() -> Dict[str, Any]:
        ensure_ida()
        pfn = get_func_or_raise(ea)
        info = function_dict(pfn)

        if not _hexrays_available():
            raise ToolError(
                "HEXRAYS_UNAVAILABLE",
                "Hex-Rays decompiler is not available in this IDA instance",
            )

        import ida_hexrays

        try:
            cfunc = ida_hexrays.decompile(pfn.start_ea)
        except Exception as exc:  # noqa: BLE001
            raise ToolError("DECOMPILE_FAILED", f"Decompilation failed: {exc}") from exc

        if not cfunc:
            raise ToolError(
                "DECOMPILE_FAILED",
                f"Hex-Rays returned no result for {format_address(int(pfn.start_ea))}",
            )

        try:
            pseudocode = str(cfunc)
        except Exception as exc:  # noqa: BLE001
            raise ToolError("DECOMPILE_FAILED", f"Failed to render pseudocode: {exc}") from exc

        return {
            "function": info,
            "address": info["address"],
            "name": info["name"],
            "pseudocode": pseudocode,
        }

    return execute_in_ida_thread(work, mode="read")


def _lvar_flag(lvar: Any, name: str) -> bool:
    """IDA 9.x exposes some lvar flags as methods, others as bool properties."""
    attr = getattr(lvar, name, None)
    if attr is None:
        return False
    if callable(attr):
        try:
            return bool(attr())
        except Exception:
            return False
    return bool(attr)


def _lvar_dict(lvar) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "name": getattr(lvar, "name", "") or "",
        "is_arg": _lvar_flag(lvar, "is_arg_var"),
        "is_result": _lvar_flag(lvar, "is_result_var"),
    }
    try:
        typ = lvar.type
        tif = typ() if callable(typ) else typ
        data["type"] = str(tif) if tif else ""
    except Exception:
        data["type"] = ""
    try:
        data["location"] = str(lvar.location) if hasattr(lvar, "location") else ""
    except Exception:
        data["location"] = ""
    return data


def _get_function_variables(args: Dict[str, Any]) -> Dict[str, Any]:
    ea = parse_address(args["address"])

    def work() -> Dict[str, Any]:
        ensure_ida()
        pfn = get_func_or_raise(ea)
        if not _hexrays_available():
            raise ToolError("HEXRAYS_UNAVAILABLE", "Hex-Rays decompiler is not available")
        import ida_hexrays

        cfunc = ida_hexrays.decompile(pfn.start_ea)
        if not cfunc:
            raise ToolError("DECOMPILE_FAILED", "Decompilation failed")
        vars_out: List[Dict[str, Any]] = []
        try:
            for lv in cfunc.get_lvars():
                vars_out.append(_lvar_dict(lv))
        except Exception:
            # Older / alternate API
            lvars = getattr(cfunc, "lvars", None)
            if lvars is not None:
                for lv in lvars:
                    vars_out.append(_lvar_dict(lv))
        return {
            "address": format_address(int(pfn.start_ea)),
            "variables": vars_out,
        }

    return execute_in_ida_thread(work, mode="read")


def _get_function_arguments(args: Dict[str, Any]) -> Dict[str, Any]:
    data = _get_function_variables(args)
    args_only = [v for v in data.get("variables", []) if v.get("is_arg")]
    return {"address": data["address"], "arguments": args_only}


def _get_function_type(args: Dict[str, Any]) -> Dict[str, Any]:
    ea = parse_address(args["address"])

    def work() -> Dict[str, Any]:
        ensure_ida()
        import ida_nalt
        import ida_typeinf

        pfn = get_func_or_raise(ea)
        tif = ida_typeinf.tinfo_t()
        ok = ida_nalt.get_tinfo(tif, pfn.start_ea)
        if not ok:
            # Try reconstructing from decompiler.
            if _hexrays_available():
                import ida_hexrays

                cfunc = ida_hexrays.decompile(pfn.start_ea)
                if cfunc:
                    try:
                        tif = cfunc.type
                        ok = True
                    except Exception:
                        ok = False
        if not ok or not tif:
            raise ToolError(
                "TYPE_NOT_FOUND",
                f"No type information for function at {format_address(int(pfn.start_ea))}",
            )
        return {
            "address": format_address(int(pfn.start_ea)),
            "type": str(tif),
        }

    return execute_in_ida_thread(work, mode="read")


def register_tools(registry: ToolRegistry) -> None:
    addr_schema = {
        "type": "object",
        "properties": {"address": {"type": "string"}},
        "required": ["address"],
        "additionalProperties": False,
    }
    registry.register(
        ToolSpec(
            name="decompile_function",
            description="Decompile a function with Hex-Rays and return pseudocode.",
            input_schema=addr_schema,
            handler=_decompile_function,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="get_function_variables",
            description="List local variables (and args) from Hex-Rays for a function.",
            input_schema=addr_schema,
            handler=_get_function_variables,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="get_function_arguments",
            description="List function arguments from Hex-Rays.",
            input_schema=addr_schema,
            handler=_get_function_arguments,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="get_function_type",
            description="Return the function type signature if available.",
            input_schema=addr_schema,
            handler=_get_function_type,
            annotations={"readOnlyHint": True},
        )
    )
