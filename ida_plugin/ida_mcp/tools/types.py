"""Type information tools."""

from __future__ import annotations

from typing import Any, Dict, List

from ..address import format_address, parse_address
from ..errors import ToolError
from ..ida_bridge import execute_in_ida_thread
from ..logger import get_logger
from .registry import ToolRegistry, ToolSpec
from ..validation import clamp_limit, optional_int, optional_str
from ._ida_util import ensure_ida, require_valid_ea

log = get_logger("types")


def _get_type(args: Dict[str, Any]) -> Dict[str, Any]:
    ea = parse_address(args["address"])

    def work() -> Dict[str, Any]:
        ensure_ida()
        require_valid_ea(ea)
        import ida_nalt
        import ida_typeinf

        tif = ida_typeinf.tinfo_t()
        if not ida_nalt.get_tinfo(tif, ea):
            raise ToolError("TYPE_NOT_FOUND", f"No type at {format_address(ea)}")
        return {"address": format_address(ea), "type": str(tif)}

    return execute_in_ida_thread(work, mode="read")


def _set_type(args: Dict[str, Any]) -> Dict[str, Any]:
    ea = parse_address(args["address"])
    type_str = optional_str(args, "type") or optional_str(args, "declaration")
    if not type_str:
        raise ToolError("VALIDATION_ERROR", "type/declaration is required")

    def work() -> Dict[str, Any]:
        ensure_ida()
        require_valid_ea(ea)
        import ida_typeinf

        tif = ida_typeinf.tinfo_t()
        til = ida_typeinf.get_idati()
        flags = getattr(ida_typeinf, "PT_SILENT", 0) | getattr(ida_typeinf, "PT_TYP", 0)
        decl = type_str if type_str.rstrip().endswith(";") else type_str + ";"
        ida_typeinf.parse_decl(tif, til, decl, flags)
        if tif.empty():
            raise ToolError("VALIDATION_ERROR", f"Failed to parse type: {type_str}")
        apply_flags = getattr(ida_typeinf, "TINFO_DEFINITE", 0)
        ok = ida_typeinf.apply_tinfo(ea, tif, apply_flags)
        if not ok:
            raise ToolError("IDA_ERROR", f"Failed to apply type at {format_address(ea)}")
        log.info("Write: set type at %s", format_address(ea))
        return {"address": format_address(ea), "type": str(tif), "success": True}

    return execute_in_ida_thread(work, mode="write")


def _iter_named_types(kind: str, limit: int) -> List[Dict[str, Any]]:
    import ida_typeinf

    til = ida_typeinf.get_idati()
    out: List[Dict[str, Any]] = []
    limit_ord = (
        ida_typeinf.get_ordinal_limit(til) if hasattr(ida_typeinf, "get_ordinal_limit") else 0
    )
    for ordinal in range(1, int(limit_ord) + 1):
        if len(out) >= limit:
            break
        name = ida_typeinf.get_numbered_type_name(til, ordinal) or ""
        tif = ida_typeinf.tinfo_t()
        if not tif.get_numbered_type(til, ordinal):
            continue
        is_udt = tif.is_udt() if hasattr(tif, "is_udt") else False
        is_enum = tif.is_enum() if hasattr(tif, "is_enum") else False
        if kind == "struct" and not is_udt:
            continue
        if kind == "enum" and not is_enum:
            continue
        if kind == "typedef" and (is_udt or is_enum):
            continue
        out.append({"ordinal": ordinal, "name": name, "type": str(tif)})
    return out


def _get_structs(args: Dict[str, Any]) -> Dict[str, Any]:
    limit = clamp_limit(optional_int(args, "limit", 200), default=200, maximum=5000)

    def work() -> Dict[str, Any]:
        ensure_ida()
        items = _iter_named_types("struct", limit)
        return {"count": len(items), "structs": items}

    return execute_in_ida_thread(work, mode="read")


def _get_struct(args: Dict[str, Any]) -> Dict[str, Any]:
    name = optional_str(args, "name")
    if not name:
        raise ToolError("VALIDATION_ERROR", "name is required")

    def work() -> Dict[str, Any]:
        ensure_ida()
        import ida_typeinf

        tif = ida_typeinf.tinfo_t()
        if not tif.get_named_type(ida_typeinf.get_idati(), name):
            raise ToolError("TYPE_NOT_FOUND", f"Struct/type not found: {name}")
        members: List[Dict[str, Any]] = []
        if tif.is_udt():
            udt = ida_typeinf.udt_type_data_t()
            if tif.get_udt_details(udt):
                for m in udt:
                    members.append(
                        {
                            "name": m.name,
                            "offset": int(m.offset // 8),
                            "size": int(m.size // 8) if hasattr(m, "size") else None,
                            "type": str(m.type) if hasattr(m, "type") else "",
                        }
                    )
        return {"name": name, "type": str(tif), "members": members}

    return execute_in_ida_thread(work, mode="read")


def _get_enum(args: Dict[str, Any]) -> Dict[str, Any]:
    name = optional_str(args, "name")
    if not name:
        raise ToolError("VALIDATION_ERROR", "name is required")

    def work() -> Dict[str, Any]:
        ensure_ida()
        import ida_typeinf

        tif = ida_typeinf.tinfo_t()
        if not tif.get_named_type(ida_typeinf.get_idati(), name) or not tif.is_enum():
            raise ToolError("TYPE_NOT_FOUND", f"Enum not found: {name}")
        return {"name": name, "type": str(tif)}

    return execute_in_ida_thread(work, mode="read")


def _get_typedefs(args: Dict[str, Any]) -> Dict[str, Any]:
    limit = clamp_limit(optional_int(args, "limit", 200), default=200, maximum=5000)

    def work() -> Dict[str, Any]:
        ensure_ida()
        items = _iter_named_types("typedef", limit)
        return {"count": len(items), "typedefs": items}

    return execute_in_ida_thread(work, mode="read")


def register_tools(registry: ToolRegistry) -> None:
    registry.register(
        ToolSpec(
            name="get_type",
            description="Get the type applied at an address.",
            input_schema={
                "type": "object",
                "properties": {"address": {"type": "string"}},
                "required": ["address"],
                "additionalProperties": False,
            },
            handler=_get_type,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="set_type",
            description="Apply a C type declaration at an address (requires allow_write).",
            input_schema={
                "type": "object",
                "properties": {
                    "address": {"type": "string"},
                    "type": {"type": "string"},
                    "declaration": {"type": "string"},
                },
                "required": ["address"],
                "additionalProperties": False,
            },
            handler=_set_type,
            requires_write=True,
            annotations={"readOnlyHint": False, "destructiveHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="get_structs",
            description="List known structure/UDT types.",
            input_schema={
                "type": "object",
                "properties": {"limit": {"type": "integer", "minimum": 1}},
                "additionalProperties": False,
            },
            handler=_get_structs,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="get_struct",
            description="Get details for a named structure.",
            input_schema={
                "type": "object",
                "properties": {"name": {"type": "string"}},
                "required": ["name"],
                "additionalProperties": False,
            },
            handler=_get_struct,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="get_enum",
            description="Get a named enum type.",
            input_schema={
                "type": "object",
                "properties": {"name": {"type": "string"}},
                "required": ["name"],
                "additionalProperties": False,
            },
            handler=_get_enum,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="get_typedefs",
            description="List typedef-like named types.",
            input_schema={
                "type": "object",
                "properties": {"limit": {"type": "integer", "minimum": 1}},
                "additionalProperties": False,
            },
            handler=_get_typedefs,
            annotations={"readOnlyHint": True},
        )
    )
