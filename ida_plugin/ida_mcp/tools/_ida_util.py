"""Shared IDA helpers used by tools (always called via ida_bridge)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ..address import format_address
from ..errors import ToolError
from ..ida_bridge import is_running_inside_ida


def ensure_ida() -> None:
    if not is_running_inside_ida():
        raise ToolError(
            "DATABASE_NOT_LOADED",
            "This tool requires a running IDA Pro instance with an open database",
        )


def badaddr() -> int:
    import ida_idaapi

    return ida_idaapi.BADADDR


def is_bad_addr(ea: int) -> bool:
    return ea == badaddr() or ea < 0


def require_valid_ea(ea: int) -> int:
    ensure_ida()
    import ida_bytes
    import ida_ida

    if is_bad_addr(ea):
        raise ToolError("ADDRESS_INVALID", f"Invalid address: {format_address(ea) if ea >= 0 else ea}")
    min_ea = ida_ida.inf_get_min_ea()
    max_ea = ida_ida.inf_get_max_ea()
    if ea < min_ea or ea >= max_ea:
        # Still allow if bytes exist (overlays / custom loaders).
        if not ida_bytes.is_loaded(ea):
            raise ToolError(
                "ADDRESS_INVALID",
                f"Address {format_address(ea)} is outside the database range "
                f"[{format_address(min_ea)}, {format_address(max_ea)})",
            )
    return ea


def function_dict(pfn) -> Dict[str, Any]:
    import ida_funcs
    import ida_name

    start = int(pfn.start_ea)
    end = int(pfn.end_ea)
    name = ida_funcs.get_func_name(start) or ida_name.get_ea_name(start) or f"sub_{start:X}"
    return {
        "address": format_address(start),
        "name": name,
        "size": max(0, end - start),
        "start": format_address(start),
        "end": format_address(end),
        "flags": int(getattr(pfn, "flags", 0) or 0),
    }


def get_func_or_raise(ea: int):
    ensure_ida()
    import ida_funcs

    require_valid_ea(ea)
    pfn = ida_funcs.get_func(ea)
    if not pfn:
        raise ToolError(
            "FUNCTION_NOT_FOUND",
            f"No function exists at {format_address(ea)}",
        )
    return pfn


def xref_type_name(xref) -> str:
    """Map ida_xref xref_t to a readable type label."""
    import ida_xref

    t = int(xref.type)
    # Common classifications
    if t in (ida_xref.fl_CF, getattr(ida_xref, "fl_CN", -1)):
        return "call"
    if t in (ida_xref.fl_JF, ida_xref.fl_JN):
        return "jump"
    if t == ida_xref.fl_F:
        return "ordinary_flow"
    if t in (ida_xref.dr_R,):
        return "read"
    if t in (ida_xref.dr_W,):
        return "write"
    if t in (ida_xref.dr_O,):
        return "offset"
    if t in (ida_xref.dr_I,):
        return "informational"
    return f"type_{t}"


def collect_xrefs_to(ea: int, *, code_only: bool = False, data_only: bool = False) -> List[Dict[str, Any]]:
    import idautils

    results = []
    for xref in idautils.XrefsTo(ea):
        is_code = xref.iscode
        if code_only and not is_code:
            continue
        if data_only and is_code:
            continue
        results.append(
            {
                "from": format_address(int(xref.frm)),
                "to": format_address(int(xref.to)),
                "type": xref_type_name(xref),
                "is_code": bool(is_code),
            }
        )
    return results


def collect_xrefs_from(ea: int, *, code_only: bool = False, data_only: bool = False) -> List[Dict[str, Any]]:
    import idautils

    results = []
    for xref in idautils.XrefsFrom(ea):
        is_code = xref.iscode
        if code_only and not is_code:
            continue
        if data_only and is_code:
            continue
        results.append(
            {
                "from": format_address(int(xref.frm)),
                "to": format_address(int(xref.to)),
                "type": xref_type_name(xref),
                "is_code": bool(is_code),
            }
        )
    return results


def demangle(name: str) -> str:
    if not name:
        return name
    try:
        import ida_name

        out = ida_name.demangle_name(name, 0)
        return out or name
    except Exception:
        return name


def compiler_name() -> str:
    import ida_ida
    import ida_typeinf

    cc = ida_ida.inf_get_cc_id()
    mapping = {
        getattr(ida_typeinf, "COMP_MS", -1): "Visual C++",
        getattr(ida_typeinf, "COMP_BC", -1): "Borland C++",
        getattr(ida_typeinf, "COMP_WATCOM", -1): "Watcom C++",
        getattr(ida_typeinf, "COMP_GNU", -1): "GNU C++",
        getattr(ida_typeinf, "COMP_VISAGE", -1): "Visual Age C++",
        getattr(ida_typeinf, "COMP_BP", -1): "Delphi",
        getattr(ida_typeinf, "COMP_UNSURE", -1): "unknown",
    }
    return mapping.get(cc, f"id_{cc}")


def filetype_name() -> str:
    import ida_ida
    import ida_idp

    ft = ida_ida.inf_get_filetype()
    # Prefer ida_ida / ida_loader names when available.
    names = {
        getattr(ida_ida, "f_PE", None): "PE",
        getattr(ida_ida, "f_ELF", None): "ELF",
        getattr(ida_ida, "f_MACHO", None): "Mach-O",
        getattr(ida_ida, "f_BIN", None): "Binary",
        getattr(ida_ida, "f_COFF", None): "COFF",
        getattr(ida_ida, "f_HEX", None): "HEX",
    }
    for key, label in names.items():
        if key is not None and ft == key:
            return label
    return f"type_{ft}"


def current_ea() -> Optional[int]:
    ensure_ida()
    import ida_kernwin

    ea = ida_kernwin.get_screen_ea()
    if is_bad_addr(int(ea)):
        return None
    return int(ea)


def hex_bytes(data: bytes) -> str:
    return data.hex().upper()
