"""String listing and search tools."""

from __future__ import annotations

from typing import Any, Dict, List

from ..address import format_address, parse_address
from ..config import get_config
from ..errors import ToolError
from ..ida_bridge import execute_in_ida_thread
from .registry import ToolRegistry, ToolSpec
from ..validation import clamp_limit, optional_bool, optional_int, optional_str
from ._ida_util import collect_xrefs_to, ensure_ida


def _strtype_name(strtype: int) -> str:
    import ida_nalt

    mapping = {
        getattr(ida_nalt, "STRTYPE_C", -1): "ASCII/C",
        getattr(ida_nalt, "STRTYPE_C_16", -1): "UTF-16",
        getattr(ida_nalt, "STRTYPE_C_32", -1): "UTF-32",
        getattr(ida_nalt, "STRTYPE_PASCAL", -1): "Pascal",
        getattr(ida_nalt, "STRTYPE_LEN2", -1): "Len2",
        getattr(ida_nalt, "STRTYPE_LEN4", -1): "Len4",
        getattr(ida_nalt, "STRTYPE_TERMCHR", -1): "TermChr",
    }
    for key, label in mapping.items():
        if key != -1 and strtype == key:
            return label
    return f"type_{strtype}"


def _string_text(item) -> str:
    try:
        return str(item)
    except Exception:
        try:
            import ida_bytes

            raw = ida_bytes.get_strlit_contents(item.ea, item.length, item.strtype)
            if raw is None:
                return ""
            if isinstance(raw, bytes):
                return raw.decode("utf-8", errors="replace")
            return str(raw)
        except Exception:
            return ""


def _list_strings(args: Dict[str, Any]) -> Dict[str, Any]:
    offset = optional_int(args, "offset", 0) or 0
    limit = clamp_limit(optional_int(args, "limit", 100), default=100, maximum=5000)
    contains = optional_str(args, "contains")
    encoding = optional_str(args, "encoding")

    def work() -> Dict[str, Any]:
        ensure_ida()
        import idautils

        strings = idautils.Strings()
        try:
            strings.setup(strtypes=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9])
        except Exception:
            pass

        items: List[Dict[str, Any]] = []
        for s in strings:
            text = _string_text(s)
            type_name = _strtype_name(int(s.strtype))
            if contains and contains.lower() not in text.lower():
                continue
            if encoding:
                enc = encoding.lower()
                if enc in {"ascii", "c", "utf-8", "utf8"} and "UTF-16" in type_name:
                    continue
                if enc in {"utf-16", "utf16", "unicode", "wide"}:
                    if "16" not in type_name and "unicode" not in type_name.lower():
                        continue
            items.append(
                {
                    "address": format_address(int(s.ea)),
                    "length": int(s.length),
                    "type": type_name,
                    "value": text,
                }
            )

        total = len(items)
        page = items[offset : offset + limit]
        return {"total": total, "offset": offset, "limit": limit, "strings": page}

    return execute_in_ida_thread(work, mode="read")


def _find_string(args: Dict[str, Any]) -> Dict[str, Any]:
    query = optional_str(args, "text") or optional_str(args, "query")
    if not query:
        raise ToolError("VALIDATION_ERROR", "text/query is required")
    exact = optional_bool(args, "exact", False)
    limit = clamp_limit(
        optional_int(args, "limit", get_config().max_search_results),
        default=get_config().max_search_results,
        maximum=5000,
    )

    def work() -> Dict[str, Any]:
        ensure_ida()
        import idautils

        strings = idautils.Strings()
        matches: List[Dict[str, Any]] = []
        ql = query.lower()
        for s in strings:
            text = _string_text(s)
            ok = text == query if exact else ql in text.lower()
            if not ok:
                continue
            matches.append(
                {
                    "address": format_address(int(s.ea)),
                    "length": int(s.length),
                    "type": _strtype_name(int(s.strtype)),
                    "value": text,
                }
            )
            if len(matches) >= limit:
                break
        return {"query": query, "exact": exact, "count": len(matches), "matches": matches}

    return execute_in_ida_thread(work, mode="read")


def _get_string_references(args: Dict[str, Any]) -> Dict[str, Any]:
    ea = parse_address(args["address"])

    def work() -> Dict[str, Any]:
        ensure_ida()
        import ida_funcs

        xrefs = collect_xrefs_to(ea)
        enriched = []
        for x in xrefs:
            from ..address import parse_address as pa

            frm = pa(x["from"])
            pfn = ida_funcs.get_func(frm)
            item = dict(x)
            if pfn:
                item["function"] = ida_funcs.get_func_name(pfn.start_ea)
                item["function_address"] = format_address(int(pfn.start_ea))
            enriched.append(item)
        return {"address": format_address(ea), "references": enriched, "count": len(enriched)}

    return execute_in_ida_thread(work, mode="read")


def register_tools(registry: ToolRegistry) -> None:
    registry.register(
        ToolSpec(
            name="list_strings",
            description="List strings from the IDA string list (ASCII/UTF-8/UTF-16/etc).",
            input_schema={
                "type": "object",
                "properties": {
                    "offset": {"type": "integer", "minimum": 0},
                    "limit": {"type": "integer", "minimum": 0},
                    "contains": {"type": "string"},
                    "encoding": {"type": "string"},
                },
                "additionalProperties": False,
            },
            handler=_list_strings,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="find_string",
            description="Find strings by exact or substring match.",
            input_schema={
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "query": {"type": "string"},
                    "exact": {"type": "boolean"},
                    "limit": {"type": "integer", "minimum": 1},
                },
                "additionalProperties": False,
            },
            handler=_find_string,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="get_string_references",
            description="Get cross-references to a string address.",
            input_schema={
                "type": "object",
                "properties": {"address": {"type": "string"}},
                "required": ["address"],
                "additionalProperties": False,
            },
            handler=_get_string_references,
            annotations={"readOnlyHint": True},
        )
    )
