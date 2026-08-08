"""Function analysis helpers built from IDA data."""

from __future__ import annotations

from typing import Any, Dict, List, Set

from ..address import format_address, parse_address
from ..ida_bridge import execute_in_ida_thread
from .registry import ToolRegistry, ToolSpec
from ._ida_util import collect_xrefs_to, ensure_ida, function_dict, get_func_or_raise


def _analyze_function(args: Dict[str, Any]) -> Dict[str, Any]:
    ea = parse_address(args["address"])

    def work() -> Dict[str, Any]:
        ensure_ida()
        import ida_bytes
        import ida_funcs
        import ida_nalt
        import ida_ua
        import idautils
        import ida_xref

        pfn = get_func_or_raise(ea)
        info = function_dict(pfn)
        start = int(pfn.start_ea)

        # Calls / called_by
        from .callgraph import _callees_of, _callers_of, _func_name

        callees = [
            {"address": format_address(c), "name": _func_name(c)} for c in _callees_of(start)
        ]
        callers = [
            {"address": format_address(c), "name": _func_name(c)} for c in _callers_of(start)
        ]

        # Strings referenced
        strings: List[Dict[str, Any]] = []
        imports: List[Dict[str, Any]] = []
        constants: List[Dict[str, Any]] = []
        branches: List[Dict[str, Any]] = []
        loop_edges: List[Dict[str, Any]] = []

        import_addrs: Set[int] = set()
        qty = ida_nalt.get_import_module_qty()
        for mi in range(qty):
            def cb(iea, name, ordinal, _mi=mi):
                import_addrs.add(int(iea))
                return True
            ida_nalt.enum_import_names(mi, cb)

        for head in idautils.FuncItems(start):
            for xref in idautils.XrefsFrom(head):
                to = int(xref.to)
                # string?
                try:
                    s = ida_bytes.get_strlit_contents(to, -1, -1)
                    if s:
                        if isinstance(s, bytes):
                            s = s.decode("utf-8", errors="replace")
                        strings.append(
                            {
                                "address": format_address(to),
                                "value": s,
                                "from": format_address(int(head)),
                            }
                        )
                except Exception:
                    pass
                if to in import_addrs:
                    import ida_name
                    imports.append(
                        {
                            "address": format_address(to),
                            "name": ida_funcs.get_func_name(to) or ida_name.get_ea_name(to),
                            "from": format_address(int(head)),
                        }
                    )
                if xref.type in (ida_xref.fl_JF, ida_xref.fl_JN):
                    branches.append(
                        {
                            "from": format_address(int(head)),
                            "to": format_address(to),
                            "type": "jump",
                        }
                    )
                    # Heuristic loop: backward edge inside function
                    if int(pfn.start_ea) <= to < int(pfn.end_ea) and to <= int(head):
                        loop_edges.append(
                            {"from": format_address(int(head)), "to": format_address(to)}
                        )

            insn = ida_ua.insn_t()
            if ida_ua.decode_insn(insn, head) > 0:
                for i in range(8):
                    op = insn.ops[i]
                    if op.type == 0:
                        break
                    # Immediate
                    if op.type == getattr(ida_ua, "o_imm", 5):
                        constants.append(
                            {
                                "address": format_address(int(head)),
                                "value": format_address(int(op.value)),
                            }
                        )

        # Variables / args / pseudocode via Hex-Rays when present
        variables: List[Dict[str, Any]] = []
        arguments: List[Dict[str, Any]] = []
        pseudocode = None
        try:
            import ida_hexrays

            if ida_hexrays.init_hexrays_plugin():
                cfunc = ida_hexrays.decompile(start)
                if cfunc:
                    pseudocode = str(cfunc)
                    try:
                        from .decompiler import _lvar_flag

                        for lv in cfunc.get_lvars():
                            item = {
                                "name": lv.name,
                                "is_arg": _lvar_flag(lv, "is_arg_var"),
                                "type": str(lv.type() if callable(getattr(lv, "type", None)) else getattr(lv, "type", ""))
                                if hasattr(lv, "type")
                                else "",
                            }
                            variables.append(item)
                            if item["is_arg"]:
                                arguments.append(item)
                    except Exception:
                        pass
        except Exception:
            pass

        # Deduplicate strings/imports
        def dedupe(items, key):
            seen = set()
            out = []
            for it in items:
                k = key(it)
                if k in seen:
                    continue
                seen.add(k)
                out.append(it)
            return out

        return {
            "function": info["name"],
            "address": info["address"],
            "size": info["size"],
            "calls": callees,
            "called_by": callers,
            "strings": dedupe(strings, lambda x: (x["address"], x["value"])),
            "imports": dedupe(imports, lambda x: x["address"]),
            "constants": dedupe(constants, lambda x: (x["address"], x["value"]))[:100],
            "branches": branches[:200],
            "loops": loop_edges[:100],
            "variables": variables,
            "arguments": arguments,
            "pseudocode": pseudocode,
        }

    return execute_in_ida_thread(work, mode="read")


def _summarize_function(args: Dict[str, Any]) -> Dict[str, Any]:
    data = _analyze_function(args)
    lines = [
        f"Function {data['function']} @ {data['address']} ({data['size']} bytes)",
        f"Callers: {len(data['called_by'])}, Callees: {len(data['calls'])}",
        f"Strings: {len(data['strings'])}, Imports: {len(data['imports'])}",
        f"Branches: {len(data['branches'])}, Loop edges: {len(data['loops'])}",
    ]
    if data["imports"]:
        lines.append("Imports: " + ", ".join(i.get("name") or i["address"] for i in data["imports"][:20]))
    if data["strings"]:
        lines.append("Strings: " + "; ".join(repr(s["value"])[:60] for s in data["strings"][:10]))
    return {"summary": "\n".join(lines), "analysis": data}


def _find_function_behavior(args: Dict[str, Any]) -> Dict[str, Any]:
    data = _analyze_function(args)
    tags: List[str] = []
    import_names = " ".join((i.get("name") or "").lower() for i in data["imports"])
    string_blob = " ".join(s.get("value") or "" for s in data["strings"]).lower()
    if any(k in import_names for k in ("socket", "connect", "send", "recv", "winhttp", "internet")):
        tags.append("network")
    if any(k in import_names for k in ("createfile", "readfile", "writefile", "fopen")):
        tags.append("filesystem")
    if any(k in import_names for k in ("regopen", "regset", "regquery")):
        tags.append("registry")
    if any(k in import_names for k in ("virtualalloc", "virtualprotect", "writeprocessmemory")):
        tags.append("memory_manipulation")
    if any(k in import_names for k in ("createremotethread", "ntmapview", "loadlibrary")):
        tags.append("code_injection_or_loading")
    if data["loops"]:
        tags.append("has_loops")
    if len(data["calls"]) > 20:
        tags.append("high_fanout")
    if "password" in string_blob or "http://" in string_blob or "https://" in string_blob:
        tags.append("interesting_strings")
    return {"address": data["address"], "name": data["function"], "behaviors": tags, "analysis": data}


def register_tools(registry: ToolRegistry) -> None:
    schema = {
        "type": "object",
        "properties": {"address": {"type": "string"}},
        "required": ["address"],
        "additionalProperties": False,
    }
    registry.register(
        ToolSpec(
            name="analyze_function",
            description="Gather a structured analysis of a function from IDA (calls, strings, imports, pseudocode).",
            input_schema=schema,
            handler=_analyze_function,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="summarize_function",
            description="Produce a short textual summary of a function from IDA data.",
            input_schema=schema,
            handler=_summarize_function,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="find_function_behavior",
            description="Heuristic behavior tags for a function (network, filesystem, etc.).",
            input_schema=schema,
            handler=_find_function_behavior,
            annotations={"readOnlyHint": True},
        )
    )
