"""Call graph / path tracing tools."""

from __future__ import annotations

from collections import deque
from typing import Any, Dict, List, Optional, Set, Tuple

from ..address import format_address, parse_address, parse_optional_address
from ..config import get_config
from ..errors import ToolError
from ..ida_bridge import execute_in_ida_thread
from .registry import ToolRegistry, ToolSpec
from ..validation import clamp_limit, optional_int, optional_str
from ._ida_util import ensure_ida, get_func_or_raise


def _func_name(ea: int) -> str:
    import ida_funcs
    import ida_name

    pfn = ida_funcs.get_func(ea)
    if pfn:
        return ida_funcs.get_func_name(pfn.start_ea) or f"sub_{int(pfn.start_ea):X}"
    return ida_name.get_ea_name(ea) or format_address(ea)


def _func_start(ea: int) -> Optional[int]:
    import ida_funcs

    pfn = ida_funcs.get_func(ea)
    return int(pfn.start_ea) if pfn else None


def _callees_of(func_ea: int) -> List[int]:
    import ida_funcs
    import ida_xref
    import idautils

    pfn = ida_funcs.get_func(func_ea)
    if not pfn:
        return []
    targets: Set[int] = set()
    for head in idautils.FuncItems(pfn.start_ea):
        for xref in idautils.XrefsFrom(head):
            if xref.type in (ida_xref.fl_CF, getattr(ida_xref, "fl_CN", -2)):
                tgt = _func_start(int(xref.to)) or int(xref.to)
                targets.add(int(tgt))
    return sorted(targets)


def _callers_of(func_ea: int) -> List[int]:
    import ida_funcs
    import ida_xref
    import idautils

    pfn = ida_funcs.get_func(func_ea)
    target = int(pfn.start_ea) if pfn else int(func_ea)
    callers: Set[int] = set()
    for xref in idautils.XrefsTo(target):
        if xref.type in (ida_xref.fl_CF, getattr(ida_xref, "fl_CN", -2)) or xref.iscode:
            start = _func_start(int(xref.frm))
            if start is not None:
                callers.add(start)
    return sorted(callers)


def _resolve_target(spec: str) -> int:
    """Resolve address or name to a function/import EA."""
    import ida_name
    import ida_nalt
    import idautils

    # Try address first if it looks numeric/hex.
    try:
        return parse_address(spec)
    except ToolError:
        pass

    ea = ida_name.get_name_ea(0, spec)
    from ._ida_util import is_bad_addr

    if not is_bad_addr(int(ea)):
        return int(ea)

    needle = spec.lower()
    aliases = {needle, f"__imp_{needle}", f"_{needle}"}

    # Exact / alias name table scan.
    for nea, name in idautils.Names():
        if name.lower() in aliases or name.lower() == needle:
            return int(nea)

    # Import enumeration (covers undecorated import names).
    qty = ida_nalt.get_import_module_qty()
    for mod_index in range(qty):
        found: List[int] = []

        def callback(iea, name, ordinal, _found=found):
            n = (name or "").lower()
            if n == needle or n in aliases or n.endswith(needle):
                _found.append(int(iea))
            return True

        ida_nalt.enum_import_names(mod_index, callback)
        if found:
            return found[0]

    # Case-insensitive contains as last resort.
    for nea, name in idautils.Names():
        if needle and needle in name.lower():
            return int(nea)

    raise ToolError("NAME_NOT_FOUND", f"Could not resolve target: {spec}")


def _get_callers(args: Dict[str, Any]) -> Dict[str, Any]:
    ea = parse_address(args["address"])

    def work() -> Dict[str, Any]:
        ensure_ida()
        pfn = get_func_or_raise(ea)
        callers = _callers_of(int(pfn.start_ea))
        return {
            "address": format_address(int(pfn.start_ea)),
            "name": _func_name(int(pfn.start_ea)),
            "count": len(callers),
            "callers": [
                {"address": format_address(c), "name": _func_name(c)} for c in callers
            ],
        }

    return execute_in_ida_thread(work, mode="read")


def _get_callees(args: Dict[str, Any]) -> Dict[str, Any]:
    ea = parse_address(args["address"])

    def work() -> Dict[str, Any]:
        ensure_ida()
        pfn = get_func_or_raise(ea)
        callees = _callees_of(int(pfn.start_ea))
        return {
            "address": format_address(int(pfn.start_ea)),
            "name": _func_name(int(pfn.start_ea)),
            "count": len(callees),
            "callees": [
                {"address": format_address(c), "name": _func_name(c)} for c in callees
            ],
        }

    return execute_in_ida_thread(work, mode="read")


def _get_call_graph(args: Dict[str, Any]) -> Dict[str, Any]:
    ea = parse_address(args["address"])
    depth = optional_int(args, "depth", 2) or 2
    depth = max(1, min(depth, get_config().max_call_depth))
    direction = (optional_str(args, "direction", "callees") or "callees").lower()

    def work() -> Dict[str, Any]:
        ensure_ida()
        pfn = get_func_or_raise(ea)
        root = int(pfn.start_ea)
        nodes: Dict[str, Dict[str, Any]] = {}
        edges: List[Dict[str, str]] = []

        def add_node(fea: int) -> str:
            key = format_address(fea)
            if key not in nodes:
                nodes[key] = {"address": key, "name": _func_name(fea)}
            return key

        add_node(root)
        frontier = {root}
        visited: Set[int] = {root}
        for _ in range(depth):
            nxt: Set[int] = set()
            for fea in frontier:
                neighbors = _callees_of(fea) if direction != "callers" else _callers_of(fea)
                src = add_node(fea)
                for n in neighbors:
                    dst = add_node(n)
                    edges.append({"from": src, "to": dst})
                    if n not in visited:
                        visited.add(n)
                        nxt.add(n)
            frontier = nxt
            if not frontier:
                break
        return {
            "root": format_address(root),
            "direction": direction,
            "depth": depth,
            "nodes": list(nodes.values()),
            "edges": edges,
        }

    return execute_in_ida_thread(work, mode="read")


def _trace_call_path(args: Dict[str, Any]) -> Dict[str, Any]:
    source_raw = args.get("source")
    target_raw = args.get("target")
    if source_raw is None or target_raw is None:
        raise ToolError("VALIDATION_ERROR", "source and target are required")
    max_depth = optional_int(args, "max_depth", get_config().max_call_depth) or get_config().max_call_depth
    max_depth = max(1, min(max_depth, get_config().max_call_depth))

    def work() -> Dict[str, Any]:
        ensure_ida()
        source = _resolve_target(str(source_raw))
        target = _resolve_target(str(target_raw))
        src_func = _func_start(source) or source
        tgt_func = _func_start(target) or target

        # BFS from source following callees.
        queue: deque[Tuple[int, List[int]]] = deque([(src_func, [src_func])])
        visited: Set[int] = {src_func}
        found: Optional[List[int]] = None
        while queue:
            node, path = queue.popleft()
            if node == tgt_func or node == target:
                found = path
                break
            if len(path) > max_depth:
                continue
            for cal in _callees_of(node):
                if cal in visited:
                    continue
                visited.add(cal)
                queue.append((cal, path + [cal]))
            # Also allow direct call to target address (imports).
            if target not in visited:
                # Check if any instruction in node calls target directly.
                import ida_funcs
                import idautils
                import ida_xref

                pfn = ida_funcs.get_func(node)
                if pfn:
                    for head in idautils.FuncItems(pfn.start_ea):
                        for xref in idautils.XrefsFrom(head):
                            if int(xref.to) == target and target not in visited:
                                visited.add(target)
                                queue.append((target, path + [target]))

        if not found:
            raise ToolError(
                "NOT_FOUND",
                f"No call path from {format_address(src_func)} to "
                f"{_func_name(tgt_func)} within depth {max_depth}",
            )

        chain_names = [_func_name(x) for x in found]
        pretty = "\n    â†“\n".join(chain_names)
        return {
            "source": format_address(src_func),
            "target": format_address(tgt_func),
            "depth": len(found) - 1,
            "path": [
                {"address": format_address(x), "name": _func_name(x)} for x in found
            ],
            "path_text": pretty,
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
            name="get_callers",
            description="List functions that call the given function.",
            input_schema=addr_schema,
            handler=_get_callers,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="get_callees",
            description="List functions called by the given function.",
            input_schema=addr_schema,
            handler=_get_callees,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="get_call_graph",
            description="Build a bounded call graph around a function (callees or callers).",
            input_schema={
                "type": "object",
                "properties": {
                    "address": {"type": "string"},
                    "depth": {"type": "integer", "minimum": 1},
                    "direction": {"type": "string", "enum": ["callees", "callers"]},
                },
                "required": ["address"],
                "additionalProperties": False,
            },
            handler=_get_call_graph,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="trace_call_path",
            description="BFS-trace a call path from source address/name to target address/name.",
            input_schema={
                "type": "object",
                "properties": {
                    "source": {"type": "string"},
                    "target": {"type": "string"},
                    "max_depth": {"type": "integer", "minimum": 1},
                },
                "required": ["source", "target"],
                "additionalProperties": False,
            },
            handler=_trace_call_path,
            annotations={"readOnlyHint": True},
        )
    )
