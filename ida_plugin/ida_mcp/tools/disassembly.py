"""Disassembly tools."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..address import format_address, parse_address, parse_optional_address
from ..errors import ToolError
from ..ida_bridge import execute_in_ida_thread
from .registry import ToolRegistry, ToolSpec
from ..validation import optional_int, optional_str
from ._ida_util import ensure_ida, get_func_or_raise, hex_bytes, require_valid_ea


def _disasm_at(ea: int) -> Optional[Dict[str, Any]]:
    import ida_bytes
    import ida_lines
    import ida_ua

    insn = ida_ua.insn_t()
    length = ida_ua.decode_insn(insn, ea)
    if length <= 0:
        return None
    raw = ida_bytes.get_bytes(ea, length) or b""
    mnem = ida_ua.print_insn_mnem(ea) or ""
    # Operands via disassembly line tags stripped.
    line = ida_lines.generate_disasm_line(ea, 0) or ""
    # Remove IDA color tags.
    try:
        import ida_lines as L

        operands = L.tag_remove(line)
        if mnem and operands.startswith(mnem):
            operands = operands[len(mnem) :].strip()
        else:
            # Fallback: full cleaned line
            operands = operands
    except Exception:
        operands = line

    comment = ida_bytes.get_cmt(ea, False) or ida_bytes.get_cmt(ea, True) or ""
    return {
        "address": format_address(ea),
        "bytes": hex_bytes(raw),
        "length": length,
        "mnemonic": mnem,
        "operands": operands,
        "comment": comment,
        "disassembly": f"{format_address(ea)}: {mnem} {operands}".rstrip(),
    }


def _get_disassembly(args: Dict[str, Any]) -> Dict[str, Any]:
    count = optional_int(args, "instruction_count", None)
    scope = optional_str(args, "scope", "auto") or "auto"
    start = parse_optional_address(args.get("address") or args.get("start"), field="address")
    end = parse_optional_address(args.get("end"), field="end")

    def work() -> Dict[str, Any]:
        ensure_ida()
        import ida_funcs
        import ida_ida

        ea = start
        if ea is None:
            import ida_kernwin

            ea = int(ida_kernwin.get_screen_ea())
        require_valid_ea(ea)

        instructions: List[Dict[str, Any]] = []
        effective_scope = scope

        if effective_scope == "auto":
            if end is not None:
                effective_scope = "range"
            elif count is not None:
                effective_scope = "count"
            elif ida_funcs.get_func(ea):
                effective_scope = "function"
            else:
                effective_scope = "count"

        if effective_scope == "function":
            pfn = get_func_or_raise(ea)
            cur = int(pfn.start_ea)
            limit_end = int(pfn.end_ea)
            max_insns = count or 5000
            while cur < limit_end and len(instructions) < max_insns:
                item = _disasm_at(cur)
                if not item:
                    cur += 1
                    continue
                instructions.append(item)
                cur += int(item["length"])
        elif effective_scope == "range":
            if end is None:
                raise ToolError("VALIDATION_ERROR", "scope=range requires 'end'")
            cur = ea
            max_ea = min(int(end), int(ida_ida.inf_get_max_ea()))
            max_insns = count or 5000
            while cur < max_ea and len(instructions) < max_insns:
                item = _disasm_at(cur)
                if not item:
                    cur += 1
                    continue
                instructions.append(item)
                cur += int(item["length"])
        else:
            # single / count
            n = 1 if effective_scope == "single" else (count or 50)
            n = max(1, min(n, 5000))
            cur = ea
            max_ea = int(ida_ida.inf_get_max_ea())
            while len(instructions) < n and cur < max_ea:
                item = _disasm_at(cur)
                if not item:
                    cur += 1
                    continue
                instructions.append(item)
                cur += int(item["length"])

        return {
            "scope": effective_scope,
            "start": format_address(ea),
            "count": len(instructions),
            "instructions": instructions,
        }

    return execute_in_ida_thread(work, mode="read")


def register_tools(registry: ToolRegistry) -> None:
    registry.register(
        ToolSpec(
            name="get_disassembly",
            description=(
                "Disassemble instructions at an address. Supports single instruction, "
                "count-based listing, address range, or whole function (scope=auto|single|count|range|function)."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "address": {"type": "string"},
                    "start": {"type": "string"},
                    "end": {"type": "string"},
                    "instruction_count": {"type": "integer", "minimum": 1},
                    "scope": {
                        "type": "string",
                        "enum": ["auto", "single", "count", "range", "function"],
                    },
                },
                "additionalProperties": False,
            },
            handler=_get_disassembly,
            annotations={"readOnlyHint": True},
        )
    )
