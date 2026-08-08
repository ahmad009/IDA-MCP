"""Search tools using IDA 9.4 native APIs (find_bytes / find_text / find_imm)."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from ..address import format_address, parse_address, parse_optional_address
from ..config import get_config
from ..errors import ToolError
from ..ida_bridge import execute_in_ida_thread
from .registry import ToolRegistry, ToolSpec
from ..validation import clamp_limit, optional_int, optional_str
from ._ida_util import ensure_ida


def _range(args: Dict[str, Any]) -> Tuple[int, int]:
    import ida_ida

    start = parse_optional_address(args.get("start"), field="start")
    end = parse_optional_address(args.get("end"), field="end")
    if start is None:
        start = int(ida_ida.inf_get_min_ea())
    if end is None:
        end = int(ida_ida.inf_get_max_ea())
    if end < start:
        raise ToolError("VALIDATION_ERROR", "end must be >= start")
    return start, end


def _parse_ida_pattern(pattern: str) -> str:
    """Normalize '48 8B ?? ??' style patterns for find_bytes."""
    text = pattern.strip()
    if not text:
        raise ToolError("VALIDATION_ERROR", "pattern must not be empty")
    # Allow continuous hex too: 488BXXXX -> spaced with ?? for XX? Keep simple.
    if " " not in text and re.fullmatch(r"[0-9A-Fa-f?]+", text.replace("?", "?")):
        # Insert spaces every 2 nibbles when even length of token pairs.
        cleaned = text.replace(" ", "")
        # Treat ?? as wildcard byte already encoded as ??
        parts = []
        i = 0
        while i < len(cleaned):
            if cleaned[i] == "?":
                # consume ??
                if i + 1 < len(cleaned) and cleaned[i + 1] == "?":
                    parts.append("?")
                    i += 2
                else:
                    parts.append("?")
                    i += 1
            else:
                if i + 1 >= len(cleaned):
                    raise ToolError("VALIDATION_ERROR", f"Odd-length hex pattern: {pattern}")
                parts.append(cleaned[i : i + 2])
                i += 2
        return " ".join(parts)
    return text


def _search_bytes(args: Dict[str, Any]) -> Dict[str, Any]:
    pattern = optional_str(args, "pattern") or optional_str(args, "bytes")
    if not pattern:
        raise ToolError("VALIDATION_ERROR", "pattern is required")
    limit = clamp_limit(
        optional_int(args, "limit", get_config().max_search_results),
        default=get_config().max_search_results,
        maximum=5000,
    )

    def work() -> Dict[str, Any]:
        ensure_ida()
        import ida_bytes
        import ida_idaapi

        start, end = _range(args)
        pat = _parse_ida_pattern(pattern)
        matches: List[Dict[str, Any]] = []
        cur = start
        bad = ida_idaapi.BADADDR
        while len(matches) < limit and cur < end:
            try:
                # IDA 9.4 friendly API
                ea = ida_bytes.find_bytes(pat, cur, None if end is None else end)
            except TypeError:
                # Alternate signature: find_bytes(bs, range_start, range_size=...)
                try:
                    ea = ida_bytes.find_bytes(pat, cur, end - cur)
                except Exception as exc:  # noqa: BLE001
                    raise ToolError("SEARCH_FAILED", f"find_bytes failed: {exc}") from exc
            except Exception as exc:  # noqa: BLE001
                raise ToolError("SEARCH_FAILED", f"find_bytes failed: {exc}") from exc

            if ea is None or ea == bad or int(ea) >= end:
                break
            ea = int(ea)
            matches.append({"address": format_address(ea)})
            cur = ea + 1
        return {"pattern": pat, "count": len(matches), "matches": matches}

    return execute_in_ida_thread(work, mode="read")


def _search_text(args: Dict[str, Any]) -> Dict[str, Any]:
    text = optional_str(args, "text") or optional_str(args, "query")
    if not text:
        raise ToolError("VALIDATION_ERROR", "text is required")
    limit = clamp_limit(
        optional_int(args, "limit", get_config().max_search_results),
        default=get_config().max_search_results,
        maximum=5000,
    )

    def work() -> Dict[str, Any]:
        ensure_ida()
        import ida_bytes
        import ida_idaapi
        import ida_search

        start, end = _range(args)
        matches: List[Dict[str, Any]] = []
        cur = start
        bad = ida_idaapi.BADADDR

        # Prefer find_string when available (IDA 9.x).
        finder = getattr(ida_bytes, "find_string", None)
        while len(matches) < limit and cur < end:
            if finder is not None:
                try:
                    ea = finder(text, cur, end)
                except TypeError:
                    ea = finder(text, cur)
            else:
                # SEARCH_DOWN
                flags = getattr(ida_search, "SEARCH_DOWN", 1) | getattr(
                    ida_search, "SEARCH_CASE", 0
                )
                ea = ida_search.find_text(cur, 0, 0, text, flags)

            if ea is None or ea == bad or int(ea) >= end:
                break
            ea = int(ea)
            matches.append({"address": format_address(ea), "text": text})
            cur = ea + 1
        return {"text": text, "count": len(matches), "matches": matches}

    return execute_in_ida_thread(work, mode="read")


def _search_immediate(args: Dict[str, Any]) -> Dict[str, Any]:
    value = args.get("value")
    if value is None:
        raise ToolError("VALIDATION_ERROR", "value is required")
    if isinstance(value, str):
        imm = parse_address(value, field="value")
    else:
        imm = int(value)
    limit = clamp_limit(
        optional_int(args, "limit", get_config().max_search_results),
        default=get_config().max_search_results,
        maximum=5000,
    )

    def work() -> Dict[str, Any]:
        ensure_ida()
        import ida_idaapi
        import ida_search

        start, end = _range(args)
        matches: List[Dict[str, Any]] = []
        cur = start
        bad = ida_idaapi.BADADDR
        flags = getattr(ida_search, "SEARCH_DOWN", 1)
        while len(matches) < limit and cur < end:
            # find_imm returns (ea, n) style in some versions via pointer; IDAPython usually returns ea.
            result = ida_search.find_imm(cur, flags, imm)
            if isinstance(result, (tuple, list)):
                ea = int(result[0])
            else:
                ea = int(result)
            if ea == bad or ea >= end or ea < cur:
                break
            matches.append({"address": format_address(ea), "value": format_address(imm)})
            cur = ea + 1
        return {"value": format_address(imm), "count": len(matches), "matches": matches}

    return execute_in_ida_thread(work, mode="read")


def _search_instruction(args: Dict[str, Any]) -> Dict[str, Any]:
    """Search disassembly text for a mnemonic/operand substring."""
    text = optional_str(args, "text") or optional_str(args, "mnemonic")
    if not text:
        raise ToolError("VALIDATION_ERROR", "text or mnemonic is required")
    limit = clamp_limit(
        optional_int(args, "limit", get_config().max_search_results),
        default=get_config().max_search_results,
        maximum=5000,
    )

    def work() -> Dict[str, Any]:
        ensure_ida()
        import ida_ida
        import ida_lines
        import ida_ua

        start, end = _range(args)
        needle = text.lower()
        matches: List[Dict[str, Any]] = []
        ea = start
        max_ea = min(end, int(ida_ida.inf_get_max_ea()))
        # Bound scan iterations for safety.
        max_steps = 2_000_000
        steps = 0
        while ea < max_ea and len(matches) < limit and steps < max_steps:
            steps += 1
            insn = ida_ua.insn_t()
            length = ida_ua.decode_insn(insn, ea)
            if length <= 0:
                ea += 1
                continue
            line = ida_lines.generate_disasm_line(ea, 0) or ""
            try:
                cleaned = ida_lines.tag_remove(line).lower()
            except Exception:
                cleaned = line.lower()
            mnem = (ida_ua.print_insn_mnem(ea) or "").lower()
            if needle in cleaned or needle == mnem:
                matches.append(
                    {
                        "address": format_address(ea),
                        "disassembly": ida_lines.tag_remove(line) if hasattr(ida_lines, "tag_remove") else line,
                    }
                )
            ea += length
        return {"text": text, "count": len(matches), "matches": matches}

    return execute_in_ida_thread(work, mode="read")


def register_tools(registry: ToolRegistry) -> None:
    range_props = {
        "start": {"type": "string"},
        "end": {"type": "string"},
        "limit": {"type": "integer", "minimum": 1},
    }
    registry.register(
        ToolSpec(
            name="search_bytes",
            description="Search for a byte pattern (e.g. '48 8B ?? ??'). Uses IDA find_bytes.",
            input_schema={
                "type": "object",
                "properties": {
                    "pattern": {"type": "string"},
                    "bytes": {"type": "string"},
                    **range_props,
                },
                "additionalProperties": False,
            },
            handler=_search_bytes,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="search_text",
            description="Search for a text/string in the database.",
            input_schema={
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "query": {"type": "string"},
                    **range_props,
                },
                "additionalProperties": False,
            },
            handler=_search_text,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="search_immediate",
            description="Search for an immediate value in instructions.",
            input_schema={
                "type": "object",
                "properties": {
                    "value": {"type": ["integer", "string"]},
                    **range_props,
                },
                "required": ["value"],
                "additionalProperties": False,
            },
            handler=_search_immediate,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="search_instruction",
            description="Search disassembly for a mnemonic or substring.",
            input_schema={
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "mnemonic": {"type": "string"},
                    **range_props,
                },
                "additionalProperties": False,
            },
            handler=_search_instruction,
            annotations={"readOnlyHint": True},
        )
    )
