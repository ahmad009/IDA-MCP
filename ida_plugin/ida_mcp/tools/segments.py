"""Segment tools."""

from __future__ import annotations

from typing import Any, Dict, List

from ..address import format_address, parse_address
from ..errors import ToolError
from ..ida_bridge import execute_in_ida_thread
from .registry import ToolRegistry, ToolSpec
from ..validation import optional_str
from ._ida_util import ensure_ida


def _perm_string(seg) -> str:
    perms = []
    # segment_t.perm bits: SEGPERM_EXEC/WRITE/READ
    try:
        import ida_segment

        perm = int(getattr(seg, "perm", 0) or 0)
        if perm & getattr(ida_segment, "SEGPERM_READ", 4):
            perms.append("r")
        if perm & getattr(ida_segment, "SEGPERM_WRITE", 2):
            perms.append("w")
        if perm & getattr(ida_segment, "SEGPERM_EXEC", 1):
            perms.append("x")
    except Exception:
        pass
    return "".join(perms) or "---"


def _seg_dict(seg) -> Dict[str, Any]:
    import ida_segment

    start = int(seg.start_ea)
    end = int(seg.end_ea)
    name = ida_segment.get_segm_name(seg) or ""
    klass = ida_segment.get_segm_class(seg) or ""
    return {
        "name": name,
        "start": format_address(start),
        "end": format_address(end),
        "size": max(0, end - start),
        "permissions": _perm_string(seg),
        "class": klass,
        "bitness": int(getattr(seg, "bitness", 0) or 0),
    }


def _list_segments(_args: Dict[str, Any]) -> Dict[str, Any]:
    def work() -> Dict[str, Any]:
        ensure_ida()
        import ida_segment
        import idautils

        segs: List[Dict[str, Any]] = []
        for ea in idautils.Segments():
            seg = ida_segment.getseg(ea)
            if seg:
                segs.append(_seg_dict(seg))
        return {"count": len(segs), "segments": segs}

    return execute_in_ida_thread(work, mode="read")


def _get_segment(args: Dict[str, Any]) -> Dict[str, Any]:
    name = optional_str(args, "name")
    address = args.get("address")

    def work() -> Dict[str, Any]:
        ensure_ida()
        import ida_segment

        seg = None
        if name:
            seg = ida_segment.get_segm_by_name(name)
            if not seg:
                raise ToolError("SEGMENT_NOT_FOUND", f"Segment not found: {name}")
        elif address is not None:
            ea = parse_address(address)
            seg = ida_segment.getseg(ea)
            if not seg:
                raise ToolError("SEGMENT_NOT_FOUND", f"No segment at {format_address(ea)}")
        else:
            raise ToolError("VALIDATION_ERROR", "Provide name or address")
        return _seg_dict(seg)

    return execute_in_ida_thread(work, mode="read")


def register_tools(registry: ToolRegistry) -> None:
    registry.register(
        ToolSpec(
            name="list_segments",
            description="List memory segments (name, range, permissions, class).",
            input_schema={"type": "object", "properties": {}, "additionalProperties": False},
            handler=_list_segments,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="get_segment",
            description="Get a segment by name or address.",
            input_schema={
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "address": {"type": "string"},
                },
                "additionalProperties": False,
            },
            handler=_get_segment,
            annotations={"readOnlyHint": True},
        )
    )
