"""Comment get/set tools."""

from __future__ import annotations

from typing import Any, Dict

from ..address import format_address, parse_address
from ..errors import ToolError
from ..ida_bridge import execute_in_ida_thread
from ..logger import get_logger
from .registry import ToolRegistry, ToolSpec
from ..validation import optional_bool, optional_str
from ._ida_util import ensure_ida, get_func_or_raise, require_valid_ea

log = get_logger("comments")


def _get_comment(args: Dict[str, Any]) -> Dict[str, Any]:
    ea = parse_address(args["address"])
    repeatable = optional_bool(args, "repeatable", False)

    def work() -> Dict[str, Any]:
        ensure_ida()
        require_valid_ea(ea)
        import ida_bytes

        cmt = ida_bytes.get_cmt(ea, repeatable) or ""
        other = ida_bytes.get_cmt(ea, not repeatable) or ""
        return {
            "address": format_address(ea),
            "comment": cmt,
            "repeatable": repeatable,
            "other_comment": other,
        }

    return execute_in_ida_thread(work, mode="read")


def _set_comment(args: Dict[str, Any]) -> Dict[str, Any]:
    ea = parse_address(args["address"])
    comment = args.get("comment")
    if comment is None:
        raise ToolError("VALIDATION_ERROR", "comment is required")
    if not isinstance(comment, str):
        raise ToolError("VALIDATION_ERROR", "comment must be a string")
    repeatable = optional_bool(args, "repeatable", False)

    def work() -> Dict[str, Any]:
        ensure_ida()
        require_valid_ea(ea)
        import ida_bytes

        old = ida_bytes.get_cmt(ea, repeatable) or ""
        ok = ida_bytes.set_cmt(ea, comment, repeatable)
        if not ok:
            raise ToolError("IDA_ERROR", f"Failed to set comment at {format_address(ea)}")
        log.info("Write: comment at %s", format_address(ea))
        return {
            "address": format_address(ea),
            "old_comment": old,
            "comment": comment,
            "repeatable": repeatable,
            "success": True,
        }

    return execute_in_ida_thread(work, mode="write")


def _set_function_comment(args: Dict[str, Any]) -> Dict[str, Any]:
    ea = parse_address(args["address"])
    comment = args.get("comment")
    if not isinstance(comment, str):
        raise ToolError("VALIDATION_ERROR", "comment must be a string")
    repeatable = optional_bool(args, "repeatable", True)

    def work() -> Dict[str, Any]:
        import ida_funcs

        pfn = get_func_or_raise(ea)
        old = ida_funcs.get_func_cmt(pfn, repeatable) or ""
        ok = ida_funcs.set_func_cmt(pfn, comment, repeatable)
        if not ok:
            raise ToolError("IDA_ERROR", "Failed to set function comment")
        log.info("Write: function comment at %s", format_address(int(pfn.start_ea)))
        return {
            "address": format_address(int(pfn.start_ea)),
            "old_comment": old,
            "comment": comment,
            "repeatable": repeatable,
            "success": True,
        }

    return execute_in_ida_thread(work, mode="write")


def register_tools(registry: ToolRegistry) -> None:
    registry.register(
        ToolSpec(
            name="get_comment",
            description="Get a regular or repeatable comment at an address.",
            input_schema={
                "type": "object",
                "properties": {
                    "address": {"type": "string"},
                    "repeatable": {"type": "boolean"},
                },
                "required": ["address"],
                "additionalProperties": False,
            },
            handler=_get_comment,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="set_comment",
            description="Set a comment at an address (requires allow_write).",
            input_schema={
                "type": "object",
                "properties": {
                    "address": {"type": "string"},
                    "comment": {"type": "string"},
                    "repeatable": {"type": "boolean"},
                },
                "required": ["address", "comment"],
                "additionalProperties": False,
            },
            handler=_set_comment,
            requires_write=True,
            annotations={"readOnlyHint": False, "destructiveHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="set_function_comment",
            description="Set a function comment (requires allow_write).",
            input_schema={
                "type": "object",
                "properties": {
                    "address": {"type": "string"},
                    "comment": {"type": "string"},
                    "repeatable": {"type": "boolean"},
                },
                "required": ["address", "comment"],
                "additionalProperties": False,
            },
            handler=_set_function_comment,
            requires_write=True,
            annotations={"readOnlyHint": False, "destructiveHint": True},
        )
    )
