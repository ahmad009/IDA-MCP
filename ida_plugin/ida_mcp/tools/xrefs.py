"""Cross-reference tools."""

from __future__ import annotations

from typing import Any, Dict

from ..address import format_address, parse_address
from ..ida_bridge import execute_in_ida_thread
from .registry import ToolRegistry, ToolSpec
from ._ida_util import collect_xrefs_from, collect_xrefs_to, ensure_ida, require_valid_ea


def _wrap(direction: str, code_only: bool = False, data_only: bool = False):
    def handler(args: Dict[str, Any]) -> Dict[str, Any]:
        ea = parse_address(args["address"])

        def work() -> Dict[str, Any]:
            ensure_ida()
            require_valid_ea(ea)
            if direction == "to":
                refs = collect_xrefs_to(ea, code_only=code_only, data_only=data_only)
            else:
                refs = collect_xrefs_from(ea, code_only=code_only, data_only=data_only)
            return {
                "address": format_address(ea),
                "direction": direction,
                "count": len(refs),
                "xrefs": refs,
            }

        return execute_in_ida_thread(work, mode="read")

    return handler


def register_tools(registry: ToolRegistry) -> None:
    schema = {
        "type": "object",
        "properties": {"address": {"type": "string"}},
        "required": ["address"],
        "additionalProperties": False,
    }
    specs = [
        ("get_xrefs_to", "All cross-references TO an address.", False, False, "to"),
        ("get_xrefs_from", "All cross-references FROM an address.", False, False, "from"),
        ("get_code_xrefs_to", "Code cross-references TO an address.", True, False, "to"),
        ("get_code_xrefs_from", "Code cross-references FROM an address.", True, False, "from"),
        ("get_data_xrefs_to", "Data cross-references TO an address.", False, True, "to"),
        ("get_data_xrefs_from", "Data cross-references FROM an address.", False, True, "from"),
    ]
    for name, desc, code_only, data_only, direction in specs:
        registry.register(
            ToolSpec(
                name=name,
                description=desc,
                input_schema=schema,
                handler=_wrap(direction, code_only=code_only, data_only=data_only),
                annotations={"readOnlyHint": True},
            )
        )
