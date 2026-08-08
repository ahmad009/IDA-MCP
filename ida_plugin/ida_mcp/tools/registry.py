"""Tool registry types (separated to avoid circular imports)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from ..errors import ToolError, ensure_success
from ..logger import get_logger

log = get_logger("tools")

ToolHandler = Callable[[Dict[str, Any]], Any]


@dataclass
class ToolSpec:
    name: str
    description: str
    input_schema: Dict[str, Any]
    handler: ToolHandler
    requires_write: bool = False
    requires_patch: bool = False
    requires_execution: bool = False
    annotations: Dict[str, Any] = field(default_factory=dict)

    def to_mcp_tool(self) -> Dict[str, Any]:
        tool: Dict[str, Any] = {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
        }
        if self.annotations:
            tool["annotations"] = self.annotations
        return tool


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: Dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        if spec.name in self._tools:
            raise ValueError(f"Duplicate tool registration: {spec.name}")
        self._tools[spec.name] = spec
        log.debug("Registered tool: %s", spec.name)

    def get(self, name: str) -> ToolSpec:
        if name not in self._tools:
            raise ToolError("NOT_FOUND", f"Unknown tool: {name}")
        return self._tools[name]

    def list_tools(self) -> List[Dict[str, Any]]:
        return [
            t.to_mcp_tool()
            for t in sorted(self._tools.values(), key=lambda s: s.name)
        ]

    def names(self) -> List[str]:
        return sorted(self._tools.keys())

    def call(self, name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        from ..permissions import require_execution, require_patch, require_write

        spec = self.get(name)
        args = arguments or {}
        if not isinstance(args, dict):
            raise ToolError("VALIDATION_ERROR", "Tool arguments must be a JSON object")

        if spec.requires_execution:
            require_execution(name)
        elif spec.requires_patch:
            require_patch(name)
        elif spec.requires_write:
            require_write(name)

        log.info("Tool invocation: %s", name)
        try:
            result = spec.handler(args)
            return ensure_success(result)
        except ToolError:
            raise
        except Exception as exc:  # noqa: BLE001
            log.exception("Tool %s failed", name)
            raise ToolError("IDA_ERROR", str(exc)) from exc
