"""MCP tool package — registry bootstrap."""

from __future__ import annotations

import importlib
import sys
from typing import Optional

from .registry import ToolRegistry, ToolSpec

_REGISTRY: Optional[ToolRegistry] = None

_TOOL_MODULES = (
    "database",
    "functions",
    "disassembly",
    "decompiler",
    "strings",
    "xrefs",
    "imports",
    "exports",
    "memory",
    "segments",
    "search",
    "names",
    "comments",
    "types",
    "patching",
    "callgraph",
    "analysis",
    "debugger",
    "execution",
)


def _load_tool_modules(*, reload: bool = False):
    package = __name__  # ida_mcp.tools
    modules = []
    for name in _TOOL_MODULES:
        full = f"{package}.{name}"
        if reload and full in sys.modules:
            modules.append(importlib.reload(sys.modules[full]))
        else:
            modules.append(importlib.import_module(f".{name}", package))
    return modules


def get_registry(*, reload: bool = False) -> ToolRegistry:
    global _REGISTRY
    if _REGISTRY is None or reload:
        _REGISTRY = ToolRegistry()
        for mod in _load_tool_modules(reload=reload):
            mod.register_tools(_REGISTRY)
    return _REGISTRY


def reset_registry(*, reload_modules: bool = False) -> None:
    global _REGISTRY
    _REGISTRY = None
    if reload_modules:
        get_registry(reload=True)


__all__ = ["ToolRegistry", "ToolSpec", "get_registry", "reset_registry"]
