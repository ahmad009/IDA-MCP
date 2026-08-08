"""Manual checks to run inside IDA (not picked up as normal pytest cases)."""

from __future__ import annotations

# Example IDA console snippet:
IDA_CONSOLE_SNIPPET = r"""
from ida_mcp.server import get_server
from ida_mcp.tools import get_registry

print(get_server().status())
reg = get_registry()
print("tools", len(reg.names()))
print(reg.call("get_database_info", {}))
print(reg.call("list_functions", {"limit": 5}))
"""
