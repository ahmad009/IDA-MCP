"""Hot-reload IDA-MCP tool modules from disk without restarting IDA.

Run from IDA: File → Script file… → select this script
Or paste into the IDA Python console.
"""

from __future__ import annotations

import importlib
import sys


def reload_ida_mcp() -> None:
    # Ensure plugins dir is importable.
    import ida_diskio
    import os

    # Prefer already-imported package path.
    targets = [
        "ida_mcp.tools.decompiler",
        "ida_mcp.tools.callgraph",
        "ida_mcp.tools.analysis",
        "ida_mcp.tools",
        "ida_mcp.server",
        "ida_mcp.dispatcher",
    ]
    for name in targets:
        if name in sys.modules:
            importlib.reload(sys.modules[name])
            print(f"[IDA-MCP] reloaded {name}")
        else:
            try:
                importlib.import_module(name)
                print(f"[IDA-MCP] imported {name}")
            except Exception as exc:
                print(f"[IDA-MCP] skip {name}: {exc}")

    from ida_mcp.tools import reset_registry

    reset_registry(reload_modules=True)
    from ida_mcp.tools import get_registry

    n = len(get_registry().names())
    print(f"[IDA-MCP] registry rebuilt with {n} tools")

    # If server is running, keep it; tools are looked up via get_registry()
    try:
        from ida_mcp.server import get_server

        st = get_server().status()
        print(f"[IDA-MCP] server running={st.get('running')} endpoint={st.get('endpoint')}")
    except Exception as exc:
        print(f"[IDA-MCP] server status unavailable: {exc}")


if __name__ == "__main__":
    reload_ida_mcp()

reload_ida_mcp()
