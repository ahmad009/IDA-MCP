"""MCP resources (read-only)."""

from __future__ import annotations

import json
from typing import Any, Dict, List

from ..address import format_address, parse_address
from ..errors import ToolError
from ..ida_bridge import execute_in_ida_thread, is_running_inside_ida


def list_resources() -> List[Dict[str, Any]]:
    resources = [
        {
            "uri": "ida://database",
            "name": "Current IDA database",
            "description": "Metadata for the currently open IDB",
            "mimeType": "application/json",
        }
    ]
    if is_running_inside_ida():
        try:
            from ..tools._ida_util import current_ea

            def work():
                return current_ea()

            ea = execute_in_ida_thread(work, mode="read")
            if ea is not None:
                resources.append(
                    {
                        "uri": f"ida://function/{format_address(ea)}",
                        "name": "Current function",
                        "description": "Function under the current cursor",
                        "mimeType": "application/json",
                    }
                )
        except Exception:
            pass
    return resources


def list_resource_templates() -> List[Dict[str, Any]]:
    return [
        {
            "uriTemplate": "ida://function/{address}",
            "name": "Function",
            "description": "Function metadata by address",
            "mimeType": "application/json",
        },
        {
            "uriTemplate": "ida://function/{address}/pseudocode",
            "name": "Function pseudocode",
            "description": "Hex-Rays pseudocode for a function",
            "mimeType": "text/plain",
        },
        {
            "uriTemplate": "ida://function/{address}/disassembly",
            "name": "Function disassembly",
            "description": "Disassembly listing for a function",
            "mimeType": "text/plain",
        },
    ]


def read_resource(uri: str) -> Dict[str, Any]:
    if not uri.startswith("ida://"):
        raise ToolError("NOT_FOUND", f"Unsupported resource URI: {uri}")

    path = uri[len("ida://") :]

    if path == "database":
        from ..tools.database import _get_database_info

        data = _get_database_info({})
        text = json.dumps(data, indent=2)
        return {
            "contents": [
                {"uri": uri, "mimeType": "application/json", "text": text}
            ]
        }

    if path.startswith("function/"):
        rest = path[len("function/") :]
        if rest.endswith("/pseudocode"):
            addr = rest[: -len("/pseudocode")]
            from ..tools.decompiler import _decompile_function

            data = _decompile_function({"address": addr})
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "text/plain",
                        "text": data.get("pseudocode") or "",
                    }
                ]
            }
        if rest.endswith("/disassembly"):
            addr = rest[: -len("/disassembly")]
            from ..tools.disassembly import _get_disassembly

            data = _get_disassembly({"address": addr, "scope": "function"})
            lines = [i.get("disassembly", "") for i in data.get("instructions", [])]
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "text/plain",
                        "text": "\n".join(lines),
                    }
                ]
            }
        # function metadata
        from ..tools.functions import _get_function_by_address

        data = _get_function_by_address({"address": rest})
        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": json.dumps(data, indent=2),
                }
            ]
        }

    raise ToolError("NOT_FOUND", f"Unknown resource: {uri}")
