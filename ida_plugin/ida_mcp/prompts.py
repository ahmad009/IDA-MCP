"""Built-in MCP prompt templates."""

from __future__ import annotations

from typing import Any, Dict, List

from .errors import ToolError


_PROMPTS: Dict[str, Dict[str, Any]] = {
    "analyze_current_function": {
        "name": "analyze_current_function",
        "description": "Analyze the function under the IDA cursor using IDA-MCP tools.",
        "arguments": [],
        "template": (
            "You are assisting with reverse engineering in IDA Pro via IDA-MCP tools.\n"
            "1. Call get_database_info.\n"
            "2. Identify the current function (ask the user for an address if needed, "
            "or use get_function / list_functions).\n"
            "3. Call analyze_function, decompile_function, get_callers, get_callees.\n"
            "4. Summarize purpose, interesting APIs, and next investigation steps.\n"
            "Use IDA-MCP tools for all facts."
        ),
    },
    "explain_current_function": {
        "name": "explain_current_function",
        "description": "Explain what a function does using decompilation and xrefs.",
        "arguments": [
            {
                "name": "address",
                "description": "Function address (optional if using cursor context)",
                "required": False,
            }
        ],
        "template": (
            "Explain the function at {address}. Use decompile_function, get_xrefs_to, "
            "get_xrefs_from, list_strings references, and summarize_function. "
            "Provide a clear explanation for a reverse engineer."
        ),
    },
    "find_security_relevant_calls": {
        "name": "find_security_relevant_calls",
        "description": "Hunt for security-relevant imports and their callers.",
        "arguments": [],
        "template": (
            "Search the IDB for security-relevant APIs (e.g. VirtualAlloc, "
            "CreateRemoteThread, WinExec, CryptEncrypt, IsDebuggerPresent). "
            "Use list_imports / find_import / get_import_xrefs / get_callers / "
            "decompile_function. Report findings with addresses."
        ),
    },
    "trace_network_activity": {
        "name": "trace_network_activity",
        "description": "Trace network-related imports and call paths.",
        "arguments": [],
        "template": (
            "Find network APIs (WinHttp*, Internet*, socket, connect, send, recv, WSA*). "
            "Use find_import, get_import_xrefs, get_callers, trace_call_path from entry "
            "points (get_entry_points). Summarize the network workflow."
        ),
    },
    "analyze_imports": {
        "name": "analyze_imports",
        "description": "Summarize interesting imports in the database.",
        "arguments": [],
        "template": (
            "Call list_imports and group by DLL. Highlight crypto, network, process, "
            "and persistence-related APIs. For the top interesting ones, call "
            "get_import_xrefs."
        ),
    },
    "analyze_strings": {
        "name": "analyze_strings",
        "description": "Find and explain interesting strings.",
        "arguments": [
            {
                "name": "filter",
                "description": "Optional substring filter",
                "required": False,
            }
        ],
        "template": (
            "Use list_strings / find_string with filter '{filter}'. For interesting "
            "hits, call get_string_references and decompile containing functions."
        ),
    },
}


def list_prompts() -> List[Dict[str, Any]]:
    out = []
    for p in _PROMPTS.values():
        out.append(
            {
                "name": p["name"],
                "description": p["description"],
                "arguments": p.get("arguments") or [],
            }
        )
    return out


def get_prompt(name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    if name not in _PROMPTS:
        raise ToolError("NOT_FOUND", f"Unknown prompt: {name}")
    spec = _PROMPTS[name]
    template = spec["template"]
    # Safe format with defaults.
    fmt_args = {**(arguments or {})}
    for arg in spec.get("arguments") or []:
        fmt_args.setdefault(arg["name"], "")
    try:
        text = template.format(**fmt_args)
    except KeyError:
        text = template
    return {
        "description": spec["description"],
        "messages": [
            {
                "role": "user",
                "content": {"type": "text", "text": text},
            }
        ],
    }
