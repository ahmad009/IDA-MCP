---
name: ida-mcp
description: >-
  Drive reverse engineering through IDA-MCP tools against a live IDA Pro 9.4
  database. Use when working with IDA, an IDB, decompilation, xrefs, imports,
  strings, call graphs, or when the ida-mcp server is connected.
---

# IDA-MCP

Talk to the open IDB through MCP tools. Don't invent addresses, APIs, or
pseudocode — pull them from the server.

## Setup check

If tools aren't available, ask the user to start the plugin:

`Edit → Plugins → IDA-MCP → Start` / `Stop`  
(`Ctrl-Alt-M` toggles)
URL: `http://127.0.0.1:8765/mcp`

First call: `get_database_info`.

## Rules of thumb

- Stay read-only unless the user asks to rename / comment / patch / run Python.
- Writes need `allow_write`. Patches need `allow_patch`.
- Skip `execute_idapython` unless they explicitly want IDAPython eval and know it's on.
- Prefer `0x…` addresses. On tool errors, use `error.code` and try another tool.

## Tool cheatsheet

| Want | Use |
| --- | --- |
| Binary overview | `get_database_info`, `list_segments`, `get_entry_points` |
| Find code | `list_functions`, `get_function_by_name`, `get_function_by_address` |
| Read code | `decompile_function`, else `get_disassembly` |
| Call relations | `get_callers`, `get_callees`, `get_xrefs_to`, `get_xrefs_from` |
| API usage | `find_import` → `get_import_xrefs` → decompile |
| Strings | `find_string` → `get_string_references` |
| Path A→B | `trace_call_path` (`source` / `target` as addr or name) |
| Patterns | `search_bytes`, `search_text`, `search_immediate` |
| Dump bytes | `read_memory` (keep size small) |
| Quick dossier | `analyze_function`, `summarize_function` |

## Common flows

**Explain a function**  
`get_function` → `decompile_function` → `get_callers` / `get_callees` → maybe `analyze_function`

**Where is this import used?**  
`find_import` → `get_import_xrefs` → decompile the interesting callers

**Entry to some API**  
`get_entry_points` → `trace_call_path` → decompile nodes on the path  
If the name doesn't resolve, `find_import` and retry with the address.

**String hit**  
`find_string` → `get_string_references` → decompile

## Answering

Lead with what you found, then cite `name @ 0x…` and short decompiler snippets. Suggest concrete next tool calls instead of vague advice.

## If something fails

| Code / situation | Try |
| --- | --- |
| No Hex-Rays | `get_disassembly` + `analyze_function` |
| `FUNCTION_NOT_FOUND` | `list_functions` / `get_name` |
| `NAME_NOT_FOUND` on trace | resolve via `find_import`, pass address |
| `PERMISSION_DENIED` | tell them which flag to flip; don't work around it |
| `SIZE_LIMIT` | shrink `size` / `limit` / `max_depth` |

## Also available

Prompts: `analyze_current_function`, `explain_current_function`, `find_security_relevant_calls`, `trace_network_activity`, `analyze_imports`, `analyze_strings`.

Resources: `ida://database`, `ida://function/0xADDR`, `…/pseudocode`, `…/disassembly`.
