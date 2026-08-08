# Tools

Errors look like:

```json
{
  "success": false,
  "error": { "code": "FUNCTION_NOT_FOUND", "message": "..." }
}
```

Addresses come back as `"0x140001000"`.

## Read tools

| Group | Names |
| --- | --- |
| Database | `get_database_info`, `get_entry_points` |
| Functions | `list_functions`, `get_function`, `get_function_by_name`, `get_function_by_address` |
| Code | `get_disassembly`, `decompile_function`, `get_function_variables`, `get_function_arguments`, `get_function_type` |
| Strings | `list_strings`, `find_string`, `get_string_references` |
| Xrefs | `get_xrefs_to`, `get_xrefs_from`, `get_code_xrefs_*`, `get_data_xrefs_*` |
| Imports / exports | `list_imports`, `find_import`, `get_import_xrefs`, `list_exports`, `get_export` |
| Segments / mem | `list_segments`, `get_segment`, `read_memory`, `read_bytes` |
| Search | `search_bytes`, `search_text`, `search_immediate`, `search_instruction` |
| Graph / analysis | `get_callers`, `get_callees`, `get_call_graph`, `trace_call_path`, `analyze_function`, `summarize_function`, `find_function_behavior` |
| Misc | `get_name`, `get_comment`, `get_type`, `get_structs`, `get_struct`, `get_enum`, `get_typedefs`, `get_debugger_status` |

## Gated tools

Needs `allow_write`: `set_name`, `rename_*`, `set_comment`, `set_function_comment`, `set_type`

Needs `allow_patch`: `patch_bytes`, `patch_instruction`

Needs `allow_execution` **and** a configured token: `execute_idapython`

## Resources / prompts

- `ida://database`
- `ida://function/{address}`
- `ida://function/{address}/pseudocode`
- `ida://function/{address}/disassembly`

Prompts: `analyze_current_function`, `explain_current_function`, `find_security_relevant_calls`, `trace_network_activity`, `analyze_imports`, `analyze_strings`
