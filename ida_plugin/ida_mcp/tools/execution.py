"""Optional restricted IDAPython execution (disabled by default)."""

from __future__ import annotations

import io
import traceback
from contextlib import redirect_stderr, redirect_stdout
from typing import Any, Dict

from ..errors import ToolError
from ..ida_bridge import execute_in_ida_thread
from ..logger import get_logger
from .registry import ToolRegistry, ToolSpec
from ..validation import optional_str
from ._ida_util import ensure_ida

log = get_logger("execution")


def _execute_idapython(args: Dict[str, Any]) -> Dict[str, Any]:
    code = optional_str(args, "code")
    if not code:
        raise ToolError("VALIDATION_ERROR", "code is required")
    # Soft guards â€” not a sandbox, but block the most obvious footguns.
    banned = ["os.system", "subprocess", "socket.socket", "__import__('os')"]
    for b in banned:
        if b in code:
            raise ToolError(
                "PERMISSION_DENIED",
                f"Code contains blocked pattern: {b}. "
                "This tool is for IDAPython database queries, not OS automation.",
            )

    def work() -> Dict[str, Any]:
        ensure_ida()
        log.warning("execute_idapython invoked (%d chars)", len(code))
        stdout = io.StringIO()
        stderr = io.StringIO()
        result_value = None
        exc_text = None
        # Provide a useful eval/exec environment with IDA modules.
        import idaapi
        import idautils
        import idc

        env: Dict[str, Any] = {
            "__builtins__": __builtins__,
            "idaapi": idaapi,
            "idc": idc,
            "idautils": idautils,
        }
        try:
            import ida_bytes
            import ida_funcs
            import ida_hexrays
            import ida_name
            import ida_xref

            env.update(
                {
                    "ida_bytes": ida_bytes,
                    "ida_funcs": ida_funcs,
                    "ida_name": ida_name,
                    "ida_xref": ida_xref,
                    "ida_hexrays": ida_hexrays,
                }
            )
        except Exception:
            pass

        with redirect_stdout(stdout), redirect_stderr(stderr):
            try:
                # Try eval first for expressions; fall back to exec.
                try:
                    result_value = eval(code, env, env)  # noqa: S307 - gated by allow_execution
                except SyntaxError:
                    exec(code, env, env)  # noqa: S102
                    result_value = env.get("result", None)
            except Exception:
                exc_text = traceback.format_exc()

        return {
            "success": exc_text is None,
            "result": result_value if exc_text is None else None,
            "stdout": stdout.getvalue(),
            "stderr": stderr.getvalue(),
            "error": exc_text,
            "warning": (
                "Arbitrary code execution is enabled. "
                "Treat the MCP client as fully trusted."
            ),
        }

    return execute_in_ida_thread(work, mode="write")


def register_tools(registry: ToolRegistry) -> None:
    registry.register(
        ToolSpec(
            name="execute_idapython",
            description=(
                "Run IDAPython (off by default; needs allow_execution + token)."
            ),
            input_schema={
                "type": "object",
                "properties": {"code": {"type": "string"}},
                "required": ["code"],
                "additionalProperties": False,
            },
            handler=_execute_idapython,
            requires_execution=True,
            annotations={"readOnlyHint": False, "destructiveHint": True},
        )
    )
