"""Run callables on IDA's main thread via execute_sync. Outside IDA, runs inline."""

from __future__ import annotations

import functools
import threading
import traceback
from concurrent.futures import Future
from typing import Any, Callable, Optional, TypeVar

from .errors import ToolError
from .logger import get_logger

log = get_logger("bridge")

T = TypeVar("T")

_IN_IDA: Optional[bool] = None
_TIMEOUT_DEFAULT = 120.0


def is_running_inside_ida() -> bool:
    global _IN_IDA
    if _IN_IDA is not None:
        return _IN_IDA
    try:
        import idaapi  # noqa: F401

        _IN_IDA = True
    except ImportError:
        _IN_IDA = False
    return _IN_IDA


def _mff_flag(mode: str) -> int:
    import ida_kernwin

    mode_l = (mode or "read").lower()
    if mode_l == "write":
        return ida_kernwin.MFF_WRITE
    if mode_l == "fast":
        return ida_kernwin.MFF_FAST
    return ida_kernwin.MFF_READ


def execute_in_ida_thread(
    callback: Callable[[], T],
    *,
    mode: str = "read",
    timeout: Optional[float] = _TIMEOUT_DEFAULT,
) -> T:
    """Run ``callback`` on IDA's main thread and return its result.

    Raises ToolError on timeout or IDA failures.
    """
    if not is_running_inside_ida():
        return callback()

    import ida_kernwin

    future: Future = Future()

    def _runner() -> int:
        try:
            result = callback()
            if not future.done():
                future.set_result(result)
        except Exception as exc:  # noqa: BLE001 - must not crash IDA
            if not future.done():
                future.set_exception(exc)
        return 1

    # execute_sync schedules onto IDA's UI thread.
    scheduled = ida_kernwin.execute_sync(_runner, _mff_flag(mode))
    if not scheduled:
        # Rare: request rejected. Fall back to direct call if already on main.
        if threading.current_thread() is threading.main_thread():
            return callback()
        raise ToolError(
            "IDA_ERROR",
            "Failed to schedule work on the IDA main thread",
        )

    try:
        return future.result(timeout=timeout)
    except TimeoutError as exc:
        raise ToolError("TIMEOUT", f"IDA call timed out after {timeout}s") from exc
    except ToolError:
        raise
    except Exception as exc:  # noqa: BLE001
        log.error("IDA callback failed: %s\n%s", exc, traceback.format_exc())
        raise ToolError("IDA_ERROR", str(exc)) from exc


def ida_call(mode: str = "read", timeout: Optional[float] = _TIMEOUT_DEFAULT):
    """Decorator: run the wrapped function via execute_in_ida_thread."""

    def decorator(func: Callable[..., T]) -> Callable[..., T]:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> T:
            return execute_in_ida_thread(
                lambda: func(*args, **kwargs), mode=mode, timeout=timeout
            )

        return wrapper

    return decorator


def require_database() -> None:
    """Raise if no IDB is loaded."""
    if not is_running_inside_ida():
        raise ToolError(
            "DATABASE_NOT_LOADED",
            "Not running inside IDA (no database available)",
        )
    import ida_ida
    import idaapi

    if not idaapi.get_inf_structure and hasattr(ida_ida, "inf_get_min_ea"):
        # IDA 9.x style — presence of min/max is enough when IDB open.
        pass
    try:
        import ida_loader

        path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
        if not path:
            # Also treat empty input as unloaded.
            import ida_nalt

            if not ida_nalt.get_input_file_path():
                raise ToolError("DATABASE_NOT_LOADED", "No IDA database is currently loaded")
    except ToolError:
        raise
    except Exception:
        # If APIs fail oddly, still attempt tools; they will error specifically.
        pass
