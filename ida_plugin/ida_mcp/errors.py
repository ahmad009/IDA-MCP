"""Structured errors for IDA-MCP tools and protocol handlers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional


# Stable machine-readable codes used across tools.
ERROR_CODES = {
    "INVALID_ARGUMENT",
    "VALIDATION_ERROR",
    "ADDRESS_INVALID",
    "FUNCTION_NOT_FOUND",
    "NAME_NOT_FOUND",
    "SEGMENT_NOT_FOUND",
    "IMPORT_NOT_FOUND",
    "EXPORT_NOT_FOUND",
    "STRING_NOT_FOUND",
    "TYPE_NOT_FOUND",
    "DATABASE_NOT_LOADED",
    "HEXRAYS_UNAVAILABLE",
    "DECOMPILE_FAILED",
    "PERMISSION_DENIED",
    "AUTH_REQUIRED",
    "AUTH_FAILED",
    "SIZE_LIMIT",
    "NOT_FOUND",
    "NOT_SUPPORTED",
    "IDA_ERROR",
    "INTERNAL_ERROR",
    "SERVER_ERROR",
    "TIMEOUT",
    "PATCH_FAILED",
    "SEARCH_FAILED",
}


@dataclass
class ToolError(Exception):
    code: str
    message: str
    details: Optional[Dict[str, Any]] = None

    def __post_init__(self) -> None:
        if self.code not in ERROR_CODES:
            # Allow extension but keep a stable fallback.
            self.code = self.code or "INTERNAL_ERROR"
        super().__init__(self.message)

    def to_dict(self) -> Dict[str, Any]:
        err: Dict[str, Any] = {"code": self.code, "message": self.message}
        if self.details:
            err["details"] = self.details
        return err


def error_result(code: str, message: str, **details: Any) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "success": False,
        "error": {"code": code, "message": message},
    }
    if details:
        payload["error"]["details"] = details
    return payload


def success_result(data: Any = None, **extra: Any) -> Dict[str, Any]:
    payload: Dict[str, Any] = {"success": True}
    if data is not None:
        payload["data"] = data
    payload.update(extra)
    return payload


def ensure_success(obj: Any) -> Dict[str, Any]:
    """Normalize tool return values into {success, data|error}."""
    if isinstance(obj, ToolError):
        return error_result(obj.code, obj.message, **(obj.details or {}))
    if isinstance(obj, dict) and "success" in obj:
        return obj
    return success_result(obj)
