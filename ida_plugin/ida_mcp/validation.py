"""JSON Schema validation helpers (stdlib-only, pragmatic subset)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .errors import ToolError


def require_keys(args: Dict[str, Any], keys: List[str]) -> None:
    missing = [k for k in keys if k not in args or args[k] is None]
    if missing:
        raise ToolError(
            "VALIDATION_ERROR",
            f"Missing required argument(s): {', '.join(missing)}",
            {"missing": missing},
        )


def optional_int(args: Dict[str, Any], key: str, default: Optional[int] = None) -> Optional[int]:
    if key not in args or args[key] is None:
        return default
    value = args[key]
    if isinstance(value, bool):
        raise ToolError("VALIDATION_ERROR", f"{key} must be an integer")
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ToolError("VALIDATION_ERROR", f"{key} must be an integer") from exc


def optional_str(args: Dict[str, Any], key: str, default: Optional[str] = None) -> Optional[str]:
    if key not in args or args[key] is None:
        return default
    value = args[key]
    if not isinstance(value, str):
        raise ToolError("VALIDATION_ERROR", f"{key} must be a string")
    return value


def optional_bool(args: Dict[str, Any], key: str, default: bool = False) -> bool:
    if key not in args or args[key] is None:
        return default
    value = args[key]
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    raise ToolError("VALIDATION_ERROR", f"{key} must be a boolean")


def clamp_limit(limit: Optional[int], default: int = 100, maximum: int = 5000) -> int:
    if limit is None:
        return default
    if limit < 0:
        raise ToolError("VALIDATION_ERROR", "limit must be >= 0")
    return min(limit, maximum)


def validate_against_schema(args: Dict[str, Any], schema: Dict[str, Any]) -> None:
    """Minimal JSON-schema object validator for tool inputs."""
    if schema.get("type") and schema["type"] != "object":
        return
    if not isinstance(args, dict):
        raise ToolError("VALIDATION_ERROR", "arguments must be an object")

    props = schema.get("properties") or {}
    required = schema.get("required") or []
    require_keys(args, list(required))

    additional = schema.get("additionalProperties", True)
    if additional is False:
        unknown = [k for k in args.keys() if k not in props]
        if unknown:
            raise ToolError(
                "VALIDATION_ERROR",
                f"Unknown argument(s): {', '.join(unknown)}",
                {"unknown": unknown},
            )

    for key, prop in props.items():
        if key not in args or args[key] is None:
            continue
        _check_type(key, args[key], prop)


def _check_type(key: str, value: Any, prop: Dict[str, Any]) -> None:
    expected = prop.get("type")
    if not expected:
        return
    types = expected if isinstance(expected, list) else [expected]
    ok = False
    for t in types:
        if t == "string" and isinstance(value, str):
            ok = True
        elif t == "integer" and isinstance(value, int) and not isinstance(value, bool):
            ok = True
        elif t == "number" and isinstance(value, (int, float)) and not isinstance(value, bool):
            ok = True
        elif t == "boolean" and isinstance(value, bool):
            ok = True
        elif t == "object" and isinstance(value, dict):
            ok = True
        elif t == "array" and isinstance(value, list):
            ok = True
        elif t == "null" and value is None:
            ok = True
    if not ok:
        raise ToolError(
            "VALIDATION_ERROR",
            f"Argument {key!r} has invalid type (expected {expected})",
        )
    if "minimum" in prop and isinstance(value, (int, float)) and value < prop["minimum"]:
        raise ToolError("VALIDATION_ERROR", f"{key} must be >= {prop['minimum']}")
    if "maximum" in prop and isinstance(value, (int, float)) and value > prop["maximum"]:
        raise ToolError("VALIDATION_ERROR", f"{key} must be <= {prop['maximum']}")
    if "enum" in prop and value not in prop["enum"]:
        raise ToolError("VALIDATION_ERROR", f"{key} must be one of {prop['enum']}")
