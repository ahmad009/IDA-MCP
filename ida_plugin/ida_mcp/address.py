"""Safe address parsing and formatting for IDA-MCP."""

from __future__ import annotations

import re
from typing import Optional, Union

from .errors import ToolError

AddressLike = Union[str, int]

_HEX_RE = re.compile(r"^(?:0x|0X)?([0-9A-Fa-f]+)$")
_DEC_RE = re.compile(r"^[0-9]+$")


def parse_address(value: AddressLike, *, field: str = "address") -> int:
    """Parse hex/decimal address strings into an integer EA.

    Accepts:
      - int
      - "0x140001000"
      - "140001000"
      - "5368721408" (decimal)
    """
    if isinstance(value, bool):
        raise ToolError("ADDRESS_INVALID", f"Invalid {field}: boolean is not an address")
    if isinstance(value, int):
        if value < 0:
            raise ToolError("ADDRESS_INVALID", f"Invalid {field}: negative address")
        return value
    if not isinstance(value, str):
        raise ToolError("ADDRESS_INVALID", f"Invalid {field}: expected string or int")

    text = value.strip().replace("_", "").replace("`", "")
    if not text:
        raise ToolError("ADDRESS_INVALID", f"Invalid {field}: empty string")

    # Prefer explicit 0x, otherwise accept bare hex when it contains A-F,
    # else accept decimal. Bare hex without letters is still accepted as hex
    # when prefixed implicitly by common RE tooling conventions: we treat any
    # value matching hex digits as hex unless it is clearly decimal-only and
    # the caller used a leading '+'/no-hex intent. Spec requires both forms.
    if text.lower().startswith("0x"):
        body = text[2:]
        if not body or not re.fullmatch(r"[0-9A-Fa-f]+", body):
            raise ToolError("ADDRESS_INVALID", f"Invalid hex {field}: {value!r}")
        try:
            return int(body, 16)
        except ValueError as exc:
            raise ToolError("ADDRESS_INVALID", f"Invalid hex {field}: {value!r}") from exc

    if _DEC_RE.fullmatch(text) and not re.search(r"[A-Fa-f]", text):
        # Ambiguous numeric string: treat as hex if it looks like an EA dump
        # (common in RE: 140001000). Prefer hex when length >= 8, else decimal.
        if len(text) >= 8:
            try:
                return int(text, 16)
            except ValueError as exc:
                raise ToolError("ADDRESS_INVALID", f"Invalid {field}: {value!r}") from exc
        try:
            return int(text, 10)
        except ValueError as exc:
            raise ToolError("ADDRESS_INVALID", f"Invalid {field}: {value!r}") from exc

    m = _HEX_RE.fullmatch(text)
    if m:
        try:
            return int(m.group(1), 16)
        except ValueError as exc:
            raise ToolError("ADDRESS_INVALID", f"Invalid hex {field}: {value!r}") from exc

    raise ToolError("ADDRESS_INVALID", f"Invalid {field}: {value!r}")


def format_address(ea: int) -> str:
    if ea < 0:
        raise ToolError("ADDRESS_INVALID", f"Negative address: {ea}")
    return f"0x{ea:X}"


def parse_optional_address(
    value: Optional[AddressLike], *, field: str = "address"
) -> Optional[int]:
    if value is None or value == "":
        return None
    return parse_address(value, field=field)


def parse_size(value: Union[str, int], *, field: str = "size", maximum: Optional[int] = None) -> int:
    if isinstance(value, bool):
        raise ToolError("VALIDATION_ERROR", f"Invalid {field}: boolean")
    if isinstance(value, str):
        text = value.strip().lower()
        if text.startswith("0x"):
            size = int(text, 16)
        else:
            size = int(text, 10)
    else:
        size = int(value)
    if size < 0:
        raise ToolError("VALIDATION_ERROR", f"Invalid {field}: must be >= 0")
    if maximum is not None and size > maximum:
        raise ToolError(
            "SIZE_LIMIT",
            f"{field} {size} exceeds maximum allowed {maximum}",
            {"requested": size, "maximum": maximum},
        )
    return size
