"""Optional bearer-token authentication for MCP HTTP requests."""

from __future__ import annotations

import hmac
from typing import Mapping, Optional

from .config import get_config
from .errors import ToolError
from .logger import get_logger

log = get_logger("auth")


def extract_token(headers: Mapping[str, str]) -> Optional[str]:
    """Extract token from Authorization or X-IDA-MCP-Token headers."""
    # Normalize header names to lowercase for lookup.
    lowered = {str(k).lower(): v for k, v in headers.items()}

    auth = lowered.get("authorization", "")
    if auth:
        parts = auth.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1].strip()
        # Also accept raw token in Authorization.
        if len(parts) == 1:
            return parts[0].strip()

    for key in ("x-ida-mcp-token", "x-api-key", "api_key"):
        if key in lowered and lowered[key]:
            return lowered[key].strip()
    return None


def authenticate_headers(headers: Mapping[str, str]) -> None:
    """Validate request auth when a token is configured.

    If config.token is empty, authentication is disabled (local trusted use).
    """
    cfg = get_config()
    expected = (cfg.token or "").strip()
    if not expected:
        return

    provided = extract_token(headers)
    if not provided:
        log.warning("Authentication required but no token provided")
        raise ToolError(
            "AUTH_REQUIRED",
            "Authentication required. Provide Authorization: Bearer <token> "
            "or X-IDA-MCP-Token header.",
        )

    if not hmac.compare_digest(provided, expected):
        log.warning("Authentication failed (token mismatch)")
        raise ToolError("AUTH_FAILED", "Invalid authentication token")
