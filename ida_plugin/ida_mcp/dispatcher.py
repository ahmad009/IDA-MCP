"""MCP request dispatcher — routes JSON-RPC methods to tools/resources/prompts."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from .auth import authenticate_headers
from .errors import ToolError
from .logger import get_logger
from .protocol import (
    APPLICATION_ERROR,
    INTERNAL_ERROR,
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    JsonRpcRequest,
    initialize_result,
    make_error,
    make_result,
    tool_result_error,
    tool_result_ok,
)
from .tools import get_registry
from .validation import validate_against_schema

log = get_logger("dispatcher")


class Dispatcher:
    def __init__(self) -> None:
        self._initialized = False

    def handle(
        self,
        message: Dict[str, Any],
        *,
        headers: Optional[Dict[str, str]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Handle a single JSON-RPC message. Returns None for notifications."""
        headers = headers or {}
        try:
            authenticate_headers(headers)
        except ToolError as exc:
            req_id = message.get("id") if isinstance(message, dict) else None
            return make_error(req_id, APPLICATION_ERROR, exc.message, exc.to_dict())

        try:
            req = JsonRpcRequest.from_dict(message)
        except ValueError as exc:
            req_id = message.get("id") if isinstance(message, dict) else None
            return make_error(req_id, INVALID_REQUEST, str(exc))

        try:
            result = self._dispatch(req)
        except ToolError as exc:
            if req.is_notification:
                log.warning("Notification error %s: %s", req.method, exc.message)
                return None
            # Tool errors during tools/call are returned as CallToolResult.isError
            if req.method == "tools/call":
                return make_result(
                    req.id,
                    tool_result_error(exc.message, {"success": False, "error": exc.to_dict()}),
                )
            return make_error(req.id, APPLICATION_ERROR, exc.message, exc.to_dict())
        except Exception as exc:  # noqa: BLE001
            log.exception("Unhandled dispatcher error for %s", req.method)
            if req.is_notification:
                return None
            return make_error(req.id, INTERNAL_ERROR, str(exc))

        if req.is_notification:
            return None
        return make_result(req.id, result)

    def _dispatch(self, req: JsonRpcRequest) -> Any:
        method = req.method
        params = req.params

        if method == "initialize":
            self._initialized = True
            log.info("MCP initialize from client: %s", params.get("clientInfo"))
            return initialize_result()

        if method == "notifications/initialized":
            log.info("MCP client initialized")
            return None

        if method == "ping":
            return {}

        if method == "tools/list":
            tools = get_registry().list_tools()
            return {"tools": tools}

        if method == "tools/call":
            return self._call_tool(params)

        if method == "resources/list":
            from .resources import list_resources

            return {"resources": list_resources()}

        if method == "resources/read":
            from .resources import read_resource

            uri = params.get("uri")
            if not isinstance(uri, str):
                raise ToolError("VALIDATION_ERROR", "uri must be a string")
            return read_resource(uri)

        if method == "resources/templates/list":
            from .resources import list_resource_templates

            return {"resourceTemplates": list_resource_templates()}

        if method == "prompts/list":
            from .prompts import list_prompts

            return {"prompts": list_prompts()}

        if method == "prompts/get":
            from .prompts import get_prompt

            name = params.get("name")
            if not isinstance(name, str):
                raise ToolError("VALIDATION_ERROR", "name must be a string")
            arguments = params.get("arguments") or {}
            return get_prompt(name, arguments)

        if method.startswith("notifications/"):
            log.debug("Ignored notification: %s", method)
            return None

        raise ToolError("NOT_FOUND", f"Method not found: {method}")

    def _call_tool(self, params: Dict[str, Any]) -> Dict[str, Any]:
        name = params.get("name")
        if not isinstance(name, str) or not name:
            raise ToolError("VALIDATION_ERROR", "tools/call requires string 'name'")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            raise ToolError("VALIDATION_ERROR", "arguments must be an object")

        registry = get_registry()
        spec = registry.get(name)
        try:
            validate_against_schema(arguments, spec.input_schema)
        except ToolError:
            raise

        try:
            result = registry.call(name, arguments)
        except ToolError as exc:
            log.warning("Tool error %s: %s", name, exc.message)
            return tool_result_error(
                f"{exc.code}: {exc.message}",
                {"success": False, "error": exc.to_dict()},
            )

        # Human-readable + structured
        return tool_result_ok(result, result if isinstance(result, dict) else None)


_DISPATCHER: Optional[Dispatcher] = None


def get_dispatcher() -> Dispatcher:
    global _DISPATCHER
    if _DISPATCHER is None:
        _DISPATCHER = Dispatcher()
    return _DISPATCHER
