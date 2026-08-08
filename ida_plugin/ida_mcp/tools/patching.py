"""Binary patching tools (disabled by default; requires allow_patch)."""

from __future__ import annotations

import re
from typing import Any, Dict, List

from ..address import format_address, parse_address
from ..errors import ToolError
from ..ida_bridge import execute_in_ida_thread
from ..logger import get_logger
from .registry import ToolRegistry, ToolSpec
from ..validation import optional_str
from ._ida_util import ensure_ida, hex_bytes, require_valid_ea

log = get_logger("patching")


def _parse_hex_bytes(text: str) -> bytes:
    cleaned = text.strip().replace("0x", "").replace("0X", "")
    cleaned = cleaned.replace(",", " ").replace("-", " ")
    if " " in cleaned or "\t" in cleaned:
        parts = [p for p in re.split(r"\s+", cleaned) if p]
        out = bytearray()
        for p in parts:
            if not re.fullmatch(r"[0-9A-Fa-f]{2}", p):
                raise ToolError("VALIDATION_ERROR", f"Invalid byte token: {p}")
            out.append(int(p, 16))
        return bytes(out)
    cleaned = cleaned.replace(" ", "")
    if len(cleaned) % 2 != 0 or not re.fullmatch(r"[0-9A-Fa-f]*", cleaned):
        raise ToolError("VALIDATION_ERROR", f"Invalid hex bytes: {text!r}")
    return bytes.fromhex(cleaned)


def _patch_bytes(args: Dict[str, Any]) -> Dict[str, Any]:
    ea = parse_address(args["address"])
    raw = args.get("bytes") or args.get("data")
    if raw is None:
        raise ToolError("VALIDATION_ERROR", "bytes is required")
    if isinstance(raw, list):
        try:
            data = bytes(int(x) & 0xFF for x in raw)
        except Exception as exc:
            raise ToolError("VALIDATION_ERROR", "bytes list must contain integers 0-255") from exc
    elif isinstance(raw, str):
        data = _parse_hex_bytes(raw)
    elif isinstance(raw, (bytes, bytearray)):
        data = bytes(raw)
    else:
        raise ToolError("VALIDATION_ERROR", "bytes must be hex string or list of ints")
    if not data:
        raise ToolError("VALIDATION_ERROR", "bytes must not be empty")

    def work() -> Dict[str, Any]:
        ensure_ida()
        require_valid_ea(ea)
        import ida_bytes
        import ida_segment

        seg = ida_segment.getseg(ea)
        if not seg:
            raise ToolError("SEGMENT_NOT_FOUND", f"No segment contains {format_address(ea)}")
        # Validate entire range is inside segment.
        if ea + len(data) > int(seg.end_ea):
            raise ToolError(
                "VALIDATION_ERROR",
                f"Patch of {len(data)} bytes at {format_address(ea)} exceeds segment end",
            )

        original = ida_bytes.get_bytes(ea, len(data))
        if original is None:
            raise ToolError("IDA_ERROR", "Failed to read original bytes before patch")
        original_b = bytes(original)

        log.warning(
            "PATCH: %s original=%s new=%s",
            format_address(ea),
            hex_bytes(original_b),
            hex_bytes(data),
        )
        ida_bytes.patch_bytes(ea, data)
        verify = ida_bytes.get_bytes(ea, len(data))
        verify_b = bytes(verify) if verify is not None else b""
        success = verify_b == data
        if not success:
            raise ToolError(
                "PATCH_FAILED",
                "Patch applied but verification failed",
                {
                    "address": format_address(ea),
                    "original": hex_bytes(original_b),
                    "patched": hex_bytes(data),
                    "read_back": hex_bytes(verify_b),
                },
            )
        return {
            "address": format_address(ea),
            "original": hex_bytes(original_b),
            "patched": hex_bytes(data),
            "success": True,
        }

    return execute_in_ida_thread(work, mode="write")


def _patch_instruction(args: Dict[str, Any]) -> Dict[str, Any]:
    """Assemble and patch a single instruction using IDA's assembler when available."""
    ea = parse_address(args["address"])
    asm = optional_str(args, "assembly") or optional_str(args, "instruction")
    if not asm:
        raise ToolError("VALIDATION_ERROR", "assembly/instruction is required")

    def work() -> Dict[str, Any]:
        ensure_ida()
        require_valid_ea(ea)
        import ida_bytes
        import ida_idp
        import ida_ua

        # Read original instruction length for reporting.
        insn = ida_ua.insn_t()
        old_len = ida_ua.decode_insn(insn, ea)
        original = ida_bytes.get_bytes(ea, old_len) if old_len > 0 else b""
        original_b = bytes(original) if original else b""

        # Assemble into buffer.
        buf = ida_idp.AssembleLine(ea, 0, ea, True, asm) if hasattr(ida_idp, "AssembleLine") else None
        # Fallback: idaapi.assemble
        if not buf:
            try:
                import idaapi

                ok, assembled = idaapi.assemble(ea, 0, ea, True, asm)
                if not ok:
                    raise ToolError("PATCH_FAILED", f"Failed to assemble: {asm}")
                data = bytes(assembled) if not isinstance(assembled, (bytes, bytearray)) else bytes(assembled)
            except ToolError:
                raise
            except Exception as exc:
                raise ToolError("PATCH_FAILED", f"Assembler unavailable/failed: {exc}") from exc
        else:
            data = bytes(buf) if not isinstance(buf, (bytes, bytearray)) else bytes(buf)

        if not data:
            raise ToolError("PATCH_FAILED", f"Assembler produced empty output for: {asm}")

        log.warning(
            "PATCH insn: %s %r original=%s new=%s",
            format_address(ea),
            asm,
            hex_bytes(original_b),
            hex_bytes(data),
        )
        ida_bytes.patch_bytes(ea, data)
        verify = bytes(ida_bytes.get_bytes(ea, len(data)) or b"")
        success = verify == data
        result = {
            "address": format_address(ea),
            "assembly": asm,
            "original": hex_bytes(original_b),
            "patched": hex_bytes(data),
            "success": success,
        }
        if not success:
            raise ToolError("PATCH_FAILED", "Instruction patch verification failed", result)
        return result

    return execute_in_ida_thread(work, mode="write")


def register_tools(registry: ToolRegistry) -> None:
    registry.register(
        ToolSpec(
            name="patch_bytes",
            description=(
                "Patch raw bytes at an address. DISABLED by default â€” requires "
                "IDA_MCP_ALLOW_PATCH=true. Returns original and patched hex."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "address": {"type": "string"},
                    "bytes": {"type": ["string", "array"]},
                    "data": {"type": ["string", "array"]},
                },
                "required": ["address"],
                "additionalProperties": False,
            },
            handler=_patch_bytes,
            requires_patch=True,
            annotations={"readOnlyHint": False, "destructiveHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="patch_instruction",
            description=(
                "Assemble and patch one instruction. DISABLED by default â€” requires "
                "IDA_MCP_ALLOW_PATCH=true."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "address": {"type": "string"},
                    "assembly": {"type": "string"},
                    "instruction": {"type": "string"},
                },
                "required": ["address"],
                "additionalProperties": False,
            },
            handler=_patch_instruction,
            requires_patch=True,
            annotations={"readOnlyHint": False, "destructiveHint": True},
        )
    )
