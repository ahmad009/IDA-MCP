"""Reload IDA-MCP config from disk (picks up allow_patch / allow_write changes)."""

from ida_mcp.config import load_config, get_config


cfg = load_config(force_reload=True)
print("[IDA-MCP] config reloaded")
print("  allow_write     =", cfg.allow_write)
print("  allow_patch     =", cfg.allow_patch)
print("  allow_execution =", cfg.allow_execution)
print("  host:port       =", f"{cfg.host}:{cfg.port}")
