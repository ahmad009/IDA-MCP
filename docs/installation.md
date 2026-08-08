# Install notes

## Target

- Windows
- IDA Pro 9.4
- IDAPython (whatever `idapyswitch` pointed IDA at)

Plugin code is stdlib-only. `requirements.txt` is optional (pytest / external helpers).

## Install

```powershell
.\install.ps1
# or
.\install.ps1 -IdaPath "C:\Program Files\IDA Professional 9.4"
```

Default destination:

```text
%APPDATA%\Hex-Rays\IDA Pro\plugins\ida_mcp.py
%APPDATA%\Hex-Rays\IDA Pro\plugins\ida_mcp\
```

Config (created if missing):

```text
%LOCALAPPDATA%\IDA-MCP\config.json
```

System-wide plugins dir (needs admin write access to IDA install):

```powershell
.\install.ps1 -SystemPlugins -IdaPath "C:\Program Files\IDA Professional 9.4"
```

## After install

Restart IDA once, open an IDB, then **Edit → Plugins → IDA-MCP → Start**.
Stop with **Edit → Plugins → IDA-MCP → Stop** (or `Ctrl-Alt-M` to toggle).

## Env overrides

`IDA_MCP_HOST`, `IDA_MCP_PORT`, `IDA_MCP_TOKEN`, `IDA_MCP_ALLOW_WRITE`, `IDA_MCP_ALLOW_PATCH`, `IDA_MCP_ALLOW_EXECUTION`, `IDA_MCP_AUTO_START`, …

These beat `config.json`.
