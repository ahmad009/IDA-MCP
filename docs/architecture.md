# Architecture

Plugin loads inside IDA and spins up a small HTTP MCP endpoint on a background thread.

```text
MCP client  --POST /mcp-->  ThreadingHTTPServer (IDA process)
                                |
                           dispatcher / auth
                                |
                      execute_sync (IDA main thread)
                                |
                         IDAPython / Hex-Rays
```

Why this shape:

- IDA already owns the process, so stdio MCP is awkward
- IDA APIs want the main thread → `ida_kernwin.execute_sync`
- Keeping the in-IDA side on stdlib avoids fighting IDA's Python install

Modules worth knowing: `server.py`, `dispatcher.py`, `ida_bridge.py`, `tools/*`.

Writes / patches / `execute_idapython` are off unless config says otherwise. Binding all interfaces without a token is rejected.
