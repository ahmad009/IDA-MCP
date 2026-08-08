import json
import urllib.request

BASE = "http://127.0.0.1:8765"


def get(path: str):
    with urllib.request.urlopen(BASE + path, timeout=10) as r:
        return json.loads(r.read().decode())


def mcp(method: str, params=None, id_=1):
    payload = {"jsonrpc": "2.0", "id": id_, "method": method, "params": params or {}}
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        BASE + "/mcp",
        data=data,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read().decode())


def tool(name: str, args=None, id_=10):
    return mcp("tools/call", {"name": name, "arguments": args or {}}, id_=id_)


def extract_data(resp: dict):
    result = resp.get("result") or {}
    sc = result.get("structuredContent")
    if isinstance(sc, dict):
        if "data" in sc:
            return sc["data"]
        return sc
    content = result.get("content") or []
    if content and isinstance(content[0], dict) and "text" in content[0]:
        try:
            parsed = json.loads(content[0]["text"])
            if isinstance(parsed, dict) and "data" in parsed:
                return parsed["data"]
            return parsed
        except Exception:
            return {"raw": content[0]["text"][:500]}
    return result


def main():
    print("=== HEALTH ===")
    print(json.dumps(get("/health"), indent=2))
    print("=== STATUS ===")
    print(json.dumps(get("/status"), indent=2))

    print("=== INITIALIZE ===")
    init = mcp(
        "initialize",
        {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "cursor-test", "version": "1"},
        },
        id_=1,
    )
    print(json.dumps(init.get("result", init), indent=2)[:800])

    req = urllib.request.Request(
        BASE + "/mcp",
        data=b'{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}',
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        print("initialized_status", r.status)

    print("=== TOOLS/LIST ===")
    listed = mcp("tools/list", {}, id_=2)
    tools = listed["result"]["tools"]
    print("tool_count", len(tools))
    priority = [
        "get_database_info",
        "list_functions",
        "get_disassembly",
        "decompile_function",
        "list_strings",
        "get_xrefs_to",
        "list_imports",
        "list_exports",
        "read_memory",
        "search_bytes",
        "get_callers",
        "get_callees",
    ]
    names = {t["name"] for t in tools}
    print("priority_missing", [p for p in priority if p not in names])

    print("\n=== get_database_info ===")
    info_resp = tool("get_database_info", {}, 3)
    info = extract_data(info_resp)
    print(json.dumps(info, indent=2, ensure_ascii=False)[:2000])
    if info_resp.get("result", {}).get("isError"):
        print("ERROR", json.dumps(info_resp, indent=2)[:1500])
        return

    print("\n=== list_functions limit=5 ===")
    funcs_resp = tool("list_functions", {"limit": 5}, 4)
    funcs = extract_data(funcs_resp)
    print(json.dumps(funcs, indent=2, ensure_ascii=False)[:2500])

    print("\n=== list_segments ===")
    print(json.dumps(extract_data(tool("list_segments", {}, 5)), indent=2, ensure_ascii=False)[:2000])

    print("\n=== list_imports limit=5 ===")
    print(json.dumps(extract_data(tool("list_imports", {"limit": 5}, 6)), indent=2, ensure_ascii=False)[:2000])

    print("\n=== list_strings limit=5 ===")
    print(json.dumps(extract_data(tool("list_strings", {"limit": 5}, 7)), indent=2, ensure_ascii=False)[:2000])

    flist = []
    if isinstance(funcs, dict):
        flist = funcs.get("functions") or []

    if not flist:
        print("\nNo functions returned; skipping deeper tests")
        return

    addr = flist[0]["address"]
    print(f"\n=== get_disassembly {addr} count=5 ===")
    print(json.dumps(extract_data(tool("get_disassembly", {"address": addr, "instruction_count": 5}, 8)), indent=2, ensure_ascii=False)[:2000])

    print(f"\n=== get_callers {addr} ===")
    print(json.dumps(extract_data(tool("get_callers", {"address": addr}, 9)), indent=2, ensure_ascii=False)[:1500])

    print(f"\n=== get_callees {addr} ===")
    print(json.dumps(extract_data(tool("get_callees", {"address": addr}, 10)), indent=2, ensure_ascii=False)[:1500])

    print(f"\n=== decompile_function {addr} ===")
    decomp = extract_data(tool("decompile_function", {"address": addr}, 11))
    print(json.dumps(decomp, indent=2, ensure_ascii=False)[:2500])

    print(f"\n=== get_xrefs_to {addr} ===")
    print(json.dumps(extract_data(tool("get_xrefs_to", {"address": addr}, 12)), indent=2, ensure_ascii=False)[:1500])

    print("\nDONE OK")


if __name__ == "__main__":
    main()
