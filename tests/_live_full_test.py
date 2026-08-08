"""Hit a running IDA-MCP instance and exercise the tool surface."""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BASE = "http://127.0.0.1:8765"


def http_get(path: str) -> Any:
    with urllib.request.urlopen(BASE + path, timeout=15) as r:
        return json.loads(r.read().decode())


def mcp(method: str, params: Optional[dict] = None, id_: int = 1) -> Dict[str, Any]:
    payload = {"jsonrpc": "2.0", "id": id_, "method": method, "params": params or {}}
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        BASE + "/mcp",
        data=data,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=180) as r:
        body = r.read().decode()
        return json.loads(body) if body else {}


def notify(method: str, params: Optional[dict] = None) -> int:
    payload = {"jsonrpc": "2.0", "method": method, "params": params or {}}
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        BASE + "/mcp",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.status


def tool_call(name: str, args: Optional[dict] = None, id_: int = 100) -> Dict[str, Any]:
    return mcp("tools/call", {"name": name, "arguments": args or {}}, id_=id_)


def extract(resp: Dict[str, Any]) -> Tuple[bool, Any, str]:
    """Return (ok, data_or_error, summary)."""
    if "error" in resp and "result" not in resp:
        err = resp["error"]
        return False, err, f"rpc_error:{err.get('code')}:{err.get('message')}"
    result = resp.get("result") or {}
    is_error = bool(result.get("isError"))
    sc = result.get("structuredContent")
    text = ""
    content = result.get("content") or []
    if content and isinstance(content[0], dict):
        text = content[0].get("text") or ""

    data: Any = sc
    if isinstance(sc, dict) and "data" in sc and sc.get("success", True) is not False:
        data = sc["data"]
    elif isinstance(sc, dict) and sc.get("success") is False:
        data = sc
    elif text:
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict) and "data" in parsed and parsed.get("success", True):
                data = parsed["data"]
            else:
                data = parsed
        except Exception:
            data = {"text": text[:300]}

    if is_error:
        code = ""
        if isinstance(data, dict):
            err = data.get("error") or {}
            code = err.get("code") or data.get("code") or ""
            msg = err.get("message") or data.get("message") or text[:200]
        else:
            msg = text[:200]
        return False, data, f"{code}:{msg}" if code else msg

    return True, data, "ok"


class Reporter:
    def __init__(self) -> None:
        self.rows: List[Dict[str, Any]] = []

    def add(self, category: str, name: str, ok: bool, detail: str, expect_fail: bool = False) -> None:
        # expect_fail means permission denied etc. is SUCCESS for the test plan
        passed = (not ok) if expect_fail else ok
        if expect_fail and not ok:
            # verify it's the expected denial if possible
            if "PERMISSION_DENIED" in detail or "AUTH" in detail:
                passed = True
            else:
                passed = False
                detail = "expected permission denial, got: " + detail
        status = "PASS" if passed else "FAIL"
        self.rows.append(
            {
                "category": category,
                "name": name,
                "status": status,
                "ok": passed,
                "detail": detail[:300],
            }
        )
        mark = "PASS" if passed else "FAIL"
        line = f"[{mark}] {category:12} {name:28} {detail[:120]}"
        try:
            print(line)
        except UnicodeEncodeError:
            print(line.encode("ascii", "replace").decode("ascii"))

    def summary(self) -> int:
        total = len(self.rows)
        passed = sum(1 for r in self.rows if r["ok"])
        failed = total - passed
        print("\n" + "=" * 72)
        print(f"TOTAL={total}  PASS={passed}  FAIL={failed}")
        if failed:
            print("\nFAILURES:")
            for r in self.rows:
                if not r["ok"]:
                    print(f"  - {r['category']}/{r['name']}: {r['detail']}")
        print("=" * 72)
        return failed


def main() -> int:
    rep = Reporter()
    t0 = time.time()

    # --- Infrastructure ---
    try:
        health = http_get("/health")
        rep.add("infra", "health", health.get("status") == "ok" and health.get("running") is True, str(health))
    except Exception as exc:
        rep.add("infra", "health", False, str(exc))
        print("Server not reachable; aborting.")
        return rep.summary()

    try:
        status = http_get("/status")
        rep.add("infra", "status", status.get("running") is True, f"endpoint={status.get('endpoint')}")
    except Exception as exc:
        rep.add("infra", "status", False, str(exc))

    # --- Protocol ---
    try:
        init = mcp(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "full-test", "version": "1"},
            },
            id_=1,
        )
        ok = init.get("result", {}).get("serverInfo", {}).get("name") == "ida-mcp"
        rep.add("protocol", "initialize", ok, str(init.get("result", {}).get("serverInfo")))
    except Exception as exc:
        rep.add("protocol", "initialize", False, str(exc))
        return rep.summary()

    try:
        code = notify("notifications/initialized", {})
        rep.add("protocol", "notifications/initialized", code in (200, 202), f"http={code}")
    except Exception as exc:
        rep.add("protocol", "notifications/initialized", False, str(exc))

    try:
        listed = mcp("tools/list", {}, id_=2)
        tools = listed["result"]["tools"]
        names = sorted(t["name"] for t in tools)
        rep.add("protocol", "tools/list", len(tools) >= 50, f"count={len(tools)}")
    except Exception as exc:
        rep.add("protocol", "tools/list", False, str(exc))
        return rep.summary()

    try:
        prompts = mcp("prompts/list", {}, id_=3)
        plist = prompts["result"]["prompts"]
        rep.add("protocol", "prompts/list", len(plist) >= 5, f"count={len(plist)}")
        for p in plist[:3]:
            g = mcp("prompts/get", {"name": p["name"], "arguments": {}}, id_=4)
            ok, data, detail = extract(g) if "result" in g else (False, g, "no result")
            # prompts/get returns result directly, not tool result
            ok2 = "messages" in g.get("result", {})
            rep.add("protocol", f"prompts/get:{p['name']}", ok2, "messages" if ok2 else str(g)[:120])
    except Exception as exc:
        rep.add("protocol", "prompts", False, str(exc))

    try:
        resources = mcp("resources/list", {}, id_=5)
        rlist = resources["result"]["resources"]
        rep.add("protocol", "resources/list", any(r.get("uri") == "ida://database" for r in rlist), f"count={len(rlist)}")
        rd = mcp("resources/read", {"uri": "ida://database"}, id_=6)
        ok = "contents" in rd.get("result", {})
        rep.add("protocol", "resources/read:database", ok, "ok" if ok else str(rd)[:120])
        templates = mcp("resources/templates/list", {}, id_=7)
        rep.add(
            "protocol",
            "resources/templates/list",
            len(templates.get("result", {}).get("resourceTemplates", [])) >= 1,
            str(len(templates.get("result", {}).get("resourceTemplates", []))),
        )
    except Exception as exc:
        rep.add("protocol", "resources", False, str(exc))

    # --- Gather context from core tools ---
    ctx: Dict[str, Any] = {}

    def call(category: str, name: str, args: Optional[dict] = None, expect_fail: bool = False) -> Any:
        try:
            resp = tool_call(name, args or {})
            ok, data, detail = extract(resp)
            # shorten detail for large payloads
            if ok and isinstance(data, dict):
                keys = list(data.keys())[:6]
                detail = f"keys={keys}"
                if "count" in data:
                    detail += f" count={data['count']}"
                if "total" in data:
                    detail += f" total={data['total']}"
                if "success" in data:
                    detail += f" success={data['success']}"
            rep.add(category, name, ok, detail, expect_fail=expect_fail)
            return data if ok else None
        except Exception as exc:
            rep.add(category, name, False, str(exc), expect_fail=expect_fail)
            return None

    # Database
    info = call("database", "get_database_info")
    if isinstance(info, dict):
        ctx["info"] = info
    call("database", "get_entry_points")

    # Functions
    funcs = call("functions", "list_functions", {"limit": 10})
    fn = None
    if isinstance(funcs, dict) and funcs.get("functions"):
        fn = funcs["functions"][0]
        ctx["fn"] = fn
        addr = fn["address"]
        name = fn["name"]
        call("functions", "get_function", {"address": addr})
        call("functions", "get_function_by_address", {"address": addr})
        # demangled/mangled name may fail for some; still try
        call("functions", "get_function_by_name", {"name": name})
        call("functions", "list_functions", {"offset": 5, "limit": 3, "name_filter": "Light"})
    else:
        addr = (info or {}).get("min_ea") or "0x140001000"
        name = ""
        rep.add("functions", "context", False, "no functions for deeper tests")

    # Disassembly
    call("disasm", "get_disassembly", {"address": addr, "instruction_count": 8})
    call("disasm", "get_disassembly", {"address": addr, "scope": "function", "instruction_count": 30})
    call("disasm", "get_disassembly", {"address": addr, "scope": "single"})

    # Decompiler
    decomp = call("decompiler", "decompile_function", {"address": addr})
    call("decompiler", "get_function_variables", {"address": addr})
    call("decompiler", "get_function_arguments", {"address": addr})
    call("decompiler", "get_function_type", {"address": addr})

    # Function resource templates
    try:
        uri = f"ida://function/{addr}"
        rd = mcp("resources/read", {"uri": uri}, id_=50)
        rep.add("resources", f"read:{uri}", "contents" in rd.get("result", {}), "ok")
        rd2 = mcp("resources/read", {"uri": f"ida://function/{addr}/pseudocode"}, id_=51)
        text = ""
        contents = rd2.get("result", {}).get("contents") or []
        if contents:
            text = contents[0].get("text") or ""
        rep.add("resources", "read:pseudocode", bool(text) or (rd2.get("result") is not None), f"len={len(text)}")
        rd3 = mcp("resources/read", {"uri": f"ida://function/{addr}/disassembly"}, id_=52)
        contents = rd3.get("result", {}).get("contents") or []
        text = contents[0].get("text") if contents else ""
        rep.add("resources", "read:disassembly", bool(text), f"len={len(text or '')}")
    except Exception as exc:
        rep.add("resources", "function_uris", False, str(exc))

    # Strings
    strings = call("strings", "list_strings", {"limit": 10})
    call("strings", "find_string", {"text": "http", "exact": False, "limit": 5})
    call("strings", "find_string", {"text": "xenon", "exact": False, "limit": 5})
    str_addr = None
    if isinstance(strings, dict) and strings.get("strings"):
        str_addr = strings["strings"][0]["address"]
        call("strings", "get_string_references", {"address": str_addr})

    # Xrefs
    call("xrefs", "get_xrefs_to", {"address": addr})
    call("xrefs", "get_xrefs_from", {"address": addr})
    call("xrefs", "get_code_xrefs_to", {"address": addr})
    call("xrefs", "get_code_xrefs_from", {"address": addr})
    call("xrefs", "get_data_xrefs_to", {"address": addr})
    call("xrefs", "get_data_xrefs_from", {"address": addr})

    # Imports / exports
    imps = call("imports", "list_imports", {"limit": 10})
    call("imports", "find_import", {"name": "timeGetTime"})
    if isinstance(imps, dict) and imps.get("imports"):
        imp = imps["imports"][0]
        call("imports", "get_import_xrefs", {"name": imp.get("name") or "timeGetTime"})
        call("imports", "get_import_xrefs", {"address": imp["address"]})
    exps = call("exports", "list_exports", {"limit": 10})
    if isinstance(exps, dict) and exps.get("exports"):
        exp = exps["exports"][0]
        call("exports", "get_export", {"address": exp["address"]})
        if exp.get("name"):
            call("exports", "get_export", {"name": exp["name"]})
    else:
        # may be empty for this binary; still call get_export expected fail or entry
        call("exports", "get_export", {"name": "WinMainCRTStartup"})

    # Segments / memory
    segs = call("segments", "list_segments")
    if isinstance(segs, dict) and segs.get("segments"):
        seg = segs["segments"][0]
        call("segments", "get_segment", {"name": seg["name"]})
        call("segments", "get_segment", {"address": seg["start"]})
    call("memory", "read_memory", {"address": addr, "size": 32})
    call("memory", "read_bytes", {"address": addr, "size": 16, "encoding": "hex"})
    call("memory", "read_memory", {"address": addr, "size": 8, "encoding": "base64"})
    # size limit should fail
    try:
        resp = tool_call("read_memory", {"address": addr, "size": 50_000_000})
        ok, data, detail = extract(resp)
        # expect failure SIZE_LIMIT
        expect = (not ok) and ("SIZE_LIMIT" in detail or "SIZE_LIMIT" in str(data))
        rep.add("memory", "read_memory_oversize", expect, detail if not ok else "should have failed")
    except Exception as exc:
        rep.add("memory", "read_memory_oversize", False, str(exc))

    # Search
    call("search", "search_bytes", {"pattern": "48 89 5C 24", "limit": 5})
    call("search", "search_text", {"text": "multiplayer", "limit": 5})
    call("search", "search_immediate", {"value": "0x20", "limit": 5})
    call("search", "search_instruction", {"text": "call", "limit": 5, "start": addr})

    # Names / comments (read)
    call("names", "get_name", {"address": addr})
    call("comments", "get_comment", {"address": addr})

    # Types
    call("types", "get_structs", {"limit": 20})
    structs = None
    # reuse last via direct call
    try:
        ok, structs, detail = extract(tool_call("get_structs", {"limit": 20}))
    except Exception:
        structs = None
    if isinstance(structs, dict) and structs.get("structs"):
        sname = structs["structs"][0].get("name")
        if sname:
            call("types", "get_struct", {"name": sname})
    else:
        # still exercise get_struct with likely miss / pass depending on IDB
        call("types", "get_struct", {"name": "GUID"})
    call("types", "get_typedefs", {"limit": 20})
    # get_enum may fail if no enum named that — acceptable either way if structured
    try:
        resp = tool_call("get_enum", {"name": "NonexistentEnum_MCP_TEST"})
        ok, data, detail = extract(resp)
        # Structured not-found is acceptable; tool itself is exercised.
        rep.add(
            "types",
            "get_enum",
            (not ok and "TYPE_NOT_FOUND" in detail) or ok,
            detail,
        )
    except Exception as exc:
        rep.add("types", "get_enum", False, str(exc))
    call("types", "get_type", {"address": addr})

    # Call graph / analysis
    call("callgraph", "get_callers", {"address": addr})
    call("callgraph", "get_callees", {"address": addr})
    call("callgraph", "get_call_graph", {"address": addr, "depth": 2, "direction": "callees"})
    # trace from entry to first import if possible
    entry = None
    if isinstance(info, dict) and info.get("entry_points"):
        entry = info["entry_points"][0]["address"]
    target = "timeGetTime"
    if entry:
        call("callgraph", "trace_call_path", {"source": entry, "target": target, "max_depth": 8})
    else:
        call("callgraph", "trace_call_path", {"source": addr, "target": addr, "max_depth": 2})

    call("analysis", "analyze_function", {"address": addr})
    call("analysis", "summarize_function", {"address": addr})
    call("analysis", "find_function_behavior", {"address": addr})

    # Debugger
    call("debugger", "get_debugger_status")

    # Write / patch / execution — must be denied by default
    call("security", "set_name", {"address": addr, "name": "mcp_should_fail"}, expect_fail=True)
    call("security", "rename_function", {"address": addr, "name": "mcp_should_fail"}, expect_fail=True)
    call("security", "rename_address", {"address": addr, "name": "mcp_should_fail"}, expect_fail=True)
    call("security", "set_comment", {"address": addr, "comment": "mcp"}, expect_fail=True)
    call("security", "set_function_comment", {"address": addr, "comment": "mcp"}, expect_fail=True)
    call("security", "set_type", {"address": addr, "type": "int"}, expect_fail=True)
    call("security", "patch_bytes", {"address": addr, "bytes": "90"}, expect_fail=True)
    call("security", "patch_instruction", {"address": addr, "assembly": "nop"}, expect_fail=True)
    call("security", "execute_idapython", {"code": "1+1"}, expect_fail=True)

    # Ensure every registered tool was touched
    tested = {r["name"].split(":")[0] for r in rep.rows if r["category"] not in {"infra", "protocol", "resources"}}
    # map security aliases back
    tested_tools = set()
    for r in rep.rows:
        n = r["name"]
        if n in names:
            tested_tools.add(n)
        # strip suffixes
        base_name = n.split(":")[0]
        if base_name in names:
            tested_tools.add(base_name)

    missing = [n for n in names if n not in tested_tools]
    rep.add("coverage", "all_tools_exercised", not missing, f"missing={missing}" if missing else f"covered={len(tested_tools)}")

    elapsed = time.time() - t0
    print(f"\nElapsed: {elapsed:.1f}s")
    failed = rep.summary()

    # Write report file
    out = {
        "elapsed_seconds": elapsed,
        "failed": failed,
        "results": rep.rows,
        "context": {
            "input_file": (info or {}).get("input_file") if isinstance(info, dict) else None,
            "sample_function": fn,
        },
    }
    report_path = str(Path(__file__).resolve().parent / "_live_full_report.json")
    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2, ensure_ascii=False)
    print(f"Report: {report_path}")
    return failed


if __name__ == "__main__":
    sys.exit(main())
