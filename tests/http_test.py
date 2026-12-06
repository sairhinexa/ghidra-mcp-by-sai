"""HTTP transport test. Usage:
  python tests/http_test.py <url> <token> [binary]
e.g. python tests/http_test.py http://127.0.0.1:8082/mcp abc123 C:\\Windows\\System32\\whoami.exe"""
import asyncio, sys, urllib.request, urllib.error, json
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

URL, TOKEN = sys.argv[1], sys.argv[2]
TARGET = sys.argv[3] if len(sys.argv) > 3 else r"C:\Windows\System32\whoami.exe"
INIT = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}).encode()


def raw(token):
    h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if token is not None:
        h["Authorization"] = f"Bearer {token}"
    try:
        with urllib.request.urlopen(urllib.request.Request(URL, INIT, h), timeout=20) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


async def main():
    s1, s2, s3 = raw(None), raw("wrong-token"), raw(TOKEN)
    print(f"no token -> {s1}, wrong token -> {s2}, correct token -> {s3}")
    assert s1 == 401 and s2 == 401 and s3 == 200, "auth gate broken"
    async with streamablehttp_client(URL, headers={"Authorization": f"Bearer {TOKEN}"}) as (r, w, _):
        async with ClientSession(r, w) as s:
            info = await s.initialize()
            tools = (await s.list_tools()).tools
            print(f"server={info.serverInfo.name} tools={len(tools)}")
            for name, args in [("import_file", {"path": TARGET}),
                               ("list_functions", {"limit": 2, "include_thunks": False}),
                               ("decompile_function", {"target": "entry"}),
                               ("ghidra_status", {})]:
                res = await s.call_tool(name, args)
                txt = "\n".join(c.text for c in res.content if hasattr(c, "text"))
                print(f"[{'ERR' if res.isError else 'OK '}] {name}: {txt[:150].replace(chr(10), ' | ')}")
                assert not res.isError
    print("==== HTTP transport OK ====")

asyncio.run(main())
