"""Test the Claude Desktop bridge: npx mcp-remote <url> (stdio) -> HTTP server.
python tests/bridge_test.py <url> <token>"""
import asyncio, os, shutil, sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

URL, TOKEN = sys.argv[1], sys.argv[2]


async def main():
    npx = shutil.which("npx") or shutil.which("npx.cmd")
    params = StdioServerParameters(
        command=npx, args=["-y", "mcp-remote", URL, "--allow-http", "--header", "Authorization:${AUTH_HEADER}"],
        env=dict(os.environ, AUTH_HEADER=f"Bearer {TOKEN}"))
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            i = await s.initialize()
            n = len((await s.list_tools()).tools)
            res = await s.call_tool("ghidra_status", {})
            print(f"bridge OK: server={i.serverInfo.name} tools={n} error={res.isError}")
            print(res.content[0].text[:200])

asyncio.run(main())
