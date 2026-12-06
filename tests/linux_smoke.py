"""Linux functional test: python tests/linux_smoke.py <run_ghidra_mcp.sh> [binary]"""
import asyncio, os, sys, tempfile
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

LAUNCHER = sys.argv[1]
TARGET = sys.argv[2] if len(sys.argv) > 2 else "/usr/bin/ls"
ok = bad = 0


async def call(s, _tool, **a):
    global ok, bad
    r = await s.call_tool(_tool, a)
    txt = "\n".join(c.text for c in r.content if hasattr(c, "text"))
    if r.isError:
        bad += 1
    else:
        ok += 1
    print(f"[{'ERR' if r.isError else 'OK '}] {_tool}: {txt[:160].replace(chr(10), ' | ')}", flush=True)
    return txt


async def main():
    env = dict(os.environ, GHIDRA_MCP_PROJECT_DIR=tempfile.mkdtemp(prefix="ghmcp_lx_"))
    async with stdio_client(StdioServerParameters(command=LAUNCHER, args=[], env=env)) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            await call(s, "import_file", path=TARGET)
            await call(s, "binary_overview")
            await call(s, "list_functions", filter="main", limit=3)
            await call(s, "decompile_function", target="entry")
            await call(s, "rename_function", target="entry", new_name="sai_entry")
            await call(s, "undo")
            await call(s, "list_imports", filter="^str")
            await call(s, "search_strings", filter="usage", limit=3)
            await call(s, "emulate", start="entry", max_steps=40)
            await call(s, "run_script", name="HelloWorldScript.java")
            await call(s, "execute_python", code="currentProgram.getFunctionManager().getFunctionCount()")
            await call(s, "apply_type_archive", archive="generic_clib_64")
            await call(s, "save_program")
    print(f"==== {ok}/{ok + bad} OK ====")

asyncio.run(main())
