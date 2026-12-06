import asyncio, os, tempfile, shutil
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


async def call(s, _tool, **a):
    r = await s.call_tool(_tool, a)
    txt = "\n".join(c.text for c in r.content if hasattr(c, "text"))
    print(f"[{'ERR' if r.isError else 'OK '}] {_tool}: {txt[:900]}", flush=True)


async def main():
    proj = tempfile.mkdtemp(prefix="ghmcp_emu_")
    env = dict(os.environ, GHIDRA_INSTALL_DIR=os.environ["GHIDRA_INSTALL_DIR"], JAVA_HOME=os.environ.get("JAVA_HOME", ""),
               GHIDRA_MCP_PROJECT_DIR=proj, GHIDRA_MCP_PROJECT_NAME="EMU")
    params = StdioServerParameters(command=os.path.join(ROOT, ".venv", "Scripts", "python.exe"),
                                   args=[os.path.join(ROOT, "ghidra_mcp_server.py")], env=env)
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            await call(s, "import_file", path=r"C:\Windows\System32\whoami.exe")
            await call(s, "emulate", start="FUN_140001064", registers={"RCX": 16}, max_steps=60,
                       read_registers=["RAX", "RBX", "RCX", "RIP"], trace=True)
            await call(s, "emulate", start="FUN_140001064", stop_address="140001077", registers={"RCX": 16},
                       read_registers=["RAX", "RBX", "RIP"])
    shutil.rmtree(proj, ignore_errors=True)

asyncio.run(main())
