"""Security regression test (stdio). Verifies the hardening controls described in SECURITY_AUDIT.md.
Usage: python tests/security_test.py [binary]   (needs GHIDRA_INSTALL_DIR / JAVA_HOME set)
"""
import asyncio
import os
import sys
import tempfile

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
TARGET = sys.argv[1] if len(sys.argv) > 1 else (
    r"C:\Windows\System32\whoami.exe" if os.name == "nt" else "/usr/bin/id")
results = []


def check(name, cond, detail=""):
    results.append(cond)
    print(f"[{'PASS' if cond else 'FAIL'}] {name} {detail}")


async def expect_error(s, label, tool, **args):
    r = await s.call_tool(tool, args)
    txt = " ".join(getattr(c, "text", "") for c in r.content)
    check(label, bool(r.isError), txt[:140].replace("\n", " "))


async def run(code_exec: bool):
    proj = tempfile.mkdtemp(prefix="ghmcp_sec_")
    env = dict(os.environ, GHIDRA_MCP_PROJECT_DIR=proj, GHIDRA_MCP_PROJECT_NAME="SEC")
    env.pop("GHIDRA_MCP_ENABLE_CODE_EXEC", None)
    env.pop("GHIDRA_MCP_ENABLE_DEBUGGER", None)
    env.pop("GHIDRA_MCP_ALLOWED_DIRS", None)
    if code_exec:
        env["GHIDRA_MCP_ENABLE_CODE_EXEC"] = "1"
    params = StdioServerParameters(command=PY, args=[os.path.join(ROOT, "ghidra_mcp_server.py")], env=env)
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            names = {t.name for t in (await s.list_tools()).tools}
            gated = {"execute_python", "write_script", "run_script"}
            debug = {t for t in names if t.startswith("debug_")}
            if not code_exec:
                check("code-exec tools hidden by default", not (gated & names), str(gated & names))
                check("debugger tools off unless enabled", not debug, str(debug))
                return
            check("code-exec tools exposed when enabled", gated <= names)
            r0 = await s.call_tool("import_file", {"path": TARGET})
            check("import normal binary", not r0.isError)
            home = os.path.expanduser("~")
            await expect_error(s, "import from ~/.ssh refused", "import_file",
                               path=os.path.join(home, ".ssh", "id_ed25519"))
            outside = os.path.join(tempfile.gettempdir(), "ghmcp_outside.txt")
            await expect_error(s, "export outside export dir refused", "export_program",
                               format="Ascii", output_path=outside)
            await expect_error(s, "export to shell rc refused", "export_program",
                               format="Raw Bytes", output_path=os.path.join(home, ".bashrc"))
            r1 = await s.call_tool("export_program", {"format": "Ascii", "output_path": "listing.txt"})
            check("relative export goes to export dir", not r1.isError,
                  " ".join(getattr(c, "text", "") for c in r1.content)[:120])
            await expect_error(s, "existing export not overwritten", "export_program",
                               format="Ascii", output_path="listing.txt")
            r2 = await s.call_tool("export_program", {"format": "Ascii", "output_path": "listing.txt",
                                                      "overwrite": True})
            check("overwrite=True replaces", not r2.isError)
            await expect_error(s, "emulate max_steps capped", "emulate", start="entry", max_steps=10**9)
            exe = os.path.join(tempfile.gettempdir(), "evil_script.py")
            with open(exe, "w") as fh:
                fh.write("print('x')\n")
            await expect_error(s, "run_script outside script dirs refused", "run_script", name=exe)
            os.remove(exe)


async def main():
    await run(False)
    await run(True)
    print(f"\n{sum(results)}/{len(results)} passed")
    sys.exit(0 if all(results) else 1)


asyncio.run(main())
