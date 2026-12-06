import asyncio, json, os, sys, tempfile, shutil, time
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


async def call(s, _tool, **a):
    r = await s.call_tool(_tool, a)
    txt = "\n".join(c.text for c in r.content if hasattr(c, "text"))
    print(f"[{'ERR' if r.isError else 'OK '}] {_tool}: {txt[:600]}", flush=True)
    print("   structured:", type(r.structuredContent).__name__, str(r.structuredContent)[:120])
    return r


async def main():
    proj = tempfile.mkdtemp(prefix="ghmcp_focus_")
    env = dict(os.environ, GHIDRA_INSTALL_DIR=os.environ["GHIDRA_INSTALL_DIR"], JAVA_HOME=os.environ.get("JAVA_HOME", ""),
               GHIDRA_MCP_PROJECT_DIR=proj, GHIDRA_MCP_PROJECT_NAME="F")
    params = StdioServerParameters(command=os.path.join(ROOT, ".venv", "Scripts", "python.exe"),
                                   args=[os.path.join(ROOT, "ghidra_mcp_server.py")], env=env)
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            await call(s, "list_scripts", limit=5)
            await call(s, "list_scripts", filter="string", limit=5)
            await call(s, "import_file", path=r"C:\Windows\System32\whoami.exe")
            await call(s, "get_decompiler_variables", target="FUN_140001064")
            await call(s, "rename_variable", function="FUN_140001064", old_name="pvVar2", new_name="buffer")
            await call(s, "rename_variable", function="FUN_140001064", old_name="param_1", new_name="size")
            await call(s, "set_variable_type", function="FUN_140001064", variable="buffer", data_type="char *")
            await call(s, "decompile_function", target="FUN_140001064")
            await call(s, "execute_python", code="(currentProgram.canUndo(), currentProgram.getUndoName())")
            await call(s, "rename_function", target="FUN_140001064", new_name="xmalloc")
            await call(s, "undo")
            await call(s, "get_function", target="140001064")
            await call(s, "emulate", start="FUN_140001010", max_steps=20)
            await call(s, "patch_bytes", address="140001064", hex_bytes="90")
            await call(s, "assemble", address="140001064", instructions=["PUSH RBX"])
            await call(s, "apply_type_archive", archive="windows_vs12_64")
            await call(s, "run_analyzer", analyzer="Decompiler Switch Analysis")
            await call(s, "set_analysis_options", options={"Aggressive Instruction Finder": True})
            await call(s, "create_data", address="140011210", data_type="char[13]")
            await call(s, "set_equate", address="140001066", operand_index=1, value=0x20, name="STACK_RESERVE")
            await call(s, "list_equates")
            await call(s, "export_program", format="Original File", output_path=os.path.join(proj, "patched.exe"))
    shutil.rmtree(proj, ignore_errors=True)

asyncio.run(main())
