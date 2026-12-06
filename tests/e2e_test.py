"""End-to-end test: launches the server over MCP stdio (exactly like Claude Desktop) and
exercises the tool surface against a real Windows binary."""
import asyncio
import json
import os
import shutil
import sys
import tempfile
import time

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TARGET = sys.argv[1] if len(sys.argv) > 1 else r"C:\Windows\System32\whoami.exe"

results = []


async def call(s, _tool, **args):
    t = time.time()
    r = await s.call_tool(_tool, args)
    txt = "\n".join(c.text for c in r.content if hasattr(c, "text"))
    sc = getattr(r, "structuredContent", None)
    if isinstance(sc, dict) and "result" in sc:
        txt_struct = json.dumps(sc["result"])
    else:
        txt_struct = txt
    ok = not r.isError
    results.append((_tool, ok, round(time.time() - t, 1)))
    flag = "OK " if ok else "ERR"
    print(f"[{flag}] {_tool} ({results[-1][2]}s): {txt[:300].replace(chr(10), ' | ')}", flush=True)
    return txt_struct, ok


async def main():
    proj = tempfile.mkdtemp(prefix="ghmcp_test_")
    env = dict(os.environ)
    env.update(GHIDRA_INSTALL_DIR=os.environ["GHIDRA_INSTALL_DIR"], JAVA_HOME=os.environ.get("JAVA_HOME", ""),
               GHIDRA_MCP_PROJECT_DIR=proj, GHIDRA_MCP_PROJECT_NAME="E2E")
    params = StdioServerParameters(command=os.path.join(ROOT, ".venv", "Scripts", "python.exe"),
                                   args=[os.path.join(ROOT, "ghidra_mcp_server.py")], env=env)
    t0 = time.time()
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            print(f"initialized in {time.time() - t0:.1f}s")
            tools = (await s.list_tools()).tools
            print(f"{len(tools)} tools")
            await call(s, "ghidra_status")
            await call(s, "import_file", path=TARGET)
            await call(s, "binary_overview")
            txt, _ = await call(s, "list_functions", limit=5, include_thunks=False)
            funcs = json.loads(txt)["functions"]
            entry = await call(s, "list_entry_points")
            f0 = next((f for f in funcs if f["size"] > 40), funcs[0])
            fn = f0["name"]
            await call(s, "get_function", target=fn)
            await call(s, "decompile_function", target=fn)
            await call(s, "decompile_function", target=fn, with_addresses=True)
            vtxt, _ = await call(s, "get_decompiler_variables", target=fn)
            vars_ = json.loads(vtxt) if vtxt.startswith("[") else []
            await call(s, "disassemble_function", target=fn)
            await call(s, "get_pcode", target=fn, max_ops=30)
            await call(s, "get_pcode", target=fn, high=False, max_ops=30)
            await call(s, "get_basic_blocks", target=fn)
            await call(s, "call_graph", target=fn, depth=2, direction="both")
            await call(s, "get_callers", target=fn)
            await call(s, "get_callees", target=fn)
            await call(s, "rename_function", target=fn, new_name="sai_renamed_fn")
            if vars_:
                await call(s, "rename_variable", function="sai_renamed_fn", old_name=vars_[0]["name"], new_name="sai_var")
                await call(s, "set_variable_type", function="sai_renamed_fn", variable="sai_var", data_type="int")
            await call(s, "set_function_signature", target="sai_renamed_fn", prototype="int sai_renamed_fn(int a, char * b)")
            await call(s, "set_comment", address=f0["entry"], comment="Analyzed by Ghidra-MCP by Sai", comment_type="plate")
            await call(s, "set_comment", address=f0["entry"], comment="eol note")
            await call(s, "get_comments", start=f0["entry"])
            await call(s, "decompile_function", target="sai_renamed_fn")
            await call(s, "list_calling_conventions")
            await call(s, "set_function_attributes", target="sai_renamed_fn", add_tags=["SAI"], comment="tagged")
            await call(s, "list_memory_blocks")
            await call(s, "read_memory", address=f0["entry"], length=32)
            await call(s, "search_bytes", pattern="4d 5a ?? 00", max_results=3)
            await call(s, "search_strings", min_length=6, limit=5)
            await call(s, "find_string_references", text="Error")
            await call(s, "search_instructions", mnemonic="^CALL$", max_results=3)
            await call(s, "list_symbols", limit=5)
            await call(s, "list_imports", filter="Get")
            await call(s, "list_exports")
            await call(s, "list_namespaces")
            await call(s, "create_label", address=f0["entry"], name="sai_label", primary=False)
            await call(s, "lookup_symbol", name="sai_label")
            await call(s, "delete_label", address=f0["entry"], name="sai_label")
            await call(s, "get_xrefs_to", target="sai_renamed_fn")
            await call(s, "get_xrefs_from", target="sai_renamed_fn")
            await call(s, "get_instruction", address=f0["entry"])
            await call(s, "parse_c_types", c_code="typedef struct sai_user { int id; char name[32]; struct sai_user *next; } SAI_USER; enum sai_cmd { SAI_A=1, SAI_B=2 };")
            await call(s, "get_data_type", name="SAI_USER")
            await call(s, "create_structure", name="SAI_HDR", fields=[{"name": "magic", "type": "uint"}, {"name": "len", "type": "ushort"}, {"name": "data", "type": "byte[8]"}])
            await call(s, "edit_structure", name="SAI_HDR", add_fields=[{"name": "crc", "type": "uint"}], rename_fields={"len": "length"})
            await call(s, "create_enum", name="SAI_FLAGS", values={"F_A": 1, "F_B": 2})
            await call(s, "create_typedef", name="SAI_DWORD", base_type="uint")
            await call(s, "list_data_types", filter="SAI")
            dtxt, _ = await call(s, "list_defined_data", limit=3)
            await call(s, "list_bookmarks")
            await call(s, "add_bookmark", address=f0["entry"], comment="look here")
            await call(s, "list_equates")
            await call(s, "list_analysis_options", filter="Decompiler")
            await call(s, "list_analyzers")
            await call(s, "list_languages", filter="ARM:LE:32")
            await call(s, "list_loaders")
            await call(s, "list_exporters")
            await call(s, "demangle", mangled="?foo@Bar@@QAEHH@Z")
            await call(s, "assemble", address=f0["entry"], instructions=["NOP"], patch=False)
            await call(s, "emulate", start=f0["entry"], max_steps=50, read_registers=["RIP", "RSP", "RAX"])
            await call(s, "list_scripts", filter="crypt")
            await call(s, "run_script", name="HelloWorldScript.java")
            await call(s, "list_scripts", category="Examples", limit=5)
            await call(s, "write_script", file_name="SaiTest.py", overwrite=True,
                       source="# @category Sai\nprint('functions:', currentProgram.getFunctionManager().getFunctionCount())\n")
            await call(s, "execute_python", code="fm = currentProgram.getFunctionManager()\nprint('hi from', currentProgram.getName())\nfm.getFunctionCount()")
            await call(s, "execute_python", code="decompile('sai_renamed_fn')[:80]")
            await call(s, "list_type_archives", filter="windows")
            await call(s, "search_decompiled", pattern="return", max_functions=5)
            await call(s, "export_program", format="C/C++", output_path=os.path.join(proj, "out.c"))
            await call(s, "export_program", format="Ascii", output_path=os.path.join(proj, "out.txt"))
            await call(s, "export_decompilation", output_path=os.path.join(proj, "all.c"), max_functions=10)
            await call(s, "rename_function", target="sai_renamed_fn", new_name="sai_undo_me")
            u, _ = await call(s, "undo")
            assert "Undid 1" in u, u
            g, _ = await call(s, "get_function", target=f0["entry"])
            assert "sai_renamed_fn" in g, "undo did not restore name"
            await call(s, "redo")
            await call(s, "undo")
            await call(s, "save_program")
            await call(s, "close_program")
            await call(s, "project_list_files")
            o, _ = await call(s, "open_program", path="/whoami.exe")
            g, _ = await call(s, "get_function", target=f0["entry"])
            assert "sai_renamed_fn" in g, "rename not persisted across close/open"
            await call(s, "list_open_programs")
    bad = [r for r in results if not r[1]]
    print(f"\n==== {len(results) - len(bad)}/{len(results)} tool calls OK ====")
    for b in bad:
        print("FAILED:", b[0])
    shutil.rmtree(proj, ignore_errors=True)


asyncio.run(main())
