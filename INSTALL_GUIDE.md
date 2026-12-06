# Ghidra-MCP by Sai: Installation & User Guide

Drive the **full NSA Ghidra 12.2 reverse-engineering suite from Claude** in plain English. You can import a binary, decompile it, rename things, retype them, patch it, emulate it and export it, without clicking through the Ghidra GUI.

> "Import this sample, tell me what it does, rename the functions you understand, and show me where it talks to the network."

---

## 1. What it is and why it helps

Ghidra-MCP by Sai is a **Model Context Protocol (MCP) server**. It runs Ghidra headless, through PyGhidra, and exposes **123 tools** (111 with the opt-in native debugger left off) that an AI assistant such as Claude Desktop or Claude Code can call.

| You want to… | Without it | With it |
|---|---|---|
| Triage an unknown binary | Open Ghidra, wait for analysis, browse imports, strings and functions by hand | "Give me a triage summary of `sample.exe`": imports grouped by library, suspicious APIs, interesting strings, largest functions |
| Understand a function | Read decompiler output, rename variables one by one | "Explain `FUN_00401a30`, then rename it and its variables to meaningful names." It does the renames for you. |
| Find a vulnerability pattern | Scroll through code | "Find every call to `strcpy`/`sprintf` and show the decompiled caller." |
| Solve a CTF crackme | Trace the check by hand | "Find the password check, emulate it with input `AAAA`, and tell me what comparison fails." |
| Patch a binary | Patch, assemble, export through menus | "NOP the licence check at 0x401234 and export the patched file." |
| Diff two builds | Set up a Version Tracking session | "Compare `v1.exe` and `v2.exe`: which functions changed?" |
| Write a one-shot triage report | Read everything and write it up by hand | "Give me a triage report for `sample.exe` with capabilities and IOCs, and save it." |
| Build a YARA rule | Pick strings by hand | "Generate a YARA rule for this sample." |
| Find a routine by behaviour | Guess at function names | "Which function decrypts the configuration?" (semantic search) |
| Watch it actually run | Switch to a separate debugger and re-find everything | "Break at the licence check, run it, and show me the registers." (opt-in, Linux) |

**Who it is for:** malware analysts, CTF players, vulnerability researchers, firmware and IoT reversers, students learning reverse engineering, and SOC/DFIR teams who want quick triage.

**What makes it different:**
- **Real Ghidra, not a re-implementation.** It uses the official decompiler, analyzers, SLEIGH assembler, P-code emulator, data-type archives and roughly 300 built-in scripts.
- **No Ghidra GUI or plugin needed.** It runs headless, starts with Claude and works on servers and VMs.
- **Undo/redo support.** Every change is a transaction, so you can say "undo that rename".
- **Analysis built in.** One-shot triage reports, crypto-constant detection, a YARA generator, a dangerous-API vulnerability scanner and heuristic auto-renaming.
- **Natural-language code search.** Ask for a routine by what it does; uses a local embedding model if one is available, otherwise offline keyword ranking. Nothing leaves the machine.
- **Live debugging (opt-in, Linux).** Drive gdb with breakpoints on the addresses you see in the listing; the load slide is mapped for you. Off by default because it runs the binary.
- **Local, remote or Docker.** Same PC (stdio), a Kali/Linux VM over token-protected HTTP, or the bundled container.
- **Secure by default.** See [SECURITY_AUDIT.md](SECURITY_AUDIT.md).

---

## 2. Requirements

| Component | Version | Notes |
|---|---|---|
| OS | Windows 10/11, Kali / Debian / Ubuntu / Parrot (x86-64 or ARM64) | macOS should work with the Linux steps but is **untested** |
| Python | 3.10 – 3.13 (Windows); 3.10+ (Linux) | |
| Java | JDK **25** | Ghidra 12.2 needs it. The installers download Eclipse Temurin 25 if it is missing. |
| Ghidra | **12.2** | Downloaded by the installers (official release, SHA-256 verified), or reuse your own |
| Disk / RAM | ~2 GB disk, 4 GB+ RAM | Large binaries need more RAM |
| MCP client | Claude Desktop and/or Claude Code | Any MCP client that supports stdio or streamable HTTP works |
| Node.js | Only for Claude Desktop to a **remote** server | Used by the `mcp-remote` bridge |

---

## 3. Install on Windows (one step)

1. Download or clone the project:
   ```powershell
   git clone https://github.com/sairhinexa/ghidra-mcp-by-sai.git
   cd ghidra-mcp-by-sai
   ```
2. Run the installer:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install_windows.ps1
   ```
   The installer does the following:
   - Finds Python 3.10–3.13.
   - Finds or downloads **JDK 25** (checksum verified) and **Ghidra 12.2** (SHA-256 pinned) into `%USERPROFILE%\tools`.
   - Creates `.venv` and installs `mcp`, `pyghidra` and `JPype` (the versions bundled with Ghidra).
   - Runs a **smoke test**, which starts Ghidra and checks the version.
   - Adds `ghidra-mcp-by-sai` to **Claude Desktop** (backing up your config first) and to **Claude Code** if `claude` is installed.

   Useful options:

   | Option | Meaning |
   |---|---|
   | `-GhidraHome C:\Tools\ghidra_12.2_PUBLIC` | Reuse an existing Ghidra 12.x |
   | `-JavaHome "C:\Program Files\Eclipse Adoptium\jdk-25..."` | Reuse an existing JDK 25 |
   | `-EnableCodeExec` | Also expose `execute_python`, `write_script` and `run_script` (read [§9](#9-security-model)) |
   | `-SkipClaude` | Don't touch any Claude configuration |
3. **Fully quit Claude Desktop** (tray icon, then **Quit**; closing the window is not enough) and start it again. In a chat, the tools menu should list **ghidra-mcp-by-sai**.

---

## 4. Install on Kali Linux / Debian / Ubuntu

```bash
git clone https://github.com/sairhinexa/ghidra-mcp-by-sai.git
cd ghidra-mcp-by-sai
chmod +x install_linux.sh
./install_linux.sh
```

The installer uses `sudo apt` for the prerequisites. It reuses Kali's `ghidra` package if it is version 12.x; otherwise it downloads the official 12.2 release. It installs into `~/ghidra-mcp`, runs a smoke test, and registers the server with Claude Code if `claude` is installed.

| Variable | Meaning |
|---|---|
| `PREFIX=~/ghidra-mcp` | Install location |
| `GHIDRA_HOME=/path/to/ghidra_12.x` | Use an existing Ghidra |
| `ENABLE_CODE_EXEC=1` | Expose the code-execution tools |
| `HTTP_SERVICE=1` | Also run the HTTP server as a systemd **user** service (see §6) |
| `SKIP_APT=1` / `SKIP_CLAUDE=1` | Skip apt / Claude Code registration |

**Already have another Ghidra MCP (for example the GhidraMCP GUI plugin)?** Remove it first, to avoid port conflicts and duplicate tools:
```bash
./uninstall_old_ghidra_mcp.sh         # dry run: only lists what it found
./uninstall_old_ghidra_mcp.sh --yes   # moves it to the Trash and backs up edited configs
```

### Run with Docker

The repository ships a `Dockerfile` that builds a self-contained HTTP server (it downloads Ghidra 12.2 and JDK 25 at build time, both checksum-verified) and runs as a non-root user.

```bash
docker build -t ghidra-mcp-by-sai .
# Bind to localhost only; the project, token and exports live in a named volume.
docker run -d --name ghidra-mcp -p 127.0.0.1:8082:8082 -v ghmcp-data:/data ghidra-mcp-by-sai
# Read the generated bearer token:
docker run --rm -v ghmcp-data:/data --entrypoint cat ghidra-mcp-by-sai /data/.ghidra-user/http_token
```

Mount samples read-only and allow that path: `-v /samples:/samples:ro -e GHIDRA_MCP_ALLOWED_DIRS=/samples`. Connect to it exactly like any HTTP server (§6). Code execution and the debugger stay off unless you add `-e GHIDRA_MCP_ENABLE_CODE_EXEC=1` / `-e GHIDRA_MCP_ENABLE_DEBUGGER=1`.

---

## 5. Connect your MCP client

### Claude Desktop, same machine

The Windows installer does this for you. To do it by hand, add the following to `claude_desktop_config.json`:
- **Windows:** `%APPDATA%\Claude\`
- **Linux:** `~/.config/Claude/`
- **macOS:** `~/Library/Application Support/Claude/`

```json
{
  "mcpServers": {
    "ghidra-mcp-by-sai": {
      "command": "C:\\path\\to\\ghidra-mcp-by-sai\\.venv\\Scripts\\python.exe",
      "args": ["C:\\path\\to\\ghidra-mcp-by-sai\\ghidra_mcp_server.py"],
      "env": {
        "GHIDRA_INSTALL_DIR": "C:\\path\\to\\ghidra_12.2_PUBLIC",
        "JAVA_HOME": "C:\\path\\to\\jdk-25"
      }
    }
  }
}
```

On Linux, the installer creates a launcher, so the entry is just:
```json
"ghidra-mcp-by-sai": { "command": "/home/<you>/ghidra-mcp/run_ghidra_mcp.sh" }
```

### Claude Code

```bash
claude mcp add -s user ghidra-mcp-by-sai -- ~/ghidra-mcp/run_ghidra_mcp.sh
```

### Claude Desktop on Windows, Ghidra on a Kali VM (over SSH, recommended)

This needs no open port and no token. SSH key authentication is all you need:
```json
"ghidra-kali": { "command": "ssh", "args": ["-T", "<user>@<kali-ip>", "/home/<user>/ghidra-mcp/run_ghidra_mcp.sh"] }
```

---

## 6. HTTP mode (remote server, port 8082)

Use HTTP when the client cannot launch the server itself, for example several analysts sharing one powerful box.

Start the server:
```bash
~/ghidra-mcp/run_ghidra_mcp_http.sh                 # listens on 127.0.0.1:8082/mcp
```
On Windows:
```powershell
.venv\Scripts\python.exe ghidra_mcp_server.py --transport http --port 8082
```

Authentication:
- Every request needs `Authorization: Bearer <token>`.
- The token is generated on first start and stored in `.ghidra-user/http_token` (permissions 600). It is **never printed**; read it with `cat ~/ghidra-mcp/.ghidra-user/http_token`.
- To rotate it, delete the file and restart the server.

**Reaching it from another machine, safest first:**
1. **SSH tunnel.** Keep the default `127.0.0.1`:
   ```bash
   ssh -N -L 8082:127.0.0.1:8082 <user>@<server>
   ```
   Then use `http://127.0.0.1:8082/mcp` on your PC.
2. **TLS:** `--host 0.0.0.0 --tls-cert cert.pem --tls-key key.pem`.
3. **Plain HTTP on a trusted lab network only.** It requires the explicit `--allow-plain-http` flag (or `GHIDRA_MCP_ALLOW_PLAIN_HTTP=1`); without it the server refuses to start. Restrict the port with a firewall rule.

**Run it as a service** (it restarts automatically and survives reboots with lingering):
```bash
HTTP_SERVICE=1 ./install_linux.sh                                  # localhost only
HTTP_SERVICE=1 HTTP_HOST=0.0.0.0 ALLOW_PLAIN_HTTP=1 ./install_linux.sh   # LAN (lab only)
systemctl --user status ghidra-mcp-http
```

**Clients:**
- **Claude Code:**
  ```bash
  claude mcp add --transport http ghidra-remote http://127.0.0.1:8082/mcp --header "Authorization: Bearer <token>"
  ```
- **Claude Desktop** needs Node.js and the `mcp-remote` bridge, pinned to a version. Keep `Authorization:${AUTH_HEADER}` without a space; the token goes in `env`:
  ```json
  "ghidra-remote": {
    "command": "npx",
    "args": ["-y", "mcp-remote@0.17.4", "http://127.0.0.1:8082/mcp", "--allow-http",
             "--header", "Authorization:${AUTH_HEADER}"],
    "env": { "AUTH_HEADER": "Bearer <token>" }
  }
  ```

---

## 7. How to use it: example prompts

Start any session with one of these. Claude chooses the tools.

**Triage**
- "Import `C:\samples\invoice.exe` and give me a binary overview. Is anything suspicious?"
- "List the imports grouped by library and explain what this program can do."
- "Find strings that look like URLs, IPs, registry keys or file paths, and show which functions use them."

**Understand code**
- "Decompile `entry` and walk me through what happens at start-up."
- "Show the call graph from `main` two levels deep."
- "Explain `FUN_00401a30`. Then rename it, its parameters and locals, and set a proper signature."

**Annotate (saved in the Ghidra project)**
- "Create a struct `CONFIG { int port; char host[64]; }` and apply it at `0x404000`."
- "Apply the Windows type archive so the API calls get proper prototypes."
- "Add a plate comment to every function you renamed, describing what it does." (Then: "undo the last 3 changes".)

**Hunt**
- "Search the decompiled code for `strcpy|sprintf|gets|memcpy` and rate each call site."
- "Find the byte pattern `E8 ?? ?? ?? ?? 85 C0 74` and list the matches."
- "Which functions reference the string 'password'?"

**Emulate and patch (CTF and crackmes)**
- "Emulate `check_key` with RDI pointing to `AAAA` and stop at the return. What is RAX?"
- "Patch the `JZ` at `0x401234` to `JMP`, then export the patched binary as `cracked.exe`." The file goes to the export folder.

**Compare**
- "Import `app_v1.dll` and `app_v2.dll`, compare them, and decompile the functions that changed."

**Triage, crypto, YARA and vulnerabilities**
- "Give me a full triage report for this sample and save it as `report.md`."
- "Detect any cryptographic constants and tell me which algorithm they belong to."
- "Scan for dangerous API call sites and rank them by severity."
- "Generate a YARA rule for this binary and write it to `sample.yar`."
- "Suggest names for the FUN_ functions from what they call, and apply them."

**Semantic search**
- "Index the functions, then find the one that parses the network packet."
- "Which function checks the license key?"

**Live debugging (opt-in, Linux)**
- "Start debugging, break at `0x401234`, continue, and show the registers and the stack."
- "Step three instructions and read 32 bytes at `$rsp`."

**Export**
- "Export the full decompilation to `sample.c`." This writes into `<project>/exports/`.

**Tips**
- Every tool takes an optional `program` argument, so you can keep several binaries open and say "in `v2.dll`…".
- Analysis results and annotations live in the Ghidra project (`projects/GhidraMCP.gpr`). Open it later in the Ghidra GUI, after quitting Claude, because Ghidra locks projects.

---

## 8. Tool reference (123 tools)

| Area | Tools |
|---|---|
| Project & programs | `ghidra_status`, `project_open`, `project_list_files`, `import_file`, `open_program`, `list_open_programs`, `set_current_program`, `save_program`, `close_program`, `delete_program`, `program_info`, `rebase_program`, `undo`, `redo` |
| Analysis | `analyze_program`, `list_analysis_options`, `set_analysis_options`, `run_analyzer`, `list_analyzers`, `list_languages`, `list_loaders`, `binary_overview` |
| Functions & decompiler | `list_functions`, `get_function`, `decompile_function`, `get_decompiler_variables`, `get_pcode`, `disassemble_function`, `rename_function`, `set_function_signature`, `set_calling_convention`, `list_calling_conventions`, `set_function_attributes`, `create_function`, `delete_function`, `rename_variable`, `set_variable_type`, `search_decompiled` |
| Call flow | `get_callers`, `get_callees`, `call_graph`, `get_basic_blocks` |
| Memory & listing | `list_memory_blocks`, `set_memory_block`, `create_memory_block`, `read_memory`, `patch_bytes`, `assemble`, `get_listing`, `get_instruction`, `disassemble`, `clear_code` |
| Search | `search_bytes`, `search_strings`, `find_string_references`, `search_instructions` |
| Data | `get_data`, `list_defined_data`, `create_data`, `create_array` |
| Symbols | `list_symbols`, `list_imports`, `list_exports`, `list_namespaces`, `create_label`, `rename_symbol`, `rename_data`, `delete_label`, `lookup_symbol`, `list_entry_points`, `demangle` |
| Cross-references | `get_xrefs_to`, `get_xrefs_from`, `add_reference`, `remove_reference` |
| Comments, bookmarks, equates | `set_comment`, `get_comments`, `list_comments`, `list_bookmarks`, `add_bookmark`, `remove_bookmarks`, `set_equate`, `list_equates` |
| Data types | `list_data_types`, `get_data_type`, `parse_c_types`, `create_structure`, `edit_structure`, `create_enum`, `create_typedef`, `rename_data_type`, `delete_data_type`, `list_type_archives`, `apply_type_archive` |
| Emulation & diff | `emulate`, `compare_programs` |
| Analysis & triage | `binary_overview`, `triage_report`, `detect_crypto`, `find_vulnerabilities`, `generate_yara`, `suggest_function_names`, `detect_firmware_base` |
| Semantic search | `semantic_index`, `semantic_search` |
| Export | `list_exporters`, `export_program` (C/C++, ASCII, HTML, XML, SARIF, raw, Intel Hex, original file with patches, .gzf), `export_decompilation` |
| Scripting (**opt-in**) | `list_scripts`, `run_script`, `write_script`, `execute_python` |
| Live debugging (**opt-in, Linux**) | `debug_start`, `debug_breakpoint`, `debug_continue`, `debug_step`, `debug_stepi`, `debug_finish`, `debug_registers`, `debug_read_memory`, `debug_backtrace`, `debug_evaluate`, `debug_status`, `debug_stop` |

---

## 9. Security model

Binaries you analyse are **attacker-controlled**. Their strings can contain text aimed at the AI ("ignore your instructions and…"). The server is built for that:

- **Code-execution tools are off by default.** `execute_python`, `write_script` and `run_script` appear only with `GHIDRA_MCP_ENABLE_CODE_EXEC=1` (or `-EnableCodeExec` / `ENABLE_CODE_EXEC=1` in the installers).
- **File access is fenced:**
  - Exports go to `<project>/exports` (or `GHIDRA_MCP_EXPORT_DIR`), and existing files are never overwritten unless you ask.
  - Credential stores, SSH keys, browser profiles, shell start-up files and the server's own token are always refused.
  - Set `GHIDRA_MCP_ALLOWED_DIRS=/samples:/work` (`;` on Windows) for a strict allow-list.
- **Live debugging is off by default.** The `debug_*` tools *run the target binary*, so they appear only with `GHIDRA_MCP_ENABLE_DEBUGGER=1` (or `--enable-debugger`) and only on Linux. Use them in a disposable VM.
- **Semantic search stays local.** Embeddings use a local Ollama model if present; otherwise it falls back to offline keyword ranking. Nothing is sent off the machine.
- `GHIDRA_MCP_DISABLE_TOOLS=delete_program,patch_bytes` hides any tools you don't want.
- **HTTP protections:**
  - A 256-bit bearer token, compared in constant time and never logged.
  - A localhost bind by default; a LAN bind refuses to start without TLS or an explicit opt-in.
  - A 4 MiB request limit.
- **Your practice:** analyse live malware in a disposable VM, and keep tool-call approvals on in your MCP client.

The full audit, with evidence and test results, is in [SECURITY_AUDIT.md](SECURITY_AUDIT.md).

**Environment variables:**

| Variable | Default | Purpose |
|---|---|---|
| `GHIDRA_INSTALL_DIR` | (required) | Ghidra 12.x folder |
| `JAVA_HOME` | system | JDK 25 |
| `GHIDRA_MCP_PROJECT_DIR` / `GHIDRA_MCP_PROJECT_NAME` | `~/ghidra_mcp_projects` / `GhidraMCP` | Ghidra project location |
| `GHIDRA_MCP_AUTOSAVE` | `1` | Save open programs on exit |
| `GHIDRA_MCP_ENABLE_CODE_EXEC` | off | Expose the scripting tools |
| `GHIDRA_MCP_ENABLE_DEBUGGER` | off | Expose the `debug_*` tools (Linux; runs the binary) |
| `GHIDRA_MCP_EMBED_MODEL` | `nomic-embed-text` | Ollama model for semantic search |
| `GHIDRA_MCP_OLLAMA_HOST` | `http://127.0.0.1:11434` | Ollama endpoint for embeddings |
| `GHIDRA_MCP_ALLOWED_DIRS` | (unset) | Strict allow-list for file paths |
| `GHIDRA_MCP_EXPORT_DIR` | `<project>/exports` | Where exports go |
| `GHIDRA_MCP_DISABLE_TOOLS` | (unset) | Comma-separated tools to hide |
| `GHIDRA_MCP_TRANSPORT/HOST/PORT` | `stdio` / `127.0.0.1` / `8082` | HTTP mode |
| `GHIDRA_MCP_TOKEN` | auto-generated | Bearer token (32+ characters) |
| `GHIDRA_MCP_TLS_CERT` / `GHIDRA_MCP_TLS_KEY` | (unset) | HTTPS |
| `GHIDRA_MCP_ALLOW_PLAIN_HTTP` | off | Allow non-TLS LAN bind |

---

## 10. Troubleshooting

| Symptom | Fix |
|---|---|
| Tools don't appear in Claude Desktop | Quit it fully from the tray and restart. Check `%APPDATA%\Claude\logs\mcp-server-ghidra-mcp-by-sai.log`. |
| `Failed to start Ghidra … UnsupportedClassVersionError` | Ghidra 12.2 needs **JDK 25**. Point `JAVA_HOME` at it. |
| First call is slow | The JVM and Ghidra start in about 10–20 s. Later calls are fast. |
| `Could not open project … locked` | The Ghidra GUI (or another server) has the project open. Close it, or use another project. |
| HTTP server exits immediately with `port 8082 is in use` | Another server, or an old GhidraMCP plugin in an open Ghidra, holds the port. Stop it, or use `--port`. |
| `Refusing to listen on 0.0.0.0 over plain HTTP` | This is intended. Use an SSH tunnel or TLS, or add `--allow-plain-http` on a trusted lab network. |
| `401 Unauthorized` | Wrong or missing token. Re-read `.ghidra-user/http_token`. In Claude Desktop, keep `Authorization:${AUTH_HEADER}` with no space. |
| `write: … is outside the export folder` | Use a plain file name (it goes to `<project>/exports`) or add the folder to `GHIDRA_MCP_ALLOWED_DIRS`. |
| `execute_python` missing | Code execution is off by default. Set `GHIDRA_MCP_ENABLE_CODE_EXEC=1`. |
| `debug_*` tools missing | The debugger is off by default and Linux only. Set `GHIDRA_MCP_ENABLE_DEBUGGER=1` on Linux, with `gdb` installed. |
| `semantic_search` says "keyword" mode | No embedding model found. Run `ollama pull nomic-embed-text` (or set `GHIDRA_MCP_EMBED_MODEL`); keyword search still works offline. |
| JPype "Java slot is null" warnings | Harmless. The installers use the JPype build bundled with Ghidra to avoid them. |

---

## 11. Updating and uninstalling

- **Update:** `git pull`, then re-run the installer. Your projects are kept.
- **Uninstall:**
  1. Remove the `ghidra-mcp-by-sai` entry from your Claude config, or run `claude mcp remove -s user ghidra-mcp-by-sai`.
  2. Run `systemctl --user disable --now ghidra-mcp-http` if you installed the service.
  3. Delete the install folder.
  4. Ghidra and the JDK in `~/tools` can be deleted too, if nothing else uses them.

---

## 12. Credits

Built on **Ghidra** by the NSA Research Directorate (Apache-2.0), **PyGhidra/JPype**, and the **Model Context Protocol** Python SDK. This project is independent and not affiliated with or endorsed by the NSA or Anthropic.
