# Ghidra-MCP

**Reverse-engineer with Ghidra 12.2 by talking to Claude.** This is a headless Model Context Protocol server that exposes 123 Ghidra tools (111 with the opt-in debugger off) to Claude Desktop, Claude Code or any MCP client:
- import and auto-analysis
- decompiler, renaming and retyping
- xrefs and call graphs
- search, patching and assembling
- P-code emulation and binary diffing
- export, and around 300 built-in scripts
- triage reports, crypto-constant and vulnerability scans, a YARA generator
- natural-language (semantic) code search
- live debugging via gdb (opt-in, Linux)

```
(illustrative example)
You:    Import invoice.exe and tell me if it's malicious.
Claude: (binary_overview -> list_imports -> find_string_references -> decompile_function ...)
        It resolves APIs dynamically, injects into explorer.exe via VirtualAllocEx/
        WriteProcessMemory/CreateRemoteThread, and beacons to a hard-coded URL in FUN_00402310 ...
```

## How it works

You ask in plain English; Claude drives a real, headless Ghidra through the Model Context Protocol. The binary under analysis is untrusted, attacker-controlled input, so the dangerous tools are opt-in and file access is fenced by default.

![How Ghidra-MCP works: an MCP client talks to the Ghidra-MCP server over stdio or token-protected HTTP; the server drives headless Ghidra 12.2 in-process. Code-execution and debugger tools are opt-in, file access is fenced, and HTTP requires a bearer token.](docs/ghidra-mcp-arch.png)

<sub>Editable source: [`docs/ghidra-mcp-arch.svg`](docs/ghidra-mcp-arch.svg)</sub>

## Quick start

```
git clone https://github.com/sairhinexa/ghidra-mcp-by-sai.git
cd ghidra-mcp-by-sai
```


| Platform | Command |
|---|---|
| Windows 10/11 | `powershell -ExecutionPolicy Bypass -File .\install_windows.ps1` |
| Kali / Debian / Ubuntu | `chmod +x install_linux.sh && ./install_linux.sh` |
| Docker | `docker build -t ghidra-mcp-by-sai . && docker run -d -p 127.0.0.1:8082:8082 -v ghmcp-data:/data ghidra-mcp-by-sai` |

The installers fetch JDK 25 and Ghidra 12.2 (checksum-verified), create a venv, run a smoke test and register the server with Claude. Then restart Claude Desktop and ask it to import a binary.

📘 **Full guide:** [INSTALL_GUIDE.md](INSTALL_GUIDE.md) covers requirements, manual setup, remote and HTTP mode, example prompts, the tool reference and troubleshooting.
🔒 **Security:** [SECURITY_AUDIT.md](SECURITY_AUDIT.md) covers the threat model, findings, fixes and test evidence.

## Highlights

- **Real Ghidra:** the official decompiler, analyzers, SLEIGH assembler, emulator and type archives, driven through PyGhidra.
- **Annotations persist:** renames, types, comments and structs are saved in a normal Ghidra project you can open in the GUI later.
- **Undo/redo:** every change is a transaction.
- **Analysis built in:** one-shot triage reports with capabilities and IOCs, crypto-constant detection, a dangerous-API vulnerability scanner, a YARA-rule generator, heuristic auto-renaming and a raw-firmware base-address guesser.
- **Semantic code search:** ask for a function by what it does. Uses a local embedding model via Ollama if present, otherwise offline keyword ranking — nothing leaves the machine.
- **Live debugging (opt-in, Linux):** drive gdb with breakpoints on the Ghidra addresses you already see; the load slide is mapped for you.
- **Local, remote or Docker:**
  - stdio, where Claude launches the server;
  - SSH to a Linux VM;
  - streamable HTTP on port 8082, protected by a bearer token;
  - the bundled `Dockerfile`.
- **Secure defaults:**
  - code-execution and the debugger are opt-in;
  - file reads and writes are fenced;
  - the token is never logged;
  - the server refuses plain HTTP on a LAN unless explicitly allowed.

## Files

| File | Purpose |
|---|---|
| `ghidra_mcp_server.py` | The MCP server (single file) |
| `install_windows.ps1` / `install_linux.sh` | One-step installers |
| `Dockerfile` | Self-contained containerized HTTP server |
| `uninstall_old_ghidra_mcp.sh` | Removes other Ghidra MCP installs, such as the GhidraMCP GUI plugin (dry run by default) |
| `requirements.txt` | Python dependencies (pyghidra/JPype come from the Ghidra distribution) |
| `tests/` | `e2e_test.py` (all tools), `security_test.py` (hardening checks), `http_test.py`, `bridge_test.py`, `linux_smoke.py` |

## Running the tests

```bash
# GHIDRA_INSTALL_DIR and JAVA_HOME must be set
python tests/security_test.py
GHIDRA_MCP_ENABLE_CODE_EXEC=1 python tests/e2e_test.py
python tests/http_test.py http://127.0.0.1:8082/mcp "$(cat .ghidra-user/http_token)"
```

## Credits

Built on [Ghidra](https://github.com/NationalSecurityAgency/ghidra) (NSA, Apache-2.0), PyGhidra/JPype and the [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk). This is an independent project, not affiliated with the NSA or Anthropic.

## License

Apache-2.0, see [LICENSE](LICENSE).
