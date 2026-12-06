#!/usr/bin/env bash
# Find and remove OLD / third-party Ghidra MCP installs (e.g. the GhidraMCP GUI plugin + its Python
# bridge) before installing Ghidra-MCP by Sai. Ghidra itself is NOT removed.
#
#   ./uninstall_old_ghidra_mcp.sh          # dry run: only LISTS what it found
#   ./uninstall_old_ghidra_mcp.sh --yes    # removes everything it listed
set -uo pipefail
YES=0; [ "${1:-}" = "--yes" ] && YES=1
H="$HOME"
found=()

add() { [ -e "$1" ] && found+=("$1"); }

echo "== Scanning for old Ghidra MCP installs =="

# 1. GhidraMCP plugin extensions (user + install-wide), any Ghidra version
for d in "$H"/.ghidra/.ghidra_*/Extensions "$H"/.config/ghidra/*/Extensions \
         /opt/ghidra*/Ghidra/Extensions /usr/share/ghidra/Ghidra/Extensions \
         "$H"/ghidra*/Ghidra/Extensions "$H"/tools/ghidra*/Ghidra/Extensions; do
  [ -d "$d" ] || continue
  for e in "$d"/*; do
    case "$(basename "$e" | tr 'A-Z' 'a-z')" in *mcp*) add "$e" ;; esac
  done
done

# 2. Plugin zips / bridge scripts / cloned repos of known THIRD-PARTY projects only.
#    Never touches Ghidra-MCP by Sai (any folder holding ghidra_mcp_server.py) or project data.
is_ours() {   # $1 = path; true if it is / contains / sits inside a Ghidra-MCP by Sai install
  local p="$1"
  while [ -n "$p" ] && [ "$p" != "/" ] && [ "$p" != "$H" ]; do
    [ -f "$p/ghidra_mcp_server.py" ] && return 0
    p="$(dirname "$p")"
  done
  [ -d "$1" ] && [ -n "$(find "$1" -maxdepth 3 -name ghidra_mcp_server.py -print -quit 2>/dev/null)" ]
}
while IFS= read -r -d '' f; do
  case "$f" in *$'\n'*) continue ;; esac                                  # refuse odd names
  case "$f" in "$H/.config/systemd/"*|"$H/.local/share/Trash/"*|*ghidra-mcp-http*|*.7z|*.tar*) continue ;; esac
  case "$(basename "$f" | tr 'A-Z' 'a-z')" in *project*|*.gpr|*.rep) continue ;; esac   # Ghidra project data
  is_ours "$f" && continue
  for prev in "${found[@]}"; do case "$f" in "$prev"|"$prev/"*) continue 2 ;; esac; done # already covered
  add "$f"
done < <(find "$H" /opt -maxdepth 7 \( -name 'bridge_mcp_ghidra.py' -o -iname 'GhidraMCP*.zip' \
          -o -iname 'GhidraMCP' -o -iname 'GhidraMCP-release*' -o -name 'pyghidra-mcp' \) \
          -not -path '*/proc/*' -print0 2>/dev/null)

# 3. pip / pipx packages
PIPPKGS=$(python3 -m pip list 2>/dev/null | awk 'tolower($1) ~ /ghidra.?mcp|ghidramcp|pyghidra-mcp/ {print $1}')
PIPXPKGS=$(command -v pipx >/dev/null && pipx list --short 2>/dev/null | awk 'tolower($1) ~ /ghidra/ && tolower($1) ~ /mcp/ {print $1}')

# 4. MCP client registrations (Claude Code / Claude Desktop / others) pointing at old servers
CFGS=()
for c in "$H/.claude.json" "$H/.config/Claude/claude_desktop_config.json" "$H/.cursor/mcp.json" \
         "$H/.codeium/windsurf/mcp_config.json"; do
  [ -f "$c" ] && grep -qiE 'bridge_mcp_ghidra|ghidramcp|ghidra-mcp|ghidra_mcp' "$c" && CFGS+=("$c")
done

# 5. Running old servers
PROCS=$(pgrep -af 'bridge_mcp_ghidra|ghidramcp|pyghidra-mcp' 2>/dev/null | grep -v ghidra_mcp_server.py || true)

echo; echo "Files / folders:"; [ ${#found[@]} -eq 0 ] && echo "  (none)"; printf '  %s\n' "${found[@]}"
echo "pip packages : ${PIPPKGS:-(none)}"
echo "pipx packages: ${PIPXPKGS:-(none)}"
echo "MCP client configs mentioning an old Ghidra MCP:"; [ ${#CFGS[@]} -eq 0 ] && echo "  (none)"; printf '  %s\n' "${CFGS[@]}"
echo "Running processes:"; echo "${PROCS:-  (none)}"
echo "Note: if the GhidraMCP plugin is loaded in an open Ghidra GUI, close Ghidra first (it holds port 8082)."

if [ $YES -ne 1 ]; then
  echo; echo "Dry run only. Re-run with --yes to remove the items above."; exit 0
fi

echo; echo "== Removing =="
if [ -n "$PROCS" ]; then                     # only the PIDs listed above (ours already excluded)
  echo "$PROCS" | awk '{print $1}' | xargs -r kill 2>/dev/null && echo "stopped old processes"
fi
for f in "${found[@]}"; do
  [ -e "$f" ] || continue
  # a bridge script: trash its whole release folder (script + venv), not just the file
  case "$(basename "$f")" in bridge_mcp_ghidra.py) f="$(dirname "$f")" ;; esac
  [ -e "$f" ] || continue
  if command -v gio >/dev/null && gio trash -- "$f" 2>/dev/null; then
    echo "moved to Trash: $f"
  elif [ -w "$(dirname "$f")" ]; then
    rm -rf -- "$f" && echo "removed $f"
  else
    echo "SKIPPED (no write permission, remove it yourself): $f"
  fi
done
for p in $PIPPKGS; do python3 -m pip uninstall -y "$p" --break-system-packages 2>/dev/null || python3 -m pip uninstall -y "$p"; done
for p in $PIPXPKGS; do pipx uninstall "$p"; done
for c in "${CFGS[@]}"; do
  cp "$c" "$c.bak-old-ghidra-mcp"
  python3 - "$c" <<'PY'
import json, re, sys
p = sys.argv[1]
d = json.load(open(p))
rx = re.compile(r"bridge_mcp_ghidra|ghidramcp|ghidra-mcp|ghidra_mcp", re.I)
def clean(servers):
    for k in [k for k, v in servers.items() if rx.search(json.dumps(v)) and "ghidra-mcp-by-sai" not in k
              and "ghidra_mcp_server.py" not in json.dumps(v) and "run_ghidra_mcp" not in json.dumps(v)]:
        print(f"  {p}: removed MCP entry '{k}'"); del servers[k]
if isinstance(d.get("mcpServers"), dict): clean(d["mcpServers"])
for proj in (d.get("projects") or {}).values():
    if isinstance(proj, dict) and isinstance(proj.get("mcpServers"), dict): clean(proj["mcpServers"])
import os, tempfile
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(p), prefix=".tmp-")
with os.fdopen(fd, "w") as fh:
    json.dump(d, fh, indent=2)
os.chmod(tmp, os.stat(p).st_mode & 0o777)
os.replace(tmp, p)                      # atomic: never leaves a half-written config
PY
done
echo "Done. Backups of edited configs: *.bak-old-ghidra-mcp"
