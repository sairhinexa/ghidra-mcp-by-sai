#!/usr/bin/env bash
# Ghidra-MCP by Sai - installer for Kali Linux (also Debian / Ubuntu / Parrot)
#
# Usage (from the folder that contains ghidra_mcp_server.py):
#     chmod +x install_linux.sh && ./install_linux.sh
#
# Optional environment overrides:
#     PREFIX=~/ghidra-mcp            where the MCP server + venv are installed
#     TOOLS=~/tools                  where Ghidra and (if needed) JDK 25 are unpacked
#     GHIDRA_ZIP=/path/ghidra.zip    use an already-downloaded Ghidra 12.2 zip
#     GHIDRA_HOME=/usr/share/ghidra  use an existing Ghidra 12.x install (e.g. Kali's apt package)
#     ENABLE_CODE_EXEC=1             expose execute_python / write_script / run_script (see SECURITY_AUDIT.md)
#     HTTP_SERVICE=1                 run the HTTP server (port 8082) as a systemd *user* service (no sudo)
#       HTTP_HOST=127.0.0.1          service bind address (default localhost; reach it via SSH tunnel)
#       HTTP_PORT=8082               service port
#       ALLOW_PLAIN_HTTP=1           required to bind the service to a LAN address without TLS
#     SKIP_APT=1                     don't run apt (you installed the prerequisites yourself)
#     SKIP_CLAUDE=1                  don't register with Claude Code
set -euo pipefail

c() { printf '\033[1;36m[ghidra-mcp]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[ghidra-mcp] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${PREFIX:-$HOME/ghidra-mcp}"
TOOLS="${TOOLS:-$HOME/tools}"
GHIDRA_VER="12.2"
GHIDRA_DATE="20261016"
GHIDRA_URL="https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VER}_build/ghidra_${GHIDRA_VER}_PUBLIC_${GHIDRA_DATE}.zip"
GHIDRA_SHA256="2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67"
GHIDRA_DIR="$TOOLS/ghidra_${GHIDRA_VER}_PUBLIC"
if [ -z "${GHIDRA_HOME:-}" ] && [ -f /usr/share/ghidra/Ghidra/application.properties ] && \
   grep -q "application.version=12\." /usr/share/ghidra/Ghidra/application.properties && \
   [ -d /usr/share/ghidra/Ghidra/Features/PyGhidra/pypkg/dist ]; then
  GHIDRA_HOME=/usr/share/ghidra          # Kali/Debian apt package - reuse it
fi
if [ -n "${GHIDRA_HOME:-}" ]; then
  grep -q "application.version=12\." "$GHIDRA_HOME/Ghidra/application.properties" 2>/dev/null \
    || die "GHIDRA_HOME=$GHIDRA_HOME is not a Ghidra 12.x install"
  GHIDRA_DIR="$GHIDRA_HOME"
fi
# Paths are written into generated shell scripts and a systemd unit: refuse characters that
# would need escaping there.
for v in "$PREFIX" "$TOOLS" "$GHIDRA_DIR"; do
  case "$v" in *'"'*|*'`'*|*'$'*|*'\'*|*$'\n'*) die "path contains \" \` \$ \\ or a newline: $v" ;; esac
done
CODE_EXEC="${ENABLE_CODE_EXEC:-0}"

[ -f "$SRC_DIR/ghidra_mcp_server.py" ] || die "ghidra_mcp_server.py not found next to this script ($SRC_DIR)"
case "$(uname -m)" in
  x86_64|amd64) ARCH=x64; WHL_ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64; WHL_ARCH=aarch64 ;;
  *) die "unsupported CPU $(uname -m)" ;;
esac
mkdir -p "$PREFIX" "$TOOLS"

# ---------------------------------------------------------------- 1. prerequisites
if [ "${SKIP_APT:-0}" != "1" ]; then
  c "Installing prerequisites with apt (sudo)..."
  sudo apt-get update -y
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
      python3 python3-venv python3-pip python3-dev build-essential unzip curl ca-certificates
fi
command -v python3 >/dev/null || die "python3 missing"
PYV="$(python3 -c 'import sys;print(f"{sys.version_info[0]}{sys.version_info[1]}")')"
c "Python $(python3 --version | cut -d' ' -f2)"

# ---------------------------------------------------------------- 2. JDK 25 (Ghidra 12.2 needs exactly 25+)
java_major() { "$1" -XshowSettings:properties -version 2>&1 | awk -F'= ' '/java.specification.version/{print $2}' | cut -d. -f1; }
JAVA_HOME_SEL=""
for j in /usr/lib/jvm/*/bin/java "$TOOLS"/jdk-25*/bin/java; do
  [ -x "$j" ] || continue
  m="$(java_major "$j" || echo 0)"
  if [ "${m:-0}" -ge 25 ] 2>/dev/null; then JAVA_HOME_SEL="$(dirname "$(dirname "$j")")"; break; fi
done
if [ -z "$JAVA_HOME_SEL" ] && [ "${SKIP_APT:-0}" != "1" ] && \
   apt-cache policy openjdk-25-jdk-headless 2>/dev/null | grep -q 'Candidate: [0-9]'; then
  c "Installing openjdk-25-jdk-headless from apt..."
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y openjdk-25-jdk-headless
  JAVA_HOME_SEL="$(ls -d /usr/lib/jvm/java-25-openjdk-* 2>/dev/null | head -1 || true)"
fi
if [ -z "$JAVA_HOME_SEL" ]; then
  c "JDK 25 not in apt - downloading Eclipse Temurin 25 (checksum verified)..."
  meta="$(curl -fsSL "https://api.adoptium.net/v3/assets/latest/25/hotspot?architecture=$ARCH&image_type=jdk&os=linux&vendor=eclipse")"
  url="$(printf '%s' "$meta" | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["binary"]["package"]["link"])')"
  sum="$(printf '%s' "$meta" | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["binary"]["package"]["checksum"])')"
  curl -fL --progress-bar -o "$TOOLS/jdk25.tar.gz" "$url"
  echo "$sum  $TOOLS/jdk25.tar.gz" | sha256sum -c - || die "JDK checksum mismatch"
  tar -xzf "$TOOLS/jdk25.tar.gz" -C "$TOOLS" && rm -f "$TOOLS/jdk25.tar.gz"
  JAVA_HOME_SEL="$(ls -d "$TOOLS"/jdk-25* | head -1)"
fi
[ -x "$JAVA_HOME_SEL/bin/java" ] || die "no JDK 25 found"
c "JDK: $JAVA_HOME_SEL"

# ---------------------------------------------------------------- 3. Ghidra 12.2 (official NSA release)
if [ ! -f "$GHIDRA_DIR/Ghidra/application.properties" ]; then
  ZIP="${GHIDRA_ZIP:-$TOOLS/ghidra_${GHIDRA_VER}.zip}"
  if [ ! -f "$ZIP" ]; then
    c "Downloading Ghidra $GHIDRA_VER (~570 MB)..."
    curl -fL --progress-bar -o "$ZIP" "$GHIDRA_URL"
  fi
  c "Verifying SHA-256..."
  echo "$GHIDRA_SHA256  $ZIP" | sha256sum -c - || die "Ghidra checksum mismatch"
  unzip -q -o "$ZIP" -d "$TOOLS"
  if [ -z "${GHIDRA_ZIP:-}" ]; then rm -f "$ZIP"; fi
fi
c "Ghidra: $GHIDRA_DIR"

# ---------------------------------------------------------------- 4. server + venv
install -m 644 "$SRC_DIR/ghidra_mcp_server.py" "$PREFIX/ghidra_mcp_server.py"
[ -f "$SRC_DIR/README.md" ] && install -m 644 "$SRC_DIR/README.md" "$PREFIX/README.md"
[ -d "$SRC_DIR/tests" ] && mkdir -p "$PREFIX/tests" && cp -r "$SRC_DIR/tests/." "$PREFIX/tests/"
c "Creating venv in $PREFIX/.venv..."
python3 -m venv "$PREFIX/.venv"
PIP="$PREFIX/.venv/bin/pip"
"$PIP" install -q --upgrade pip
"$PIP" install -q "mcp==1.30.0" uvicorn   # tested version (mcp 2.x renamed FastMCP)
DIST="$GHIDRA_DIR/Ghidra/Features/PyGhidra/pypkg/dist"
"$PIP" install -q packaging
JPWHL="$(ls "$DIST"/jpype1-*-cp${PYV}-cp${PYV}-manylinux*_${WHL_ARCH}*.whl 2>/dev/null | head -1 || true)"
if [ -n "$JPWHL" ]; then
  c "JPype: bundled wheel $(basename "$JPWHL")"
  "$PIP" install -q --force-reinstall --no-deps "$JPWHL"
elif "$PIP" install -q "JPype1==1.5.2" 2>/dev/null; then
  c "JPype: built 1.5.2 from source"
else
  c "JPype: no 1.5.2 build for Python $PYV - installing latest JPype1 (works; may print harmless warnings)"
  "$PIP" install -q JPype1
fi
"$PIP" install -q --no-deps "$DIST"/pyghidra-*.whl

# ---------------------------------------------------------------- 5. launcher
cat > "$PREFIX/run_ghidra_mcp.sh" <<EOF
#!/usr/bin/env bash
# Ghidra-MCP by Sai launcher (stdio MCP server)
export GHIDRA_INSTALL_DIR="$GHIDRA_DIR"
export JAVA_HOME="$JAVA_HOME_SEL"
export GHIDRA_MCP_PROJECT_DIR="\${GHIDRA_MCP_PROJECT_DIR:-$PREFIX/projects}"
export GHIDRA_MCP_PROJECT_NAME="\${GHIDRA_MCP_PROJECT_NAME:-GhidraMCP}"
export GHIDRA_MCP_AUTOSAVE="\${GHIDRA_MCP_AUTOSAVE:-1}"
export GHIDRA_MCP_ENABLE_CODE_EXEC="\${GHIDRA_MCP_ENABLE_CODE_EXEC:-$CODE_EXEC}"
exec "$PREFIX/.venv/bin/python" "$PREFIX/ghidra_mcp_server.py" "\$@"
EOF
chmod +x "$PREFIX/run_ghidra_mcp.sh"

# HTTP launcher (network mode, default port 8082, bearer-token protected)
cat > "$PREFIX/run_ghidra_mcp_http.sh" <<EOF
#!/usr/bin/env bash
# Ghidra-MCP by Sai - HTTP mode. Override: GHIDRA_MCP_HOST (default 127.0.0.1; 0.0.0.0 = LAN),
# GHIDRA_MCP_PORT (default 8082), GHIDRA_MCP_TOKEN, GHIDRA_MCP_TLS_CERT / GHIDRA_MCP_TLS_KEY.
exec "$PREFIX/run_ghidra_mcp.sh" --transport http \\
     --host "\${GHIDRA_MCP_HOST:-127.0.0.1}" --port "\${GHIDRA_MCP_PORT:-8082}" "\$@"
EOF
chmod +x "$PREFIX/run_ghidra_mcp_http.sh"

if [ "${HTTP_SERVICE:-0}" = "1" ]; then
  HTTP_HOST="${HTTP_HOST:-127.0.0.1}"
  PLAIN_ENV=""
  case "$HTTP_HOST" in
    127.0.0.1|localhost|::1) ;;
    *) [ -n "${GHIDRA_MCP_TLS_CERT:-}" ] || [ "${ALLOW_PLAIN_HTTP:-0}" = "1" ] \
         || die "HTTP_HOST=$HTTP_HOST without TLS sends the token in clear text. Set ALLOW_PLAIN_HTTP=1 to accept that (trusted lab network only), or keep the default 127.0.0.1 and use an SSH tunnel."
       [ "${ALLOW_PLAIN_HTTP:-0}" = "1" ] && PLAIN_ENV="Environment=GHIDRA_MCP_ALLOW_PLAIN_HTTP=1" ;;
  esac
  c "Installing systemd user service ghidra-mcp-http (host $HTTP_HOST, port ${HTTP_PORT:-8082})..."
  mkdir -p "$HOME/.config/systemd/user"
  cat > "$HOME/.config/systemd/user/ghidra-mcp-http.service" <<EOF
[Unit]
Description=Ghidra-MCP by Sai (HTTP, port ${HTTP_PORT:-8082})
After=network-online.target
StartLimitIntervalSec=0

[Service]
Environment=GHIDRA_MCP_HOST=$HTTP_HOST
Environment=GHIDRA_MCP_PORT=${HTTP_PORT:-8082}
$PLAIN_ENV
ExecStart="$PREFIX/run_ghidra_mcp_http.sh"
# if the port is busy the server exits before starting Ghidra; retry until it's free
Restart=always
RestartSec=10

[Install]
WantedBy=default.target
EOF
  systemctl --user daemon-reload
  systemctl --user enable ghidra-mcp-http
  systemctl --user restart ghidra-mcp-http
  if ss -ltn | grep -q ":${HTTP_PORT:-8082} " && ! systemctl --user is-active -q ghidra-mcp-http; then
    c "Port ${HTTP_PORT:-8082} is busy (old GhidraMCP plugin in an open Ghidra?) - the service retries every 10 s"
  fi
  loginctl enable-linger "$(id -un)" 2>/dev/null \
    || c "Tip: 'sudo loginctl enable-linger $(id -un)' keeps the service running when you're logged out."
fi

# ---------------------------------------------------------------- 6. smoke test over real MCP stdio
c "Smoke test..."
"$PREFIX/.venv/bin/python" - "$PREFIX/run_ghidra_mcp.sh" <<'PY'
import asyncio, sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
async def m():
    async with stdio_client(StdioServerParameters(command=sys.argv[1], args=[])) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            n = len((await s.list_tools()).tools)
            t = (await s.call_tool("ghidra_status", {})).content[0].text
            assert '"ghidra_version": "12.2"' in t, t
            print(f"   OK: {n} tools, Ghidra 12.2 running")
asyncio.run(m())
PY

# ---------------------------------------------------------------- 7. register with Claude Code
if [ "${SKIP_CLAUDE:-0}" != "1" ] && command -v claude >/dev/null 2>&1; then
  claude mcp remove -s user ghidra-mcp-by-sai >/dev/null 2>&1 || true
  claude mcp add -s user ghidra-mcp-by-sai -- "$PREFIX/run_ghidra_mcp.sh" && c "Registered with Claude Code (user scope)"
fi

TOKEN_FILE="$PREFIX/.ghidra-user/http_token"
if [ ! -s "$TOKEN_FILE" ]; then
  ( umask 077
    mkdir -p "$(dirname "$TOKEN_FILE")"
    python3 -c 'import secrets;print(secrets.token_urlsafe(32))' > "$TOKEN_FILE" )
fi
chmod 700 "$(dirname "$TOKEN_FILE")"; chmod 600 "$TOKEN_FILE"

cat <<EOF

$(c "Done.")
  Launcher (stdio): $PREFIX/run_ghidra_mcp.sh
  Launcher (HTTP) : $PREFIX/run_ghidra_mcp_http.sh   -> http://127.0.0.1:8082/mcp
  HTTP token      : stored in $TOKEN_FILE  (show it with: cat "$TOKEN_FILE")
  Code execution  : $([ "$CODE_EXEC" = "1" ] && echo "ENABLED" || echo "disabled (set GHIDRA_MCP_ENABLE_CODE_EXEC=1 to enable)")
  Projects        : $PREFIX/projects
  Claude Code     : claude mcp add -s user ghidra-mcp-by-sai -- $PREFIX/run_ghidra_mcp.sh
  Claude Desktop  : "ghidra-mcp-by-sai": { "command": "$PREFIX/run_ghidra_mcp.sh" }
  From Windows Claude Desktop over SSH:
      "ghidra-mcp-by-sai": { "command": "ssh", "args": ["-T", "$(whoami)@<kali-ip>", "$PREFIX/run_ghidra_mcp.sh"] }
EOF
