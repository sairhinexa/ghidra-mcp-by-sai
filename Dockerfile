# Ghidra-MCP by Sai - containerized headless server (HTTP transport).
#
#   docker build -t ghidra-mcp-by-sai .
#   docker run --rm -p 127.0.0.1:8082:8082 -v ghmcp-data:/data ghidra-mcp-by-sai
#
# The bearer token is generated into the data volume on first run; read it with:
#   docker run --rm -v ghmcp-data:/data --entrypoint cat ghidra-mcp-by-sai /data/.ghidra-user/http_token
# Mount binaries to analyze read-only, e.g. -v /samples:/samples:ro, and set
#   -e GHIDRA_MCP_ALLOWED_DIRS=/samples
# Code execution and the debugger stay OFF unless you pass their enable env vars.
FROM ubuntu:24.04

ARG GHIDRA_VERSION=12.2
ARG GHIDRA_DATE=20261016
ARG GHIDRA_SHA256=2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67
ARG JDK_ARCH=x64

ENV DEBIAN_FRONTEND=noninteractive \
    GHIDRA_INSTALL_DIR=/opt/ghidra \
    JAVA_HOME=/opt/jdk \
    GHIDRA_MCP_PROJECT_DIR=/data/projects \
    GHIDRA_MCP_USER_DIR=/data/.ghidra-user \
    GHIDRA_MCP_EXPORT_DIR=/data/exports \
    GHIDRA_MCP_TRANSPORT=http \
    GHIDRA_MCP_HOST=0.0.0.0 \
    GHIDRA_MCP_PORT=8082 \
    GHIDRA_MCP_ALLOW_PLAIN_HTTP=1 \
    PATH=/opt/jdk/bin:/opt/venv/bin:$PATH

# Prerequisites. gdb is included so the debugger works if you opt in; remove it to slim the image.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl unzip jq python3 python3-venv python3-dev gdb \
    && rm -rf /var/lib/apt/lists/*

# Eclipse Temurin JDK 25 (checksum verified against the Adoptium API).
RUN set -eux; \
    meta="$(curl -fsSL "https://api.adoptium.net/v3/assets/latest/25/hotspot?architecture=${JDK_ARCH}&image_type=jdk&os=linux&vendor=eclipse")"; \
    url="$(echo "$meta" | jq -r '.[0].binary.package.link')"; \
    sum="$(echo "$meta" | jq -r '.[0].binary.package.checksum')"; \
    curl -fL -o /tmp/jdk.tar.gz "$url"; \
    echo "$sum  /tmp/jdk.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/jdk; tar -xzf /tmp/jdk.tar.gz -C /opt/jdk --strip-components=1; \
    rm -f /tmp/jdk.tar.gz; java -version

# Ghidra (official release, SHA-256 pinned).
RUN set -eux; \
    url="https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_DATE}.zip"; \
    curl -fL -o /tmp/ghidra.zip "$url"; \
    echo "${GHIDRA_SHA256}  /tmp/ghidra.zip" | sha256sum -c -; \
    unzip -q /tmp/ghidra.zip -d /opt; \
    mv /opt/ghidra_${GHIDRA_VERSION}_PUBLIC /opt/ghidra; \
    rm -f /tmp/ghidra.zip

# Python environment: mcp + the PyGhidra/JPype wheels bundled with this Ghidra build.
RUN set -eux; \
    python3 -m venv /opt/venv; \
    /opt/venv/bin/pip install -q --upgrade pip; \
    /opt/venv/bin/pip install -q "mcp==1.30.0" packaging uvicorn; \
    dist=/opt/ghidra/Ghidra/Features/PyGhidra/pypkg/dist; \
    jpw="$(ls "$dist"/jpype1-*-cp*-manylinux*_${JDK_ARCH}*.whl 2>/dev/null | head -1 || true)"; \
    if [ -n "$jpw" ]; then /opt/venv/bin/pip install -q --force-reinstall --no-deps "$jpw"; \
    else /opt/venv/bin/pip install -q "JPype1==1.5.2" || /opt/venv/bin/pip install -q JPype1; fi; \
    /opt/venv/bin/pip install -q --no-deps "$dist"/pyghidra-*.whl

COPY ghidra_mcp_server.py /app/ghidra_mcp_server.py

# Run as a non-root user; /data is a mounted volume for the project, token and exports.
RUN useradd -m -u 1000 ghidra && mkdir -p /data && chown -R ghidra:ghidra /data /app
USER ghidra
VOLUME ["/data"]
EXPOSE 8082
WORKDIR /app

ENTRYPOINT ["/opt/venv/bin/python", "/app/ghidra_mcp_server.py"]
