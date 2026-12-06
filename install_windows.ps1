<#
.SYNOPSIS
  Ghidra-MCP by Sai: one-step installer for Windows 10/11.

.DESCRIPTION
  Run from the folder that contains ghidra_mcp_server.py:
      powershell -ExecutionPolicy Bypass -File .\install_windows.ps1

  Steps:
  - Finds or downloads JDK 25 (Eclipse Temurin, checksum verified) and Ghidra 12.2 (SHA-256 pinned).
  - Creates a Python venv next to the server.
  - Registers the server in Claude Desktop (with a config backup) and, if installed, in Claude Code.
  - Runs a smoke test.

.PARAMETER ToolsDir      Where Ghidra / the JDK are unpacked (default: $HOME\tools)
.PARAMETER GhidraHome    Use an existing Ghidra 12.x folder instead of downloading
.PARAMETER JavaHome      Use an existing JDK 25+ instead of downloading
.PARAMETER EnableCodeExec  Expose execute_python / write_script / run_script (see SECURITY_AUDIT.md)
.PARAMETER ClaudeConfig  Path of claude_desktop_config.json (default: auto-detected)
.PARAMETER SkipClaude    Do not touch Claude Desktop / Claude Code configuration
.PARAMETER SkipClaudeCode  Configure Claude Desktop only, not Claude Code
#>
[CmdletBinding()]
param(
    [string]$ToolsDir = (Join-Path $HOME 'tools'),
    [string]$GhidraHome,
    [string]$JavaHome,
    [switch]$EnableCodeExec,
    [string]$ClaudeConfig,
    [switch]$SkipClaude,
    [switch]$SkipClaudeCode
)
$ErrorActionPreference = 'Continue'   # native tools write progress to stderr; failures are checked explicitly
$ProgressPreference = 'SilentlyContinue'          # makes Invoke-WebRequest much faster
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$GhidraVer = '12.2'
$GhidraUrl = 'https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip'
$GhidraSha = '2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67'
$McpVersion = '1.30.0'
$ServerName = 'ghidra-mcp-by-sai'

function Say($m)  { Write-Host "[ghidra-mcp] $m" -ForegroundColor Cyan }
function Die($m)  { Write-Host "[ghidra-mcp] ERROR: $m" -ForegroundColor Red; exit 1 }
function Get-JavaMajor($javaExe) {
    $out = cmd /c "`"$javaExe`" -XshowSettings:properties -version 2>&1"
    $line = $out | Select-String 'java.specification.version' | Select-Object -First 1
    if (-not $line) { return 0 }
    return [int](($line.Line -split '=')[1].Trim().Split('.')[0])
}

$Root = $PSScriptRoot
if (-not (Test-Path (Join-Path $Root 'ghidra_mcp_server.py'))) { Die "ghidra_mcp_server.py not found next to this script" }
New-Item -ItemType Directory -Force $ToolsDir | Out-Null

# ------------------------------------------------------------------ 1. Python 3.10-3.13
$py = $null
foreach ($v in '3.13', '3.12', '3.11', '3.10') {
    try { $exe = (& py "-$v" -c 'import sys;print(sys.executable)' 2>$null); if ($LASTEXITCODE -eq 0 -and $exe) { $py = $exe.Trim(); break } } catch {}
}
if (-not $py) {
    $cand = (Get-Command python -ErrorAction SilentlyContinue).Source
    if ($cand) {
        $ver = & $cand -c 'import sys;print(sys.version_info[0],sys.version_info[1],sep=chr(46))'
        if ($ver -in '3.10', '3.11', '3.12', '3.13') { $py = $cand }
    }
}
if (-not $py) { Die "Python 3.10-3.13 not found. Install it from https://www.python.org/downloads/ (tick 'Add to PATH') and re-run." }
$pyTag = & $py -c 'import sys;print(str(sys.version_info[0])+str(sys.version_info[1]))'
Say "Python: $py"

# ------------------------------------------------------------------ 2. JDK 25
if (-not $JavaHome) {
    $cands = @()
    if ($env:JAVA_HOME) { $cands += $env:JAVA_HOME }
    $cands += Get-ChildItem -Directory -ErrorAction SilentlyContinue $ToolsDir, 'C:\Program Files\Eclipse Adoptium', 'C:\Program Files\Java', 'C:\Program Files\Microsoft' |
              Where-Object { $_.Name -match 'jdk' } | ForEach-Object { $_.FullName }
    foreach ($c in $cands) {
        $j = Join-Path $c 'bin\java.exe'
        if ((Test-Path $j) -and (Get-JavaMajor $j) -ge 25) { $JavaHome = $c; break }
    }
}
if (-not $JavaHome) {
    Say "Downloading Eclipse Temurin JDK 25 (checksum verified)..."
    $meta = Invoke-RestMethod -ErrorAction Stop 'https://api.adoptium.net/v3/assets/latest/25/hotspot?architecture=x64&image_type=jdk&os=windows&vendor=eclipse'
    $pkg = $meta[0].binary.package
    $zip = Join-Path $ToolsDir 'jdk25.zip'
    Invoke-WebRequest -ErrorAction Stop $pkg.link -OutFile $zip -UseBasicParsing
    if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne $pkg.checksum.ToUpper()) { Remove-Item $zip; Die "JDK checksum mismatch" }
    tar -xf $zip -C $ToolsDir; Remove-Item $zip
    $JavaHome = (Get-ChildItem -Directory $ToolsDir | Where-Object Name -like 'jdk-25*' | Select-Object -First 1).FullName
}
if (-not (Test-Path (Join-Path $JavaHome 'bin\java.exe'))) { Die "No JDK 25 found" }
Say "JDK: $JavaHome"

# ------------------------------------------------------------------ 3. Ghidra 12.2
if (-not $GhidraHome) { $GhidraHome = Join-Path $ToolsDir "ghidra_$($GhidraVer)_PUBLIC" }
$props = Join-Path $GhidraHome 'Ghidra\application.properties'
if (-not (Test-Path $props)) {
    $zip = Join-Path $ToolsDir "ghidra_$GhidraVer.zip"
    if (-not (Test-Path $zip)) {
        Say "Downloading Ghidra $GhidraVer (~570 MB, official NSA release)..."
        Invoke-WebRequest -ErrorAction Stop $GhidraUrl -OutFile $zip -UseBasicParsing
    }
    Say "Verifying SHA-256..."
    if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne $GhidraSha.ToUpper()) { Remove-Item $zip; Die "Ghidra checksum mismatch" }
    Say "Unpacking..."
    tar -xf $zip -C $ToolsDir; Remove-Item $zip
}
if (-not (Select-String -Path $props -Pattern 'application.version=12\.' -Quiet)) { Die "$GhidraHome is not Ghidra 12.x" }
Say "Ghidra: $GhidraHome"

# ------------------------------------------------------------------ 4. venv + packages
$venv = Join-Path $Root '.venv'
$vpy = Join-Path $venv 'Scripts\python.exe'
if (-not (Test-Path $vpy)) { Say "Creating venv..."; & $py -m venv $venv }
& $vpy -m pip install -q --upgrade pip
& $vpy -m pip install -q "mcp==$McpVersion" packaging uvicorn
if ($LASTEXITCODE -ne 0) { Die "pip install mcp failed" }
$dist = Join-Path $GhidraHome 'Ghidra\Features\PyGhidra\pypkg\dist'
$jp = Get-ChildItem $dist -Filter "jpype1-*-cp$pyTag-cp$pyTag-win_amd64.whl" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($jp) { & $vpy -m pip install -q --force-reinstall --no-deps $jp.FullName }
else     { & $vpy -m pip install -q 'JPype1==1.5.2' }
$pg = Get-ChildItem $dist -Filter 'pyghidra-*.whl' | Select-Object -First 1
& $vpy -m pip install -q --no-deps $pg.FullName
if ($LASTEXITCODE -ne 0) { Die "pip install pyghidra failed" }
Say "Packages installed (mcp $McpVersion, $($pg.Name), JPype $(& $vpy -c 'import jpype;print(jpype.__version__)'))"

# ------------------------------------------------------------------ 5. smoke test
$proj = Join-Path $Root 'projects'
$env:GHIDRA_INSTALL_DIR = $GhidraHome; $env:JAVA_HOME = $JavaHome; $env:GHIDRA_MCP_PROJECT_DIR = $proj
Say "Smoke test (first start of Ghidra takes ~20 s)..."
$smoke = @'
import asyncio, sys, os
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
async def m():
    p = StdioServerParameters(command=sys.executable, args=[sys.argv[1]], env=dict(os.environ))
    async with stdio_client(p) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            n = len((await s.list_tools()).tools)
            t = (await s.call_tool("ghidra_status", {})).content[0].text
            assert '"ghidra_version": "12.2"' in t, t
            print(f"   OK: {n} tools, Ghidra 12.2 running")
asyncio.run(m())
'@
$smokeFile = Join-Path $env:TEMP 'ghidra_mcp_smoke.py'
Set-Content $smokeFile $smoke -Encoding utf8
& $vpy $smokeFile (Join-Path $Root 'ghidra_mcp_server.py') 2>$null
if ($LASTEXITCODE -ne 0) { Die "Smoke test failed. Run: `"$vpy`" `"$smokeFile`" `"$Root\ghidra_mcp_server.py`" to see the error." }
Remove-Item $smokeFile -ErrorAction SilentlyContinue

# ------------------------------------------------------------------ 6. Claude Desktop / Claude Code
$envBlock = [ordered]@{
    GHIDRA_INSTALL_DIR = $GhidraHome
    JAVA_HOME = $JavaHome
    GHIDRA_MCP_PROJECT_DIR = $proj
}
if ($EnableCodeExec) { $envBlock.GHIDRA_MCP_ENABLE_CODE_EXEC = '1' }
if (-not $SkipClaude) {
    $targets = @()
    if ($ClaudeConfig) { $targets += $ClaudeConfig }
    else {
        $targets += Join-Path $env:APPDATA 'Claude\claude_desktop_config.json'
        # Microsoft Store (MSIX) build keeps its own copy of AppData
        Get-ChildItem (Join-Path $env:LOCALAPPDATA 'Packages') -Directory -Filter 'Claude_*' -ErrorAction SilentlyContinue |
            ForEach-Object { $p = Join-Path $_.FullName 'LocalCache\Roaming\Claude'; if (Test-Path $p) { $targets += Join-Path $p 'claude_desktop_config.json' } }
    }
    foreach ($cfgPath in $targets) {
        New-Item -ItemType Directory -Force (Split-Path $cfgPath) | Out-Null
        if (Test-Path $cfgPath) {
            Copy-Item $cfgPath "$cfgPath.bak-ghidra-mcp" -Force -ErrorAction Stop
            $raw = Get-Content $cfgPath -Raw
            $cfg = if ($raw.Trim()) { $raw | ConvertFrom-Json } else { [pscustomobject]@{} }
        } else { $cfg = [pscustomobject]@{} }
        if (-not $cfg.PSObject.Properties['mcpServers']) { $cfg | Add-Member -NotePropertyName mcpServers -NotePropertyValue ([pscustomobject]@{}) }
        $entry = [pscustomobject]@{ command = $vpy; args = @((Join-Path $Root 'ghidra_mcp_server.py')); env = [pscustomobject]$envBlock }
        $cfg.mcpServers | Add-Member -NotePropertyName $ServerName -NotePropertyValue $entry -Force
        [IO.File]::WriteAllText($cfgPath, ($cfg | ConvertTo-Json -Depth 20), (New-Object Text.UTF8Encoding($false)))
        Say "Claude Desktop: added '$ServerName' to $cfgPath (backup: .bak-ghidra-mcp)"
    }
    if (-not $SkipClaudeCode -and (Get-Command claude -ErrorAction SilentlyContinue)) {
        cmd /c "claude mcp remove -s user $ServerName >nul 2>&1"
        $eargs = @(); foreach ($k in $envBlock.Keys) { $eargs += '-e'; $eargs += "$k=$($envBlock[$k])" }
        & claude mcp add -s user $ServerName @eargs -- $vpy (Join-Path $Root 'ghidra_mcp_server.py') | Out-Null
        if ($LASTEXITCODE -eq 0) { Say "Claude Code: registered '$ServerName' (user scope)" }
    }
}

Write-Host ""
Say "Done."
Write-Host "  Server      : $Root\ghidra_mcp_server.py"
Write-Host "  Projects    : $proj"
Write-Host "  Code exec   : $(if ($EnableCodeExec) { 'ENABLED' } else { 'disabled (re-run with -EnableCodeExec to enable)' })"
Write-Host "  Next step   : fully quit Claude Desktop (tray icon > Quit) and start it again,"
Write-Host "                then ask: 'Use ghidra-mcp-by-sai to import C:\Windows\System32\notepad.exe and summarise it.'"
