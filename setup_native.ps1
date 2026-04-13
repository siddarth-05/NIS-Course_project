# Native setup for APT Detection System
# Creates a Python 3.10 venv and installs all dependencies.
#
# Prerequisites:
#   1. Python 3.10 (64-bit) — https://www.python.org/downloads/release/python-31011/
#      Or: winget install Python.Python.3.10
#   2. Npcap — https://npcap.com/#download
#      IMPORTANT: During install, check "Install Npcap in WinPcap API-compatible Mode"
#
# After setup, run in TWO terminals:
#   Terminal 1 (Admin PowerShell — required for Scapy packet capture):
#     .\venv310\Scripts\Activate.ps1
#     python application.py
#
#   Terminal 2 (normal PowerShell):
#     .\venv310\Scripts\Activate.ps1
#     python tools/anomaly_traffic.py --dst 127.0.0.1 --dport 5000 --flows 12

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

function Test-Py310 {
    try {
        $out = & py -3.10 -c "import sys; print(sys.version_info[:2])" 2>$null
        return $LASTEXITCODE -eq 0
    } catch { return $false }
}

if (-not (Test-Py310)) {
    Write-Host @"

Python 3.10 is not installed (or not registered with the py launcher).

1) Install 64-bit Python 3.10:
   https://www.python.org/downloads/release/python-31011/
   Enable "Add python.exe to PATH" and optionally "py launcher".

   Or:  winget install Python.Python.3.10

2) Close and reopen PowerShell, then run this script again.

"@
    exit 1
}

$venvPath = Join-Path $PSScriptRoot "venv310"
if (Test-Path $venvPath) {
    Write-Host "Removing existing $venvPath"
    Remove-Item -Recurse -Force $venvPath
}

Write-Host "Creating venv with Python 3.10 at $venvPath"
& py -3.10 -m venv $venvPath

$py = Join-Path $venvPath "Scripts\python.exe"
$pip = Join-Path $venvPath "Scripts\pip.exe"

& $py -m pip install -U pip setuptools wheel
& $pip install -r (Join-Path $PSScriptRoot "requirements.txt")

Write-Host @"

========================================
  Setup complete!
========================================

HOW TO RUN (two terminals):

  Terminal 1 — IDS server (run as Administrator for Scapy capture):
    .\venv310\Scripts\Activate.ps1
    python application.py

  Terminal 2 — Traffic generator (normal user is fine):
    .\venv310\Scripts\Activate.ps1
    python tools/anomaly_traffic.py --dst 127.0.0.1 --dport 5000 --flows 12

  Then open http://localhost:5000 in your browser.

  NOTE: Npcap must be installed for live packet capture.
        https://npcap.com/#download

"@
