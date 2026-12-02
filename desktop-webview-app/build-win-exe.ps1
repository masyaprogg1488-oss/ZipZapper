$ErrorActionPreference = 'Stop'
$AppRoot = $PSScriptRoot
Set-Location $AppRoot

function Refresh-NodePath {
    foreach ($dir in @("$env:ProgramFiles\nodejs", "${env:ProgramFiles(x86)}\nodejs", "$env:LocalAppData\Programs\nodejs")) {
        if ((Test-Path (Join-Path $dir 'node.exe')) -and ($env:Path -notlike "*$dir*")) {
            $env:Path = "$dir;$env:Path"
        }
    }
}

Refresh-NodePath
if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
        throw 'Node.js 18+ / npm not found. Install Node.js LTS from https://nodejs.org/'
    }
    Write-Host '[setup] Installing Node.js LTS via winget...'
    winget install -e --id OpenJS.NodeJS.LTS --accept-package-agreements --accept-source-agreements
    Refresh-NodePath
    if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
        throw 'Node.js was installed. Restart terminal and re-run build-win-exe.ps1.'
    }
}

Write-Host '[1/2] Installing Electron dependencies...'
npm install
if ($LASTEXITCODE -ne 0) { throw "npm install failed with code $LASTEXITCODE" }

Write-Host '[2/2] Building single portable ZipZapper.exe...'
npm run build:win
if ($LASTEXITCODE -ne 0) { throw "electron-builder failed with code $LASTEXITCODE" }

$exe = Join-Path $AppRoot 'dist\ZipZapper.exe'
if (Test-Path $exe) {
    $mb = [math]::Round((Get-Item $exe).Length / 1MB, 1)
    Write-Host "Built single portable EXE: $exe ($mb MB)"
} else {
    Write-Host "Build completed cleanly in $(Join-Path $AppRoot 'dist')"
}
