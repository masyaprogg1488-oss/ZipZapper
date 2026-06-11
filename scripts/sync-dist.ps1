$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Stage = Join-Path $Root 'dist\ZipZapper'
$Zip = Join-Path $Root 'dist\ZipZapper.zip'

if (Test-Path $Stage) { Remove-Item -Recurse -Force $Stage }
New-Item -ItemType Directory -Force -Path $Stage | Out-Null

$files = @(
    'app.py', 'bootstrap.py', 'requirements.txt', 'README.md', '.env.example', '.gitignore',
    'auto.bat', 'auto.sh', 'auto-termux.sh'
)
foreach ($f in $files) {
    Copy-Item (Join-Path $Root $f) (Join-Path $Stage $f)
}
foreach ($d in @('scripts', 'templates', 'docs', 'mobile')) {
    Copy-Item -Recurse (Join-Path $Root $d) (Join-Path $Stage $d)
}

robocopy (Join-Path $Root 'android-app') (Join-Path $Stage 'android-app') /E /XD '.gradle' '.idea' 'build' /XF 'local.properties' | Out-Null
if ($LASTEXITCODE -ge 8) { throw "robocopy android-app failed with exit code $LASTEXITCODE" }
robocopy (Join-Path $Root 'desktop-webview-app') (Join-Path $Stage 'desktop-webview-app') /E /XD 'node_modules' 'dist' 'out' 'build' | Out-Null
if ($LASTEXITCODE -ge 8) { throw "robocopy desktop-webview-app failed with exit code $LASTEXITCODE" }

Get-ChildItem -Recurse $Stage -Include __pycache__, '*.pyc', '*.bak', '*.png' |
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

if (Test-Path $Zip) { Remove-Item -Force $Zip }
Compress-Archive -Path (Join-Path $Stage '*') -DestinationPath $Zip -CompressionLevel Optimal
Write-Host "Synced -> $Stage"
Write-Host "Zip    -> $Zip ($([math]::Round((Get-Item $Zip).Length / 1KB, 1)) KB)"
