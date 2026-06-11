$ErrorActionPreference = 'SilentlyContinue'

$Root = Split-Path -Parent $PSScriptRoot

$Log = Join-Path $Root '.bootstrap.log'



function Write-Log($msg) {

    $line = "[install-windows] $msg"

    Add-Content -Path $Log -Value $line

    Write-Host $line

}



function Test-PortFree([int]$Port) {

    try {

        $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Parse('127.0.0.1'), $Port)

        $l.Start()

        $l.Stop()

        return $true

    } catch {

        return $false

    }

}



function Pick-RedisPort {

    foreach ($p in @(6379, 16379, 6479, 7379)) {

        if (Test-PortFree $p) { return $p }

    }

    return 16379

}



function Update-RedisUrl([int]$Port) {

    $url = "redis://127.0.0.1:$Port/0"

    $envPath = Join-Path $Root '.env'

    $lines = @()

    if (Test-Path $envPath) { $lines = Get-Content $envPath }

    $out = @()

    $found = $false

    foreach ($line in $lines) {

        if ($line -match '^\s*REDIS_URL=') {

            $out += "REDIS_URL=$url"

            $found = $true

        } else {

            $out += $line

        }

    }

    if (-not $found) { $out += "REDIS_URL=$url" }

    Set-Content -Path $envPath -Value $out -Encoding UTF8

    Write-Log "REDIS_URL=$url"

}



function Test-DockerEngine {

    docker info *> $null

    return ($LASTEXITCODE -eq 0)

}



function Find-DockerDesktop {

    $paths = @(

        (Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'),

        (Join-Path ${env:ProgramW6432} 'Docker\Docker\Docker Desktop.exe'),

        (Join-Path $env:LOCALAPPDATA 'Docker\Docker\Docker Desktop.exe')

    )

    foreach ($p in $paths) { if ($p -and (Test-Path $p)) { return $p } }

    return $null

}



function Find-DockerCli {

    $cmd = Get-Command docker -ErrorAction SilentlyContinue

    if ($cmd) { return $cmd.Source }

    $cands = @(

        (Join-Path $env:ProgramFiles 'Docker\Docker\resources\bin\docker.exe'),

        (Join-Path ${env:ProgramW6432} 'Docker\Docker\resources\bin\docker.exe')

    )

    foreach ($p in $cands) { if ($p -and (Test-Path $p)) { return $p } }

    return $null

}



Write-Log 'Checking dependencies...'



$dockerCli = Find-DockerCli

$hasDocker = [bool]$dockerCli

$hasWinget = (Get-Command winget -ErrorAction SilentlyContinue) -ne $null



if (-not $hasDocker) {

    if ($hasWinget) {

        Write-Log 'Installing Docker Desktop via winget (may take several minutes)...'

        winget install -e --id Docker.DockerDesktop --silent --accept-package-agreements --accept-source-agreements *> $null

        $dockerCli = Find-DockerCli

        $hasDocker = [bool]$dockerCli

    } else {

        Write-Log 'winget not available; opening Docker Desktop installer page.'

        Start-Process 'https://desktop.docker.com/win/main/amd64/Docker%20Desktop%20Installer.exe'

    }

}



if ($hasDocker -and -not (Test-DockerEngine)) {

    $exe = Find-DockerDesktop

    if ($exe) {

        Write-Log 'Starting Docker Desktop engine...'

        Start-Process -FilePath $exe

    }

    $deadline = (Get-Date).AddSeconds(180)

    while ((Get-Date) -lt $deadline) {

        if (Test-DockerEngine) { break }

        Start-Sleep -Seconds 3

    }

}



if (Test-DockerEngine) {

    Write-Log 'Docker engine ready. Ensuring Redis container...'

    $port = Pick-RedisPort

    docker inspect zipzapper-redis *> $null

    if ($LASTEXITCODE -eq 0) {

        docker start zipzapper-redis *> $null

        if ($LASTEXITCODE -ne 0) {

            Write-Log 'Removing stale zipzapper-redis container...'

            docker rm -f zipzapper-redis *> $null

            docker run -d --name zipzapper-redis -p "127.0.0.1:${port}:6379" --restart unless-stopped redis:7-alpine *> $null

            Update-RedisUrl $port

        }

    } else {

        docker run -d --name zipzapper-redis -p "127.0.0.1:${port}:6379" --restart unless-stopped redis:7-alpine *> $null

        Update-RedisUrl $port

    }

    Write-Log 'Redis container is up.'

    exit 0

}



if ($hasDocker) {

    Write-Log 'Docker is installed but engine not ready. Start Docker Desktop manually, then relaunch.'

    exit 1

}



Write-Log 'Docker not installed.'

exit 1

