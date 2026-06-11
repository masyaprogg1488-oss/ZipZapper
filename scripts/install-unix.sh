#!/usr/bin/env bash
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOG="$ROOT/.bootstrap.log"

log() { echo "[install-unix] $*" | tee -a "$LOG"; }

have() { command -v "$1" >/dev/null 2>&1; }

redis_alive() {
    if have redis-cli; then redis-cli -h 127.0.0.1 -p 6379 ping >/dev/null 2>&1; return $?; fi
    return 1
}

SUDO=""
if [ "$(id -u)" != "0" ] && have sudo; then SUDO="sudo"; fi

install_pkg() {
    if have apt-get; then $SUDO apt-get update -y >/dev/null 2>&1; $SUDO apt-get install -y "$@" >/dev/null 2>&1; return $?; fi
    if have dnf; then $SUDO dnf install -y "$@" >/dev/null 2>&1; return $?; fi
    if have yum; then $SUDO yum install -y "$@" >/dev/null 2>&1; return $?; fi
    if have pacman; then $SUDO pacman -Sy --noconfirm "$@" >/dev/null 2>&1; return $?; fi
    if have zypper; then $SUDO zypper install -y "$@" >/dev/null 2>&1; return $?; fi
    if have pkg; then pkg install -y "$@" >/dev/null 2>&1; return $?; fi
    return 1
}

start_redis() {
    if have systemctl; then
        $SUDO systemctl enable --now redis-server >/dev/null 2>&1 || $SUDO systemctl enable --now redis >/dev/null 2>&1
    fi
    if ! redis_alive && have redis-server; then
        redis-server --daemonize yes --port 6379 --bind 127.0.0.1 >/dev/null 2>&1
    fi
}

log "Checking Redis..."
if redis_alive; then
    log "Redis already running."
    exit 0
fi

if ! have redis-server; then
    log "Installing redis-server..."
    install_pkg redis-server || install_pkg redis
fi

start_redis
sleep 1

if redis_alive; then
    log "Redis is up."
    exit 0
fi

if have docker && docker info >/dev/null 2>&1; then
    log "Falling back to Redis via Docker..."
    if docker inspect zipzapper-redis >/dev/null 2>&1; then
        docker start zipzapper-redis >/dev/null 2>&1
    else
        docker run -d --name zipzapper-redis -p 6379:6379 --restart unless-stopped redis:7-alpine >/dev/null 2>&1
    fi
    sleep 1
fi

if redis_alive; then
    log "Redis is up (Docker)."
    exit 0
fi

log "Could not start Redis automatically. Install it manually: redis-server or Docker."
exit 1
