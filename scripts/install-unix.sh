#!/usr/bin/env bash
set -u
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOG="$ROOT/.bootstrap.log"
OS_NAME="$(uname -s 2>/dev/null || echo '')"

log() { echo "[install-unix] $*" | tee -a "$LOG"; }
have() { command -v "$1" >/dev/null 2>&1; }

redis_alive() {
    if have redis-cli; then
        redis-cli -h 127.0.0.1 -p 6379 ping >/dev/null 2>&1 && return 0
    fi
    if have python3; then
        python3 -c '
import socket, sys
try:
    with socket.create_connection(("127.0.0.1", 6379), timeout=1.5) as s:
        s.sendall(b"*1\r\n$4\r\nPING\r\n")
        sys.exit(0 if b"PONG" in s.recv(64) else 1)
except Exception:
    sys.exit(1)
' >/dev/null 2>&1 && return 0
    fi
    return 1
}

SUDO=""
if [ "$(id -u)" != "0" ]; then
    if have sudo; then
        if [ -t 0 ]; then
            SUDO="sudo"
        else
            SUDO="sudo -n"
        fi
    fi
fi

can_root() {
    [ "$(id -u)" = "0" ] && return 0
    [ -n "$SUDO" ] || return 1
    if [ "$SUDO" = "sudo -n" ]; then
        sudo -n true >/dev/null 2>&1
        return $?
    fi
    return 0
}

install_pkg() {
    if [ "$OS_NAME" = "Darwin" ] && have brew; then
        brew install "$@" >/dev/null 2>&1
        return $?
    fi
    can_root || return 1
    if have apt-get; then $SUDO apt-get update -y >/dev/null 2>&1; $SUDO apt-get install -y "$@" >/dev/null 2>&1; return $?; fi
    if have dnf; then $SUDO dnf install -y "$@" >/dev/null 2>&1; return $?; fi
    if have yum; then $SUDO yum install -y "$@" >/dev/null 2>&1; return $?; fi
    if have pacman; then $SUDO pacman -Sy --noconfirm "$@" >/dev/null 2>&1; return $?; fi
    if have zypper; then $SUDO zypper install -y "$@" >/dev/null 2>&1; return $?; fi
    if have apk; then $SUDO apk add --no-cache "$@" >/dev/null 2>&1; return $?; fi
    if have pkg; then pkg install -y "$@" >/dev/null 2>&1; return $?; fi
    return 1
}

start_redis() {
    if [ "$OS_NAME" = "Darwin" ] && have brew; then
        brew services start redis >/dev/null 2>&1 || true
    elif have systemctl && can_root; then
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
    log "Installing redis (if privileges allow)..."
    if [ "$OS_NAME" = "Darwin" ]; then
        install_pkg redis || true
    else
        install_pkg redis-server || install_pkg redis || true
    fi
fi

start_redis
sleep 0.6

if redis_alive; then
    log "Redis is up."
    exit 0
fi

if have docker && docker info >/dev/null 2>&1; then
    log "Falling back to Redis via Docker (127.0.0.1:6379)..."
    if docker inspect zipzapper-redis >/dev/null 2>&1; then
        docker start zipzapper-redis >/dev/null 2>&1 || true
    else
        docker run -d --name zipzapper-redis -p 127.0.0.1:6379:6379 --restart unless-stopped redis:7-alpine >/dev/null 2>&1 || true
    fi
    sleep 1
fi

if redis_alive; then
    log "Redis is up (Docker)."
    exit 0
fi

log "Redis not started automatically — ZipZapper will use built-in local session storage."
exit 1
