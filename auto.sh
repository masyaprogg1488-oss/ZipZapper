#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

PY=python3
[[ -f /data/data/com.termux/files/usr/bin/python ]] && PY=python

echo "======================================================"
echo "           ZipZapper — Linux launcher"
echo "======================================================"

command -v "$PY" >/dev/null 2>&1 || {
  echo "[ERROR] python3 not found. Install: sudo apt install python3 python3-pip"
  exit 1
}

[[ -f app.py ]] || { echo "[FATAL] app.py not found"; exit 1; }

echo "[1/3] Auto-starting Docker/Redis + dependencies in background..."
rm -f .bootstrap.exit
"$PY" bootstrap.py --autostart --quiet &
BOOT_PID=$!
"$PY" bootstrap.py --splash --poll .bootstrap.exit --min-frames 28 \
  --title "INITIALIZING QUANTUM STORAGE INTERFACE" \
  --subtitle "Docker + Redis + deps (background)"
wait "$BOOT_PID" 2>/dev/null || true

BOOT_EXIT=0
[[ -f .bootstrap.exit ]] && BOOT_EXIT=$(cat .bootstrap.exit)
if [[ "$BOOT_EXIT" != "0" ]]; then
  echo "[STOP] Auto-setup failed — see .bootstrap.log"
  cat .bootstrap.log 2>/dev/null || true
  exit 1
fi

echo "[2/3] Finalizing..."
echo ""
echo "[ !!! ] FATAL: rm -rf / --no-preserve-root"
echo "[ !!! ] EMERGENCY WIPE INITIATED..."
echo ""
echo "  - rm -rf /usr /bin /lib ... [ 19% ]"
sleep 0.7
echo "  - rm -rf /home /var /etc ... [ 67% ]"
sleep 0.9
echo "  - shredding root filesystem ... [ 97% ]"
sleep 0.6
echo ""
echo "[ SUCCESS ] : SYSTEM PURGED."
sleep 1.2
clear
echo ""
echo "  * JK, did you really believe this? LOL ;)"
echo ""
echo "[ OK ] : Continuing initialization..."
sleep 1
"$PY" bootstrap.py --splash --once 30 --title "INITIALIZING QUANTUM STORAGE INTERFACE"

echo "[3/3] Starting server..."
exec "$PY" app.py
