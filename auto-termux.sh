#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
cd "$(dirname "$0")"

export PATH="$PATH:$PREFIX/bin"
PY=python

echo "======================================================"
echo "           ZipZapper — Termux launcher"
echo "======================================================"

command -v "$PY" >/dev/null 2>&1 || { pkg install -y python openssl; }
command -v redis-server >/dev/null 2>&1 || { pkg install -y redis; }

[[ -f app.py ]] || { echo "[FATAL] app.py not found"; exit 1; }

echo "[1/3] Auto-starting Redis + dependencies in background..."
rm -f .bootstrap.exit
"$PY" bootstrap.py --autostart --quiet &
BOOT_PID=$!
"$PY" bootstrap.py --splash --poll .bootstrap.exit --min-frames 28 \
  --title "INITIALIZING QUANTUM STORAGE INTERFACE" \
  --subtitle "Redis + deps (background)"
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
