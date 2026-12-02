#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

echo "[1/3] Освобождение порта 8000..."
fuser -k 8000/tcp >/dev/null 2>&1 || pkill -f "uvicorn server:app" >/dev/null 2>&1 || true
sleep 0.5

if [ ! -f "aegis_ntt_native.so" ] && [ -f "aegis_ntt_native.c" ]; then
    echo "[2/3] Компиляция нативного C/AVX2 NTT ядра..."
    gcc -O3 -march=native -shared -fPIC aegis_ntt_native.c -o aegis_ntt_native.so
else
    echo "[2/3] Нативное C-ядро NTT готово."
fi

LAN_IP=$(hostname -I | awk '{print $1}')
echo "=========================================================="
echo "  AEGIS-PQ-768 Server запущен (Локальный и LAN режим)"
echo "  Локально:   http://127.0.0.1:8000"
echo "  По сети:    http://${LAN_IP}:8000"
echo "  Нажмите Ctrl+C для остановки"
echo "=========================================================="

.venv/bin/uvicorn server:app --host 0.0.0.0 --port 8000
