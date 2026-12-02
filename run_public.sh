#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

cleanup() {
    echo -e "\n[!] Остановка сервера и туннеля Cloudflare..."
    kill $UVICORN_PID $CF_PID >/dev/null 2>&1 || true
    exit 0
}
trap cleanup SIGINT SIGTERM

echo "[1/3] Освобождение порта 8000..."
fuser -k 8000/tcp >/dev/null 2>&1 || pkill -f "uvicorn server:app" >/dev/null 2>&1 || true
sleep 0.5

if [ ! -f "aegis_ntt_native.so" ] && [ -f "aegis_ntt_native.c" ]; then
    echo "[2/3] Компиляция нативного C/AVX2 NTT ядра..."
    gcc -O3 -march=native -shared -fPIC aegis_ntt_native.c -o aegis_ntt_native.so
fi

echo "[3/3] Запуск FastAPI и Cloudflare Tunnel..."
.venv/bin/uvicorn server:app --host 0.0.0.0 --port 8000 --log-level warning &
UVICORN_PID=$!
sleep 1.5

cloudflared tunnel --url http://localhost:8000 2>&1 | tee /tmp/cf_tunnel.log | grep --line-buffered -E "trycloudflare.com|INF Registered" &
CF_PID=$!

LAN_IP=$(hostname -I | awk '{print $1}')
echo "=========================================================="
echo "  Локальный доступ: http://${LAN_IP}:8000"
echo "  Публичный HTTPS-адрес появится ниже через 3-5 секунд..."
echo "  Нажмите Ctrl+C для полной остановки обоих сервисов"
echo "=========================================================="

wait $UVICORN_PID
