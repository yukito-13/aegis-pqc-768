#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

echo "========================================================================"
echo "  AEGIS-PQ-768 v2.0 Cryptographic Lab (Linux + Native C/AVX2 NTT)"
echo "========================================================================"

if [ ! -d ".venv" ]; then
    echo "[1/3] Creating Python virtual environment..."
    python3 -m venv .venv
    source .venv/bin/activate
    pip install --upgrade pip
    pip install -r requirements.txt
else
    source .venv/bin/activate
fi

echo "[2/3] Running KAT & NTT verification..."
python3 generate_kat.py

echo "[3/3] Starting AEGIS-PQ-768 Server at http://127.0.0.1:8000 ..."
uvicorn server:app --host 127.0.0.1 --port 8000
