@echo off
chcp 65001 >nul
title AEGIS-PQ-768 v2.0 — Сервер верификации
cd /d "%~dp0"

if not exist ".venv" (
    call install_deps_win.bat
)

call .venv\Scripts\activate.bat

echo ========================================================================
echo   AEGIS-PQ-768 (NTT Accelerated) запущен: http://127.0.0.1:8000
echo   Для остановки сервера нажмите Ctrl+C
echo ========================================================================
start "" http://127.0.0.1:8000
uvicorn server:app --host 127.0.0.1 --port 8000
pause
