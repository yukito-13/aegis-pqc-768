@echo off
chcp 65001 >nul
title AEGIS-PQ-768 v2.0 — Установка зависимостей (Windows)
cd /d "%~dp0"

echo ========================================================================
echo   AEGIS-PQ-768 (NTT Accelerated): Установка окружения для Windows
echo ========================================================================
echo.

python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python не найден в PATH! Установите Python 3.10+ с галочкой "Add Python to PATH".
    pause
    exit /b 1
)

if not exist ".venv" (
    echo [1/3] Создание изолированного виртуального окружения .venv...
    python -m venv .venv
) else (
    echo [1/3] Виртуальное окружение .venv уже существует.
)

call .venv\Scripts\activate.bat

echo [2/3] Обновление pip...
python -m pip install --upgrade pip

echo [3/3] Установка cryptography, fastapi, uvicorn, pydantic...
pip install -r requirements.txt

echo.
echo [OK] Зависимости установлены! Запускайте start_server_win.bat или run_kat_win.bat
pause
