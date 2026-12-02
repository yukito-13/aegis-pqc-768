@echo off
chcp 65001 >nul
title AEGIS-PQ-768 — Генерация эталонных тест-векторов (KAT)
cd /d "%~dp0"

if not exist ".venv" (
    call install_deps_win.bat
)

call .venv\Scripts\activate.bat
python generate_kat.py
pause
