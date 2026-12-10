@echo off
chcp 65001 >nul
title Servidor de verificacion TrueNotions (local)
cd /d "%~dp0"

rem --- Buscar Python ---
set PY=
where py >nul 2>nul && set PY=py
if not defined PY (where python >nul 2>nul && set PY=python)
if not defined PY (
  echo.
  echo No se encontro Python.
  echo Instalalo desde https://www.python.org/downloads/ y marca "Add python.exe to PATH".
  echo Luego vuelve a abrir este archivo.
  pause
  exit /b 1
)

rem --- Crear entorno aislado la primera vez ---
if not exist ".venv\Scripts\python.exe" (
  echo Preparando el entorno por primera vez, espera un momento...
  %PY% -m venv .venv || (echo No se pudo crear el entorno. & pause & exit /b 1)
)
".venv\Scripts\python.exe" -m pip install -q --disable-pip-version-check -r requirements.txt || (echo Error instalando paquetes. & pause & exit /b 1)

rem --- Ajustes SOLO para pruebas en este ordenador ---
set HTTPS_ONLY=0
set SERVER_PORT=8080
if not defined ADMIN_USER set ADMIN_USER=admin
if not defined ADMIN_PASSWORD set ADMIN_PASSWORD=TrueNotions-local-2026

echo.
echo ==========================================================
echo   Abre en el navegador:  http://localhost:8080
echo   Panel:                 http://localhost:8080/panel/
echo   Usuario: %ADMIN_USER%   Contrasena: %ADMIN_PASSWORD%
echo   Para detenerlo, cierra esta ventana.
echo ==========================================================
echo.
start "" http://localhost:8080
".venv\Scripts\python.exe" main.py
pause
