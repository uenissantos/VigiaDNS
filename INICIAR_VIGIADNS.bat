@echo off
setlocal
cd /d "%~dp0"
title VigiaDNS - Monitoramento e bloqueio DNS

net session >nul 2>&1
if not "%errorlevel%"=="0" (
  echo Solicitando permissao de administrador...
  powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)

where py >nul 2>nul
if errorlevel 1 (
  echo [ERRO] Python nao foi encontrado. Instale Python 3.10+ de 64 bits.
  pause
  exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
  echo [1/3] Criando ambiente virtual...
  py -3 -m venv .venv
  if errorlevel 1 goto erro
)

".venv\Scripts\python.exe" -c "import dnslib, pydivert, psutil" >nul 2>nul
if errorlevel 1 (
  echo [2/3] Instalando dependencias e driver WinDivert empacotado...
  ".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements.txt
  if errorlevel 1 goto erro
) else (
  echo [2/3] Dependencias ja instaladas.
)

echo [3/3] Iniciando painel VigiaDNS...
".venv\Scripts\python.exe" main.py
if errorlevel 1 goto erro
exit /b 0

:erro
echo.
echo [ERRO] A inicializacao falhou. Copie a mensagem acima.
pause
exit /b 1
