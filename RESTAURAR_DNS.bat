@echo off
setlocal
cd /d "%~dp0"
title VigiaDNS - Restaurar DNS
net session >nul 2>&1
if not "%errorlevel%"=="0" (
  echo Solicitando permissao de administrador...
  powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
if not exist ".venv\Scripts\python.exe" (
  echo Ambiente Python nao encontrado. O VigiaDNS ainda nao foi iniciado neste diretorio.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -c "from adblock.system_dns import restore_dns; print('DNS restaurado.' if restore_dns() else 'Nenhum backup DNS pendente.')"
if errorlevel 1 echo Falha ao restaurar. Verifique permissao de administrador.
pause
