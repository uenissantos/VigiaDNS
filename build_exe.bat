@echo off
setlocal
cd /d "%~dp0"
title Gerar VigiaDNS.exe (sem terminal)

where py >nul 2>nul
if errorlevel 1 (
  echo [ERRO] Python nao foi encontrado. Instale Python 3.10+ de 64 bits de python.org
  echo        marcando a opcao "Add python.exe to PATH".
  pause
  exit /b 1
)

if not exist ".venv-build\Scripts\python.exe" (
  echo [1/3] Criando ambiente de build...
  py -3 -m venv .venv-build
  if errorlevel 1 goto erro
)

echo [2/3] Instalando dependencias + PyInstaller...
".venv-build\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements.txt pyinstaller
if errorlevel 1 goto erro

echo [3/3] Gerando o exe sem terminal (pode demorar alguns minutos)...
".venv-build\Scripts\python.exe" -m PyInstaller --noconfirm --clean VigiaDNS.spec
if errorlevel 1 goto erro

echo.
echo Pronto! O programa esta em: dist\VigiaDNS\VigiaDNS.exe
echo Ele abre direto no painel do navegador, sem janela preta de terminal.
echo Para usar: copie a pasta dist\VigiaDNS para onde quiser e abra o VigiaDNS.exe
echo ^(ele pede permissao de administrador sozinho^).
pause
exit /b 0

:erro
echo.
echo [ERRO] A geracao falhou. Copie a mensagem acima.
pause
exit /b 1
