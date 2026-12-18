@echo off
cd /d "%~dp0"
echo Rode isto logo depois de abrir o site/teste de anuncios.
".venv\Scripts\python.exe" tools\relatorio_liberados.py --minutos 10
pause
