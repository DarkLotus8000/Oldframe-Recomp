@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0vendor-unicorn.ps1"
exit /b %errorlevel%
