@echo off
setlocal
cd /d "%~dp0.."
call tools\iterate-parallel.cmd %* --agent --next-evidence
exit /b %errorlevel%
