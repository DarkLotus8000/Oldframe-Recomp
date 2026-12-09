@echo off
setlocal
cd /d "%~dp0.."
set "GAME_ROOT=%~1"
if not defined GAME_ROOT set "GAME_ROOT=D:\Warframe 2012"
set "COUNT=%~2"
if not defined COUNT set "COUNT=3"
call tools\iterate-parallel.cmd "%GAME_ROOT%" --agent || exit /b 1
call tools\next-evidence.cmd "%COUNT%" "%GAME_ROOT%" --already-built
exit /b %errorlevel%
