@echo off
setlocal
set "OLDFRAME_COMPACT_LOG=1"
call "%~dp0iterate.cmd" "%~1" --reuse-evidence
exit /b %errorlevel%
