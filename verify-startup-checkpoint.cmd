@echo off
setlocal
cd /d "%~dp0"
if "%~2"=="" (
    echo Usage: verify-startup-checkpoint.cmd ^<game-root^> ^<checkpoint-label^>
    exit /b 2
)
set "OLDFRAME_VERIFY_ONLY_CHECKPOINT=%~2"
call "%~dp0verify-startup-debug.cmd" "%~1"
exit /b %errorlevel%
