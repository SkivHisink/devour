@echo off
setlocal
set QT_FORCE_STDERR_LOGGING=1
cd /d "%~dp0..\out\deploy\windows-local"
Devour.exe 1>ui.stdout.log 2>ui.stderr.log
