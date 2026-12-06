@echo off
setlocal
set SERVICE=QuattroAntiCheat
set DRIVER=%~dp0..\build\Release\QuattroAntiCheat.sys
if not "%~1"=="" set DRIVER=%~f1

if not exist "%DRIVER%" (
    echo driver not found: %DRIVER%
    exit /b 1
)

sc query %SERVICE% >nul 2>&1 && (
    sc stop %SERVICE% >nul 2>&1
    sc delete %SERVICE% >nul
)

sc create %SERVICE% type= kernel start= demand binPath= "%DRIVER%" || exit /b 1
sc start %SERVICE% || exit /b 1
