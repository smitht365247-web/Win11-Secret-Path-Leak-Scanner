@echo off
setlocal DisableDelayedExpansion
cd /d "%~dp0"
title Windows 11 Secret ^& Hardcoded Path Leak Scanner (v1.2)

:START
cls
echo ====================================================================
echo   WINDOWS 11 SECRET ^& HARDCODED PATH LEAK SCANNER (v1.2)
echo   (Strictly Read-Only ^| API Keys, Tokens ^& C:\Users\... Paths)
echo ====================================================================
echo.
set "outDir=%~dp0."
set "target="
set /p "target=Paste or drag-and-drop a folder to scan (or Q to quit): "
if not defined target goto START
set "target=%target:"=%"
if "%target%"=="" goto START
if /i "%target%"=="Q" exit /b 0
if "%target:~-1%"=="\" set "target=%target:~0,-1%"
if "%target%"=="" goto START
echo.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Scan-SecretAndPathLeaks.ps1" -TargetPath "%target%" -OutputFolder "%outDir%"
echo.
pause
goto START
