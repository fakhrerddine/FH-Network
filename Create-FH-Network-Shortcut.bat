@echo off
title Create FH NETWORK Desktop Shortcut
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Create-FH-Network-Desktop-Shortcut.ps1"
echo.
pause
