@echo off
title FH NETWORK - Install Local Agent
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (
  echo Python 3 was not found.
  echo Install Python 3 for Windows from https://www.python.org/downloads/windows/
  echo During setup, enable Add python.exe to PATH.
  pause
  exit /b 1
)
py -3 -m pip install --user -r requirements.txt
if errorlevel 1 (
  echo Installation failed. Check internet connection and Python setup.
  pause
  exit /b 1
)
echo FH Local Agent dependencies installed.
echo Run start-agent.bat whenever you want to use local Dashboard functions.
pause
