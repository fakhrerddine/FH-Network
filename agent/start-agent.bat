@echo off
title FH NETWORK - Local Agent
cd /d "%~dp0"
py -3 fh_local_agent.py
if errorlevel 1 pause
