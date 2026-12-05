@echo off
title Alkern NET
cd /d "%~dp0"
rem The browser opens automatically once the server is ready.
rem Keep this window open (minimized is fine) while using the app; close it to stop.
set OPEN_BROWSER=1
node server.js
if errorlevel 1 pause
