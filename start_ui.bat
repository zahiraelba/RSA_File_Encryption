@echo off
setlocal
cd /d "%~dp0"
npm start
start "" "http://127.0.0.1:8765"
