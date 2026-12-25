@echo off
cd /d "%~dp0"
gcc -O2 -Iinclude ui/server.c src/rsa.c src/file_handler.c -o server.exe -lws2_32
if errorlevel 1 (pause & exit /b 1)
server.exe