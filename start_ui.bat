@echo off
setlocal
cd /d "%~dp0"
set "GCC=gcc"
where gcc >nul 2>nul
if errorlevel 1 (
    if exist "C:\msys64C\ucrt64\bin\gcc.exe" (
        set "GCC=C:\msys64C\ucrt64\bin\gcc.exe"
        set "PATH=C:\msys64C\ucrt64\bin;%PATH%"
    )
)
"%GCC%" -O2 -Iinclude ui/server.c src/rsa.c src/file_handler.c -o server.exe -lws2_32
if errorlevel 1 (pause & exit /b 1)
start "" "http://127.0.0.1:8765"
server.exe