@echo off
REM Box for Root - Windows Build Script
REM Single binary for Android arm64

setlocal

set GO="C:\Program Files\Go\bin\go.exe"
set VERSION=1.0.0
set OUT=box

echo Building box v%VERSION% for android/arm64...

set GOOS=android
set GOARCH=arm64
set CGO_ENABLED=0

%GO% build -trimpath -ldflags "-s -w -X main.version=%VERSION%" -o %OUT% .\cmd\box\

if %ERRORLEVEL% neq 0 (
    echo Build failed!
    exit /b 1
)

echo.
echo Build complete: %OUT%
echo.
echo Install to device:
echo   adb push %OUT% /data/adb/box/bin/box
echo   adb shell chmod 755 /data/adb/box/bin/box

endlocal