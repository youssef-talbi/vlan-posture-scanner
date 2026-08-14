@echo off
REM Only needed to rebuild from source. Running tls-scanner.exe does
REM not require Go to be installed.
cd /d "%~dp0src"
set CGO_ENABLED=0
go build -ldflags="-s -w" -o ..\tls-scanner.exe .\cmd\scanner
go test .\...
pause
