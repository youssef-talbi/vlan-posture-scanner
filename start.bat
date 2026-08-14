@echo off
cd /d "%~dp0"
start "" http://127.0.0.1:8087
tls-scanner.exe serve -config config\scanner.json -port 8087
