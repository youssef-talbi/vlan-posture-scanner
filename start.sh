#!/bin/bash
cd "$(dirname "$0")"
port="${PORT:-8087}"; url="http://127.0.0.1:${port}"
if command -v xdg-open >/dev/null 2>&1; then
  ( until curl -s -o /dev/null "$url" 2>/dev/null; do sleep 0.3; done; xdg-open "$url" >/dev/null 2>&1 ) &
fi
echo "Dashboard: $url   (Ctrl+C to stop)"
exec ./tls-scanner serve -config config/scanner.json -port "$port"
