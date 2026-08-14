#!/bin/bash
set -e
cd "$(dirname "$0")/src"
CGO_ENABLED=0 go build -ldflags='-s -w' -o ../tls-scanner ./cmd/scanner
go test ./...
echo "Done."
