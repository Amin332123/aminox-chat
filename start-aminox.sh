#!/usr/bin/env bash
# AMINOX one-command start: local tool server + UI at http://127.0.0.1:8765
set -e
cd "$(dirname "$0")"
echo "✳ Starting AMINOX…"
echo "   Then open: http://127.0.0.1:8765"
exec python3 tools_server.py "$@"
