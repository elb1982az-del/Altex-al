#!/bin/sh
# Altex-al zero-setup demo: starts the local 127.0.0.1 lab, proves 12 findings
# with exact raw request/response capture + SHA-256 + replay, and writes
# demo-out/{evidence.json,altex-al.sarif,report.html,evidence/<id>/*.http}.
# No Docker, PostgreSQL, LLM or API key required. One command, no arguments.
set -eu

here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
root="$(CDPATH= cd -- "$here/.." && pwd)"
cd "$root"

if command -v go >/dev/null 2>&1; then
  exec go run ./cmd/altex-demo "$@"
fi

for candidate in "$root/bin/altex-demo" "$root/altex-demo" "$HOME/.local/bin/altex-demo"; do
  if [ -x "$candidate" ]; then
    exec "$candidate" "$@"
  fi
done

echo "altex-demo: Go not found and no built binary (looked in bin/altex-demo, ./altex-demo, ~/.local/bin/altex-demo)." >&2
echo "Install Go (>=1.26) or run: ./install.sh --demo" >&2
exit 1
