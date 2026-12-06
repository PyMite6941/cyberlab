#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if ! command -v python3 >/dev/null 2>&1; then
    echo "Python 3 is required to run the bundled tests." >&2
    exit 1
fi

cd "$HERE/cyberlab"
exec python3 -m unittest discover -s tests -v
