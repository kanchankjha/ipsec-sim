#!/bin/sh
set -eu

if [ "$#" -ne 0 ]; then
    echo "Run ./install.sh without arguments." >&2
    exit 2
fi

cd "$(dirname "$0")"

if [ "$(uname -s)" != Linux ] || ! command -v apt-get >/dev/null 2>&1; then
    echo "The installer requires an APT-based Linux host." >&2
    exit 1
fi

as_root() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    else
        sudo "$@"
    fi
}

if ! python3 -c 'import ensurepip, venv' >/dev/null 2>&1; then
    as_root apt-get update
    as_root apt-get install -y --no-remove python3-venv
fi

python3 -m venv .venv
.venv/bin/python -m pip install -e .
as_root .venv/bin/ipsec-sim install
