#!/usr/bin/env bash
set -euo pipefail
umask 077
here=$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")
exec /usr/bin/python3 "$here/manager.py" "$@"
