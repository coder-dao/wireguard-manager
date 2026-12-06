#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
bash -n wireguard-manager.sh
python3 -m py_compile manager.py
python3 -m unittest discover -s tests -p 'test_*.py' -v
