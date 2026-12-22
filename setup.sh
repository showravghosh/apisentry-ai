#!/bin/bash
set -e
cd "$(dirname "$0")"
PY=""
for c in python3.13 python3.12 python3; do command -v $c >/dev/null && { PY=$c; break; }; done
[ -n "$PY" ] || { echo "Python 3 not found"; exit 1; }
echo "Installing APISentry with $($PY --version) and the package versions in environment/ ..."
for v in test-api gateway traffic-generator; do
  $PY -m venv $v/venv
  $v/venv/bin/pip install --quiet --upgrade pip
  $v/venv/bin/pip install --quiet -r environment/requirements_live_$v.txt
  echo "  $v ready"
done
echo "Setup complete. Now run: ./run.sh"
