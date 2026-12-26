#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
audit_dir=$(mktemp -d)
trap 'rm -rf "$audit_dir"' EXIT
python3 -m venv --system-site-packages "$audit_dir"
"$audit_dir/bin/python" -m pip install --timeout 10 --retries 1 pip-audit==2.10.1
"$audit_dir/bin/pip-audit" --strict --timeout 15 -r requirements.txt "$@"
