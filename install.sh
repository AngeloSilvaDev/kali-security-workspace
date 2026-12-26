#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
if [[ "${1:-}" == "--check" ]]; then
  python3 -c 'import fastapi,uvicorn,defusedxml,httpx,weasyprint,yara,cryptography; print("Python dependencies OK")'
  for bin in nmap tshark tcpdump capinfos exiftool whatweb sslscan binwalk readelf objdump nm size sha384sum bwrap prlimit; do
    command -v "$bin" >/dev/null || { echo "Missing native tool: $bin"; exit 1; }
  done
  echo "Required native tools detected; ClamAV is optional."
  exit 0
fi
if [[ $# -ne 0 ]]; then echo "Usage: ./install.sh [--check]"; exit 2; fi
python3 -m venv --system-site-packages .venv
.venv/bin/python -m pip install -r requirements.txt
echo "Start: .venv/bin/python -m workspace"
