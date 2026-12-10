#!/usr/bin/env bash
# FH Network - Linux Agent V1.0
# Local read-only device and network monitor.
# No remote connection, upload, or system configuration changes.

set -euo pipefail

OUTPUT_DIR="${HOME}/FH-Network"
mkdir -p "$OUTPUT_DIR"
export FH_OUTPUT_DIR="$OUTPUT_DIR"

if ! command -v python3 >/dev/null 2>&1; then
  echo "FH Linux Agent requires Python 3, which is commonly available on Ubuntu and Debian."
  exit 1
fi

python3 - <<'PY'
import json
import os
import pathlib
import socket
import subprocess

home_dir = pathlib.Path(os.environ["FH_OUTPUT_DIR"])
device = socket.gethostname()

os_info = "Linux"
try:
    for line in pathlib.Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
        if line.startswith("PRETTY_NAME="):
            os_info = line.split("=", 1)[1].strip().strip('"')
            break
except OSError:
    pass

ram_gb = None
try:
    for line in pathlib.Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemTotal:"):
            ram_gb = round(int(line.split()[1]) / 1048576, 2)
            break
except (OSError, ValueError, IndexError):
    pass

network = []
try:
    result = subprocess.run(
        ["ip", "-brief", "address"],
        check=False, capture_output=True, text=True, timeout=5
    )
    if result.returncode == 0:
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                name, status = parts[0], parts[1]
                addresses = [item for item in parts[2:] if "." in item and "/" in item]
                network.append({
                    "Name": name,
                    "Status": status,
                    "IPv4": addresses
                })
except (OSError, subprocess.TimeoutExpired):
    pass

report = {
    "Agent": "FH Linux Agent",
    "Version": "1.0",
    "Device": device,
    "OperatingSystem": os_info,
    "RAM_GB": ram_gb,
    "Network": network,
    "Status": "LOCAL",
    "Mode": "READ_ONLY"
}

output_file = home_dir / "device-status.json"
output_file.write_text(
    json.dumps(report, ensure_ascii=False, indent=2) + "\n",
    encoding="utf-8"
)
print("FH Linux Agent V1.0 - local report created")
print(f"Device: {device}")
print(f"Operating system: {os_info}")
print(f"RAM (GB): {ram_gb if ram_gb is not None else 'Unavailable'}")
print(f"Network interfaces: {len(network)}")
print(f"Report: {output_file}")
print("No data was sent to the cloud.")
PY
