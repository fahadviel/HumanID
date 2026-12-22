#!/bin/bash
# Local read-only macOS diagnostic; no changes to FileVault or enrollment.
set -euo pipefail
if [[ "$(uname -s)" != Darwin ]]; then
  echo "Run on macOS" >&2; exit 2
fi
echo 'Operating system:'
sw_vers
echo 'FileVault status:'
fdesetup status
echo 'MDM enrollment:'
profiles status -type enrollment
echo 'Available storage:'
df -h /
