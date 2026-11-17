#!/usr/bin/env bash
set -euo pipefail
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
# The authorized stage supervisor keeps WSL alive and pauses this entire group.
# No setsid/background daemon: all namespace processes retain the stage group.
exec python3 -B "$script_dir/linux_namespace_lab.py" run "$@"
