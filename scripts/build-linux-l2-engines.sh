#!/bin/sh
# Run one stage through the L1 detached stage runner, after its host resource
# preflight. This entry point does not start a watcher, daemon, or network agent.
# The runner owns pause-file STOP/CONT and the single-heavy-stage policy.
set -eu

case "${1:-}" in
    prepare|hysteria-1|hysteria-2|xray-1|xray-2|awg-1|awg-2|finalize) ;;
    *) printf '%s\n' 'usage: build-linux-l2-engines.sh prepare|hysteria-1|hysteria-2|xray-1|xray-2|awg-1|awg-2|finalize [--source /opt/devour-src] [--root /opt/devour-l2/engines] [--snapshot-manifest /opt/devour-l2/source-initial.sha256] [--jobs 1..6]' >&2; exit 2 ;;
esac
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec python3 -B "$script_dir/linux-l2-engine-receipts.py" "$@"
