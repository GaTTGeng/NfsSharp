#!/usr/bin/env bash
set -euo pipefail

readonly marker=/srv/nfssharp-v40-kernel/.nfssharp-fixture
readonly fixture_id='NfsSharp disposable Linux kernel NFSv4.0 fixture'
if [[ "${GITHUB_ACTIONS:-}" != true || "${RUNNER_ENVIRONMENT:-}" != github-hosted || "$EUID" != 0 ]]; then
    echo "Refusing to restart NFS outside the disposable GitHub-hosted fixture." >&2
    exit 1
fi
if [[ ! -f "$marker" || -L "$marker" || -L "$(dirname "$marker")" || "$(cat "$marker")" != "$fixture_id" ]]; then
    echo "Refusing to restart NFS without the disposable fixture marker." >&2
    exit 1
fi

systemctl is-active --quiet nfs-server.service
bash "$(dirname "$0")/wait-kernel-ready.sh"
systemctl restart nfs-server.service
bash "$(dirname "$0")/wait-kernel-ready.sh"
