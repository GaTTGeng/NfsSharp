#!/usr/bin/env bash
set -euo pipefail

readonly profile=${1:-v40}
case "$profile" in
    v40) fixture=v40; version=4.0 ;;
    v41-metadata) fixture=v41; version=4.1 ;;
    *) echo "Unknown kernel NFS fixture: $profile" >&2; exit 1 ;;
esac
readonly marker="/srv/nfssharp-$fixture-kernel/.nfssharp-fixture"
readonly fixture_id="NfsSharp disposable Linux kernel NFSv$version fixture"
if [[ "${GITHUB_ACTIONS:-}" != true || "${RUNNER_ENVIRONMENT:-}" != github-hosted || "$EUID" != 0 ]]; then
    echo "Refusing to restart NFS outside the disposable GitHub-hosted fixture." >&2
    exit 1
fi
if [[ ! -f "$marker" || -L "$marker" || -L "$(dirname "$marker")" || "$(cat "$marker")" != "$fixture_id" ]]; then
    echo "Refusing to restart NFS without the disposable fixture marker." >&2
    exit 1
fi

systemctl is-active --quiet nfs-server.service
bash "$(dirname "$0")/wait-kernel-ready.sh" "$profile"
systemctl restart nfs-server.service
bash "$(dirname "$0")/wait-kernel-ready.sh" "$profile"
