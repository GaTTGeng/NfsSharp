#!/usr/bin/env bash
set -euo pipefail

[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && "$EUID" == 0 ]]
readonly state=/run/nfssharp-v42-reflink
readonly root=/srv/nfssharp-v42-reflink-kernel
readonly config=/etc/nfs.conf.d/nfssharp-v42-reflink.conf
readonly exports=/etc/exports.d/nfssharp-v42-reflink.exports

if [[ ! -e "$state" && ! -L "$state" ]]; then
    exit 0
fi
[[ -d "$state" && ! -L "$state" && "$(stat -c '%u:%a' -- "$state")" == 0:700 ]]
[[ -f "$state/image-path" && ! -L "$state/image-path" ]]
IFS= read -r image < "$state/image-path"
[[ "$image" =~ ^/run/nfssharp-v42-reflink/image\.[A-Za-z0-9]{8}$ ]]
[[ -f "$image" && ! -L "$image" && "$(stat -c '%u:%h' -- "$image")" == 0:1 ]]

if mountpoint -q -- "$root"; then
    [[ ! -L "$root" ]]
    loop="$(findmnt -nr -o SOURCE --mountpoint "$root")"
    [[ "$loop" =~ ^/dev/loop[0-9]+$ ]]
    [[ "$(findmnt -nr -o FSTYPE --mountpoint "$root")" == xfs ]]
    [[ "$(losetup --list --noheadings --raw --output BACK-FILE -- "$loop")" == "$image" ]]
    if [[ -f "$config" && ! -L "$config" && -f "$exports" && ! -L "$exports" ]]; then
        grep -Fxq -- 'vers4.2 = y' "$config"
        grep -Fq -- "$root 127.0.0.1(" "$exports"
        systemctl stop nfs-server.service
        exportfs -u "127.0.0.1:$root" || true
        rm -- "$config" "$exports"
    fi
    umount -- "$root"
fi
# mount -o loop owns an autoclearing loop device. Never detach an arbitrary device.
[[ -z "$(losetup --associated "$image")" ]]
rm -- "$image" "$state/image-path"
rm -f -- "$state/xfs-info"
rmdir -- "$state"
if [[ -d "$root" && ! -L "$root" ]]; then
    rmdir -- "$root"
fi
