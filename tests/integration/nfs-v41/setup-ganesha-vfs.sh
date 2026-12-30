#!/usr/bin/env bash
set -euo pipefail

if [[ "${GITHUB_ACTIONS:-}" != true || "${RUNNER_ENVIRONMENT:-}" != github-hosted || "$EUID" != 0 ]]; then
    echo "The Ganesha VFS fixture needs a fresh GitHub-hosted runner and root." >&2
    exit 1
fi

readonly profile=${1:-v41}
case "$profile" in
    v41|v42) ;;
    *) echo "Unknown Ganesha VFS fixture: $profile" >&2; exit 1 ;;
esac
readonly root="/srv/nfssharp-$profile-vfs"
readonly state="/run/nfssharp-$profile-vfs"
readonly unit="nfssharp-$profile-vfs"
readonly ubuntu_sources=/etc/apt/sources.list.d/ubuntu.sources
readonly config="$(realpath -- "$(dirname "$0")/../nfs-$profile/ganesha-vfs.conf")"

for path in "$root" "$state" /run/systemd/system/nfs-ganesha.service; do
    if [[ -e "$path" || -L "$path" ]]; then
        echo "Refusing to replace $path." >&2
        exit 1
    fi
done
if systemctl is-active --quiet nfs-ganesha.service ||
   systemctl is-active --quiet nfs-server.service ||
   [[ -n "$(ss -Hltn 'sport = :2049')" ]]; then
    echo "Refusing to start the fixture over an existing NFS server." >&2
    exit 1
fi
if [[ "$(findmnt --noheadings --first-only --output FSTYPE --target /srv)" != ext4 ]]; then
    echo "The Ganesha VFS fixture requires the hosted runner's ext4 filesystem." >&2
    exit 1
fi
[[ -f "$ubuntu_sources" ]]

export DEBIAN_FRONTEND=noninteractive
apt_ubuntu() {
    apt-get -o "Dir::Etc::sourcelist=$ubuntu_sources" -o 'Dir::Etc::sourceparts=-' \
        -o 'APT::Get::List-Cleanup=0' -o 'Acquire::Retries=3' "$@"
}

# Suppress the package's default daemon; only the isolated loopback configuration may start.
systemctl mask --runtime nfs-ganesha.service
apt_ubuntu update
apt_ubuntu install --yes --no-install-recommends nfs-ganesha nfs-ganesha-vfs rpcbind

install -d -m 0755 -- "$root/export"
if [[ "$profile" == v42 ]]; then
    printf '%s\n' 'read-only access fixture' > "$root/export/readonly-access.txt"
    chmod 0444 -- "$root/export/readonly-access.txt"
    ln -s -- '../absent/literal.txt' "$root/export/literal-target"
fi
install -d -m 0755 -o 2001 -g 2001 -- "$root/writable"
if [[ "$profile" == v41 ]]; then
    install -d -m 0755 -o 2001 -g 2001 -- "$root/writable/readlink-fixture"
    ln -s -- '../absent/./literal.txt' "$root/writable/readlink-fixture/alias"
    touch -- "$root/writable/readlink-fixture/regular"
fi
install -d -m 0700 -- "$state/recovery"
systemd-run --unit "$unit" --property RuntimeMaxSec=720s \
    "$(command -v ganesha.nfsd)" -F -f "$config" -L "$state/ganesha.log" -p "$state/nfs.pid"

for attempt in {1..40}; do
    if rpcinfo -n 2049 -t 127.0.0.1 100003 4 >/dev/null 2>&1; then
        break
    fi
    sleep 1
done
systemctl is-active "$unit.service"
tcp="$(ss -Hltn 'sport = :2049' | awk '{print $4}')"
udp="$(ss -Hlun 'sport = :2049' | awk '{print $4}')"
printf 'NFS TCP address: %s\nNFS UDP address: %s\n' "$tcp" "${udp:-none}"
case "$tcp" in
    127.0.0.1:2049|'[::ffff:127.0.0.1]:2049'|::ffff:127.0.0.1:2049) ;;
    *) echo "Expected only the IPv4 loopback NFS listener." >&2; exit 1 ;;
esac
if [[ -n "$udp" ]]; then
    echo "The Ganesha VFS fixture must not listen for UDP NFS." >&2
    exit 1
fi
rpcinfo -n 2049 -t 127.0.0.1 100003 4
dpkg-query --show nfs-ganesha nfs-ganesha-vfs rpcbind
findmnt --noheadings --first-only --output FSTYPE --target "$root"
