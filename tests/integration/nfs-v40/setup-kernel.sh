#!/usr/bin/env bash
set -euo pipefail

readonly profile=${1:-v40}
case "$profile" in
    v40)
        fixture=v40
        mode=rw
        squash=no_root_squash
        v40=y
        v41=n
        v42=n
        minor=0
        ;;
    v41-metadata)
        fixture=v41
        mode=rw
        squash=root_squash
        v40=n
        v41=y
        v42=n
        minor=1
        ;;
    v42-session)
        fixture=v42
        mode=rw
        squash=root_squash
        v40=n
        v41=n
        v42=y
        minor=2
        ;;
    *)
        echo "Unknown kernel NFS fixture: $profile" >&2
        exit 1
        ;;
esac

readonly export_root="/srv/nfssharp-$fixture-kernel"
readonly export_config="/etc/exports.d/nfssharp-$fixture.exports"
readonly server_config="/etc/nfs.conf.d/nfssharp-$fixture.conf"
readonly ubuntu_sources=/etc/apt/sources.list.d/ubuntu.sources

# This fixture installs packages and starts the host nfsd. Never run it on a shared runner.
if [[ "${GITHUB_ACTIONS:-}" != true || "${RUNNER_ENVIRONMENT:-}" != github-hosted || "$EUID" != 0 ]]; then
    echo "The Linux kernel NFS fixture needs a fresh GitHub-hosted runner and root." >&2
    exit 1
fi
for path in "$export_root" "$export_config" "$server_config"; do
    if [[ -e "$path" || -L "$path" ]]; then
        echo "Refusing to replace $path." >&2
        exit 1
    fi
done
if systemctl is-active --quiet nfs-server.service || [[ -n "$(ss -Hltn 'sport = :2049')" ]]; then
    echo "Refusing to start the fixture over an existing NFS server." >&2
    exit 1
fi

if [[ ! -f "$ubuntu_sources" ]]; then
    echo "The Ubuntu fixture apt source list is missing: $ubuntu_sources" >&2
    exit 1
fi
export DEBIAN_FRONTEND=noninteractive
apt_ubuntu() {
    apt-get -o "Dir::Etc::sourcelist=$ubuntu_sources" -o 'Dir::Etc::sourceparts=-' \
        -o 'APT::Get::List-Cleanup=0' -o 'Acquire::Retries=3' "$@"
}

# Install the fixture configuration before package installation can start nfsd.
install -d -m 0755 -- "$export_root/export" /etc/exports.d /etc/nfs.conf.d
printf '%s\n' "NfsSharp disposable Linux kernel NFSv4.$minor fixture" > "$export_root/.nfssharp-fixture"
printf '%s\n' "$export_root 127.0.0.1($mode,sync,fsid=0,sec=sys,insecure,no_subtree_check,$squash)" > "$export_config"
if [[ "$profile" != v40 ]]; then
    # The nfsd pseudo-root and its directories share one filesystem. Keep the
    # metadata directory root-owned, and allow writes only in the fixture user's directory.
    install -d -m 0755 -o 2001 -g 2001 -- "$export_root/writable"
fi
cat > "$server_config" <<NFS_CONFIGURATION
[nfsd]
host = 127.0.0.1
port = 2049
tcp = y
udp = n
vers2 = n
vers3 = n
vers4 = y
vers4.0 = $v40
vers4.1 = $v41
vers4.2 = $v42
grace-time = 10
NFS_CONFIGURATION

apt_ubuntu update
apt_ubuntu install --yes --no-install-recommends nfs-kernel-server rpcbind
exportfs -ra
systemctl restart nfs-server.service

bash "$(dirname "$0")/wait-kernel-ready.sh" "$profile"
