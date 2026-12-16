#!/usr/bin/env bash
set -euo pipefail

readonly export_root=/srv/nfssharp-v40-kernel
readonly export_config=/etc/exports.d/nfssharp-v40.exports
readonly server_config=/etc/nfs.conf.d/nfssharp-v40.conf
readonly ubuntu_sources=/etc/apt/sources.list.d/ubuntu.sources

# This fixture installs packages and starts the host nfsd. Never run it on a shared runner.
if [[ "${GITHUB_ACTIONS:-}" != true || "${RUNNER_ENVIRONMENT:-}" != github-hosted || "$EUID" != 0 ]]; then
    echo "The Linux kernel NFSv4.0 fixture needs a fresh GitHub-hosted runner and root." >&2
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
printf '%s\n' "$export_root 127.0.0.1(rw,sync,fsid=0,sec=sys,insecure,no_subtree_check,no_root_squash)" > "$export_config"
cat > "$server_config" <<'NFS_CONFIGURATION'
[nfsd]
host = 127.0.0.1
port = 2049
tcp = y
udp = n
vers2 = n
vers3 = n
vers4 = y
vers4.0 = y
vers4.1 = n
vers4.2 = n
grace-time = 10
NFS_CONFIGURATION

apt_ubuntu update
apt_ubuntu install --yes --no-install-recommends nfs-kernel-server rpcbind
exportfs -ra
systemctl restart nfs-server.service

# A new Linux server still enters its NFSv4 grace period. Wait for it naturally
# before doing OPENs; this fixture does not exercise reclaim or recovery.
for attempt in {1..45}; do
    if rpcinfo -n 2049 -t 127.0.0.1 100003 4 >/dev/null 2>&1 &&
       [[ "$(cat /proc/fs/nfsd/v4_end_grace 2>/dev/null)" == Y ]]; then
        break
    fi
    sleep 1
done
rpcinfo -n 2049 -t 127.0.0.1 100003 4
[[ "$(cat /proc/fs/nfsd/v4_end_grace)" == Y ]]
versions=" $(cat /proc/fs/nfsd/versions) "
[[ "$versions" == *" +4 "* && "$versions" != *" -4.0 "* &&
   "$versions" != *" +2 "* && "$versions" != *" +3 "* && "$versions" != *" +4.1 "* && "$versions" != *" +4.2 "* ]]
[[ "$(ss -Hltn 'sport = :2049' | awk '{ print $4 }')" == 127.0.0.1:2049 ]]
