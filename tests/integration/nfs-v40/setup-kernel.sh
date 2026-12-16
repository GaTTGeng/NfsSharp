#!/usr/bin/env bash
set -euo pipefail

readonly profile=${1:-v40}
vers3=n
pnfs_option=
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
    v42-session|v42-reflink)
        fixture=v42
        mode=rw
        squash=root_squash
        v40=n
        v41=n
        v42=y
        minor=2
        ;;
    v42-flex-read)
        fixture=v42-flex-read
        mode=ro
        squash=root_squash
        v40=n
        v41=n
        v42=y
        minor=2
        vers3=y
        pnfs_option=,pnfs
        ;;
    *)
        echo "Unknown kernel NFS fixture: $profile" >&2
        exit 1
        ;;
esac

if [[ "$profile" == v42-reflink ]]; then
    fixture=v42-reflink
fi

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

if [[ "$profile" == v42-flex-read ]]; then
    # Verify the running kernel before starting this read-only Flex Files fixture.
    release="$(uname -r)"
    config_flag='^CONFIG_NFSD_FLEXFILELAYOUT=[ym]$'
    if [[ -r "/boot/config-$release" ]]; then
        grep -Eq "$config_flag" "/boot/config-$release"
    elif [[ -r /proc/config.gz ]] && command -v zgrep >/dev/null; then
        zgrep -Eq "$config_flag" /proc/config.gz
    else
        echo "Cannot verify the running kernel's Flex Files layout configuration." >&2
        exit 1
    fi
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

if [[ "$profile" == v42-reflink ]]; then
    # Keep the backing image separate from the NFS export. The private
    # directory is also the proof of ownership used by fixture cleanup.
    readonly state=/run/nfssharp-v42-reflink
    if [[ -e "$state" || -L "$state" ]]; then
        echo "Refusing to replace $state." >&2
        exit 1
    fi
    mkdir -m 0700 -- "$state"
    image="$(mktemp "$state/image.XXXXXXXX")"
    readonly image
    [[ -f "$image" && ! -L "$image" && "$(stat -c '%u:%h' -- "$image")" == 0:1 ]]
    printf '%s\n' "$image" > "$state/image-path"
    truncate --size=512M -- "$image"
    apt_ubuntu update
    apt_ubuntu install --yes --no-install-recommends xfsprogs
    # mkfs receives only the regular file created above, never a device.
    mkfs.xfs -m reflink=1 -d file=1,size=512m -- "$image"
    mkdir -m 0755 -- "$export_root"
    mount -t xfs -o loop,nodev,nosuid,noexec -- "$image" "$export_root"
    findmnt --mountpoint "$export_root" --output TARGET,SOURCE,FSTYPE,OPTIONS
    xfs_info "$export_root" | tee "$state/xfs-info"
    grep -Eq 'reflink=1([[:space:]]|$)' "$state/xfs-info"
    # Require actual clone support rather than just the superblock flag.
    printf '%s\n' 'fixture reflink check' > "$export_root/.reflink-source"
    cp --reflink=always -- "$export_root/.reflink-source" "$export_root/.reflink-destination"
    cmp -- "$export_root/.reflink-source" "$export_root/.reflink-destination"
    rm -- "$export_root/.reflink-source" "$export_root/.reflink-destination"
fi

# Install the fixture configuration before package installation can start nfsd.
install -d -m 0755 -- "$export_root/export" /etc/exports.d /etc/nfs.conf.d
printf '%s\n' "NfsSharp disposable Linux kernel NFSv4.$minor fixture" > "$export_root/.nfssharp-fixture"
if [[ "$profile" == v42-session || "$profile" == v42-reflink ]]; then
    printf '%s\n' 'read-only access fixture' > "$export_root/export/readonly-access.txt"
    chmod 0444 -- "$export_root/export/readonly-access.txt"
    ln -s -- '../absent/literal.txt' "$export_root/export/literal-target"
fi
if [[ "$profile" == v42-flex-read ]]; then
    # Linux nominates the inode UID plus one for the read-only DS mapping.
    # These are fixture identities only: MDS 2001:2001 and DS 2002:2001.
    readonly seed="$export_root/export/flex-read.seed"
    printf 'NfsSharp Flex Files read-only seed v1\n\000\001\177\200\377\n' > "$seed"
    chown 2001:2001 -- "$seed"
    chmod 0440 -- "$seed"
    [[ -f "$seed" && ! -L "$seed" && "$(stat -c '%u:%g:%a:%h' -- "$seed")" == 2001:2001:440:1 ]]
    sha256sum -- "$seed"
fi
printf '%s\n' "$export_root 127.0.0.1($mode,sync,fsid=0,sec=sys,insecure,no_subtree_check,$squash$pnfs_option)" > "$export_config"
if [[ "$profile" != v40 && "$profile" != v42-flex-read ]]; then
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
vers3 = $vers3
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
if [[ "$profile" == v42-reflink ]]; then
    uname -r
    dpkg-query --show nfs-kernel-server xfsprogs
fi
