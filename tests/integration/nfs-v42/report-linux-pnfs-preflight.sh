#!/usr/bin/env bash
set -euo pipefail

[[ "$#" == 1 ]] || { echo "Usage: $0 <fixture-evidence-directory>" >&2; exit 2; }
if [[ "${GITHUB_ACTIONS:-}" != true || "${RUNNER_ENVIRONMENT:-}" != github-hosted ||
      "${NFSSHARP_NFSV42_BACKEND:-}" != linux-kernel || "$(uname -s)" != Linux ]]; then
    echo "The pNFS capability inventory is for the disposable hosted Linux fixture only." >&2
    exit 1
fi

readonly results="$1"
readonly version="$(uname -r)"
readonly fixture_root=/srv/nfssharp-v42-kernel
readonly export_config=/etc/exports.d/nfssharp-v42.exports
readonly server_config=/etc/nfs.conf.d/nfssharp-v42.conf
mkdir -p -- "$results"

report_kernel_config() {
    local source=unavailable flexfiles=unavailable
    local -a flags
    flags=(awk '
        /^CONFIG_NFSD_FLEXFILELAYOUT=(y|m)$/ { result = substr($0, length($0)) }
        /^# CONFIG_NFSD_FLEXFILELAYOUT is not set$/ { result = "n" }
        END { print (result == "" ? "not-listed" : result) }
    ')
    if [[ -r /proc/config.gz ]] && command -v gzip >/dev/null &&
        flexfiles="$(gzip -cd /proc/config.gz | "${flags[@]}")"; then
        source=/proc/config.gz
    elif [[ -r "/boot/config-$version" ]] && flexfiles="$("${flags[@]}" "/boot/config-$version")"; then
        source="/boot/config-$version"
    else
        flexfiles=unavailable
    fi
    printf 'kernel_release=%s\nkernel_config_source=%s\nCONFIG_NFSD_FLEXFILELAYOUT=%s\n' "$version" "$source" "$flexfiles"
}

report_fixture() {
    local versions=unavailable mdsv42=unknown dsv3=unknown loopback=unknown pnfs=unknown fs=unavailable
    if [[ -r /proc/fs/nfsd/versions ]] && read -r versions </proc/fs/nfsd/versions; then
        mdsv42=no
        dsv3=no
        if [[ " $versions " == *" +4.2 "* ]]; then mdsv42=yes; fi
        if [[ " $versions " == *" +3 "* ]]; then dsv3=yes; fi
    fi
    if [[ -r "$server_config" && ! -L "$server_config" ]]; then
        loopback=no
        if grep -Exq '[[:space:]]*host[[:space:]]*=[[:space:]]*127\.0\.0\.1[[:space:]]*' "$server_config"; then
            loopback=yes
        fi
    fi
    if [[ -r "$export_config" && ! -L "$export_config" ]]; then
        pnfs=no
        if grep -Eq '[(,]pnfs([,)]|$)' "$export_config"; then pnfs=yes; fi
    fi
    if [[ -d "$fixture_root/export" ]] && command -v findmnt >/dev/null; then
        fs="$(findmnt --target "$fixture_root/export" --noheadings --output FSTYPE)" || fs=unavailable
    fi
    printf 'nfsd_versions=%s\nv42_mds_protocol_enabled=%s\nv3_data_protocol_enabled=%s\n' "$versions" "$mdsv42" "$dsv3"
    printf 'fixture_loopback_configured=%s\nfixture_pnfs_export_option=%s\nfixture_filesystem=%s\n' "$loopback" "$pnfs" "$fs"
}

{
    echo 'PNFS_PREFLIGHT_ONLY: no storage server was contacted and no pNFS operation was issued.'
    report_kernel_config
    report_fixture
    echo 'Not verified: MDS role, negotiated layout, device mapping, data-server read, or recall/return.'
} | tee "$results/pnfs-preflight.txt"
