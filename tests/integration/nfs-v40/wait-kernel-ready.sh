#!/usr/bin/env bash
set -euo pipefail

# Wait for the initial grace period naturally before doing normal OPENs.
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
printf 'Linux kernel NFS versions:%s\n' "$versions"
[[ "$versions" == *" +4 "* && "$versions" != *" +2 "* && "$versions" != *" +3 "* ]]
case "${1:-v40}" in
    v40) [[ "$versions" != *" -4.0 "* && "$versions" != *" +4.1 "* && "$versions" != *" +4.2 "* ]] ;;
    v41-metadata) [[ "$versions" == *" -4.0 "* && "$versions" == *" +4.1 "* && "$versions" != *" +4.2 "* ]] ;;
    v42-session|v42-reflink) [[ "$versions" == *" -4.0 "* && "$versions" != *" +4.1 "* && "$versions" == *" +4.2 "* ]] ;;
    *)
        echo "Unknown kernel NFS fixture: $1" >&2
        exit 1
        ;;
esac
[[ "$(ss -Hltn 'sport = :2049' | awk '{ print $4 }')" == 127.0.0.1:2049 ]]
