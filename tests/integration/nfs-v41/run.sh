#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../../.."
fixture="$PWD/tests/integration/nfs-server"
mkdir -p TestResults/NfsV41MetadataIntegration
results=$(mktemp -d "$PWD/TestResults/NfsV41MetadataIntegration/run-XXXXXXXX")
echo "NFSv4.1 internal metadata evidence: $results"

docker build --iidfile "$results/image-id.txt" "$fixture" 2>&1 | tee "$results/build.log"
id=$(docker create -p 127.0.0.1:2049:2049/tcp \
    --mount "type=bind,source=$fixture/ganesha-v41.conf,target=/etc/ganesha/ganesha.conf,readonly" \
    "$(cat "$results/image-id.txt")")

cleanup() {
    local status=$?
    docker logs "$id" > "$results/nfs-server.log" 2>&1 || status=1
    docker rm --force "$id" >/dev/null || status=1
    exit "$status"
}
trap cleanup EXIT
docker start "$id"
docker exec "$id" dpkg-query --show nfs-ganesha nfs-ganesha-mem rpcbind | tee "$results/server-version.txt"

# The probe runs in the fixture, so an existing host export cannot satisfy readiness.
for attempt in {1..30}; do
    if docker exec "$id" rpcinfo -n 2049 -t 127.0.0.1 100003 4 >/dev/null 2>&1; then
        break
    fi
    sleep 1
done
docker exec "$id" rpcinfo -n 2049 -t 127.0.0.1 100003 4 | tee "$results/rpcinfo.txt"

bash tests/integration/nfs-v41/run-tests.sh "$results" ganesha-mem
