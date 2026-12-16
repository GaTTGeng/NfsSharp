#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../../.."
fixture="$PWD/tests/integration/nfs-server"
mkdir -p TestResults/NfsV40Integration
results=$(mktemp -d "$PWD/TestResults/NfsV40Integration/run-XXXXXXXX")
echo "NFSv4.0 evidence: $results"

docker build --iidfile "$results/image-id.txt" "$fixture" 2>&1 | tee "$results/build.log"
id=$(docker create -p 127.0.0.1:2049:2049/tcp \
    --mount "type=bind,source=$fixture/ganesha-v40.conf,target=/etc/ganesha/ganesha.conf,readonly" \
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

# Probe only this container, never an existing export on the host.
for attempt in {1..30}; do
    if docker exec "$id" rpcinfo -n 2049 -t 127.0.0.1 100003 4 >/dev/null 2>&1; then
        break
    fi
    sleep 1
done
docker exec "$id" rpcinfo -n 2049 -t 127.0.0.1 100003 4 | tee "$results/rpcinfo.txt"

bash tests/integration/nfs-v40/run-tests.sh "$results"
