#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../../.."
fixture="$PWD/tests/integration/nfs-server"
mkdir -p TestResults/NfsV41MetadataIntegration
results=$(mktemp -d "$PWD/TestResults/NfsV41MetadataIntegration/run-XXXXXXXX")
echo "NFSv4.1 internal metadata evidence: $results"

docker build --iidfile "$results/image-id.txt" "$fixture" 2>&1 | tee "$results/build.log"
id=$(docker create -p 127.0.0.1:20491:20491/tcp \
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
    if docker exec "$id" rpcinfo -n 20491 -t 127.0.0.1 100003 4 >/dev/null 2>&1; then
        break
    fi
    sleep 1
done
docker exec "$id" rpcinfo -n 20491 -t 127.0.0.1 100003 4 | tee "$results/rpcinfo.txt"

status=0
NFSSHARP_RUN_NFSV41_INTEGRATION=1 dotnet test tests/NfsSharp.Tests/NfsSharp.Tests.csproj \
    --configuration Release --filter "Category=NfsV41Integration" \
    --logger 'trx;LogFileName=nfsv41.trx' --results-directory "$results" \
    2>&1 | tee "$results/test.log" || status=$?
python3 tests/integration/require-trx.py 'NFSv4.1 internal metadata' "$results/nfsv41.trx" \
    'NfsSharp.Tests.NfsV41IntegrationTests.GaneshaMem_ReadsMetadataAcrossMissingNameThenReleasesSessionAndClient' \
    | tee "$results/summary.txt"
exit "$status"
