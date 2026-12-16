#!/usr/bin/env bash
set -euo pipefail

results=${1:?expected a new directory for the NFSv4.1 results}
cd "$(dirname "$0")/../../.."
mkdir -p -- "$results"
results=$(realpath -- "$results")
if [[ -e "$results/nfsv41.trx" || -L "$results/nfsv41.trx" ]]; then
    echo "Refusing to reuse existing NFSv4.1 test results." >&2
    exit 1
fi

status=0
NFSSHARP_RUN_NFSV41_INTEGRATION=1 dotnet test tests/NfsSharp.Tests/NfsSharp.Tests.csproj \
    --configuration Release --filter "Category=NfsV41Integration" \
    --logger 'trx;LogFileName=nfsv41.trx' --results-directory "$results" \
    2>&1 | tee "$results/test.log" || status=$?
python3 tests/integration/require-trx.py 'NFSv4.1 experimental direct helpers' "$results/nfsv41.trx" \
    'NfsSharp.Tests.NfsV41IntegrationTests.ReadsMetadataAcrossMissingNameThenReleasesSessionAndClient' \
    'NfsSharp.Tests.NfsV41IntegrationTests.PublicExperimentalSessionReadsAttributesAndDirectoryWithoutFallingBack' \
    'NfsSharp.Tests.NfsV41IntegrationTests.PublicExperimentalSessionCreatesWritesMovesAndRemovesAFile' \
    | tee "$results/summary.txt"
exit "$status"
