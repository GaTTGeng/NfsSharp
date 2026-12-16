#!/usr/bin/env bash
set -euo pipefail

[[ "$#" == 1 ]] || { echo "Usage: $0 <test-results-directory>" >&2; exit 2; }
readonly results="$1"
if [[ "${GITHUB_ACTIONS:-}" != true || "${RUNNER_ENVIRONMENT:-}" != github-hosted ]]; then
    echo "NFSv4.2 reflink requires a disposable GitHub-hosted fixture." >&2
    exit 1
fi
mkdir -p -- "$results"
export NFSSHARP_RUN_NFSV42_REFLINK=1
dotnet test tests/NfsSharp.Tests/NfsSharp.Tests.csproj -c Release \
    --filter 'Category=NfsV42ReflinkIntegration' --logger 'trx;LogFileName=nfs-v42-reflink.trx' \
    --results-directory "$results" 2>&1 | tee "$results/test-console.log"
python3 tests/integration/require-trx.py 'NFSv4.2 XFS reflink' "$results/nfs-v42-reflink.trx" \
    NfsSharp.Tests.NfsV42ReflinkTests.ClonesAnAlignedRangeAndKeepsSourceAndDestinationIndependent \
    | tee "$results/summary.txt"
