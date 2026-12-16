#!/usr/bin/env bash
set -euo pipefail

[[ "$#" == 1 ]] || { echo "Usage: $0 <test-results-directory>" >&2; exit 2; }
readonly results="$1"
if [[ "${GITHUB_ACTIONS:-}" != true || "${RUNNER_ENVIRONMENT:-}" != github-hosted ||
      "${NFSSHARP_NFSV42_BACKEND:-}" != linux-kernel || "$(uname -s)" != Linux ]]; then
    echo "NFSv4.2 callback negotiation requires the disposable GitHub-hosted Linux kernel fixture." >&2
    exit 1
fi

mkdir -p -- "$results"
export NFSSHARP_RUN_NFSV42_LINUX_BACKCHANNEL=1
readonly scenario=NfsSharp.Tests.NfsV42LinuxBackchannelTests.ObtainsBackchannelFlagAndReadsMetadataWithoutPathDown
dotnet test tests/NfsSharp.Tests/NfsSharp.Tests.csproj -c Release \
    --filter "FullyQualifiedName=$scenario" --logger 'trx;LogFileName=nfs-v42-linux-backchannel.trx' \
    --results-directory "$results" 2>&1 | tee "$results/test-console.log"
python3 tests/integration/require-trx.py 'NFSv4.2 Linux callback negotiation' \
    "$results/nfs-v42-linux-backchannel.trx" "$scenario" | tee "$results/summary.txt"
