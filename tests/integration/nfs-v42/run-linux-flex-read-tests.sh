#!/usr/bin/env bash
set -euo pipefail

[[ "$#" == 1 ]] || { echo "Usage: $0 <test-results-directory>" >&2; exit 2; }
readonly results="$1"
if [[ "${GITHUB_ACTIONS:-}" != true || "${RUNNER_ENVIRONMENT:-}" != github-hosted ||
      "${NFSSHARP_NFSV42_BACKEND:-}" != linux-flex-read || "$(uname -s)" != Linux ]]; then
    echo "The Flex Files read scenario requires the disposable GitHub-hosted Linux fixture." >&2
    exit 1
fi

mkdir -p -- "$results"
readonly root=/srv/nfssharp-v42-flex-read-kernel
readonly seed="$root/export/flex-read.seed"
[[ -d "$root" && ! -L "$root" && -f "$root/.nfssharp-fixture" && ! -L "$root/.nfssharp-fixture" ]]
grep -Fxq 'NfsSharp disposable Linux kernel NFSv4.2 fixture' "$root/.nfssharp-fixture"
[[ -f "$seed" && ! -L "$seed" && "$(stat -c '%u:%g:%a:%h:%s' -- "$seed")" == 2001:2001:440:1:44 ]]
[[ "$(ss -Hltn 'sport = :2049' | awk '{ print $4 }')" == 127.0.0.1:2049 ]]
findmnt --target "$root" --output TARGET,SOURCE,FSTYPE,OPTIONS | tee "$results/backing-filesystem.txt"

export NFSSHARP_RUN_NFSV42_LINUX_FLEX_READ=1
readonly scenario=NfsSharp.Tests.NfsV42LinuxFlexReadTests.ReadsKnownSeedThroughV3DataServerAndReturnsLayout
dotnet test tests/NfsSharp.Tests/NfsSharp.Tests.csproj -c Release \
    --filter "FullyQualifiedName=$scenario" --logger 'trx;LogFileName=nfs-v42-linux-flex-read.trx' \
    --results-directory "$results" 2>&1 | tee "$results/test-console.log"
python3 tests/integration/require-trx.py 'NFSv4.2 Linux Flex Files read' \
    "$results/nfs-v42-linux-flex-read.trx" "$scenario" | tee "$results/summary.txt"
