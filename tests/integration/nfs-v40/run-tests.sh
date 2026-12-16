#!/usr/bin/env bash
set -euo pipefail

results=${1:?expected a new directory for the NFSv4.0 results}
suite=${2:-integration}
export NFSSHARP_RUN_NFSV40_INTEGRATION=1
category=NfsV40Integration
case "$suite" in
    integration) ;;
    kernel-integration)
        export NFSSHARP_RUN_NFSV40_KERNEL_PERMISSIONS=1
        category='NfsV40Integration|Category=NfsV40KernelPermissions'
        ;;
    kernel-restart)
        export NFSSHARP_RUN_NFSV40_KERNEL_RESTART=1
        category=NfsV40KernelRestart
        ;;
    *)
        echo "Unknown NFSv4.0 suite: $suite" >&2
        exit 1
        ;;
esac
cd "$(dirname "$0")/../../.."
mkdir -p -- "$results"
if [[ -e "$results/nfsv40.trx" || -L "$results/nfsv40.trx" ]]; then
    echo "Refusing to reuse existing NFSv4.0 test results." >&2
    exit 1
fi
results=$(realpath -- "$results")

status=0
dotnet test tests/NfsSharp.Tests/NfsSharp.Tests.csproj \
    --configuration Release --filter "Category=$category" \
    --logger 'trx;LogFileName=nfsv40.trx' --results-directory "$results" \
    2>&1 | tee "$results/test.log" || status=$?
python3 tests/integration/nfs-v40/verify-results.py "$results/nfsv40.trx" "$suite" | tee "$results/summary.txt"
exit "$status"
