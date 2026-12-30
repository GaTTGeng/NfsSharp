#!/usr/bin/env bash
set -euo pipefail

results=${1:?expected a new directory for the NFSv4.1 results}
mode=${2:-}
case "$mode" in
    ganesha-mem)
        backend=GaneshaMem
        label='NFSv4.1 Ganesha MEM protocol smoke tests'
        file_test='GaneshaMemExercisesWriteAndNamespaceProtocol'
        ;;
    linux-kernel)
        backend=LinuxKernel
        label='NFSv4.1 Linux kernel file and metadata tests'
        file_test='LinuxFilesystemReadsWrittenBytesBeforeAndAfterRename'
        ;;
    ganesha-vfs)
        backend=GaneshaVfs
        label='NFSv4.1 Ganesha VFS filesystem and metadata tests'
        file_test='GaneshaVfsFilesystemReadsWrittenBytesBeforeAndAfterRename'
        ;;
    kernel-reliability)
        label='NFSv4.1 Linux permissions and restart'
        ;;
    *) echo "Specify ganesha-mem, ganesha-vfs, linux-kernel, or kernel-reliability." >&2; exit 1 ;;
esac
if [[ "$mode" == kernel-reliability ]]; then
    export NFSSHARP_RUN_NFSV41_KERNEL_RELIABILITY=1
    filter='Category=NfsV41KernelReliability'
    expected=(
        'NfsSharp.Tests.NfsV41KernelReliabilityTests.FileModeDeniesAnotherUnprivilegedIdentity'
        'NfsSharp.Tests.NfsV41KernelReliabilityTests.NewSessionReadsCommittedDataAfterRestartWithoutReusingTheOldSession'
    )
else
    export NFSSHARP_RUN_NFSV41_INTEGRATION=1
    filter="Category=NfsV41Integration&(Backend=Shared|Backend=$backend)"
    expected=(
        'NfsSharp.Tests.NfsV41IntegrationTests.ReadsMetadataAcrossMissingNameThenReleasesSessionAndClient'
        'NfsSharp.Tests.NfsV41IntegrationTests.PublicDirectSessionReadsAttributesAndDirectoryWithoutFallingBack'
        "NfsSharp.Tests.NfsV41IntegrationTests.$file_test"
    )
    if [[ "$mode" == linux-kernel || "$mode" == ganesha-vfs ]]; then
        expected+=("NfsSharp.Tests.NfsV41IntegrationTests.${backend}ReadsLiteralSymlinkBytesAcrossRename")
    fi
fi
cd "$(dirname "$0")/../../.."
mkdir -p -- "$results"
results=$(realpath -- "$results")
if [[ -e "$results/nfsv41.trx" || -L "$results/nfsv41.trx" ]]; then
    echo "Refusing to reuse existing NFSv4.1 test results." >&2
    exit 1
fi

status=0
dotnet test tests/NfsSharp.Tests/NfsSharp.Tests.csproj \
    --configuration Release --filter "$filter" \
    --logger 'trx;LogFileName=nfsv41.trx' --results-directory "$results" \
    2>&1 | tee "$results/test.log" || status=$?
python3 tests/integration/require-trx.py "$label" "$results/nfsv41.trx" "${expected[@]}" \
    | tee "$results/summary.txt"
exit "$status"
