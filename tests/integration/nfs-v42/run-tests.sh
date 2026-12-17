#!/usr/bin/env bash
set -euo pipefail

[[ "$#" == 1 ]] || { echo "Usage: $0 <test-results-directory>" >&2; exit 2; }
readonly results="$1"
if [[ "${GITHUB_ACTIONS:-}" != true || "${RUNNER_ENVIRONMENT:-}" != github-hosted ]]; then
    echo "NFSv4.2 requires a disposable GitHub-hosted fixture." >&2
    exit 1
fi
mkdir -p -- "$results"
export NFSSHARP_RUN_NFSV42_INTEGRATION=1
dotnet test tests/NfsSharp.Tests/NfsSharp.Tests.csproj -c Release \
    --filter 'Category=NfsV42Integration' --logger 'trx;LogFileName=nfs-v42.trx' \
    --results-directory "$results" 2>&1 | tee "$results/test-console.log"
python3 tests/integration/require-trx.py 'NFSv4.2 direct profile and session evidence' "$results/nfs-v42.trx" \
    NfsSharp.Tests.NfsV42IntegrationTests.PublicV42ListsRenamesAndReadsWithoutLegacyOptIn \
    NfsSharp.Tests.NfsV42IntegrationTests.QueriesReadOnlyAccessAndReadsLiteralDanglingSymlink \
    NfsSharp.Tests.NfsV42IntegrationTests.ReadsOptionalAttributePresenceWithoutRequestingSecurityLabels \
    NfsSharp.Tests.NfsV42IntegrationTests.PreservesFileIdentityAndBytesAfterRemovingHardLinkAlias \
    NfsSharp.Tests.NfsV42IntegrationTests.SetsFileSizeAndReadsTruncatedAndZeroExtendedData \
    NfsSharp.Tests.NfsV42IntegrationTests.ObservesCompetingLockDenialAndVerifiedRelease \
    NfsSharp.Tests.NfsV42IntegrationTests.CreatesLiteralDanglingSymlinkAndRemovesOnlyItsName \
    NfsSharp.Tests.NfsV42IntegrationTests.ReadsMetadataOnMinorTwoAndReleasesTheSession \
    NfsSharp.Tests.NfsV42IntegrationTests.TheIsolatedFixtureRejectsMinorOne \
    NfsSharp.Tests.NfsV42IntegrationTests.VerifiesSpaceReservationAndSparseExtentReadback \
    NfsSharp.Tests.NfsV42IntegrationTests.ReportsReadPlusAndIoAdviceResultsOnTheNamedBackend \
    NfsSharp.Tests.NfsV42IntegrationTests.CopiesExactRangeOnLinuxAndPreservesUnavailableStatusOnGanesha | tee "$results/summary.txt"
