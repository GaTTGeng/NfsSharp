#!/usr/bin/env bash
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || exit 1
results="${1:?expected results directory}"
mkdir -p -- "$results"
export KRB5_CONFIG=/run/nfssharp-v42-kerberos/krb5.conf
export KRB5CCNAME=FILE:/run/nfssharp-v42-kerberos/client/krb5cc_active
export NFSSHARP_RUN_NFSV42_KERBEROS=1
dotnet test tests/NfsSharp.Tests/NfsSharp.Tests.csproj -c Release \
    --filter 'Category=NfsV42Kerberos' --logger 'trx;LogFileName=nfs-v42-kerberos.trx' \
    --results-directory "$results" 2>&1 | tee "$results/test-console.log"
python3 tests/integration/require-trx.py 'Linux NFSv4.2 Kerberos' "$results/nfs-v42-kerberos.trx" \
    NfsSharp.Tests.NfsV42KerberosIntegrationTests.Krb5WritesCommitsAndReads \
    NfsSharp.Tests.NfsV42KerberosIntegrationTests.Krb5iConfirmsSecInfoAndReadsCommittedBytes \
    NfsSharp.Tests.NfsV42KerberosIntegrationTests.AuthSysCannotReadKerberosExport | tee "$results/summary.txt"
