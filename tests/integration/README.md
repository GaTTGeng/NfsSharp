# NFS Integration Tests

## NFSv3 fixtures

The integration suite runs the same server-independent assertions against two maintained NFS implementations:

- a repository-owned NFS-Ganesha container with the in-memory FSAL; and
- the Ubuntu 24.04 Linux kernel NFS server, configured directly on an ephemeral CI runner or a dedicated local Ubuntu host.

Both fixtures expose only NFSv3 over TCP and use explicit AUTH_SYS identities. The Ganesha container does not mount an NFS file system on the host. The kernel fixture exports a dedicated local directory and requires root privileges to install and configure the server.

The AUTH_SYS fixtures do not configure Kerberos. Two separate disposable MIT Kerberos fixtures — an isolated NFS-Ganesha container and an Ubuntu 24.04 Linux kernel NFS fixture (`nfs-kernel-server` + `gssproxy`) — exercise the Linux MIT GSSAPI mechanism as described below.

## Experimental NFSv4.0 fixture

These opt-in scenarios use a disposable export. **Do not run against a real export**: the tests create, write, rename and remove their own temporary objects. Use a dedicated host with loopback TCP 2049 free. Do not run the NFSv3 fixture at the same time.

From the repository root on Linux, with Docker, Python 3 and the .NET 10 SDK:

```bash
bash tests/integration/nfs-v40/run.sh
```

The Ganesha CI job runs the same script. It publishes TCP 2049 on loopback, waits for NFSv4 RPC readiness, and writes TRX, counts, package versions and logs under `TestResults/NfsV40Integration/run-*`. It removes the container on exit. A separate Ubuntu 24.04 GitHub-hosted job starts Linux kernel NFS with only v4.0 over loopback TCP and AUTH_SYS, waits for its initial grace period to end, and runs the same tests on its own disposable `/export`. That setup is CI-only and does not run on a local or shared runner.

Both jobs require the shared public-client scenarios in a fresh TRX, including non-root AUTH_SYS read and write permissions. The Linux job also requires the filesystem-backed directory creation permission case. The Ganesha MEM fixture is not a production authorization baseline for file creation. Every included result must pass, and the executed count must match; a skipped, missing or empty run fails.

The existing image pins Ganesha 4.3. The override selects minor version 0, AUTH_SYS and numeric owners. This is an operation check, not a grace-period, delegation or recovery test. The ordinary suite runs the scripted wire peer without Docker.

The GitHub-hosted kernel job also runs an isolated service-restart scenario after the shared operation checks. It writes and commits a file, restarts only that disposable fixture, and waits for the new grace period to end. The old client must fail; a fresh client must read the same file ID and bytes. The additional TRX and summary live under the kernel artifact's `restart/` directory. This is a daemon restart on the same filesystem, not an operating-system reboot, lease reclaim or transparent replay test.

The second scenario uses a 1,024-byte READDIR limit and enough names to require continuation. It then moves a file into a child directory and checks both listings, the file ID and the bytes read back. To inspect the operation results on the disposable server, append `LOG { COMPONENTS { NFS_V4 = FULL_DEBUG; NFSPROTO = DEBUG; } }` to a **temporary copy** of the fixture configuration before startup and mount that copy instead. Check the server log for successful `OP_OPEN_CONFIRM` and the `{PUTFH, READDIR}` continuation as well as the initial READDIR. Keep detailed logs private; they may include filehandles.

## Internal NFSv4.1 metadata fixture

The opt-in tests use a disposable v4.1-only fixture on loopback TCP 2049. They exercise the internal preconnected-stream baseline and the experimental public direct helpers. Metadata cases only read `/export`. The Linux fixture uses a root-squashed local filesystem export; its writable directory belongs to the fixture UID/GID 2001. Ganesha MEM uses a separate disposable writable export for a protocol smoke test. Reserve the port on a dedicated Linux host. Never point the tests at an existing export or run them against the v4.0 fixture.

From the repository root with Docker, Python 3 and the .NET 10 SDK:

```bash
bash tests/integration/nfs-v41/run.sh
```

Only minor version 1 is enabled. The shared metadata cases use AUTH_SYS UID/GID 65534 on an unprivileged source port and make no file changes. They check session cleanup, a missing name and successful metadata before and after that failure. The separate Linux file test requires exact written bytes before and after rename. The Ganesha MEM test checks the write and namespace protocol, and expects the bytes FSAL_MEM synthesizes on READ, not the original payload. It cannot establish file-data integrity, durability, or production permissions.

The Ganesha MEM CI job runs the same script on .NET 10. A separate disposable GitHub-hosted Ubuntu 24.04 job starts Linux kernel NFS with only minor version 1 and requires the shared metadata tests plus Linux byte-fidelity evidence. That job also checks ordinary owner-only file permission and a service restart after a committed write, with a separate TRX. The restarted service must present the same bytes to an explicitly new session, and the old session must remain unusable. Both jobs fail on any skipped, missing or duplicated required result and upload the TRX, counts, server/version evidence and logs. The older .NET 9 Ganesha run used TCP 20491. See the [evidence matrix](../../docs/nfs-compatibility.md#nfsv41-session-operations) for the exact scope.

The separate Ganesha VFS job uses Ubuntu's Ganesha 4.3 VFS package and a disposable ext4 directory. A fresh hosted runner starts only the loopback NFS listener with the dedicated VFS configuration. The job requires the shared metadata cases and verifies exact written bytes before and after rename under unprivileged AUTH_SYS, rather than accepting MEM's synthesized read response. It does not check permissions across different identities, a Ganesha restart, or production filesystems other than the isolated ext4 directory.

## Kerberos integration fixture

### NFS-Ganesha Kerberos fixture

On a Linux host with Docker and the .NET 10 SDK, build the tests and run:

```bash
dotnet build tests/NfsSharp.Tests/NfsSharp.Tests.csproj --configuration Release
bash tests/integration/kerberos/run.sh
```

The isolated container creates a fresh KDC database and random client and server keys, starts NFS-Ganesha 4.3 with NFSv3 over TCP, and runs the built tests using MIT Kerberos (`KerberosGssMechanism` / `libgssapi_krb5.so.2`) and QOP 0. It exposes no ports to the host and discards the realm and keys when it exits. The tests cover context establishment, GETATTR, WRITE, READ, DELETE, concurrent calls, authenticated `RPCSEC_GSS_DESTROY` cleanup, an unknown service principal, CREATE rejection on a read-only export (`NFS3ERR_ROFS`), principal-specific mode-`0600` file isolation (`NFS3ERR_ACCES`), privacy-only export enforcement (`AUTH_TOOWEAK` on NFS-Ganesha; `NFS3ERR_ACCES` on Linux kernel NFS), bit-flipped context-completion/data-reply verifier and integrity/privacy protected-body tampering through a local TCP proxy, authenticated retry across a dropped TCP connection with late first-attempt reply discard and replayed-verifier rejection, real-server log/exception redaction of plaintext payloads and wire tokens/verifiers/protected bodies, short-lived ticket/context expiry (`RPCSEC_GSS_CREDPROBLEM`/`RPCSEC_GSS_CTXPROBLEM`) with renewed-ticket rollover, live service keytab KVNO rekey, credential-cache destruction (an existing context remains usable while a new session fails), and failure of an existing client followed by a new connection after server restart/context-table reset across `none`, `integrity`, and `privacy`. Set `NFSSHARP_KERBEROS_RESULTS_DIR` to capture `.trx` test results, package versions, export state, and Ganesha logs. The `Kerberos integration (NFS-Ganesha)` CI job runs this fixture and uploads `kerberos-integration-results`.

### Linux kernel NFS Kerberos fixture

On an ephemeral Ubuntu 24.04 CI runner or a dedicated local Ubuntu 24.04 host (including WSL2 with `auth_rpcgss` and `rpcsec_gss_krb5` support), set up the isolated fixture, run the shared `Category=KerberosIntegration` suite, and tear it down:

```bash
sudo bash tests/integration/kernel-nfs-kerberos/setup.sh
trap 'sudo bash tests/integration/kernel-nfs-kerberos/teardown.sh' EXIT
KRB5_CONFIG=/run/nfssharp-kernel-kerberos/krb5.conf \
KRB5CCNAME=FILE:/run/nfssharp-kernel-kerberos/client/krb5cc_active \
NFSSHARP_RUN_KERBEROS_INTEGRATION=1 \
NFSSHARP_KERBEROS_SERVER=127.0.0.1 \
NFSSHARP_KERBEROS_SPN=nfs/nfs.test.local@TEST.LOCAL \
NFSSHARP_KERBEROS_REALM=TEST.LOCAL \
NFSSHARP_KERBEROS_EXPORT=/srv/nfssharp-kernel-kerberos/export \
NFSSHARP_KERBEROS_READONLY_EXPORT=/srv/nfssharp-kernel-kerberos/readonly \
NFSSHARP_KERBEROS_PRIVATE_EXPORT=/srv/nfssharp-kernel-kerberos/private \
NFSSHARP_KERBEROS_ALICE_UID=2001 \
NFSSHARP_KERBEROS_CLIENT_KEYTAB=/run/nfssharp-kernel-kerberos/client/client.keytab \
NFSSHARP_KERBEROS_ALICE_CCACHE=/run/nfssharp-kernel-kerberos/client/krb5cc_alice \
NFSSHARP_KERBEROS_BOB_CCACHE=/run/nfssharp-kernel-kerberos/client/krb5cc_bob \
NFSSHARP_KERBEROS_ACTIVE_CCACHE=/run/nfssharp-kernel-kerberos/client/krb5cc_active \
NFSSHARP_KERBEROS_SERVER_KEYTAB=/run/nfssharp-kernel-kerberos/krb5.keytab \
NFSSHARP_KERBEROS_REKEY_CMD="$PWD/tests/integration/kernel-nfs-kerberos/rekey.sh" \
NFSSHARP_KERBEROS_RESTART_CMD="$PWD/tests/integration/kernel-nfs-kerberos/restart.sh" \
NFSSHARP_KERBEROS_EXPECTED_WEAK_SERVICE_OUTCOME=nfs-access \
dotnet test tests/NfsSharp.Tests/NfsSharp.Tests.csproj --configuration Release --filter 'Category=KerberosIntegration'
```

The setup script keeps all Kerberos realm state, KDC configuration, keytabs, and `gssproxy` configuration under `/run/nfssharp-kernel-kerberos` (listening on loopback `127.0.0.1:18888`) and uses fixture-marked drop-ins (`/etc/exports.d/nfssharp-kerberos.exports`, `/etc/nfs.conf.d/nfssharp-kerberos.conf`, `/etc/systemd/system/gssproxy.service.d/nfssharp-kerberos.conf`) so host `/etc/krb5.conf` and `/etc/krb5.keytab` remain untouched. It restricts the disposable realm to AES-SHA1 enctypes (`aes256-cts-hmac-sha1-96`, `aes128-cts-hmac-sha1-96`) supported by standard Linux `rpcsec_gss_krb5` builds. On Linux kernel NFS, `sec=krb5p` rejects weaker services with `NFS3ERR_ACCES` rather than RPC `AUTH_TOOWEAK`, and `restart.sh` flushes `/proc/net/rpc/auth.rpcsec.context/flush` alongside restarting `nfs-server.service` because kernel `sunrpc` retains context cache entries across daemon restarts. The `Kerberos integration (Linux kernel)` CI job runs this fixture and uploads `kerberos-kernel-integration-results`. Non-Linux platforms, explicit credentials, and transparent context refresh remain unverified.

## CI evidence

The `CI` workflow publishes real-server evidence separately from the normal build, unit-test, and pack job:

| CI job | Purpose | Artifacts |
| --- | --- | --- |
| `Build, test, and pack` | Restores, builds, runs non-Docker test coverage, packs NuGet artifacts, and uploads `.trx` test results. | `test-results`, `nuget-packages` |
| `Kerberos integration (NFS-Ganesha)` | Starts the disposable MIT Kerberos and NFS-Ganesha 4.3 container and runs tests marked `Category=KerberosIntegration`. | `kerberos-integration-results` |
| `Kerberos integration (Linux kernel)` | Configures the isolated MIT Kerberos, `gssproxy`, and Ubuntu Linux kernel NFSv3 server and runs tests marked `Category=KerberosIntegration`. | `kerberos-kernel-integration-results` |
| `NFSv3 integration (NFS-Ganesha)` | Starts the repository NFS-Ganesha server and runs tests marked `Category=Integration`. | `nfs-v3-integration-results` |
| `NFSv3 integration (Linux kernel)` | Installs and configures Ubuntu's kernel NFS server, then runs the same integration tests. | `nfs-v3-kernel-integration-results` |
| `Experimental NFSv4.0 integration (NFS-Ganesha)` | Runs the three v4.0-only TCP/AUTH_SYS scenarios against the disposable MEM export and verifies their TRX results. | `nfs-v40-integration-results` |
| `Experimental NFSv4.0 integration (Linux kernel)` | Runs and verifies the same v4.0-only TCP/AUTH_SYS scenarios on a fresh Ubuntu 24.04 kernel server with a disposable export. | `nfs-v40-kernel-integration-results` |
| `Internal NFSv4.1 metadata integration (NFS-Ganesha)` | Runs the v4.1-only MEM metadata and protocol smoke tests; no stored-byte or production permissions claim. | `nfs-v41-metadata-integration-results` |
| `Internal NFSv4.1 metadata integration (Linux kernel)` | Runs the shared metadata cases and verifies the actual bytes written to a disposable Linux filesystem. | `nfs-v41-kernel-metadata-integration-results` |
| `NFSv4.1 filesystem integration (Ganesha VFS)` | Runs the shared metadata cases and verifies the actual bytes written to a disposable ext4-backed Ganesha VFS export. | `nfs-v41-ganesha-vfs-integration-results` |

The NFSv3 integration artifacts include test results, server versions and configuration evidence, RPC registrations, export state, and server logs captured even when tests fail. A pull request that changes verified NFSv3 behavior should have both server jobs passing, or the PR should explain why one is not relevant.

## Run the NFS-Ganesha fixture locally

Start the server:

```powershell
docker compose -f compose.integration.yml up --build --detach --wait
```

Run the integration tests:

```powershell
$env:NFSSHARP_RUN_NFSV3_INTEGRATION = "1"
$env:NFSSHARP_NFS_SERVER = "127.0.0.1"
$env:NFSSHARP_NFS_EXPORT = "/export"
$env:NFSSHARP_NFS_EXPECTED_EXPORT_GROUP = "*"
$env:NFSSHARP_NFS_EXPECTED_REPLACEMENT_RENAME_OUTCOME = "io-preserves-both"
dotnet test NfsSharp.sln --configuration Release --filter "Category=Integration"
```

If host port `111/tcp` is already in use, map the container portmapper to an alternate host port and pass the same port to the tests:

```powershell
$env:NFSSHARP_INTEGRATION_PORTMAP_PORT = "11111"
docker compose -f compose.integration.yml up --build --detach --wait

$env:NFSSHARP_RUN_NFSV3_INTEGRATION = "1"
$env:NFSSHARP_NFS_PORTMAP_PORT = "11111"
dotnet test NfsSharp.sln --configuration Release --filter "Category=Integration"
```

Inspect logs and stop the server:

```powershell
docker compose -f compose.integration.yml logs --no-color
docker compose -f compose.integration.yml down --volumes --remove-orphans
```

Without `NFSSHARP_RUN_NFSV3_INTEGRATION=1`, the integration tests are skipped and the normal unit-test workflow does not require Docker.

## Verify recovery after a server restart

The restart scenario runs separately from the ordinary integration suite because it interrupts the configured NFS server. It checks that a retry-safe call recovers the transport, that a stale root handle remains a surfaced `STALE` result when the server invalidates it, and that a new client can mount the export afterward. NFS-Ganesha keeps mountd reachable for the previous client's `UMNT`; the Linux kernel server can re-register mountd on a new dynamic port, so the old client's `UMNT` may fail transiently. In that case the client closes its connection, treats a second unmount as a no-op, and a new client resolves the current mountd port. CI runs the scenario once against each maintained server fixture.

For the NFS-Ganesha fixture, start the Compose server first and run:

```powershell
$env:NFSSHARP_RUN_NFSV3_INTEGRATION = "1"
$env:NFSSHARP_RUN_NFS_SERVER_RESTART_TEST = "1"
$env:NFSSHARP_NFS_RESTART_KIND = "ganesha-compose"
$env:NFSSHARP_NFS_SERVER = "127.0.0.1"
$env:NFSSHARP_NFS_EXPORT = "/export"
dotnet test tests/NfsSharp.Tests/NfsSharp.Tests.csproj --configuration Release --filter "Category=IntegrationRestart"
```

For the Linux kernel fixture, run the same test variables with `NFSSHARP_NFS_RESTART_KIND="kernel-service"` after setup. The test uses `sudo systemctl restart nfs-server`; keep the teardown trap from the kernel fixture instructions active.

## Measure concurrent RPC reads

The opt-in benchmark test compares a serialized baseline (`MaxOutstandingRpcCallsPerConnection=1`) with bounds of 8 and 32. For each bound it runs 64 concurrent AUTH_SYS reads using a 32-byte payload and 64 KiB reads from a generated 256 KiB file, then reports throughput, p50/p95 latency, process allocation delta, the worker connection count, and the observed pending-call high-water mark through xUnit output.

```powershell
dotnet test tests/NfsSharp.Tests/NfsSharp.Tests.csproj --configuration Release `
  --filter "FullyQualifiedName~NfsV3Client_ReportsConcurrentReadLoadAtOneEightAndThirtyTwoCallers" `
  --logger "console;verbosity=detailed"
```

Record the server implementation/version, platform, transport, authentication mode, payload sizes, and observed metrics with the CI artifact or PR evidence. Allocation totals are process-wide during each scenario and should be treated as comparative measurements under the same test environment.

### Local smoke measurement (2026-10-08)

One run on the Windows development host with .NET 9.0.17 against the repository NFS-Ganesha 4.3 / Ubuntu 24.04 container used AUTH_SYS over TCP. Each point is 64 reads on one worker NFS socket; the small reads were 32 bytes and the large reads were 64 KiB from a generated 256 KiB file. The process allocation delta was approximately 0.33 MiB per small-read scenario and 20.3 MiB per large-read scenario.

| Outstanding-call bound | 32-byte reads (ops/s, p95 ms) | 64-KiB reads (ops/s, p95 ms) | Observed pending high-water |
| ---: | ---: | ---: | ---: |
| 1 | 1,674; 32.11 | 903; 67.20 | 1 |
| 8 | 8,297; 6.95 | 1,870; 33.02 | 8 |
| 32 | 11,124; 4.02 | 1,424; 37.47 | 32 |

This is a single local smoke run, not a performance guarantee. Large-read throughput did not improve monotonically at 32 outstanding calls, so deployments should measure their own server, network, and payload mix before selecting a bound.

## Run the Linux kernel fixture locally

Use a disposable or dedicated Ubuntu 24.04 host. The setup script installs `nfs-kernel-server` and `rpcbind`, creates `/srv/nfssharp-kernel-export`, and writes the isolated configuration files `/etc/exports.d/nfssharp.exports` and `/etc/nfs.conf.d/nfssharp.conf`. It refuses to reuse an existing export directory that it did not create. It also refuses to replace either configuration path unless the existing regular file carries the fixture ownership header; symbolic links, directories, and host-owned files are left untouched.

```bash
sudo bash tests/integration/kernel-nfs/setup.sh
trap 'sudo bash tests/integration/kernel-nfs/teardown.sh' EXIT

export NFSSHARP_RUN_NFSV3_INTEGRATION=1
export NFSSHARP_NFS_SERVER=127.0.0.1
export NFSSHARP_NFS_EXPORT=/srv/nfssharp-kernel-export
export NFSSHARP_NFS_EXPECTED_EXPORT_GROUP='*'
export NFSSHARP_NFS_EXPECTED_REPLACEMENT_RENAME_OUTCOME=replace-target
export NFSSHARP_NFS_UID=0
export NFSSHARP_NFS_GID=0
dotnet test tests/NfsSharp.Tests/NfsSharp.Tests.csproj \
  --configuration Release \
  --filter 'Category=Integration'
```

The teardown script does nothing unless the dedicated export carries the fixture marker. It then unexports the directory, stops the kernel NFS service, removes only configuration files that still carry the fixture ownership header, and deletes the export directory after verifying its marker and resolved path. Replaced or administrator-owned configuration files are preserved. It leaves `rpcbind` and installed Ubuntu packages in place.

## Fixture layout

When the integration tests connect, they create an idempotent fixture tree under `nfssharp-fixtures` in the export. Shared fixture paths are treated as read-only test data:

| Path | Purpose |
| --- | --- |
| `nfssharp-fixtures/empty-dir` | Empty directory lookup and enumeration case. |
| `nfssharp-fixtures/nested/child/data.bin` | Nested binary file with deterministic byte content. |
| `nfssharp-fixtures/empty.txt` | Empty regular file. |
| `nfssharp-fixtures/hello.txt` | Small text file and hard-link source. |
| `nfssharp-fixtures/unicode-\u6d4b\u8bd5.txt` | Unicode path component case. |
| `nfssharp-fixtures/boundary-...` | 255-character name boundary case. |
| `nfssharp-fixtures/hello-link` | Symbolic link to `hello.txt`, when supported by the server. |
| `nfssharp-fixtures/hello-hardlink` | Hard link to `hello.txt`, when supported by the server. |
| `nfssharp-fixtures/no-access` | Permission-denied candidate with mode `000`, when mode bits are enforced by the server and AUTH_SYS identity. |
| `nfssharp-fixtures/runs/run-*` | Per-test mutable workspace, removed by the fixture cleanup path. |

Both repository fixtures support the common file, directory, symlink, hard-link, and mode-bit cases. External servers may expose different behavior for links, timestamps, or permission enforcement; tests discover optional capabilities and only assert them when the server accepts the setup.

## Test environment

| Variable | Default | Purpose |
| --- | --- | --- |
| `NFSSHARP_RUN_NFSV3_INTEGRATION` | unset | Set to `1` to enable real-server tests. |
| `NFSSHARP_NFS_SERVER` | `127.0.0.1` | NFS server address. |
| `NFSSHARP_NFS_EXPORT` | `/export` | NFSv3 export path. |
| `NFSSHARP_NFS_PORTMAP_PORT` | `111` | Host TCP port used to reach portmapper/rpcbind. Set this when `NFSSHARP_INTEGRATION_PORTMAP_PORT` maps the repository container to a non-default host port. |
| `NFSSHARP_NFS_EXPECTED_EXPORT_GROUP` | `*` only when server and export use implicit defaults; otherwise unset | Optional access group to assert in mountd export-list results. Both repository fixtures explicitly use `*`; leave it unset for external servers where the advertised group is server-specific or empty. |
| `NFSSHARP_NFS_EXPECTED_REPLACEMENT_RENAME_OUTCOME` | unset | Optional replacement-rename result to enforce: `replace-target` or `io-preserves-both`. Repository CI configures the observed result for each fixture; leave it unset when probing an external server. |
| `NFSSHARP_NFS_UID` | `0` | AUTH_SYS user ID. |
| `NFSSHARP_NFS_GID` | `0` | AUTH_SYS primary group ID. |

The Ganesha image uses Ubuntu 24.04 pinned by OCI digest and installs the Ubuntu package versions of NFS-Ganesha, its in-memory FSAL, and rpcbind. The second job pins the runner to Ubuntu 24.04 and installs the distribution's maintained `nfs-kernel-server` package. Both exports are reached through portmapper v2, mount protocol v3, and NFS protocol v3 over TCP. Tests use AUTH_SYS credentials from `NFSSHARP_NFS_UID` and `NFSSHARP_NFS_GID`; CI uses UID `0` and GID `0`, with root squashing disabled only for these isolated fixtures. Each setup verifies the three RPC programs before tests run.

## M1 completion evidence

M1 completion is supported by the following milestone and CI evidence:

| Area | Evidence source |
| --- | --- |
| Export, mount, metadata, and lifecycle | M1 issues, `NfsV3Client_ListsAdvertisedExportAndAccessGroups`, mount/unmount integration tests, and `NFSv3 integration (NFS-Ganesha)` CI. |
| Directory enumeration | READDIR/READDIRPLUS integration tests for empty, small, nested, and paginated directories. |
| File I/O and persistence | Read, write, stability mode, verifier, and COMMIT integration tests. |
| Mutations and links | Create/remove, rename, symlink, hard-link, and attribute mutation integration tests. |
| Failure semantics | Status-preserving integration tests for reproducible NFSv3 errors and documented gaps for statuses the repository server cannot produce reliably. |
| Documentation sync | `docs/nfs-compatibility.md`, this integration guide, README links, and PR checklist entries updated with matching test evidence. |
