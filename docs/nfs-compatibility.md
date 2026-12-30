# NFS Compatibility

NfsSharp provides managed NFS protocol and client APIs for .NET. [NFSv3 over TCP](#supported-nfsv3-profile) remains the main facade. The source tree has separate [NFSv4.0](#supported-nfsv40-profile) and [NFSv4.1](#supported-nfsv41-profile) profiles for the supported direct helpers. The [limited NFSv4.2 profile](#supported-nfsv42-profile) also supports its documented helpers.

This matrix describes the 2.2.0 support profiles on `net10.0`. The published 1.5.0 packages retain their experimental v4.0 designation and do not enable public v4.1 or v4.2; the .NET 9 runs below are historical evidence. The NFSv3 and Linux MIT Kerberos compatibility scope is unchanged from 1.4.0.

See the [roadmap](roadmap.md) for delivery order and the [GitHub milestones](https://github.com/GaTTGeng/NfsSharp/milestones) for live progress.

## Compatibility Contract

NfsSharp considers a behavior supported when it:

- works through a documented managed API;
- is covered by a focused automated test;
- is exercised against a real server when the behavior depends on interoperability;
- behaves consistently across supported .NET targets;
- matches the relevant NFS, XDR, and ONC RPC semantics for results, state, and failures.

An implemented method without real-server verification remains partial or experimental.

## Status Legend

| Status | Meaning |
| --- | --- |
| **Supported** | Covered for the stated environment with no known major semantic gap. |
| **Partial** | A useful implementation exists, but integration or edge-case coverage is incomplete. |
| **Experimental** | Public surface exists, but behavior and API stability need substantial validation. |
| **Gated** | Public API remains, but calls are rejected locally before transmission. |
| **Planned** | Work is accepted into the roadmap but is not yet implemented or verified. |
| **Research** | The correct compatibility or SDK contract must be validated before implementation. |

## Capability Snapshot

| Area | Current level | Track |
| --- | --- | --- |
| XDR primitives used by current protocol code | **Partial** | M2 |
| ONC RPC record marking over TCP | **Partial** | M2/M3 |
| AUTH_SYS credentials | **Partial** | M1/M2 |
| Portmapper, export discovery, mount, and unmount | **Partial** | M1/M2 |
| [NFSv3 TCP/AUTH_SYS profile](#supported-nfsv3-profile) | **Supported** for the listed baseline | M1/M2 |
| NFSv3 metadata and path lookup | **Partial** | M1/M2 |
| NFSv3 directory enumeration | **Partial** | M1/M2 |
| NFSv3 file read, write, and commit | **Partial** | M1/M2/M3 |
| NFSv3 create, remove, rename, link, and attribute mutation | **Partial** | M1/M2 |
| RPCSEC_GSS and Kerberos | **Partial** | M4 |
| [Direct NFSv4.0 helper profile](#supported-nfsv40-profile) | **Supported** | M5 |
| Raw NFSv4.0 COMPOUND | **Experimental** | M5 |
| [Direct NFSv4.1 helper profile](#supported-nfsv41-profile) | **Supported** | M5 |
| [Limited NFSv4.2 direct profile](#supported-nfsv42-profile) | **Supported** for the listed TCP/AUTH_SYS helpers | M5 |
| NFSv4.2 synchronous intra-server COPY and CLONE | **Experimental**; backend-specific availability | M5 |
| NFSv4.2 asynchronous offload, inter-server COPY, and other advanced operations | **Gated** or not yet exposed | M5 |
| Multi-server interoperability matrix | **Partial** | M2/M7 |
| IPv6 and additional transport support | **Research** | M7 |

### Supported NFSv3 profile

The .NET 10 `NfsClient` facade and direct `NfsV3Client` support NFSv3 over TCP with AUTH_SYS, using rpcbind and mountd to reach a known export. The baseline includes export discovery and mount/unmount, lookup and attributes, directory listing, ordinary file read/write/COMMIT, and creation, removal, or rename to an unused name within the export.

Normal CI exercises the NFSv3 suite against isolated Ubuntu Linux kernel NFS and NFS-Ganesha MEM exports. MEM is protocol evidence, not a general guarantee for filesystem persistence or production access policy. Use numeric identities accepted by the export on a trusted network. The per-operation matrix below documents backend differences and remaining work, including replacement rename. The separate Linux MIT Kerberos profile remains partial; neither additional transports nor all possible NFSv3 server policies are implied.

## NFSv3 Behavior Matrix

| Protocol area | NfsSharp API | Status | Track | Remaining work |
| --- | --- | --- | --- | --- |
| Export discovery | `NfsV3Client.ListExportsAsync`, `NfsClient.GetExportedDevicesAsync` | **Partial** | M1/M2 | Verified against the repository NFS-Ganesha server for the advertised export and access group. Remaining work: empty lists, denial, portmapper variations, and cross-server group parsing. |
| Mount and unmount | `NfsV3Client.ConnectAsync`, `NfsV3Client.UnmountAsync`, `NfsClient.MountDeviceAsync`, `NfsClient.UnMountDeviceAsync` | **Partial** | M1/M2/M3 | Covered by repository NFS-Ganesha integration tests for repeated mount/unmount, remount replacement, invalid mount failure state, idempotent facade cleanup, and direct-client unmount idempotence. The isolated server-restart scenario also checks a fresh remount. Ganesha keeps mountd reachable for the old client's UMNT; Linux kernel NFS re-registers mountd on a dynamic port, so that UMNT returns a transient transport error and the old client enters an idempotent terminal state. CI runs it against both fixtures. Remaining work: mount cleanup under additional transport-failure timing and broader server-specific cases. |
| Failure semantics | `NfsException`, NFSv3 status-preserving APIs | **Partial** | M1/M2/M3 | Verified on the repository NFS-Ganesha server for deterministic `NOENT`, `ACCESS`/`PERM` when mode bits are enforced, `EXIST`, `NOTDIR`, `ISDIR`, `NOTEMPTY`, `STALE`, and `NOT_SYNC` status preservation, including `IsNotFound` behavior and status names in exception messages. Client-side `NAMETOOLONG` validation is deterministic before an RPC is sent. Remaining work: real-server `NAMETOOLONG`, unsupported-operation statuses, mount/RPC denial variants, transport failure taxonomy, and cross-server error mapping. |
| Path lookup and attributes | `LookupPathAsync`, `GetAttributesAsync` | **Partial** | M1/M2/M3 | Verified on the repository NFS-Ganesha server for root, nested, missing, file, directory, and symbolic-link paths, including handle/path attribute consistency, mode, size, file identifiers, timestamps, traversal rejection, deleted file-handle `STALE`, and `NOENT`/`NOTDIR` status preservation. Protocol fixtures also cover `GETATTR`/`LOOKUP` success, expected statuses, Unix epoch `nfstime3` `(0, 0)` preservation (timestamps are present whenever `fattr3` is present), and absent post-operation attributes. The isolated restart test checks old-root-handle behavior, status preservation when a server invalidates it, and a fresh post-restart mount. Remaining work: broader stale-handle scenarios, timestamp precision behavior, and cross-server attribute fidelity. |
| Access checks and links | `AccessAsync`, `ReadLinkAsync`, link creation APIs | **Partial** | M1/M2 | Verified on the repository NFS-Ganesha server for file and directory ACCESS masks, zero-mask handling, invalid mask rejection, symbolic-link target reads, hard-link identity, and restricted-directory denial when mode bits are enforced. Protocol fixtures cover success/status arms with absent post-operation attributes and reject an ACCESS grant outside the requested mask. Remaining work: server policy differences, link limits, symlink loops, and broader error mapping. |
| Directory enumeration | `ReadDirAsync`, `ReadDirPlusAsync` | **Partial** | M1/M2/M3 | Verified on the repository NFS-Ganesha server for empty, small, nested, and multi-page directories, including `READDIRPLUS` attributes and handles. Protocol fixtures verify cookie-verifier continuation, optional `READDIRPLUS` metadata, expected statuses, and rejection of non-terminal pages that omit entries or fail to advance the cookie. Remaining work: mutation during enumeration, larger cross-server directories, and fault recovery. |
| File reads | `ReadAtAsync`, `ReadFileAsync` | **Partial** | M1/M2/M3 | Verified on the repository NFS-Ganesha server for empty, small, unaligned, boundary-offset, and multi-chunk reads, including EOF reporting, streamed byte fidelity, advertised read-size inspection, configured read chunks, configured read-size guards, cancellation, invalid handles, output stream writability validation, local-output creation only after remote source validation, buffer range validation, zero-length reads, and missing paths. Protocol fixtures verify success/status arms, short non-terminal reads advancing by the returned count, count/data boundaries, and rejection of a non-terminal empty response. Remaining work: larger cross-server files, retry recovery, and server-specific short-read behavior. |
| File writes and commit | `WriteAtAsync`, `WriteAtWithResultAsync`, `WriteFileAsync`, `WriteFileSafelyAsync`, `CommitAsync`, `CommitWithResultAsync` | **Partial** | M1/M2/M3 | Covered by repository tests for offset writes, sparse extension reads, streamed writes, partial WRITE resubmission from the first unwritten byte, private staging with destination-mode preservation, COMMIT before publishing when WRITE is less than `FILE_SYNC`, WRITE/COMMIT verifier consistency, failure-safe sibling-file replacement, readable input validation before path create/truncate, refreshed path-write return attributes, configured small write chunks, explicit commit by file handle/path, ranged commit by file handle/path, write and commit verifier exposure, result verifier defensive copying and validation, configured stability-mode requests, zero-length write no-ops, configured write-size guards, and facade forwarding. Replacement of an existing destination depends on server RENAME semantics; cleanup is best-effort when the transport remains unavailable, and a lost RENAME reply can make publication ambiguous. Remaining work: broader verifier-change, retry, and recovery evidence. |
| Create and remove | `CreateFileAsync`, `CreateDirectoryAsync`, deletion APIs | **Partial** | M1/M2 | Verified on the repository NFS-Ganesha server for file and directory creation with resulting type/mode attributes, file deletion, deleted handle `STALE`, empty-directory deletion, non-empty-directory `NOTEMPTY`, and recursive directory cleanup. Remaining work: races, directory stale handles, and broader server-specific failures. |
| Rename and links | `MoveAsync`, `CreateSymLinkAsync`, `CreateHardLinkAsync` | **Partial** | M1/M2 | Verified on the repository NFS-Ganesha server for same-directory rename, cross-directory rename, invalid target parent `NOTDIR`, symbolic-link target preservation, and hard-link identity/content survival after original removal. Replacement rename is covered, with the repository MEM server currently returning `IO` and preserving both files instead of replacing the target. Remaining work: cross-filesystem errors, symlink loops, link-limit failures, races, and broader server policy differences. |
| Attribute mutation | `SetAttributesAsync`, `SetAttributesGuardedAsync`, `ChmodAsync`, `ChownAsync`, `UtimesAsync`, `SetFileSizeAsync` | **Partial** | M1/M2 | Covered by repository NFS-Ganesha integration tests for mode, size truncation/extension, timestamp changes (including Unix epoch `nfstime3` `(0, 0)` round-trip), guarded `ctime` success and stale-guard `NOT_SYNC` failure through path, file-handle, and facade APIs. Remaining work: identity mapping, permission failures, and broader timestamp precision behavior. |
| File-system capabilities | `GetFileSystemStatAsync`, `GetFileSystemInfoAsync`, `GetPathConfAsync` | **Partial** | M1/M2 | Verified on the repository NFS-Ganesha server for path and file-handle overloads, FSSTAT capacity/file-count invariants including zero-valued unavailable MEM FSAL fields, FSINFO transfer-size, maximum-file-size, time-delta, and property flags, plus PATHCONF name limits, zero-valued unavailable link limits, and case behavior. Remaining work: additional unavailable/server-specific fields, broader overflow boundaries, and cross-server matrix coverage. |
| Timeouts and retries | `NfsClientOptions` | **Partial** | M3 | Covered by unit tests for invalid command-timeout, retry-count, and retry-delay option rejection, retry-safe procedure classification, per-call cancellation and timeout isolation, and reconnecting after a disposed transport connection. A deterministic loopback TCP peer drops a connection after receiving `GETATTR` and confirms the retry uses a fresh connection and XID. The isolated restart scenario checks retry-safe recovery against restarted real servers. Automatic retries are limited to retry-safe discovery, mount negotiation, read-only NFS procedures, and `COMMIT`; mutating procedures surface the transient failure instead of being replayed automatically. `RetryDelay` is fixed between attempts, not exponential. A per-call timeout removes only its pending XID and leaves other calls on that connection active. Remaining work: broader failure-matrix and cross-server backoff evidence. |
| Concurrent RPC calls | `NfsClientOptions.MaxOutstandingRpcCallsPerConnection` | **Partial** | M3/M4 | AUTH_SYS and RPCSEC_GSS calls use bounded outstanding requests, one record receive loop, and XID-based reply dispatch. GSS concurrency is capped at the lower of the local RPC limit and negotiated `seq_window`; individual mechanism operations remain serialized. Deterministic fixtures cover reverse-order replies, cancellation/timeout isolation, wraparound collision avoidance, malformed replies, and configured backpressure. Repository integration jobs exercise AUTH_SYS concurrent reads (reporting load measurements at 1/8/32 callers) and concurrent RPCSEC_GSS GETATTR calls across all three service modes against both NFS-Ganesha and Linux kernel NFS. Remaining work: accumulate broader workload evidence before making performance claims. |
| RPCSEC_GSS security | `NfsClientBuilder.WithKerberos`, `WithGssMechanism` | **Partial** | M4 | Negotiation and mechanism extension points exist. Each transmitted attempt carries an immutable security record (XID, sequence number, service, QOP, context generation, procedure). Final context `seq_window` and accepted data-reply verifiers are checked fail-closed. Integrity request/result bodies carry and verify the sequence-number MIC; privacy bodies require mechanism-reported matching QOP and confidentiality. The optional MIC result contract distinguishes invalid MICs, unsupported QOPs, and mechanism failures; legacy MIC helpers reject nonzero QOP. Deterministic failure fixtures cover redacted header-MIC errors, context retirement after protection failures, and prevention of AUTH_SYS fallback after disposal. `NoOpGssMechanism` is restricted to deterministic protocol fixtures and rejected for every client service; privacy additionally requires `IRpcSecGssPrivacyMechanism`. `WithKerberos` uses the Linux MIT GSSAPI mechanism (`KerberosGssMechanism` / `libgssapi_krb5.so.2`) and process credential cache; explicit credentials and other platforms are not supported. `RPCSEC_GSS_CREDPROBLEM` and `RPCSEC_GSS_CTXPROBLEM` invalidate the session and surface their distinct auth status; transparent refresh/retry is not implemented, so callers must create a new NFS client before retrying. The [Kerberos fixtures](../tests/integration/README.md#kerberos-integration-fixture) verify Linux (Ubuntu 24.04), MIT Kerberos, NFSv3/TCP, QOP 0, and `none`/`integrity`/`privacy` against both NFS-Ganesha 4.3 (MEM FSAL) and Linux kernel NFS (`nfs-kernel-server` with `gssproxy`) for context creation, concurrent calls, GETATTR/WRITE/READ/DELETE, authenticated `RPCSEC_GSS_DESTROY` cleanup, unknown-principal rejection, read-only export rejection (`NFS3ERR_ROFS`), principal-specific mode-`0600` isolation (`NFS3ERR_ACCES`), privacy-only export enforcement (`AUTH_TOOWEAK` on NFS-Ganesha; `NFS3ERR_ACCES` on Linux kernel NFS), bit-flipped verifier and integrity/privacy protected-body tampering through a local TCP proxy, ticket/context expiry (`RPCSEC_GSS_CREDPROBLEM`/`RPCSEC_GSS_CTXPROBLEM`) with renewed-ticket rollover, live service keytab KVNO rekey, credential-cache destruction (an existing context remains usable while a new session fails), and existing-client failure followed by a new connection after server restart/context-table reset. Remaining work: non-Linux platforms, explicit credentials, transparent context refresh, and additional server implementations. |
| Directory cache | `NfsClientOptions.EnableDirectoryCache` | **Partial** | M3 | Covered by unit tests for invalid cache TTL rejection, stale READDIRPLUS results racing with mutation invalidation, and an expired lookup racing with a fresh cache replacement. Repository NFS-Ganesha integration tests cover same-client attribute refresh after file-size mutations, stream rewrites, create/rename/delete invalidation, defensive result copying, TTL expiry, and cross-client mutation visibility after expiry. Remaining work: broader concurrent mutation and invalidation policy coverage. |

## NFSv4 Boundary

The high-level `NfsClient` remains NFSv3-only. The following evidence covers specified direct `NfsV4Client` methods and separately identified internal fixtures. No v4.0 result establishes v4.1 session or v4.2 interoperability.

| Minor version | Public behavior | Evidence and tracking |
| --- | --- | --- |
| [4.0](#supported-nfsv40-profile) | **Supported** for the listed helpers within the TCP/AUTH_SYS profile. Raw COMPOUND remains **Experimental**. | [Scripted peer](../tests/NfsSharp.Tests/NfsV40ConformanceTests.cs), [real Ubuntu kernel and Ganesha MEM jobs](../tests/integration/README.md#experimental-nfsv40-fixture), and [kernel service restart](../tests/NfsSharp.Tests/NfsV40KernelRestartTests.cs). [Operation baseline #111](https://github.com/GaTTGeng/NfsSharp/issues/111), [support evidence #114](https://github.com/GaTTGeng/NfsSharp/issues/114). |
| [4.1](#supported-nfsv41-profile) | **Supported** for the listed helpers within the TCP/AUTH_SYS profile. Raw COMPOUND and advanced features remain **Gated**. | [Filesystem, session and recovery evidence](#nfsv41-session-operations). [Session setup #92](https://github.com/GaTTGeng/NfsSharp/issues/92), [recovery #112](https://github.com/GaTTGeng/NfsSharp/issues/112). |
| [4.2](#supported-nfsv42-profile) | **Supported** for the listed helpers. COPY and CLONE remain experimental; public async and inter-server offload are unavailable. | Separate Linux kernel and Ganesha VFS session, sparse-range, read-format and copy tests; Linux XFS native CLONE. [Per-operation validation #113](https://github.com/GaTTGeng/NfsSharp/issues/113). |

**Implemented** means code exists, not that it can be called or is supported. Internal results do not remove a public gate. The NFSv3 Kerberos tests do not apply to any minor version of NFSv4.

**Connection and raw request boundaries.** A v4.1 or v4.2 connection must be explicitly requested with direct TCP 2049. `ConnectAsync` rejects minor versions above 2 before name resolution, port discovery or connection. On a v4.0 connection, `CompoundAsync` rejects a nonzero request minor version or any declared operation outside the [implemented result layouts](#nfsv40-operation-evidence) before transmitting. Raw COMPOUND is not enabled on v4.1 or v4.2 sessions. None of these paths downgrades the requested version.

The v4.1 profile requires [CREATE_SESSION channel negotiation](https://www.rfc-editor.org/rfc/rfc8881#section-18.36), session and slot state, and [SEQUENCE](https://www.rfc-editor.org/rfc/rfc8881#section-18.46) on session-bound calls. Those results do not establish support for additional operations or v4.2. Protocol model types alone do not provide a session.

### Supported NFSv4.0 profile

- **Client and transport:** .NET 10, direct `NfsV4Client`, explicit minor version 0 and `PortmapPort = 0` for TCP 2049. The export accepts an unprivileged source port and AUTH_SYS numeric identities. File paths are relative to the v4 pseudo-root. AUTH_SYS is for a trusted network; it does not provide cryptographic authentication or encryption.
- **Server evidence:** Ubuntu 24.04 Linux kernel NFS with an ordinary writable filesystem export, and Ganesha 4.3 MEM as a second protocol implementation. Linux alone provides the directory-creation permission and daemon-restart evidence. Verification runs on Linux with .NET 10; Windows and macOS clients have not been verified. Ganesha VFS, other production backends, read-only export policy, root squashing, alternate transports or portmapper-discovered endpoints are outside this support profile.
- **I/O and connection loss:** Only the helpers listed as Supported below, with single-request reads/writes and `FileSync` writes in the verified profile. The client retires an interrupted connection without replaying a mutation. Reconnect explicitly and inspect the result of any possibly executed mutation before retrying. The kernel restart test proves read-back with a new client after restarting that service, not power-loss durability or recovery of the old state.
- **Outside the contract:** Raw caller-assembled COMPOUND, arbitrary attributes, symlinks/hard links, locking, delegations, a callback service, lease renewal or state reclaim, automatic reconnect/retry, Kerberos/RPCSEC_GSS, v4.1, and v4.2. See the [direct client example](getting-started.md#use-the-direct-nfsv40-client).

**Opt-in filesystem I/O limits (v4.0, v4.1, v4.2):** `GetFileSystemIoLimitsAsync(path, ct)`
requests only `maxread` and `maxwrite` for the filesystem containing the resolved object.
Each returned limit is an unsigned 64-bit byte count. An omitted attribute is `null`, not
zero. These are server-reported values; querying them does not change the client's request
sizes, negotiated session limits, or the attributes requested by ordinary GETATTR and READDIR.

### NFSv4.0 client coverage

[Deterministic fixtures](../tests/NfsSharp.Tests/NfsV40ConformanceTests.cs) exercise the public API over loopback with independent RFC operation and attribute numbers. [Opt-in integration](../tests/NfsSharp.Tests/NfsV40IntegrationTests.cs) exercised **NFS-Ganesha 4.3 and 6.5**, each with a disposable MEM export at `/export`, NFSv4.0 only, TCP 2049, AUTH_SYS UID/GID 0, numeric owners and an unprivileged source port. Both passed the same two API scenarios on Linux/.NET 9. This is one server family. The [repository fixture](../tests/integration/README.md#experimental-nfsv40-fixture) pins 4.3; 6.5 was a [separate run](https://github.com/GaTTGeng/NfsSharp/pull/144).

| Direct API | v4.0 level | Evidence and limits |
| --- | --- | --- |
| `ConnectAsync` | Supported | SETCLIENTID and SETCLIENTID_CONFIRM with the server verifier, with explicit minor 0 and `PortmapPort = 0`. The peer tests GETPORT separately; the convenience overload uses default options and is not part of this direct-port profile. [RPCSEC_GSS is rejected locally](../tests/NfsSharp.Tests/NfsProtocolTests.cs). |
| `CompoundAsync` | Experimental | Known result layouts only. The wire peer checks procedure 1, tag, count, order, the successful prefix through the first failure, and final status. Raw calls return the prefix; helpers throw `NfsException` with the failing status. There is no guarantee for arbitrary caller-assembled XDR. |
| `GetAttributesAsync` | Supported | Root-relative LOOKUP; type, size, mode, link count, owner, group, and access/modification time when present. Check `HasAttribute` rather than interpreting zero as missing. `DateTime` truncates to 100 ns. This helper does not request file ID; use a `ReadDirAsync` entry for it. |
| `ReadDirAsync` | Supported | Resolve with GETFH, then use that handle with PUTFH for every page. The peer checks the cookie, verifier, stale handle and non-progress cases. The requested entry attributes are type and file ID. No snapshot guarantee during concurrent mutation. |
| `SecInfoAsync` | Supported | Resolves the parent and reports the server's listed flavors, including AUTH_SYS in the profile. Listing flavors does not negotiate or switch authentication. |
| `CreateAsync` | Supported | Directory CREATE; regular file via GUARDED OPEN and CLOSE, including EXIST. Only optional mode is accepted (regular files default to 0600). Other types and attributes are unsupported. |
| `RenameAsync`, `RemoveAsync` | Supported | Within one export: rename a file, including moving into a child directory, and remove a file or empty directory. Verified moves preserve file ID and content. No cross-file-system, replacement, or recursive removal guarantee. |
| `ReadAsync`, `WriteAsync` | Supported | Anonymous stateid on both fixtures. One request, possibly short; the caller handles offsets/counts. Verified writes request `FileSync`; the integer WRITE result is not itself a durability guarantee. |
| `ReadBoundedAsync` | Supported | Resolves one filehandle and reads up to the caller's byte bound. Short non-EOF replies advance by the returned byte count; only the byte bound or the server's EOF flag completes a successful call. Concurrent content changes are not a snapshot. It does not create reusable open state, retry a request, or replay after connection loss. |
| `OpenWriteCloseAsync` | Supported | Existing regular file only. OPEN/GETFH, conditional OPEN_CONFIRM, WRITE/COMMIT and independent CLOSE. Owner sequence, confirmed stateid, verifier mismatch and cleanup on failure have dedicated wire cases. Callers must handle short writes; no automatic replay. |
| Locks, delegations, callbacks, lease renewal, reclaim/recovery | Unsupported | No lock manager, callback service, background renewal, replay cache or reboot recovery. The client does not advertise a callback endpoint. |

### NFSv4.0 operation evidence

For the two MEM scenarios above, each of the 19 opcodes emitted by the v4.0 helpers returned `NFS4_OK` at least once on **each** server version, including OPEN_CONFIRM and PUTFH followed by READDIR. This was checked in the disposable servers' operation logs, not inferred from a successful connection. No operation in this set returned NOTSUPP.

On the current source tree, the raw `CompoundAsync` client accepts these v4.0 result layouts: ACCESS, CLOSE, COMMIT, CREATE, GETATTR, GETFH, LOOKUP, OPEN, OPEN_CONFIRM, PUTFH, PUTROOTFH, READ, READDIR, REMOVE, RENAME, RESTOREFH, SAVEFH, SECINFO, SETATTR, SETCLIENTID, SETCLIENTID_CONFIRM and WRITE. Everything else is rejected locally, even at the end of a COMPOUND. ACCESS and SETATTR have scripted result-layout coverage; SETATTR reports the original status and the returned attributes-set bitmap, even on failure. This is not an interoperability claim for raw workflows using ACCESS, RESTOREFH or SETATTR.

The [integration scenarios](../tests/NfsSharp.Tests/NfsV40IntegrationTests.cs) exercise different parts of the table:

- `AuthSysExercisesNamespaceMetadataAndIo` checks security flavors, guarded creation and collision, literal directory names, stateful and anonymous I/O, metadata, same-directory rename and removal.
- `ContinuesByHandleAndMovesBetweenDirectories` forces READDIR continuation, then checks file identity and bytes across a directory move.
- `NonRootAuthSysHonorsReadAndWritePermissions` verifies that UID/GID 65534 can list and read the permitted file, cannot read the owner-only file, and cannot overwrite the public file.

Current .NET 10 CI runs these scenarios against two fixture implementations: NFS-Ganesha 4.3 MEM and Ubuntu 24.04 Linux kernel NFS, each over loopback TCP 2049 using AUTH_SYS and a writable disposable `/export`. See the [fixture and artifacts](../tests/integration/README.md#experimental-nfsv40-fixture) for results and the exact package/kernel version. The permission case does not establish root-squash or read-only export behavior.

The Linux kernel job separately checks a service restart on the same filesystem. A client whose original connection was lost must fail and retire that connection; a new client can read back the committed bytes and verify the same file ID. This is manual reconnection, not proof of reboot recovery, lease reclaim, callback recovery, or replay.

Only the Linux kernel job uses its local filesystem to verify denial of creating a file in an owner-only-writable directory. The Ganesha MEM fixture is for protocol testing and is not an authorization baseline for creation or a production export recommendation.

The Linux kernel fixture showed that changing from path lookup to PUTFH after page one could change the cookie representation and repeat entries. The current client resolves the path once and performs every READDIR through the same explicit handle. It passes back the cookie and verifier without interpreting or normalizing either value, at the cost of a separate initial handle lookup.

The **scripted peer** checks the following representative [protocol errors](https://www.rfc-editor.org/rfc/rfc7530#section-13) in addition to successful replies. The table omits the `NFS4ERR_` prefix. These are not claims that both servers produced every error.

| Operation | Example public entry point | Scripted error |
| --- | --- | --- |
| SETCLIENTID, SETCLIENTID_CONFIRM | `ConnectAsync` | CLID_INUSE, STALE_CLIENTID respectively |
| PUTROOTFH, LOOKUP | `CompoundAsync`, `GetAttributesAsync` | DELAY, NOENT respectively |
| GETFH, PUTFH | `OpenWriteCloseAsync`, `ReadDirAsync` | SERVERFAULT after OPEN, STALE during continuation |
| SAVEFH, RENAME | `RenameAsync` | RESOURCE before destination lookup, ACCESS at RENAME |
| GETATTR, READDIR, SECINFO | `GetAttributesAsync`, `ReadDirAsync`, `SecInfoAsync` | ACCESS for each |
| CREATE, REMOVE | `CreateAsync` (directory), `RemoveAsync` | ACCESS for each |
| OPEN, OPEN_CONFIRM | `CreateAsync` (regular file), `OpenWriteCloseAsync` | EXIST for guarded creation or ACCESS for an existing-file open; BAD_STATEID for confirmation |
| READ, WRITE | `ReadAsync`, `WriteAsync`, `OpenWriteCloseAsync` | ACCESS for both; NOSPC for stateful WRITE |
| COMMIT, CLOSE | `OpenWriteCloseAsync` (both), `CreateAsync` (CLOSE for regular files) | IO, BAD_SEQID respectively |

The client sends one COMPOUND at a time and does not apply NFSv3 retries. A truncated record, malformed response envelope or interrupted in-flight exchange retires the connection. A failed WRITE or COMMIT still gets a bounded CLOSE attempt when possible. An unconfirmed or uncertain open may remain on the server until lease expiry. Reconnect explicitly and check the destination before retrying a mutation. A [scripted peer](../tests/NfsSharp.Tests/NfsV40ConformanceTests.cs) covers a lost reply after a WRITE/COMMIT request, the absence of replay, explicit reconnect and read-back, caller cancellation and timeout after dispatch, and cancellation before dispatch. It does not test reclaim after a server reboot. The client limits a COMPOUND to 4,096 operations and a directory listing to 1,000,000 entries.

`NfsV4Attr` numeric constants for fileid, file counts and several times now match [RFC 7531](https://www.rfc-editor.org/rfc/rfc7531). Recompile callers that inlined older constant values.

### Supported NFSv4.1 profile

- **Client and transport:** Linux, .NET 10, direct `NfsV4Client` with explicit minor version 1, `PortmapPort = 0` for TCP 2049, an unprivileged source port and AUTH_SYS numeric IDs. Paths are relative to the server's v4 pseudo-root. Use AUTH_SYS only on a trusted network; it does not encrypt or authenticate users cryptographically.
- **Server evidence:** Ubuntu 24.04 Linux kernel NFS and NFS-Ganesha 4.3 VFS on ext4 both verify file bytes. Ganesha MEM is only a protocol and metadata smoke fixture. Cross-identity file permission and readback after a service restart are verified on Linux kernel NFS only. Other operating systems, production filesystems, identity mapping rules and network transports are outside the verified profile.
- **I/O and connection loss:** A read can return fewer bytes than requested; use offsets based on the actual count. Use `OpenWriteCloseAsync` with `FileSync` and check its write count. The negotiated channel bounds each request. Do not assume a compound or multi-call write is an atomic file replacement. After transport loss, create a new client and inspect potentially applied changes before retrying. The restart evidence is not a power-loss or lease-recovery guarantee.
- **Outside the contract:** Raw COMPOUND, anonymous `WriteAsync`, automatic reconnect or replay, lease renewal, reclaiming prior state, locks, delegations, backchannels or callbacks, pNFS layouts, trunking or migration, hard links, creating or following symbolic links, arbitrary attribute updates, RPCSEC_GSS and v4.2. See the [direct client example](getting-started.md#use-the-direct-nfsv41-client).

| Direct API | v4.1 support and limits |
| --- | --- |
| `ConnectAsync` and `DisposeAsync` | Fresh EXCHANGE_ID and CREATE_SESSION over one TCP connection and one forechannel slot. RECLAIM_COMPLETE declares that there is no prior state; cleanup is bounded and best-effort. |
| `GetAttributesAsync`, `ReadDirAsync` | Root-relative lookup and bounded READDIR continuation. GETATTR returns supported present fields; READDIR requests type and file ID. No snapshot guarantee under concurrent mutation. |
| `CreateAsync` | Directory CREATE and regular-file GUARDED OPEN/CLOSE, with EXIST for collisions. Only optional mode is accepted; regular files default to 0600. Supply an explicit mode for predictable directory permissions. |
| `ReadAsync`, `OpenWriteCloseAsync` | Single bounded READ, and existing regular-file OPEN/WRITE/COMMIT/CLOSE with verifier validation and no automatic replay. Filesystem tests compare exact bytes. |
| `ReadLinkAsync` (unreleased for v4.1) | Reads an existing symbolic link as literal bytes, even when its target does not exist. It does not decode, normalize or follow the target. Filesystem fixtures check the target bytes and file ID across a same-directory rename. On a regular file the server status is preserved: Linux returns `WRONG_TYPE` and Ganesha VFS returns `INVAL`. |
| `RenameAsync`, `RemoveAsync` | Move regular files within the same export and remove a regular file or empty directory. No cross-filesystem, replacement or recursive removal guarantee. |
| `SecInfoAsync` | Lists server security flavors for a path; does not switch authentication. |

### NFSv4.1 session operations

The public direct path manages one forechannel slot. It sends RECLAIM_COMPLETE on a freshly negotiated identity with no prior state to reclaim. The [protocol model](../src/NfsSharp.Protocol/NfsV4Types.cs) does not expose management of the live session.

The [writable fixture tests](../tests/NfsSharp.Tests/NfsV41IntegrationTests.cs) check new file creation and collision, OPEN/WRITE/COMMIT/CLOSE, and file identity across a move and removal. Linux kernel NFS and the distinct Ganesha 4.3 FSAL_VFS fixture check exact bytes written to a filesystem before and after rename. The VFS fixture uses ext4 and an unprivileged AUTH_SYS identity. Ganesha FSAL_MEM returns synthetic READ contents; its routine checks protocol, not stored data, durability, or production access control. OPEN requests no delegation. These tests do not exercise state reclaim.

The Linux filesystem fixture also checks that a different unprivileged AUTH_SYS identity cannot read a mode-`0600` file, and that an explicitly new client reads the same committed bytes and file ID after a service restart. The original connection fails and stays unusable. This is not automatic recovery of a session, open, lock or delegation.

The [internal metadata batch](../src/NfsSharp.Client/NfsV41MetadataSession.cs) uses a dedicated, already connected stream, not `NfsV4Client`. [Scripted RPC fixtures](../tests/NfsSharp.Tests/NfsV41MetadataSessionTests.cs) check the complete COMPOUND bodies, operation order, setup and slot numbers, a missing name, refusal and cleanup errors. The [server test](../tests/NfsSharp.Tests/NfsV41IntegrationTests.cs) runs on **NFS-Ganesha 4.3 MEM** and **Ubuntu 24.04 Linux kernel NFS**, each minor version 1 only, read-only, loopback TCP 2049, and AUTH_SYS UID/GID 65534. CI requires it to execute on Linux/.NET 10; the earlier Ganesha-only run used .NET 9 and TCP 20491. See the [fixtures and artifacts](../tests/integration/README.md#internal-nfsv41-metadata-fixture).

| Operation | Internal evidence on that server | Limits |
| --- | --- | --- |
| EXCHANGE_ID | Fresh client ID, SP4_NONE and a metadata-serving role | No persistent owner, layouts, trunking or migration. |
| CREATE_SESSION | Server-supplied setup sequence, 16-byte session ID and [channel fields](#nfsv41-create_session-fields-xdr-only) | One forechannel connection, no RDMA or backchannel binding. |
| SEQUENCE, PUTROOTFH, LOOKUP, GETATTR | Slot 0, sequence IDs 1–3. Two `/export` directory results with LOOKUP NOENT for `/absent` between them. | Only the file type of a root child. No OPEN, data I/O, locks or recallable state. |
| DESTROY_SESSION, DESTROY_CLIENTID | Separate successful calls in that order | No retry. Failed cleanup can leave state until expiry. |
| BIND_CONN_TO_SESSION, BACKCHANNEL_CTL and other session features | Not used by the public helpers | No transparent reconnect, state recovery, callbacks or delegation handling. RECLAIM_COMPLETE on a new public identity reports that there is no previous state to recover. |

This internal path accepts at most 32 names and has a 15-second batch deadline. After validated setup it attempts cleanup with a separate three-second deadline. It does not tear down an unverified identity. In the absence of a backchannel, Ganesha reported `SEQ4_STATUS_CB_PATH_DOWN`; these metadata operations need no callbacks. Other SEQUENCE status flags stop the batch. This is not evidence for public v4.1 use or for v4.2.

#### NFSv4.1 CREATE_SESSION fields (XDR only)

The internal [channel codec](../src/NfsSharp.Protocol/NfsV41CreateSessionChannels.cs) covers the adjacent forechannel and backchannel `channel_attrs4` fields shared by the request and success result in [RFC 8881 §18.36](https://www.rfc-editor.org/rfc/rfc8881#section-18.36). [Literal XDR fixtures](../tests/NfsSharp.Tests/NfsV41CreateSessionChannelsTests.cs) check the six unsigned counts per channel, the optional RDMA depth (absent and zero are different), and the position of the next field.

Separate offer checks reject increased sizes or depth and changed backchannel operation or request counts. Forechannel counts may be adjusted. As a local policy, a reply cannot add a depth where none was offered. The metadata batch additionally requires room for four operations, one slot and at least 1 KiB per message. The field fixtures alone do not establish interoperability.

#### NFSv4.1 slot policy (local tests only)

The session used by the public client applies a [single-slot policy](../src/NfsSharp.Client/NfsV41SingleSlot.cs). [Deterministic unit tests](../tests/NfsSharp.Tests/NfsV41SingleSlotTests.cs) use synthetic completions to verify that policy, not RPCs. They do not verify a server, transport, authentication mode, session creation, reconnect or exactly-once execution.

Callers queue for slot zero. Cancellation while waiting does not consume a sequence number. A matched SEQUENCE success consumes its sequence number even if a following operation fails. A SEQUENCE error, missing reply, or cancellation during dispatch retires the session. The client sends no automatic retry, even for a read. [Session RPC tests](../tests/NfsSharp.Tests/NfsV41MetadataSessionTests.cs) verify that a WRITE/COMMIT with no reply is sent only once and later calls cannot reuse the slot. This does not tell callers whether the server executed that write. Connect a new client and inspect any potentially changed data before retrying a mutation.

Slot 0 has one owner at a time. Its first sequence ID is 1; a matching successful SEQUENCE advances it modulo 2³², even if a later operation in the COMPOUND failed. See [RFC 8881 §2.10.6.1](https://www.rfc-editor.org/rfc/rfc8881#section-2.10.6.1) and [§18.46](https://www.rfc-editor.org/rfc/rfc8881#section-18.46). The local policy is deliberately conservative:

| Observation | Ownership and retry boundary |
| --- | --- |
| Canceled before dispatch, including while queued | Nothing sent by this call. No number consumed. A new call may be submitted. |
| Matching session, slot and sequence IDs with SEQUENCE success | Return the result, including any operation failure. A reported disconnect after that reply retires the slot without losing the result. |
| SEQUENCE error, including BADSESSION, BADSLOT or SEQ_MISORDERED | Surface the status and retire the slot. Do not guess a replacement sequence number. |
| Timeout, cancellation or disconnect after dispatch without a verified reply, or a mismatched echo | Completion is unknown. Retire the slot, reject queued calls and do not repeat the request. Check the effect of a possible mutation independently. |

Dispatch is attempted at most once, even for reads. The metadata fixture uses a bounded cancellation token and a single stream with retries disabled. A new client negotiates its own session rather than resetting the old slot. Automatic reconnect, transparent session re-establishment, multiple slots, callbacks and backchannels remain unavailable. The Linux service-restart test verifies only explicit new-client readback.

### Supported NFSv4.2 profile

The supported public profile is direct NFSv4.2 over TCP 2049 with AUTH_SYS on .NET 10. Pass minor version 2 explicitly and set `PortmapPort = 0`. The legacy `EnableExperimentalNfsV42` option remains available for source compatibility without an obsoletion warning; public direct connections behave the same for either value. NFSv3 and each NFSv4 minor version are selected separately. The client never switches versions automatically.

CI verifies the listed helpers on .NET 10 against disposable Ubuntu Linux kernel NFS and NFS-Ganesha 4.3 VFS peers configured for minor version 2 only. Exports accept unprivileged source ports and the configured AUTH_SYS numeric identity. Paths resolve from the v4 pseudo-root. AUTH_SYS does not encrypt traffic or cryptographically authenticate users; use it on a trusted network. Other client operating systems, server versions and backing filesystems are outside the verified scope.

| Supported scope | Public helpers |
| --- | --- |
| Directory and file attributes, listing and named security-flavor discovery | `GetAttributesAsync`, `ReadDirAsync`, `SecInfoAsync` |
| Directory and guarded regular-file creation, bounded file I/O, rename to an unused name within the export, and removal | `CreateAsync`, `ReadAsync`, `OpenWriteCloseAsync`, `RenameAsync`, `RemoveAsync` |
| Access and existing symlink inspection | `AccessAsync`, `ReadLinkAsync` |
| Sparse extents and range allocation | `SeekAsync`, `SeekExtentAsync`, `AllocateAsync`, `DeallocateAsync` |

Named `SecInfoAsync` reports security flavors; it does not change credentials or expose authenticated SECINFO_NO_NAME. `ReadLinkAsync` reads an existing link target; public link creation is not part of this profile. The public session uses one forechannel slot, without callbacks. Use `OpenWriteCloseAsync` with `FileSync` for verified bounded writes, rather than anonymous `WriteAsync`. A single `ReadAsync` call may return fewer bytes than requested. On a lost connection, create a new client and verify data before retrying any operation whose outcome is unknown. There is no automatic replay, state/session reclaim, v4.1+ raw COMPOUND, or public v4 Kerberos. Private locking, size changes, link creation and other advanced fixtures do not expand the public profile.

### NFSv4.2 advanced operations

See the [NFSv4.2 verification matrix](nfsv42-conformance.md) for inherited requirements, feature dependencies and explicit backend evidence.

The [real v4.2 session tests](../tests/NfsSharp.Tests/NfsV42IntegrationTests.cs) require Linux kernel NFS and Ganesha VFS to accept minor version 2 and reject minor version 1. The public namespace test connects without the legacy flag, creates and lists a directory entry, queries its security flavors, renames the file and reads back exact bytes before removal. The session requests operation fencing in EXCHANGE_ID; only an explicit INVAL during registration permits one same-version retry without that optional bit.

The [range integration tests](../tests/NfsSharp.Tests/NfsV42IntegrationTests.cs) exercise real opens and close, allocation and retained file size, neighboring data, hole reads, and SEEK results. `SeekExtentAsync` exposes the wire EOF flag. `SeekAsync.IsHole` instead reports a hole located before EOF. The test requires NXIO when the requested starting offset is beyond EOF. Advanced helpers remain gated below minor version 2.

| Operation | Public API | Local evidence | Not verified |
| --- | --- | --- | --- |
| SEEK | `SeekAsync`, `SeekExtentAsync` | Supported: read-open state, data and hole offsets, NXIO beyond EOF. | Additional filesystems, storage types and server versions. |
| ALLOCATE | `AllocateAsync` | Supported: write-open state, file growth and zero readback on the tested fixtures. | Storage exhaustion and durable reservation guarantees across failures. |
| DEALLOCATE | `DeallocateAsync` | Supported: write-open state, retained size, zeroed hole and unchanged adjacent data. | Additional filesystems, server versions and failure boundaries. |
| READ_PLUS | Internal only | Linux reconstructs the exact sparse file bytes. The packaged Ganesha VFS peer returns success and EOF but its extents omit written prefix bytes; ordinary READ proves those bytes were stored. Literal XDR fixtures separately cover whole-hole extents. | No public read path uses this response; Ganesha is incompatible for this operation in the tested package. |
| IO_ADVISE | Internal only | Linux returns NOTSUPP. A literal response fixture verifies advice bitmap and read result framing. | No safe positive real-server result has been established; Ganesha VFS advisory calls are not enabled. |
| COPY | `CopyAsync` | Experimental: synchronous same-server COPY, separate read/write OPEN state, exact Linux range readback with preserved neighboring bytes. Ganesha VFS returns NOTSUPP. A stability shortfall requires COMMIT with the same verifier. | Async and inter-server copy, other backends and cross-filesystem boundaries. |
| CLONE | `CloneAsync`, `CloneRangeAsync`, `GetCloneBlockSizeAsync` | Experimental: native CLONE on Linux XFS with reflink enabled, reported allocation granularity and independent writes after clone. Ganesha VFS returns NOTSUPP. | Other reflink backends, cross-filesystem boundaries and arbitrary unaligned ranges. |

Other v4.2 opcode names have no dedicated client helpers. A local rejection does not establish how a server would report an unsupported operation.

#### RFC 7862/7863 baseline feature inventory

[RFC 7862 §13](https://datatracker.ietf.org/doc/html/rfc7862#section-13) classifies all new forechannel operations as optional overall. Some become required when their feature is implemented. The base v4.1-derived requirements are separate; a read-only client and a client with no backchannel have different obligations from a writable client with callbacks. [RFC 7863](https://datatracker.ietf.org/doc/html/rfc7863) defines the XDR. Extensions introduced by other RFCs, such as extended attributes, require a separate scope. The inventory is not a support claim.

| Feature | New operations or attributes | Interoperability evidence needed |
| --- | --- | --- |
| Space reservations and sparse files | ALLOCATE (59), DEALLOCATE (62), READ_PLUS (68), SEEK (69) | Compare readback, file size and data/hole offsets on a filesystem that implements the relevant operation. Check unsupported and partial results without changing file bytes unintentionally. |
| Application data blocks | WRITE_SAME (70), required when application data blocks are implemented | Verify the repeated pattern on a server that implements the operation, including short writes and committed data. Ordinary WRITE is not evidence for WRITE_SAME. |
| Same-server and inter-server file copying | COPY (60) is required for the respective copy feature; COPY_NOTIFY (61) is required for inter-server copy. OFFLOAD_CANCEL (66) and OFFLOAD_STATUS (67) are optional; CB_OFFLOAD is required with copy feature support per Table 6. | Use separately opened source and destination state, check exact bytes and count, and verify async completion/cancellation on a backchannel. Inter-server evidence requires two cooperating, separately authorized servers and the RPCSEC_GSSv3 copy privileges when server policy requires them. |
| Server-side cloning | CLONE (71), recommended clone_blksize (77) | Verify exact bytes and alignment on a reflink-capable fixture, separate from COPY and from ext4-only evidence. |
| I/O advice | IO_ADVISE (63) | Test what advice is accepted on a server that implements the operation. Accepted advice is not a guarantee of performance. |
| Parallel NFS reporting | LAYOUTERROR (64), LAYOUTSTATS (65), both optional with pNFS | Require a real pNFS layout, metadata and data servers, and a client that manages layout and device state. The direct single-session path does not negotiate pNFS I/O. |
| Change and space metadata | Recommended space_freed (78) and change_attr_type (79) | Confirm attribute presence and semantics, including explicit absence on filesystems that do not supply them. |
| Labeled NFS | Recommended sec_label (80) in GETATTR/SETATTR | Require a server and test host configured with a matching supported labeled-NFS policy and controlled test data. An echoed opaque label without policy enforcement is not sufficient. |
| Session fencing and inherited operation changes | EXCHANGE_ID fencing capability, a recommendation; GETDEVICELIST is forbidden in v4.2. | Distinguish a server returning the fence flag from proving that outstanding work finishes before session destruction. Retain explicit session-loss behavior and never replay an uncertain mutation. |

The current internal baseline is one AUTH_SYS/TCP forechannel slot with no callback channel or transparent state recovery. It is not evidence for pNFS, authenticated or async offload, or labeled NFS. For the broader tracking criteria see [#113](https://github.com/GaTTGeng/NfsSharp/issues/113) and [#114](https://github.com/GaTTGeng/NfsSharp/issues/114).

### Promoting an NFSv4 operation

Before marking a specific operation **supported** in the minor-version matrix ([#114](https://github.com/GaTTGeng/NfsSharp/issues/114)):

1. Exercise its documented public API on the advertised .NET targets. Add deterministic request and response fixtures for success, bounds, unsupported operations, status propagation and failure partway through a COMPOUND.
2. Link a real-server test for that minor version, naming the server and version, export, transport, authentication and platform. Check visible results, including any file or metadata changes. Record server-specific failures separately.
3. Verify the state lifecycle and recovery promised by that API, including how callers learn of uncertain completion. For session-bound calls, cover negotiation, SEQUENCE, concurrent calls, disconnect and restart behavior on a named server. Do not infer support for other operations, minor versions or authentication modes.

## Protocol References

- [RFC 4506: External Data Representation Standard](https://www.rfc-editor.org/rfc/rfc4506)
- [RFC 5531: Remote Procedure Call Protocol Version 2](https://www.rfc-editor.org/rfc/rfc5531)
- [RFC 1813: NFS Version 3 Protocol Specification](https://www.rfc-editor.org/rfc/rfc1813)
- [RFC 2203: RPCSEC_GSS Protocol Specification](https://www.rfc-editor.org/rfc/rfc2203)
- [RFC 7530: Network File System Version 4 Protocol](https://www.rfc-editor.org/rfc/rfc7530)
- [RFC 8881: Network File System Version 4 Minor Version 1 Protocol](https://www.rfc-editor.org/rfc/rfc8881)
- [RFC 7862: Network File System Version 4 Minor Version 2 Protocol](https://datatracker.ietf.org/doc/html/rfc7862)
- [RFC 7863: NFSv4.2 XDR Description](https://www.rfc-editor.org/rfc/rfc7863)

## Verification Approach

Compatibility work should use the smallest useful test:

1. Unit tests for XDR encoding, decoding, validation, status mapping, and deterministic helpers.
2. Protocol fixture tests for RPC requests and responses, including malformed and boundary payloads.
3. Real-server integration tests for observable NFS behavior and lifecycle.
4. Fault-injection tests for timeout, disconnect, retry, restart, stale-handle, and partial-I/O behavior.
5. A documented server matrix for behavior known to vary across implementations.

Packet normalization may remove transport identifiers or other non-semantic values. It must not hide procedure arguments, status codes, attributes, verifier changes, or ordering that callers can observe.

## Current Integration Evidence

The repository runs the shared NFSv3 integration suite against both fixtures documented in [tests/integration/README.md](../tests/integration/README.md). CI retains `.trx` results and server diagnostics even when a test fails.

| Server baseline | Server and storage | Explicit wire/security configuration | Intentional behavior differences | CI evidence |
| --- | --- | --- | --- | --- |
| NFS-Ganesha | Ubuntu 24.04 container, Ganesha 4.3 package, in-memory FSAL | Portmapper v2, mount v3, NFSv3 over TCP, AUTH_SYS UID/GID `0`, `/export` advertised to `*` | FSSTAT capacity and PATHCONF link limits may be reported as unavailable (`0`). Replacing an existing rename target currently returns `IO` and preserves both files. | `nfs-v3-integration-results` contains `.trx`, Compose state, and server logs. |
| Linux kernel NFS | Ubuntu 24.04 runner, maintained `nfs-kernel-server` package, runner file system | Portmapper v2, mount v3, NFSv3 over TCP only, AUTH_SYS UID/GID `0`, `insecure`, `no_root_squash`, `/srv/nfssharp-kernel-export` advertised to `*` | Capacity and link-limit fields reflect the backing file system. POSIX replacement rename succeeds and replaces the target. | `nfs-v3-kernel-integration-results` contains `.trx`, OS/package/kernel versions, RPC/export state, enabled NFS versions, and service logs. |
| NFS-Ganesha (Kerberos) | Ubuntu 24.04 container, Ganesha 4.3 (`4.3-8ubuntu1`), in-memory FSAL, disposable MIT KDC (`krb5-kdc`) | Portmapper v2, mount v3, NFSv3 over TCP, Linux MIT GSSAPI (`KerberosGssMechanism`), QOP 0, `krb5`/`krb5i`/`krb5p` on `/export` (RW) and `/readonly` (RO), `krb5p` on `/private` (RW) | Covers context creation/rollover/destroy, concurrent calls, GETATTR/WRITE/READ/DELETE, read-only `ROFS`, principal-specific `0600` `ACCES`, `krb5p`-only `AUTH_TOOWEAK`, verifier/body tampering, authenticated retry with late first-attempt reply discard and replayed-verifier rejection, real-server log/exception redaction, ticket/context expiry (`CREDPROBLEM`/`CTXPROBLEM`), service keytab KVNO rekey, credential-cache destruction with existing-context survival and new-session failure, and existing-client failure followed by a new connection after `ganesha.nfsd` restart. | `kerberos-integration-results` contains `.trx`, package versions, export state, and Ganesha logs. |
| Linux kernel NFS (Kerberos) | Ubuntu 24.04 runner, maintained `nfs-kernel-server` + `gssproxy`, runner file system, isolated disposable MIT KDC (`krb5-kdc`) | Portmapper v2, mount v3, NFSv3 over TCP only, Linux MIT GSSAPI (`KerberosGssMechanism`), QOP 0, AES-SHA1 enctypes (`aes256-cts-hmac-sha1-96`, `aes128-cts-hmac-sha1-96`), `krb5`/`krb5i`/`krb5p` on `/srv/nfssharp-kernel-kerberos/export` (RW) and `/srv/nfssharp-kernel-kerberos/readonly` (RO), `krb5p` on `/srv/nfssharp-kernel-kerberos/private` (RW) | Runs the same 44-case Kerberos suite. Rejects weaker services on the `sec=krb5p` export with `NFS3ERR_ACCES` rather than RPC `AUTH_TOOWEAK`. Because kernel `sunrpc` retains `auth.rpcsec.context` entries across `nfs-server` unit restarts, the restart fixture flushes `/proc/net/rpc/auth.rpcsec.context/flush` alongside restarting `nfs-server` to verify context-table reset behavior. | `kerberos-kernel-integration-results` contains `.trx`, OS/package/kernel versions, RPC/export state, enabled NFS versions, kernel GSS enctypes, `use-gss-proxy` state, and `gssproxy`/`rpcbind`/`nfs-server` logs. |

The shared assertions cover discovery and repeated mount/unmount, metadata and ACCESS, directory enumeration and pagination, reads, writes and COMMIT, create/remove/rename/link/attribute mutations, and FSSTAT/FSINFO/PATHCONF queries. Assertions accept only documented protocol-valid differences: optional link/permission capabilities and unavailable zero-valued capacity fields. CI explicitly requires the Ganesha MEM replacement rename to return `IO` while preserving both files and the Linux kernel replacement rename to replace the target successfully, and similarly enforces the server-specific `sec=krb5p` weak-service rejection (`AUTH_TOOWEAK` on NFS-Ganesha vs `NFS3ERR_ACCES` on Linux kernel NFS), so any fixture changing behavior fails its job. The tests do not generalize either fixture's storage-specific values.

This is a two-server AUTH_SYS and Linux MIT Kerberos baseline (NFS-Ganesha 4.3 and Ubuntu 24.04 Linux kernel NFS) rather than a broad production-support claim. UDP, non-Linux Kerberos platforms, explicit `GssCredentials`, transparent context refresh, identity mapping beyond the isolated fixtures, broader server restart/verifier recovery, larger data sets, cross-file-system operations, unsupported-operation policies, and additional server implementations remain unresolved.

## Reporting a Gap

[Open an NFS compatibility issue](https://github.com/GaTTGeng/NfsSharp/issues/new?template=nfs_compatibility_gap.yml) and include:

- NfsSharp package and version;
- NFS protocol version and authentication mode;
- server implementation and version;
- the smallest code and server setup that reproduce the behavior;
- expected or reference behavior and actual NfsSharp behavior;
- sanitized logs, packet traces, or RFC references when available.
