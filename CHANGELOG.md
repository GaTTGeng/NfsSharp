# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Allow `NfsV4Client.ReadLinkAsync` on direct NFSv4.1 sessions to read the literal target bytes of an existing symbolic link without following it.
- Expose `NfsV4Attr.System` as the standard `FATTR4_SYSTEM` wire identifier (46), without changing default attribute requests or adding typed decoding.

## [2.2.0] - 2026-12-21

### Added

- Add bounded sequential NFSv4 reads with an explicit byte limit and protocol-EOF termination.

### Changed

- Keep bounded reads within the negotiated NFSv4.1/4.2 response capacity without reconnecting or replaying requests.


## [2.1.0] - 2026-12-21

### Added

- Add an opt-in NFSv3 EXCLUSIVE CREATE API for an eight-byte create verifier, preserving an omitted result handle or attributes without changing the guarded default.
- Add canonical NFSv4 attribute identifiers and symbolic session/offload statuses from the published wire registries.

### Changed

- Correct the public NFSv4.1 attribute names and the NFSv4.2 `XATTR_SUPPORT` identifier. The previous names remain obsolete source-compatible aliases where possible; callers that inlined the old numeric values must recompile.
- Represent NFSv4 `MAXREAD` and `MAXWRITE` with their RFC-specified 64-bit width.

## [2.0.0] - 2026-12-17

### Breaking changes

- `NfsSharp.Client` and `NfsSharp.Protocol` now target only `net10.0`. Retarget applications to .NET 10 before upgrading. Applications on .NET 8 or 9 can continue using the published 1.5.0 packages.

### Changed

- The [NFSv3 TCP/AUTH_SYS profile](docs/nfs-compatibility.md#supported-nfsv3-profile) continues to be available through the high-level facade and direct client.
- Define a [supported direct NFSv4.0 profile](docs/nfs-compatibility.md#supported-nfsv40-profile) for the documented helpers over TCP 2049 with AUTH_SYS. Verify the profile in CI against the Ubuntu Linux kernel server and the NFS-Ganesha MEM protocol fixture, including explicit reconnect and read-back after a kernel NFS service restart. Raw v4.0 COMPOUND remains experimental.
- Define a separate [supported direct NFSv4.1 profile](docs/nfs-compatibility.md#supported-nfsv41-profile) for metadata, directory listing, file creation, reads, stateful writes, rename, remove, and SECINFO over TCP/AUTH_SYS. One forechannel slot is managed by the client. After transport loss, create a new client and inspect possibly changed data before retrying. There is no automatic replay, session or lease reclaim, raw v4.1 COMPOUND, or v4 Kerberos in this profile.
- Define a [limited supported NFSv4.2 profile](docs/nfs-compatibility.md#supported-nfsv42-profile) for basic metadata and file helpers, ACCESS, READLINK, SEEK, ALLOCATE and DEALLOCATE. Select minor version 2 explicitly on .NET 10 with direct TCP and AUTH_SYS. `EnableExperimentalNfsV42` is retained for source compatibility without an obsoletion warning and is not required for these public connections. COPY and CLONE remain experimental; clients never switch protocol versions automatically.
- Limit raw `CompoundAsync` to operations with implemented result layouts, even in the final position. Raw SETATTR retains the server's failure status and attributes-set bitmap.

### Fixed

- Apply `CommandTimeout` to NFSv4.0 port discovery, preserve whether the server supplied each decoded attribute, and use the same explicit directory handle for every READDIR page.

## [1.5.0] - 2026-12-14

### Added

- Documented [NFSv4 evidence by minor version](docs/nfs-compatibility.md#nfsv4-boundary). The experimental v4.0 client was tested against NFS-Ganesha 4.3 and 6.5 MEM over TCP with AUTH_SYS. The read-only v4.1 metadata test on Ganesha 4.3 uses an internal client and does not enable public sessions.

### Changed

- The experimental `NfsV4Client` now rejects v4.1 and v4.2 before connecting. Raw COMPOUND requests must declare minor version 0 and only v4.0 request opcodes. There is no fallback to v4.0.

### Fixed

- Corrected v4.0 client registration, COMPOUND framing and error handling, regular-file creation, stateful write cleanup and directory continuation.
- Fixed v4.0 timestamp decoding and corrected `NfsV4Attr` values. Recompile callers that inlined older `NfsV4Attr` constants for file IDs, file counts or timestamps.

## [1.4.0] - 2026-11-27

### Changed

- Added an isolated Ubuntu 24.04 Linux kernel NFS (`nfs-kernel-server` + `gssproxy`) Kerberos integration fixture and CI job running the full 37-case RPCSEC_GSS suite across `krb5`, `krb5i`, and `krb5p`, documenting server-specific `sec=krb5p` weak-service rejection (`AUTH_TOOWEAK` on NFS-Ganesha vs `NFS3ERR_ACCES` on Linux kernel NFS) and promoting Linux MIT Kerberos RPCSEC_GSS in the compatibility matrix from `Experimental` to `Partial`.
- Extended the experimental Kerberos/NFS-Ganesha fixture to verify that an existing client fails after a server restart and a new client can establish a context in all three RPCSEC_GSS service modes.
- Expanded the experimental Kerberos/NFS-Ganesha fixture and CI evidence capture to verify principal-specific mode-`0600` authorization, privacy-only export enforcement (`AUTH_TOOWEAK`), concurrent RPCSEC_GSS calls and authenticated `RPCSEC_GSS_DESTROY` cleanup, real-server verifier and protected-body tampering through a local TCP proxy, short-lived ticket/context expiry with renewed-ticket rollover, and live service keytab KVNO rekey.
- Extended the experimental Kerberos/NFS-Ganesha fixture to verify that a read-only export rejects file creation in all three RPCSEC_GSS service modes.
- Created an independently owned Kerberos GSS mechanism for each mounted NFS session and dispose it with that session; custom GSS mechanisms transfer to the client session and must be supplied fresh for each session. Valid out-of-order GSS MIC and privacy tokens are accepted while replay and expired-token statuses remain rejected.
- Added an experimental Linux MIT GSSAPI Kerberos mechanism for `WithKerberos`, backed by the process credential cache and supporting MIC and privacy operations; explicit `GssCredentials` and cross-platform support remain unavailable. Linux interoperability is covered by the NFS-Ganesha and kernel NFS Kerberos fixtures; other platforms remain unverified.
- Added an optional RPCSEC_GSS MIC result contract that reports the QOP used and distinguishes invalid MICs from unsupported-QOP and mechanism failures; legacy mechanism interfaces remain supported.
- Restricted `NoOpGssMechanism` to deterministic protocol fixtures by rejecting it in client configuration for every RPCSEC_GSS service. RPCSEC_GSS context and reply verification failures preserve cancellation behavior while redacting mechanism exception details.
- Bounded concurrent RPCSEC_GSS calls by both the configured per-connection limit and the negotiated sequence window, while correlating out-of-order replies by XID and attempt record. Server `CREDPROBLEM` and `CTXPROBLEM` replies invalidate the session and surface their auth status without replaying operations; a new client connection is required to establish a replacement context.
- Marked the NFSv3 overloads that default null options as nullable in their public signatures.

### Fixed

- Decode NFSv4 GETATTR access and modification times into UTC `DateTime` values, retaining 100-nanosecond precision.
- Retire and dispose RPCSEC_GSS contexts after protection failures or terminal reconnect failures without falling back to AUTH_SYS. Redact header-MIC, mechanism factory/property, cancellation, and cleanup exception details, preserve caller cancellation, and reject nonzero QOP for legacy MIC mechanisms.
- Prevented stale concurrent RPCSEC_GSS `svc_none` requests from being transmitted after the session is rejected.
- Send an authenticated RPCSEC_GSS_DESTROY before closing an established NFSv3 session, and reject RPCSEC_GSS options in the experimental NFSv4 client, which currently sends AUTH_SYS.

## [1.3.0] - 2026-10-13

### Added

- Added opt-in `WriteSafelyAsync` / `WriteFileSafelyAsync` APIs that stage streamed writes privately in a guarded-created sibling file, preserve an existing destination's mode, COMMIT writes that are not `FILE_SYNC`, validate write verifiers, and rename into place after a complete transfer.
- Added bounded concurrent AUTH_SYS RPC calls over one NFSv3 TCP connection, dispatched by XID through a single receive loop; RPCSEC_GSS calls remain serialized.
- Added `NfsClientOptions.MaxOutstandingRpcCallsPerConnection` and `NfsClientBuilder.WithMaxOutstandingRpcCallsPerConnection`, defaulting to 32 outstanding calls.
- Added immutable per-attempt RPCSEC_GSS security records (`RpcSecGssCallRecord`) carrying XID, sequence number, service, QOP, context generation, and procedure identity. Sequence numbers are allocated once per transmitted attempt, including retries.
- Added `IRpcSecGssQopMechanism` for QOP-aware MIC and wrap/unwrap operations, and `RpcSecGssMechanism` helpers for QOP dispatch and cryptographic-strength classification.
- Added `NfsFattr.AtimeTimestamp` and `NfsFattr.MtimeTimestamp` alongside `CtimeTimestamp` so raw NFS nanosecond precision is available for every fattr3 timestamp, including Unix epoch zero.

### Changed

- Per-call timeouts and cancellations remove only their pending RPC; a canceled partial write or stalled partial reply retires the shared connection so later calls can reconnect safely. Fatal receive errors also trigger reconnection before a later call.
- Corrected RPCSEC_GSS `rpc_gss_proc_t` discriminators to RFC 2203 values (`DATA=0`, `INIT=1`, `CONTINUE_INIT=2`, `DESTROY=3`) and encoded `rpc_gss_cred_t` as version / gss_proc / seq_num / service / handle. Obsolete aliases `Create`, `GetMic`, and `Wrap` remain for source compatibility.
- RPCSEC_GSS request verifiers are now GSS MICs over the RPC header up to and including the credential (RFC 2203 section 5.3.1).
- Documented that RPCSEC_GSS remains experimental and that mechanism correctness and real Kerberos interoperability are not yet demonstrated; applications must not treat the surface as an end-to-end Kerberos security guarantee.
- Added `IRpcSecGssPrivacyMechanism` so privacy mechanisms report the returned QOP and confidentiality state; privacy configuration now requires this contract.

### Fixed

- Prevented an expired directory-cache lookup from removing a fresh entry published concurrently.
- RPCSEC_GSS context establishment now uses RFC 2203 INIT/CONTINUE_INIT credentials over NULLPROC, validates continuation verifier rules and stable context handles, and verifies the completed context's `seq_window` MIC before publishing it.
- Preserved NFSv3 Unix epoch timestamps (`nfstime3` seconds=0, nanoseconds=0) instead of treating them as absent values. Absent optional attributes are represented only through `post_op_attr` / `name_attributes` presence flags.
- RPCSEC_GSS data-reply verifiers are now validated fail-closed against the network-order request sequence number using the request QOP before any procedure result is exposed. Missing, wrong-flavor, empty, mismatched, or unverifiable MICs are rejected, including on accepted RPC errors. Replay against a replaced context generation is rejected.
- `NegotiateGssMechanism` no longer pretends to compute or verify MICs through the Negotiate handshake API. Those operations fail closed until a real GSS integrity API is wired, so unbound verifiers cannot be accepted. `RpcSecGssMechanism.CanComputeMic` and `ProvidesCryptographicProtection` report it as false, and configuration is rejected for every service (including `rpc_gss_svc_none`) because the mandatory data-call header MIC cannot be produced.
- Accept server-selected RPCSEC_GSS `seq_window` values above the local default of 64; only a zero window is rejected (RFC 2203 does not cap the negotiated window).
- `NoOpGssMechanism` emits a deterministic nonempty verifier so the permitted `rpc_gss_svc_none` data-call path stays usable.
- RPCSEC_GSS integrity requests and results now encode the RFC 2203 protected-body envelope and validate the MIC and embedded sequence before exposing procedure results; privacy bodies require successful confidential wrapping/unwrapping with the requested QOP.

### Security

- `NoOpGssMechanism` is rejected when integrity or privacy service is requested; it remains deterministic-test-only and is never interoperability evidence.

### Dependencies

- Updated `Microsoft.Extensions.Logging.Abstractions` to 10.0.12 and `Microsoft.SourceLink.GitHub` to 10.0.401.
- Updated the test toolchain: `Microsoft.NET.Test.Sdk` to 18.10.0, `xunit.runner.visualstudio` to 4.0.0, and `coverlet.collector` to 10.1.0.

## [1.2.0] - 2026-08-13

### Added

- Added public `RpcAuthSys`, `RpcReply`, `RpcReplyParser`, and `MountV3Status` protocol helpers, plus bounded `XdrReader.Opaque(int)` and `SkipOpaque(int)` overloads.
- Added an Ubuntu 24.04 Linux kernel NFSv3 integration fixture and CI job as a second-server interoperability baseline, including retained server diagnostics and cross-server compatibility documentation.

### Changed

- Reconciled the public roadmap with completed M1 and M2 delivery evidence and made M3 reliability and production I/O the current implementation focus without broadening the documented NFS compatibility contract.

### Fixed

- Validated NFSv3 mutation, durability, and capability procedure result arms with status-preserving fixtures, and rejected malformed FSINFO `time_delta` nanoseconds values.
- Hardened NFSv3 read-side result validation by rejecting ACCESS grants outside the requested mask, bounding READ response data to the requested size, rejecting non-terminal empty READ responses, and surfacing unsupported `fattr3` file sizes as protocol exceptions.
- Validated complete ONC RPC reply envelopes, including XID correlation, accepted and denied failure variants, reply verifier bounds, and invalid discriminators before exposing a procedure result.
- Hardened NFSv3 RPC record decoding for fragmented and truncated records, and rejected non-zero XDR padding bytes.
- Made NFSv3 portmapper discovery fail explicitly for unavailable or invalid TCP mappings instead of falling back to an implicit NFS port, and preserved RPC program/version/procedure rejection context and mount status names in public exceptions.
- Made NFSv3 unmount transport failures observable while still closing the local NFS connection and retaining idempotent repeated unmount behavior.

### Dependencies

- Updated `Microsoft.Extensions.Logging.Abstractions` to 10.0.11 and `Microsoft.SourceLink.GitHub` to 10.0.400.
- Updated `actions/setup-dotnet` to v6 for build and release workflows.

## [1.1.2] - 2026-07-21

### Fixed

- Ensured NFSv3 direct-client and facade write operations honor an already-cancelled token before validating connection or mount state or performing network work.
- Reject non-terminal NFSv3 directory pages that do not advance their enumeration cookie, preventing malformed responses from causing an infinite loop.
- Limit the total size of multi-fragment ONC RPC records to 64 MiB for NFSv3 and NFSv4 clients.

## [1.1.1] - 2026-07-08

### Fixed

- Corrected NFSv4 `nfsstat4` constants and descriptions used in protocol exceptions.
- Corrected NFSv4 COMPOUND response decoding to read `status`, `tag`, and operation results in wire order, preserve operation payloads, and decode `fattr4` attribute lists as XDR opaque data.
- Corrected NFSv4 `OPEN4_NOCREATE` argument encoding by removing create-only fields from open-existing requests.
- Corrected NFSv4.2 `COPY` and `CLONE` request construction, including source/destination filehandle order, COPY argument layout, CLONE opcode use, and COPY response payload capture.
- Corrected NFSv4 `SECINFO` path handling so the operation resolves the parent directory and sends only the target name.
- Corrected NFSv4 `SECINFO` RPCSEC_GSS response decoding to treat `sec_oid4` as a single XDR opaque value.
- Corrected NFSv4.1+ `OPEN_DELEGATE_NONE_EXT` response capture so legal OPEN responses with extended no-delegation reasons are accepted.
- Hardened XDR boolean decoding to reject malformed values other than `0` or `1`.

## [1.1.0] - 2026-07-06

### Added

- Repeatable NFSv3 integration harness backed by an NFS-Ganesha test server.
- Deterministic NFSv3 fixture materialization for directory, file, link, permission, and boundary-file scenarios.
- Real-server coverage for NFSv3 export discovery, mount/unmount lifecycle, metadata lookup, ACCESS, READLINK, READDIR, READDIRPLUS, file reads, file writes, COMMIT, create/remove, rename, links, attribute mutation, FSSTAT, FSINFO, PATHCONF, directory caching, reconnect, timeout, and facade workflows.
- NFSv3 APIs for write and commit verifier inspection, file-system capability queries, guarded attribute updates, directory cache configuration, socket keepalive/no-delay options, and RPCSEC_GSS extension points.
- Compatibility matrix, roadmap, integration test evidence guide, pull-request checklist, and maintainer release guide.

### Changed

- Hardened NFSv3 stream validation, remote-read validation before local file creation, direct read-size guarding, directory cache invalidation/expiry, timeout recovery, and transient retry policy.
- Limited automatic retries to retry-safe discovery, mount negotiation, read-only NFS procedures, and `COMMIT` so mutating procedures are not replayed after transient transport failures.
- Updated repository CI to build, test, pack, run NFSv3 integration coverage, and upload NuGet/test artifacts.
- Updated NuGet packaging for .NET 8, .NET 9, and .NET 10 with SourceLink, symbols, package README, and Trusted Publishing release workflow.

### Fixed

- Corrected the default RPC machine-name fallback to `nfssharp`.
- Corrected NFSv4 `bitmap4` construction from attribute numbers and `stateid4` encoding/decoding as fixed `seqid + other` fields.

### Dependencies

- Updated GitHub Actions, xUnit runner, coverlet collector, and Microsoft.NET.Test.Sdk dependencies used by the test and CI toolchain.

## [1.0.0] - 2026-06-18

### Added

- Initial managed NFSv3 client and protocol packages.
