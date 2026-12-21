# API Overview

NfsSharp is split into small packages so applications can depend on the layer they need.

| Package | Main area |
| --- | --- |
| [`NfsSharp.Client`](https://www.nuget.org/packages/NfsSharp.Client) | High-level NFSv3 facade, direct NFSv3 APIs, and direct helpers for the defined NFSv4.0, NFSv4.1 and limited NFSv4.2 TCP/AUTH_SYS profiles. |
| [`NfsSharp.Protocol`](https://www.nuget.org/packages/NfsSharp.Protocol) | XDR primitives, ONC RPC helpers, NFSv3/NFSv4 models, status codes, and RPCSEC_GSS abstractions. |

The recommended entry point for applications is `NfsSharp.Client.NfsClient`, configured with `NfsClientBuilder`. Use `NfsV3Client` when you need direct mounted-client operations such as explicit handles, offset-based reads and writes, COMMIT, FSSTAT, FSINFO, PATHCONF, ACCESS, guarded `SETATTR`, or write/commit verifier inspection.

## NFSv3 exclusive creation

`NfsClient.CreateFileExclusiveAsync` and the direct `NfsV3Client` overloads use the EXCLUSIVE CREATE mode from [RFC 1813 §3.3.8](https://www.rfc-editor.org/rfc/rfc1813.html#section-3.3.8). Supply an opaque eight-byte verifier for the intended creation; this is not an attribute or an authorization credential. The server may reject this mode or omit the handle and post-operation attributes. The result distinguishes absence from a returned value.

This helper does not set initial file attributes, fall back to another CREATE mode, or automatically replay a CREATE. Use the existing guarded CREATE when you need to send initial attributes. Do not issue another create merely because a successful result omitted its handle.

## Client layer

`NfsSharp.Client` contains:

| Type | Purpose |
| --- | --- |
| `NfsClientBuilder` | Fluent configuration for credentials, privileged source ports, timeouts, retry behavior, bounded RPC concurrency, transfer sizes, directory caching, TCP options, logging, and RPCSEC_GSS hooks. |
| `NfsClient` | Stateful convenience facade for connect, export listing, mount, directory traversal, file I/O, metadata, links, mutations, and unmount. |
| `NfsV3Client` | Direct NFSv3 mounted client for export-relative and file-handle-oriented operations. |
| `NfsV4Client` | Direct helpers for the supported NFSv4.0 and NFSv4.1 profiles and the [limited v4.2 profile](nfs-compatibility.md#supported-nfsv42-profile). Raw COMPOUND is v4.0 only and experimental. |

The high-level facade remains NFSv3 over TCP. In 2.2.0, the [NFSv4.0](nfs-compatibility.md#supported-nfsv40-profile), [NFSv4.1](nfs-compatibility.md#supported-nfsv41-profile), and [limited NFSv4.2](nfs-compatibility.md#supported-nfsv42-profile) direct profiles cover the listed helpers with `PortmapPort = 0`, TCP 2049 and AUTH_SYS. After a lost connection, create a new client; the original one will not automatically reconnect, retry a mutation, or reclaim leases. The published 1.5.0 packages retain their experimental v4.0 designation and do not expose public v4.1 or v4.2.

`ConnectAsync` rejects RPCSEC_GSS options before network access. For v4.1 and v4.2, specify minor version 1 or 2 explicitly and use `PortmapPort = 0` with AUTH_SYS. The legacy `EnableExperimentalNfsV42` option is retained for source compatibility. It has no effect on public direct connections and is not obsolete. The client does not switch protocol versions automatically. Use `OpenWriteCloseAsync` for writes on a session; anonymous `WriteAsync` is rejected on these connections. `CompoundAsync` requires a v4.0 client and `NfsV4CompoundRequest.MinorVersion` set to `0`. Local rejections throw `NfsException` without a server status.

For a `GetAttributesAsync` result, `NfsV4Fattr.HasAttribute(NfsV4Attr.Size)` reports whether that reply supplied the value. An omitted size and a returned size of zero both read as `Size == 0`; only the latter has the Size bit set. For a `ReadDirAsync` entry, the requested attributes are type and file ID, not size. Presence describes the reply, not the server's supported-attributes list.

`NfsV4SessionInfo` is a protocol model only, not a handle for managing a live session. On a v4.0 connection, `CompoundAsync` accepts only operations with a [defined result layout](nfs-compatibility.md#nfsv40-operation-evidence), including in the final position. It returns the original status, and a failed raw SETATTR still carries its returned attributes-set bitmap in `Data`. See the [v4.2 matrix](nfs-compatibility.md#nfsv42-advanced-operations) for supported range helpers, experimental COPY/CLONE and remaining local gates.

READ_PLUS and IO_ADVISE remain internal. READ_PLUS has a known backend byte-integrity incompatibility; no safe positive real-server IO_ADVISE response has been established.

NFSv3 transient transport retries are conservative: automatic reconnect/retry is limited to retry-safe discovery, mount negotiation, read-only NFS procedures, and `COMMIT`. Mutating procedures such as `SETATTR`, `WRITE`, `CREATE`, `REMOVE`, `RENAME`, and link creation surface the transport failure to the caller instead of being replayed automatically.

For NFSv3, `NfsClientOptions.MaxRetries` sets the number of retries after the initial attempt. `RetryDelay` is a fixed delay between attempts, and caller cancellation interrupts that delay. A retry-safe procedure is sent again on a fresh connection after a transient transport failure; the RPC attempt receives a new XID. The client does not use exponential backoff, and applications should apply their own higher-level limits when coordinating repeated operations.

AUTH_SYS and RPCSEC_GSS NFSv3 calls can be outstanding concurrently on one TCP connection. The local bound defaults to 32 and can be changed with `NfsClientOptions.MaxOutstandingRpcCallsPerConnection` or `NfsClientBuilder.WithMaxOutstandingRpcCallsPerConnection`; RPCSEC_GSS also honors the server's negotiated `seq_window`. Replies are matched by XID and verified against their own attempt record. Operations on a GSS mechanism are serialized while calls are being protected or verified.

### RPCSEC_GSS security limits

RPCSEC_GSS negotiation and mechanism extension points are available (`WithKerberos`, `WithGssMechanism`, `IRpcSecGssMechanism`, `IRpcSecGssQopMechanism`, `IRpcSecGssPrivacyMechanism`). Context establishment validates the final `seq_window` verifier. Data replies fail closed on invalid or missing RPCSEC_GSS verifiers, and integrity/privacy bodies are verified or unwrapped with the exact per-attempt sequence number and QOP before any procedure result is exposed. Unmount sends a best-effort authenticated `RPCSEC_GSS_DESTROY` before closing the NFSv3 connection; Kerberos mechanisms are created per mounted session and disposed with that session.

If the server rejects a request with `RPCSEC_GSS_CREDPROBLEM` or `RPCSEC_GSS_CTXPROBLEM`, the current session is invalidated and the failure is surfaced with its distinct `auth_stat`. The client does not transparently replay the operation or recreate the context. `WithGssMechanism` transfers ownership of the configured mechanism to the client session when `ConnectAsync` starts; the client disposes it during teardown or failed setup. Supply a fresh custom mechanism for each client session, and create a new NFS client with a newly created mechanism before retrying.

Header MIC, reply-verifier, and protected-body failures retire and dispose the context. A disposed or rejected session keeps requiring GSS and cannot fall back to AUTH_SYS. If reopening a failed transport fails or is canceled, its context is also retired. Ordinary per-call cancellation and successful transport reconnection preserve a valid context. Mechanism exception details, including cleanup and cancellation details, are redacted; caller cancellation still carries the caller's token. An authenticated RPC procedure error alone does not retire the context.

Legacy mechanisms without `IRpcSecGssQopMechanism` support only QOP 0 through the MIC helpers; requesting a nonzero QOP fails explicitly. Implement `IRpcSecGssMicResultMechanism` to report the QOP actually verified and distinguish invalid MICs from unsupported QOP and mechanism failure.

Current scope and limitations:

- `WithKerberos` uses the Linux MIT GSSAPI mechanism (`KerberosGssMechanism` / `libgssapi_krb5.so.2`) and the process credential cache. Explicit `GssCredentials` and non-Linux platforms are not supported. The [Kerberos fixtures](../tests/integration/README.md#kerberos-integration-fixture) verify both NFS-Ganesha 4.3 and Ubuntu 24.04 Linux kernel NFS (`nfs-kernel-server` + `gssproxy`) across `krb5`, `krb5i`, and `krb5p` for context creation, concurrent calls, GETATTR/WRITE/READ/DELETE, authenticated `RPCSEC_GSS_DESTROY`, read-only and privacy-only export enforcement, principal-specific mode-`0600` isolation, verifier/body tampering, authenticated retry with late-reply discard and replayed-verifier rejection, real-server log/exception redaction, ticket/context expiry with rollover, live service keytab KVNO rekey, credential-cache destruction, and server restart/context-table reset. Non-Linux platforms, explicit credentials, transparent context refresh, and additional server implementations remain unsupported/unverified. A custom mechanism must provide correct MIC and wrap/unwrap behavior; privacy mechanisms must also report the returned QOP and confidentiality state.
- `NegotiateGssMechanism` performs Kerberos/NTLM token exchange only. .NET `NegotiateAuthentication` does not expose `GSS_GetMIC`/`GSS_VerifyMIC`, so it cannot seal the mandatory data-call header verifier and is rejected for every service, including `rpc_gss_svc_none`. `RpcSecGssMechanism.CanComputeMic` and `ProvidesCryptographicProtection` both report it as false. It is not an end-to-end security guarantee.
- `NoOpGssMechanism` provides no cryptographic protection and is rejected by client configuration for every service; it is only a deterministic protocol-fixture mechanism and is never interoperability evidence.

Do not treat the current RPCSEC_GSS surface as a cross-platform or multi-server production guarantee beyond the verified Linux MIT Kerberos baseline.

## NFSv3 operation groups

`NfsClient` and `NfsV3Client` expose the same core NFSv3 capabilities at different abstraction levels:

| Area | Common APIs |
| --- | --- |
| Discovery and lifecycle | `GetExportedDevicesAsync`, `MountDeviceAsync`, `UnMountDeviceAsync`, `NfsV3Client.ListExportsAsync`, `NfsV3Client.ConnectAsync`, `UnmountAsync` |
| Path and metadata | `LookupAsync`, `GetItemAttributesAsync`, `GetAttributesAsync`, `FileExistsAsync`, `IsDirectoryAsync` |
| Directory traversal | `GetItemListAsync`, `ReadDirAsync`, `ReadDirPlusAsync` |
| File I/O | `ReadAsync`, `ReadAtAsync`, `WriteAsync`, `WriteSafelyAsync`, `WriteAtAsync`, `WriteAtWithResultAsync` |
| Mutation | `CreateFileAsync`, `CreateDirectoryAsync`, `DeleteFileAsync`, `DeleteDirectoryAsync`, `MoveAsync`, `CreateSymLinkAsync`, `CreateHardLinkAsync` |
| Attributes | `ChmodAsync`, `ChownAsync`, `UtimesAsync`, `SetFileSizeAsync`, `SetAttributesAsync`, `SetAttributesGuardedAsync` |
| Capabilities and persistence | `AccessAsync`, `ReadLinkAsync`, `CommitAsync`, `CommitWithResultAsync`, `GetFileSystemStatAsync`, `GetFileSystemInfoAsync`, `GetPathConfAsync` |

`WriteAtWithResultAsync` returns `NfsWriteResult`, including the byte count accepted by the server, the committed stability mode reported by NFS, and the write verifier. `CommitWithResultAsync` returns `NfsCommitResult`, including the commit verifier. Result types validate verifier shape and return defensive copies of verifier bytes. The simpler `WriteAtAsync` and `CommitAsync` overloads remain available when callers do not need those protocol details.

Stream reads require a writable output stream, and stream writes require a readable input stream. Path-based local-file reads validate the remote source before creating the local output path. `WriteAsync` preserves its create-or-truncate behavior and can leave partial content after a failed transfer. `WriteSafelyAsync` stages bytes in a `0600` sibling file, applies the existing destination mode (or the default file mode for a new path), commits staged data when any WRITE reply is less than `FILE_SYNC`, and renames it into place only after the full stream succeeds. It checks WRITE and COMMIT verifiers and aborts publication if they change. A failed transfer before RENAME leaves the old destination intact and attempts to remove the temporary file. Replacing an existing destination depends on the server's NFSv3 RENAME behavior; a lost RENAME reply can make the publish outcome ambiguous, and cleanup can fail if the server remains unreachable. Both path-based write APIs validate the input stream before creating or truncating remote files and return an `NfsLookup` with attributes refreshed after transfer when available.

`SetAttributesGuardedAsync` uses the NFSv3 `ctime` guard so an attribute update only succeeds if the server-side file change time still matches the value previously observed by the caller. Pass `NfsFattr.CtimeTimestamp` to this guard because it preserves raw NFS nanosecond precision. `NfsFattr` also exposes `AtimeTimestamp` and `MtimeTimestamp` with the same precision. Decoded attributes always carry all three timestamps, including a valid Unix epoch value of `(0, 0)`; optional attributes are represented by a null attribute record (`post_op_attr` / `name_attributes`), never by null timestamps.

## Protocol layer

`NfsSharp.Protocol` contains reusable protocol contracts and primitives, including:

- XDR encoding and decoding helpers.
- NFSv3 and NFSv4 model types.
- NFS status codes and exception mapping.
- AUTH_SYS options shared by client APIs.
- RPCSEC_GSS extension contracts for authentication, integrity, and privacy work. Context and data-reply verifiers fail closed, and protected bodies are checked before result decoding; verified Kerberos interoperability currently covers Linux MIT GSSAPI against NFS-Ganesha 4.3 and Ubuntu 24.04 Linux kernel NFS (see Client layer notes above).

Use the protocol package directly for protocol tooling, tests, or integrations that do not need the high-level client package.
