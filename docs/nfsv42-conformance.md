# NFSv4.2 implementation and verification matrix

NfsSharp's [limited supported NFSv4.2 profile](nfs-compatibility.md#supported-nfsv42-profile) targets .NET 10 over TCP with AUTH_SYS, an explicit minor version of 2 and `PortmapPort = 0`. It covers the documented basic helpers, ACCESS, READLINK, SEEK, ALLOCATE and DEALLOCATE. It uses one forechannel slot without a backchannel or automatic state recovery. It does not silently downgrade the minor version or replay a mutation whose outcome is unknown. This is a scoped client profile, not a claim of full protocol conformance.

## Inherited NFSv4.1 requirements

[RFC 7862 §1.2](https://www.rfc-editor.org/rfc/rfc7862.html#section-1.2) builds on required NFSv4.1 features; [§13](https://www.rfc-editor.org/rfc/rfc7862.html#section-13) and [RFC 8881 §17](https://www.rfc-editor.org/rfc/rfc8881.html#section-17) distinguish server operation requirements from the operations a client needs for its environment. A server-required operation is not necessarily a required public client API. For example, a read-only client does not need to send WRITE.

| Area | Current profile and remaining work |
| --- | --- |
| Authentication | [RFC 8881 §2.2.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.2.1) requires client implementation of RPCSEC_GSS with Kerberos V5 authentication and integrity (`krb5` and `krb5i`, QOP 0); privacy (`krb5p`) is recommended for clients. Using AUTH_SYS is distinct from implementing the required security flavors. Private NFSv4.2 Linux fixtures verified exact committed-byte readback in fresh `krb5` and `krb5i` sessions and rejected AUTH_SYS access to the Kerberos export. This does not enable public Kerberos routing or verify `krb5p`. [#190](https://github.com/GaTTGeng/NfsSharp/pull/190) |
| Writable client operations | Direct helpers cover ordinary open/read/write/commit/close, directory listing and selected namespace changes. Private byte-range locking and size-only SETATTR have fixture evidence below. General SETATTR, public locking and extended state management remain outside this verified scope. |
| Protected SECINFO_NO_NAME | Private synthetic fixtures check the exact pinned Kerberos mechanism, QOP and service without credential fallback. The required [isolated Linux krb5i case](../tests/NfsSharp.Tests/NfsV42KerberosIntegrationTests.cs) also checks that profile for one known file on the existing authenticated reader, then reads back the exact bytes. This does not establish other protection profiles or change public authentication. [#208](https://github.com/GaTTGeng/NfsSharp/pull/208) |
| Session and recovery | One TCP forechannel slot does not itself preclude conformance. Explicit new-client connection does not reclaim the old open/lock state; [RFC 8881 §8.4.2](https://www.rfc-editor.org/rfc/rfc8881.html#section-8.4.2) describes recovery of affected state. |
| Callback-dependent features | A forechannel-only profile can omit a backchannel. Supporting one adds applicable callback duties, including CB_RECALL_SLOT. Delegations and pNFS are optional but bring their own recall and state requirements when enabled. |

## NFSv4.2 feature evidence

[RFC 7862 §13](https://www.rfc-editor.org/rfc/rfc7862.html#section-13) marks the new features optional overall, with requirements that apply when a feature is implemented. [RFC 7863](https://www.rfc-editor.org/rfc/rfc7863.html) defines the wire formats. Wire tests, a server's explicit rejection and successful real-server interoperability are different kinds of evidence.

| Feature | Evidence and limits |
| --- | --- |
| Minor version and sessions | [NfsV42IntegrationTests](../tests/NfsSharp.Tests/NfsV42IntegrationTests.cs) verifies an explicit minor version 2 session on isolated Ubuntu Linux kernel NFS and NFS-Ganesha 4.3 VFS, both configured for minor version 2 only. [#182](https://github.com/GaTTGeng/NfsSharp/pull/182) |
| Public basic file and directory helpers | Both fixtures run a required direct minor version 2 case without the legacy opt-in. The test creates and lists a directory entry, checks named SECINFO, renames the regular file, compares exact readback bytes, and removes it. [Tests](../tests/NfsSharp.Tests/NfsV42IntegrationTests.cs) |
| ACCESS and READLINK | Public read-only ACCESS and literal dangling-symlink target reads on both fixtures. READLINK does not resolve its returned target. [Tests](../tests/NfsSharp.Tests/NfsV42IntegrationTests.cs) |
| Link creation | Private same-directory hard-link identity/file readback and symlink creation/readback evidence. No public v4.2 link-creation API. [#211](https://github.com/GaTTGeng/NfsSharp/pull/211), [#212](https://github.com/GaTTGeng/NfsSharp/pull/212) |
| Byte-range locking | A private, nonblocking write-lock scope verified overlapping lock denial, release and reacquisition by a second session on Linux kernel NFS and Ganesha VFS. No public locking API, reclaim or extended lock lifecycle is implied. [#206](https://github.com/GaTTGeng/NfsSharp/pull/206) |
| Size-only SETATTR | Private file-size changes verified truncation and zero-filled extension with exact readback on both fixtures. This does not establish general SETATTR support or a public setter. [#207](https://github.com/GaTTGeng/NfsSharp/pull/207) |
| SEEK, ALLOCATE, DEALLOCATE | Supported direct operations verified on both Linux kernel NFS and Ganesha VFS. The cases verify sparse-range bytes, neighboring bytes, retained size, and NXIO when SEEK starts beyond EOF. [#183](https://github.com/GaTTGeng/NfsSharp/pull/183) |
| READ_PLUS | Internal only. Linux returned exact file bytes; the Ganesha VFS fixture returned different bytes and does not establish data correctness. Do not count a passing test of that observed behavior as equivalent to Linux readback. [#184](https://github.com/GaTTGeng/NfsSharp/pull/184) |
| IO_ADVISE | Internal only. Linux returned NOTSUPP; no positive real-server result, and the packaged Ganesha case does not send this request. [#184](https://github.com/GaTTGeng/NfsSharp/pull/184) |
| COPY and CLONE | Experimental public helpers only. The [forced real-server run](https://github.com/GaTTGeng/NfsSharp/actions/runs/49765315631) verifies synchronous COPY on Linux and atomic CLONE with independent later writes on reflink-enabled Linux XFS. Packaged Ganesha VFS returns NOTSUPP for both without changing file bytes. This synchronous COPY path does not yet fulfill the CB_OFFLOAD client requirement in [RFC 7862 §4.1.2](https://www.rfc-editor.org/rfc/rfc7862.html#section-4.1.2). [#185](https://github.com/GaTTGeng/NfsSharp/pull/185) |
| Cross-server and async offload | Wire work only, not live support. Inter-server copy requires two cooperating endpoints and COPY_NOTIFY; asynchronous copy needs completion and callback evidence, with applicable OFFLOAD_STATUS and OFFLOAD_CANCEL behavior. RPCSEC_GSSv3 copy authorization requires a separate compatible fixture. [#186](https://github.com/GaTTGeng/NfsSharp/pull/186) |
| WRITE_SAME | Required if application data blocks are implemented. No positive real-server fixture is verified. Ordinary WRITE is not evidence for this operation. |
| LAYOUTERROR and LAYOUTSTATS | Need a real pNFS metadata/data-server layout and report verification. NFSv4.2 uses GETDEVICEINFO, not the retired GETDEVICELIST. Receiving an acknowledgement alone does not prove remediation or adaptive behavior. |
| Attributes and labeled NFS | Private SPACE_FREED and CHANGE_ATTR_TYPE queries accept presence or omission on Linux; packaged Ganesha VFS rejected the request with NFS4ERR_INVAL. Neither is universal attribute support. CLONE_BLKSIZE is covered by the XFS alignment fixture above. SEC_LABEL was not requested by the real-server case; live labeled-NFS policy enforcement remains unverified. [#191](https://github.com/GaTTGeng/NfsSharp/pull/191) |

## Unmerged candidate evidence

- [#203](https://github.com/GaTTGeng/NfsSharp/pull/203) has [one passing private Linux Flex Files scenario](https://github.com/GaTTGeng/NfsSharp/actions/runs/49773339308/job/153337433105): exact bytes and EOF for one fixed read-only seed through a preapproved loopback NFSv3 data server, followed by voluntary LAYOUTRETURN. It did not verify live recall, data-server writes or full pNFS support.

No later NFSv4 extension is implied by this matrix. See the [compatibility matrix](nfs-compatibility.md) for the public client contract.
