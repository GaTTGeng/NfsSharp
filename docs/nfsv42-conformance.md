# NFSv4.2 implementation and verification matrix

NfsSharp's experimental direct NFSv4.2 profile targets .NET 10 over TCP with AUTH_SYS. It uses one forechannel slot without a backchannel or automatic state recovery. It does not silently downgrade the minor version or replay a mutation whose outcome is unknown. This is a scoped client profile, not a claim of full protocol conformance.

## Inherited NFSv4.1 requirements

[RFC 7862 §1.2](https://www.rfc-editor.org/rfc/rfc7862.html#section-1.2) builds on required NFSv4.1 features; [§13](https://www.rfc-editor.org/rfc/rfc7862.html#section-13) and [RFC 8881 §17](https://www.rfc-editor.org/rfc/rfc8881.html#section-17) distinguish server operation requirements from the operations a client needs for its environment. A server-required operation is not necessarily a required public client API. For example, a read-only client does not need to send WRITE.

| Area | Current profile and remaining work |
| --- | --- |
| Authentication | [RFC 8881 §2.2.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-2.2.1) requires client implementation of RPCSEC_GSS with Kerberos V5 authentication and integrity (`krb5` and `krb5i`, QOP 0); privacy (`krb5p`) is recommended for clients. Using AUTH_SYS is distinct from implementing the required security flavors. Existing NFSv3 Kerberos does not establish NFSv4 security support. |
| Writable client operations | Direct helpers cover ordinary open/read/write/commit/close, directory listing and selected namespace changes. Byte-range locking, general SETATTR, ACCESS and extended state management need separate coverage for broader writable-client use. |
| Session and recovery | One TCP forechannel slot does not itself preclude conformance. Explicit new-client connection does not reclaim the old open/lock state; [RFC 8881 §8.4.2](https://www.rfc-editor.org/rfc/rfc8881.html#section-8.4.2) describes recovery of affected state. |
| Callback-dependent features | A forechannel-only profile can omit a backchannel. Supporting one adds applicable callback duties, including CB_RECALL_SLOT. Delegations and pNFS are optional but bring their own recall and state requirements when enabled. |

## NFSv4.2 feature evidence

[RFC 7862 §13](https://www.rfc-editor.org/rfc/rfc7862.html#section-13) marks the new features optional overall, with requirements that apply when a feature is implemented. [RFC 7863](https://www.rfc-editor.org/rfc/rfc7863.html) defines the wire formats. Wire tests, a server's explicit rejection and successful real-server interoperability are different kinds of evidence.

| Feature | Evidence and limits |
| --- | --- |
| Minor version and sessions | [NfsV42IntegrationTests](../tests/NfsSharp.Tests/NfsV42IntegrationTests.cs) verifies an explicit minor version 2 session on isolated Ubuntu Linux kernel NFS and NFS-Ganesha 4.3 VFS, both configured for minor version 2 only. [#182](https://github.com/GaTTGeng/NfsSharp/pull/182) |
| SEEK, ALLOCATE, DEALLOCATE | Experimental direct operations verified on both Linux kernel NFS and Ganesha VFS. The cases verify sparse-range bytes, neighboring bytes, retained size, and NXIO when SEEK starts beyond EOF. [#183](https://github.com/GaTTGeng/NfsSharp/pull/183) |
| READ_PLUS | Internal only. Linux returned exact file bytes; the Ganesha VFS fixture returned different bytes and does not establish data correctness. Do not count a passing test of that observed behavior as equivalent to Linux readback. [#184](https://github.com/GaTTGeng/NfsSharp/pull/184) |
| IO_ADVISE | Internal only. Linux returned NOTSUPP; no positive real-server result, and the packaged Ganesha case does not send this request. [#184](https://github.com/GaTTGeng/NfsSharp/pull/184) |
| COPY and CLONE | The [forced real-server run](https://github.com/GaTTGeng/NfsSharp/actions/runs/49765315631) verifies synchronous COPY on Linux and atomic CLONE with independent later writes on reflink-enabled Linux XFS. Packaged Ganesha VFS returns NOTSUPP for both without changing file bytes. This synchronous COPY path does not yet fulfill the CB_OFFLOAD client requirement in [RFC 7862 §4.1.2](https://www.rfc-editor.org/rfc/rfc7862.html#section-4.1.2). [#185](https://github.com/GaTTGeng/NfsSharp/pull/185) |
| Cross-server and async offload | Wire work only, not live support. Inter-server copy requires two cooperating endpoints and COPY_NOTIFY; asynchronous copy needs completion and callback evidence, with applicable OFFLOAD_STATUS and OFFLOAD_CANCEL behavior. RPCSEC_GSSv3 copy authorization requires a separate compatible fixture. [#186](https://github.com/GaTTGeng/NfsSharp/pull/186) |
| WRITE_SAME | Required if application data blocks are implemented. No positive real-server fixture is verified. Ordinary WRITE is not evidence for this operation. |
| LAYOUTERROR and LAYOUTSTATS | Need a real pNFS metadata/data-server layout and report verification. NFSv4.2 uses GETDEVICEINFO, not the retired GETDEVICELIST. Receiving an acknowledgement alone does not prove remediation or adaptive behavior. |
| Attributes and labeled NFS | CLONE_BLKSIZE, SPACE_FREED, CHANGE_ATTR_TYPE and SEC_LABEL need separate evidence, including explicit attribute absence when applicable. Labeled NFS additionally needs a compatible policy enforced by participating systems. |

No later NFSv4 extension is implied by this matrix. See the [compatibility matrix](nfs-compatibility.md) for the public client contract.

## Private candidate evidence

The following runs tested private candidate code. They do not make these features
public, change the experimental label, or replace the checks required to merge a pull
request. A passing test that expects a refusal is evidence of that refusal, not of
support for the refused feature.

| Candidate | Verified outcome | Still unverified |
| --- | --- | --- |
| Kerberos | The [candidate CI](https://github.com/GaTTGeng/NfsSharp/actions/runs/49770076780) and [repeat Linux fixture](https://github.com/GaTTGeng/NfsSharp/actions/runs/49773339308/job/153337433283) ran three scenarios: `krb5` and `krb5i` writes, COMMIT and exact readback, plus AUTH_SYS refusal on the Kerberos export. [#190](https://github.com/GaTTGeng/NfsSharp/pull/190) | Public NFSv4 Kerberos configuration, `krb5p` real-server interoperability, negotiation across export policies, or RPCSEC_GSSv3. |
| Byte-range locking and file size | Both [Linux](https://github.com/GaTTGeng/NfsSharp/actions/runs/49773339308/job/153337433357) and [Ganesha VFS](https://github.com/GaTTGeng/NfsSharp/actions/runs/49773339308/job/153337432840) passed all nine baseline scenarios. Private cases exercised competing lock denial, release and reacquisition by another client, and SETATTR only for file size with truncation and zero-filled extension readback. [#193](https://github.com/GaTTGeng/NfsSharp/pull/193) · [#196](https://github.com/GaTTGeng/NfsSharp/pull/196) | General SETATTR, production lock recovery or server-restart reclaim. |
| Optional attributes | The same baseline checked presence and omission on Linux, and explicitly required the observed `NFS4ERR_INVAL` for the optional request on packaged Ganesha VFS. Neither live scenario requests a security label. [#191](https://github.com/GaTTGeng/NfsSharp/pull/191) | Ganesha support for that optional request, a real labeled NFS policy, or client/server MAC enforcement. |
| Same-connection callbacks and asynchronous COPY | The [Linux job](https://github.com/GaTTGeng/NfsSharp/actions/runs/49773339308/job/153337433357) passed private backchannel negotiation and metadata. The real asynchronous COPY scenario reached callback correlation checking but did **not** verify completion or persisted readback. [#192](https://github.com/GaTTGeng/NfsSharp/pull/192) · [#195](https://github.com/GaTTGeng/NfsSharp/pull/195) | An accepted terminal callback and exact destination/source readback. Scripted offload control and callback handling do not close this gap. |
| Linux pNFS Flex Files read | One [forced hosted scenario](https://github.com/GaTTGeng/NfsSharp/actions/runs/49773339308/job/153337433105) negotiated an NFSv4.2 metadata session, obtained a Flex Files READ layout and its device information, read the fixed seed bytes and EOF through the independently checked loopback NFSv3 data channel, then voluntarily returned the exact layout and closed the file. Test result: one executed, one passed, zero skipped. [#203](https://github.com/GaTTGeng/NfsSharp/pull/203) | Live recall, write layouts, general data-server discovery, multiple data servers, Ganesha pNFS, and real `LAYOUTERROR`/`LAYOUTSTATS` reporting or remediation. |

The [Flex Files fixture](../tests/NfsSharp.Tests/NfsV42LinuxFlexReadTests.cs) uses one
preapproved read-only file, a fixed local endpoint, and fixed local AUTH_SYS identities.
It does not resolve an address or choose an identity supplied by the server. In
particular, the voluntary return is not evidence of a server-issued recall.

The [consolidated run](https://github.com/GaTTGeng/NfsSharp/actions/runs/49773339308)
also reconfirmed [native Linux XFS CLONE](https://github.com/GaTTGeng/NfsSharp/actions/runs/49773339308/job/153337433195);
the overall run did not pass because of asynchronous COPY. The
[published protocol specification](https://www.rfc-editor.org/rfc/rfc7862.html#section-13)
distinguishes feature-dependent requirements. Remaining evidence for broader profiles
includes positive real-server `WRITE_SAME` and `IO_ADVISE`, interoperable
`READ_PLUS` on the affected Ganesha fixture, secure inter-server COPY with
[RPCSEC_GSSv3](https://www.rfc-editor.org/rfc/rfc7861.html#section-2),
session/client-state recovery, and labeled NFS with an enforced policy. Wire tests
and refusal cases are not substitutes for those results.
