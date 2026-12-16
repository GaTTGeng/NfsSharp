using NfsSharp.Protocol;

namespace NfsSharp.Client;

internal sealed partial class NfsV41Session
{
    internal async Task RequireKerberosSecInfoAsync(ReadOnlyMemory<byte> currentFileHandle, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (currentFileHandle.Length is < 1 or > 128)
            throw new ArgumentException("A known NFSv4 filehandle is required.", nameof(currentFileHandle));
        if (_minorVersion != 2 || _pnfsMetadataOnly || _backchannel is not null || _rpc is not RpcClient rpc)
            throw new NfsException("Protected SECINFO_NO_NAME is available only on the private Kerberos NFSv4.2 session.");

        var pinned = rpc.RequireProtectedV4Kerberos();
        var handle = currentFileHandle.ToArray();
        // RFC 8881 §18.45: CURRENT_FH consumes the filehandle on success. It
        // must be the terminal operation on this narrow path.
        var reply = await CompoundProfileAsync("kerberos-secinfo", ct, null, null, VerifyUnchangedContext,
            pnfsReadFixture: false, protectedSecInfo: true,
            (NfsV4Op.Putfh, w => w.Opaque(handle)),
            (NfsV4Op.SecInfoNoName, w => w.UInt(NfsV4SecInfoWire.CurrentFileHandle)));
        VerifyUnchangedContext();
        if (reply.Status != NfsV4Status.Ok)
            throw new NfsException("Protected SECINFO_NO_NAME did not succeed.", reply.Status);
        var body = reply.Results[^1].Data!;
        var entries = NfsV4SecInfoWire.Decode(body);
        if (body.Remaining != 0 || !NfsV4SecInfoWire.ContainsPinnedKerberos(entries, pinned.Service))
            throw new NfsException("SECINFO_NO_NAME did not confirm the pinned Kerberos V5 service and default QOP.");

        void VerifyUnchangedContext()
        {
            if (rpc.RequireProtectedV4Kerberos() != pinned)
                throw new NfsException("The protected Kerberos context changed during SECINFO_NO_NAME.");
        }
    }
}
