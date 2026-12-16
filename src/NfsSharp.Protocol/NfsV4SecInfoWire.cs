namespace NfsSharp.Protocol;

internal readonly record struct NfsV4GssSecurityInfo(ReadOnlyMemory<byte> Oid, uint Qop, RpcSecGssService Service);
internal readonly record struct NfsV4SecurityInfo(uint Flavor, NfsV4GssSecurityInfo? Gss);

/// <summary>RFC 8881 §§18.29 and 18.45 SecurityInfo reply arms.</summary>
internal static class NfsV4SecInfoWire
{
    internal const uint CurrentFileHandle = 0;
    private const uint MaxEntries = 1024;
    private const int MaxOidBytes = 1024;

    // Mechanism OID value octets for Kerberos V5 (1.2.840.113554.1.2.2).
    private static ReadOnlySpan<byte> KerberosV5Oid => [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];

    internal static bool IsKerberosV5Oid(ReadOnlySpan<byte> oid) => oid.SequenceEqual(KerberosV5Oid);

    internal static NfsV4SecurityInfo[] Decode(XdrReader reader, XdrWriter? capture = null)
    {
        var count = reader.UInt();
        if (count > MaxEntries || count > reader.Remaining / sizeof(uint))
            throw new NfsException("Invalid NFSv4 SECINFO flavor count.");
        capture?.UInt(count);
        var result = new NfsV4SecurityInfo[count];
        for (var i = 0; i < result.Length; i++)
        {
            var flavor = reader.UInt();
            capture?.UInt(flavor);
            if (flavor != (uint)RpcSecGssFlavor.Gss)
            {
                result[i] = new(flavor, null); // All other discriminants have a void arm.
                continue;
            }

            var oid = reader.Opaque(MaxOidBytes);
            var qop = reader.UInt();
            var service = (RpcSecGssService)reader.UInt();
            if (oid.Length == 0 || service is not (RpcSecGssService.None or RpcSecGssService.Integrity or RpcSecGssService.Privacy))
                throw new NfsException("Invalid RPCSEC_GSS mechanism or service in SECINFO.");
            capture?.Opaque(oid);
            capture?.UInt(qop);
            capture?.UInt((uint)service);
            result[i] = new(flavor, new NfsV4GssSecurityInfo(oid, qop, service));
        }
        return result;
    }

    internal static bool ContainsPinnedKerberos(IReadOnlyList<NfsV4SecurityInfo> entries, RpcSecGssService service) =>
        service is (RpcSecGssService.Integrity or RpcSecGssService.Privacy) &&
        entries.Any(entry => entry.Flavor == (uint)RpcSecGssFlavor.Gss &&
            entry.Gss is { Qop: RpcSecGssConstants.DefaultQop } gss && gss.Service == service &&
            IsKerberosV5Oid(gss.Oid.Span));
}
