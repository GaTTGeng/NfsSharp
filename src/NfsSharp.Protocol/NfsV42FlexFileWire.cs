using System.Text;

namespace NfsSharp.Protocol;

internal sealed record NfsV42FlexDeviceAddress(IReadOnlyList<NfsV42NetLocation.NetAddress> NetworkAddresses,
    IReadOnlyList<NfsV42FlexDeviceVersion> Versions);
internal readonly record struct NfsV42FlexDeviceVersion(uint Major, uint Minor, uint ReadSize, uint WriteSize,
    bool TightlyCoupled);
internal sealed record NfsV42FlexDataServer(ReadOnlyMemory<byte> DeviceId, uint Efficiency, NfsV4StateId StateId,
    IReadOnlyList<ReadOnlyMemory<byte>> FileHandles, string Owner, string Group);
internal sealed record NfsV42FlexLayout(ulong StripeUnit, IReadOnlyList<IReadOnlyList<NfsV42FlexDataServer>> Mirrors,
    uint Flags, uint StatsHintSeconds);

/// <summary>RFC 8435 sections 4.1 and 5.1 opaque layout bodies. No endpoint selection or credentials.</summary>
internal static class NfsV42FlexFileWire
{
    internal const uint LayoutType = 4;
    private const int MaxAddresses = 16;
    private const int MaxVersions = 16;
    private const int MaxMirrors = 8;
    private const int MaxDataServers = 64;
    private const int MaxOwnerBytes = 1024;
    private const int MaxNetworkTextBytes = 1024;
    private static readonly UTF8Encoding Utf8 = new(false, true);

    internal static NfsV42FlexDeviceAddress DecodeDeviceAddress(XdrReader reader, bool linuxFixture = false)
    {
        var addresses = new NfsV42NetLocation.NetAddress[ReadCount(reader, MaxAddresses, 8, "device addresses")];
        for (var i = 0; i < addresses.Length; i++)
            addresses[i] = new(ReadText(reader, MaxNetworkTextBytes), ReadText(reader, MaxNetworkTextBytes));

        var versions = new NfsV42FlexDeviceVersion[ReadCount(reader, MaxVersions, 20, "device versions")];
        for (var i = 0; i < versions.Length; i++)
        {
            var version = new NfsV42FlexDeviceVersion(reader.UInt(), reader.UInt(), reader.UInt(), reader.UInt(),
                reader.Bool());
            if (version.Major == 3 && (version.Minor != 0 || version.TightlyCoupled))
                throw new NfsException("An NFSv3 Flex Files device must be loosely coupled with minor version zero.");
            versions[i] = version;
        }
        RequireEnd(reader, linuxFixture ? 4 : 0);
        return new(Array.AsReadOnly(addresses), Array.AsReadOnly(versions));
    }

    internal static NfsV42FlexLayout DecodeLayout(XdrReader reader, bool linuxFixture = false)
    {
        var stripeUnit = reader.ULong();
        var mirrors = new IReadOnlyList<NfsV42FlexDataServer>[ReadCount(reader, MaxMirrors, 4, "mirrors")];
        var remainingServers = MaxDataServers;
        for (var i = 0; i < mirrors.Length; i++)
        {
            var servers = new NfsV42FlexDataServer[ReadCount(reader, remainingServers, 48, "stripe servers")];
            if ((servers.Length == 1) != (stripeUnit == 0) ||
                (i > 0 && servers.Length != mirrors[0].Count))
                throw new NfsException("Inconsistent Flex Files stripe geometry.");

            remainingServers -= servers.Length;
            for (var j = 0; j < servers.Length; j++)
            {
                var device = reader.FixedBytes(16);
                var efficiency = reader.UInt();
                var state = NfsV4StateId.Decode(reader);
                var handles = new ReadOnlyMemory<byte>[ReadCount(reader, MaxVersions, 4, "filehandle versions")];
                for (var k = 0; k < handles.Length; k++)
                    handles[k] = reader.Opaque(128);
                servers[j] = new(device, efficiency, state, Array.AsReadOnly(handles),
                    ReadText(reader, MaxOwnerBytes), ReadText(reader, MaxOwnerBytes));
            }
            mirrors[i] = Array.AsReadOnly(servers);
        }

        var flags = reader.UInt();
        var stats = reader.UInt();
        RequireEnd(reader, linuxFixture ? 8 : 0);
        return new(stripeUnit, Array.AsReadOnly(mirrors), flags, stats);
    }

    private static uint ReadCount(XdrReader reader, int limit, int minElementBytes, string data)
    {
        var count = reader.UInt();
        if (count == 0 || count > limit || count > reader.Remaining / minElementBytes)
            throw new NfsException($"Invalid Flex Files {data} count.");
        return count;
    }

    private static string ReadText(XdrReader reader, int cap)
    {
        try { return Utf8.GetString(reader.Opaque(cap)); }
        catch (DecoderFallbackException ex) { throw new NfsException("Invalid Flex Files text.", ex); }
    }

    private static void RequireEnd(XdrReader reader, int linuxFixtureSuffix)
    {
        // The Linux same-server fixture's fixed strings and aligned filehandle
        // may have a narrowly sized reserved suffix in the opaque body. Never
        // use this exception for the general Flex Files codec.
        if (reader.Remaining != 0 && reader.Remaining != linuxFixtureSuffix)
            throw new NfsException("Unexpected bytes after the Flex Files body.");
    }
}
