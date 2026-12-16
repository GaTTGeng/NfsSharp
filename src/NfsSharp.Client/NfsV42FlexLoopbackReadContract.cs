using System.Net;
using NfsSharp.Protocol;

namespace NfsSharp.Client;

/// <summary>Private allowlist for the planned single-file, read-only Linux Flex Files fixture.</summary>
internal static class NfsV42FlexLoopbackReadContract
{
    internal const int ApprovedPort = 2049;
    internal const uint MetadataUser = 2001;
    internal const uint DataUser = 2002;
    internal const uint DataGroup = 2001;
    private const string ExpectedNetworkId = "tcp";
    private const string ExpectedUniversalAddress = "127.0.0.1.8.1";
    private const uint ReadLimit = 4096;
    private const uint LinuxReadLayoutFlags = 7;

    internal sealed record ApprovedRead(ReadOnlyMemory<byte> FileHandle, uint Count)
    {
        // Always use these local fixture constants. Never resolve or connect to
        // a peer-supplied address or parse peer-supplied credential identities.
        internal IPEndPoint Destination => new(IPAddress.Loopback, ApprovedPort);
        internal uint UserId => DataUser;
        internal uint GroupId => DataGroup;
    }

    internal static ApprovedRead Select(IPEndPoint establishedMetadataServer,
        NfsPnfsLayoutSegment segment, ReadOnlyMemory<byte> knownMetadataFileHandle,
        ReadOnlyMemory<byte> requestedDeviceId, NfsPnfsGetDeviceInfoResult deviceResult, uint count)
    {
        if (!IPAddress.Loopback.Equals(establishedMetadataServer.Address) ||
            establishedMetadataServer.Port != ApprovedPort)
            throw new NfsException("The metadata connection was not the approved loopback fixture.");
        var dataServer = ValidateLayout(segment, knownMetadataFileHandle, count);
        if (!dataServer.DeviceId.Span.SequenceEqual(requestedDeviceId.Span) ||
            deviceResult.Status != NfsV4Status.Ok || deviceResult.DeviceAddress is not { } address ||
            address.LayoutType != NfsV42FlexFileWire.LayoutType)
            throw new NfsException("Missing fixture file or Flex Files device identity.");

        var device = NfsV42FlexFileWire.DecodeDeviceAddress(new XdrReader(address.Body.ToArray()), linuxFixture: true);
        if (device.NetworkAddresses.Count != 1 || device.Versions.Count != 1 ||
            device.NetworkAddresses[0] is not
                { NetworkId: ExpectedNetworkId, UniversalAddress: ExpectedUniversalAddress } ||
            device.Versions[0] is not { Major: 3, Minor: 0, TightlyCoupled: false } ||
            device.Versions[0].ReadSize < count)
            throw new NfsException("The device did not provide the approved direct NFSv3 loopback profile.");

        // All returned handle bytes matched the handle already observed for
        // the fixed seed on the same metadata endpoint.
        return new(knownMetadataFileHandle.ToArray(), count);
    }

    internal static NfsV42FlexDataServer ValidateLayout(NfsPnfsLayoutSegment segment,
        ReadOnlyMemory<byte> knownMetadataFileHandle, uint count)
    {
        if (segment.Content.LayoutType != NfsV42FlexFileWire.LayoutType ||
            segment.IoMode != NfsPnfsIoMode.Read || !segment.Range.IsValid || segment.Range.Offset != 0 ||
            count == 0 || count > ReadLimit || count > segment.Range.Length ||
            knownMetadataFileHandle.Length is < 1 or > 64)
            throw new NfsException("The grant did not cover the fixed read-only fixture range.");

        var layout = NfsV42FlexFileWire.DecodeLayout(new XdrReader(segment.Content.Body.ToArray()), linuxFixture: true);
        if (layout is not { StripeUnit: 0, Flags: LinuxReadLayoutFlags, StatsHintSeconds: 0, Mirrors: [[var server]] } ||
            server is not { Efficiency: 1, Owner: "2002", Group: "2001", FileHandles: [var handle] } ||
            server.StateId.Data.Any(b => b != 0) || !handle.Span.SequenceEqual(knownMetadataFileHandle.Span))
            throw new NfsException("The Linux Flex component does not match the preapproved data file and identity.");
        return server;
    }
}
