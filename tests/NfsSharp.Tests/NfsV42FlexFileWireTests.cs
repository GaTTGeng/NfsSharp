using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV42FlexFileWireTests
{
    private const string Device = "000102030405060708090A0B0C0D0E0F";
    private const string State = "000000070102030405060708090A0B0C";

    [Fact]
    public void DevicePreservesLiteralNetworkAddressAndLooseV3Profile()
    {
        var device = NfsV42FlexFileWire.DecodeDeviceAddress(Wire(
            "00000001 00000003 74637000 0000000D 3132372E302E302E312E382E31000000 " + // tcp, 127.0.0.1.8.1
            "00000001 00000003 00000000 00010000 00008000 00000000"));
        var wireAddress = Assert.Single(device.NetworkAddresses);
        Assert.Equal(("tcp", "127.0.0.1.8.1"), (wireAddress.NetworkId, wireAddress.UniversalAddress));
        Assert.Equal(new NfsV42FlexDeviceVersion(3, 0, 65536, 32768, false),
            Assert.Single(device.Versions));
    }

    [Fact]
    public void SingleStripePreservesStateHandleAndRawOwnershipHints()
    {
        var layout = NfsV42FlexFileWire.DecodeLayout(Wire(
            "0000000000000000 00000001 00000001 " + Device + " 00000009 " + State + " " +
            "00000001 00000004 46494C45 00000004 32303031 00000004 32303032 00000001 0000000C"));
        Assert.Equal(0UL, layout.StripeUnit);
        Assert.Equal((1u, 12u), (layout.Flags, layout.StatsHintSeconds));
        var server = Assert.Single(Assert.Single(layout.Mirrors));
        Assert.Equal(Convert.FromHexString(Device), server.DeviceId.ToArray());
        Assert.Equal(9u, server.Efficiency);
        Assert.Equal(Convert.FromHexString(State), server.StateId.Data);
        Assert.Equal("FILE"u8.ToArray(), Assert.Single(server.FileHandles).ToArray());
        Assert.Equal(("2001", "2002"), (server.Owner, server.Group));
    }

    [Fact]
    public void UnknownDeviceVersionIsPreservedRatherThanTreatedAsSupported()
    {
        var device = NfsV42FlexFileWire.DecodeDeviceAddress(Wire(
            "00000001 00000003 74637000 0000000D 3132372E302E302E312E382E31000000 " +
            "00000001 00000007 00000002 00010000 00008000 00000000"));
        Assert.Equal(7u, Assert.Single(device.Versions).Major);
    }

    [Fact]
    public void DeviceAddressDoesNotConsumeTrailingLayoutData() =>
        Assert.Throws<NfsException>(() => NfsV42FlexFileWire.DecodeDeviceAddress(Wire(
            "00000001 00000003 74637000 0000000D 3132372E302E302E312E382E31000000 " +
            "00000001 00000003 00000000 00010000 00008000 00000000 00000000")));

    private static XdrReader Wire(string words) => new(Convert.FromHexString(words.Replace(" ", "")));
}
