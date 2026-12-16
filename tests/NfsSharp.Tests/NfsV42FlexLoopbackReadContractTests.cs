using System.Net;
using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV42FlexLoopbackReadContractTests
{
    private static readonly byte[] Handle = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");
    private static readonly byte[] Device = Convert.FromHexString("112233445566778899AABBCCDDEEFF00");

    [Fact]
    public void FixtureLayoutMatchesLocalEndpointCredentialAndKnownFile()
    {
        var approved = Select();
        Assert.Equal(IPAddress.Loopback, approved.Destination.Address);
        Assert.Equal(2049, approved.Destination.Port);
        Assert.Equal(2002u, approved.UserId);
        Assert.Equal(2001u, approved.GroupId);
        Assert.Equal(Handle, approved.FileHandle.ToArray());
        Assert.Equal(64u, approved.Count);
    }

    [Theory]
    [InlineData("127.0.0.1.8.2", "2002", false)]
    [InlineData("127.0.0.2.8.1", "2002", false)]
    [InlineData("127.0.0.1.8.1", "2003", false)]
    [InlineData("127.0.0.1.8.1", "2002", true)]
    public void NonFixtureAddressIdentityOrHandleIsNotApproved(string address, string owner, bool alternateHandle)
    {
        Assert.Throws<NfsException>(() => Select(address, owner, alternateHandle));
    }

    private static NfsV42FlexLoopbackReadContract.ApprovedRead Select(
        string address = "127.0.0.1.8.1", string owner = "2002", bool alternateHandle = false)
    {
        var layout = new XdrWriter();
        layout.ULong(0);
        layout.UInt(1); // mirror
        layout.UInt(1); // data server
        layout.FixedBytes(Device);
        layout.UInt(1); // efficiency
        NfsV4StateId.Zero.Encode(layout);
        layout.UInt(1);
        layout.Opaque(alternateHandle ? [0x0A, 0x0B] : Handle);
        layout.Str(owner);
        layout.Str("2001");
        layout.UInt(7); // Linux read-layout flags
        layout.UInt(0); // no advertised stats interval

        var device = new XdrWriter();
        device.UInt(1);
        device.Str("tcp");
        device.Str(address);
        device.UInt(1);
        device.UInt(3);
        device.UInt(0);
        device.UInt(4096);
        device.UInt(4096);
        device.Bool(false);

        var segment = new NfsPnfsLayoutSegment(new(0, ulong.MaxValue), NfsPnfsIoMode.Read,
            new(4, layout.ToArray()));
        var result = new NfsPnfsGetDeviceInfoResult(0, new NfsPnfsOpaqueLayout(4, device.ToArray()), null, null);
        return NfsV42FlexLoopbackReadContract.Select(new IPEndPoint(IPAddress.Loopback, 2049),
            segment, Handle, Device, result, 64);
    }
}
