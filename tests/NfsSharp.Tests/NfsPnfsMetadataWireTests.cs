using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsPnfsMetadataWireTests
{
    private const string State = "00000007 0102030405060708090A0B0C";
    private const string Device = "00112233445566778899AABBCCDDEEFF";
    private const string Tag = "00000004 706E6673";

    [Fact]
    public void DeviceInfoEncodesAZeroCountNotificationRequestAndKeepsOpaqueAddressBytes()
    {
        var args = new NfsPnfsGetDeviceInfoArgs(Bytes(Device), 4, 0, new NfsV4Bitmap(6));
        Assert.Equal(Bytes(Device + " 00000004 00000000 00000001 00000006"), Encode(args.Encode));
        var notificationOnly = NfsPnfsGetDeviceInfoResult.Decode(0,
            new XdrReader(Bytes("00000004 00000000 00000001 00000002")));
        Assert.True(notificationOnly.DeviceAddress!.Value.Body.IsEmpty);

        var addressRequest = args with { MaxCount = 512 };
        Assert.Equal(Bytes(Device + " 00000004 00000200 00000001 00000006"), Encode(addressRequest.Encode));
        var reply = new XdrReader(Bytes("00000004 00000003 11223300 00000002 00000002 00000000"));
        var decoded = NfsPnfsGetDeviceInfoResult.Decode(0, reply);
        var address = Assert.IsType<NfsPnfsOpaqueLayout>(decoded.DeviceAddress);
        Assert.Equal(4u, address.LayoutType);
        Assert.Equal(Bytes("112233"), address.Body.ToArray());
        Assert.Equal(new uint[] { 2, 0 }, decoded.Notifications!.Masks);
        Assert.Null(decoded.MinimumCount);
        Assert.Equal(0, reply.Remaining);
    }

    [Fact]
    public void LayoutGetEncodesAbsoluteAndThroughEofRangesWithoutRewritingSentinels()
    {
        var args = new NfsPnfsLayoutGetArgs(true, 4, NfsPnfsIoMode.ReadWrite,
            new NfsPnfsRange(16, ulong.MaxValue), 0, new NfsV4StateId(Bytes(State)), 32768);
        Assert.Equal(Bytes("00000001 00000004 00000002 0000000000000010 FFFFFFFFFFFFFFFF " +
            "0000000000000000 " + State + " 00008000"), Encode(args.Encode));
    }

    [Fact]
    public void CompoundKeepsMultipleOpaqueLayoutsFramedBeforeTheNextResult()
    {
        const string segmentOne = "0000000000000000 0000000000000010 00000002 00000004 00000003 AABBCC00";
        const string segmentTwo = "0000000000000010 FFFFFFFFFFFFFFFF 00000001 00000004 00000000";
        var response = NfsV4CompoundResponse.Decode(new XdrReader(Bytes("00000000 " + Tag +
            " 00000002 00000032 00000000 00000001 " + State + " 00000002 " +
            segmentOne + " " + segmentTwo + " 0000000A 00000000 00000002 10200000")),
            "pnfs", [NfsV4Op.LayoutGet, NfsV4Op.GetFh]);
        var layoutData = response.Results[0].Data!;
        var layouts = NfsPnfsLayoutGetResult.Decode(0, layoutData);
        Assert.True(layouts.ReturnOnClose);
        Assert.Equal(Bytes(State), layouts.StateId!.Data);
        Assert.Collection(layouts.Layouts!,
            first =>
            {
                Assert.Equal(new NfsPnfsRange(0, 16), first.Range);
                Assert.Equal(NfsPnfsIoMode.ReadWrite, first.IoMode);
                Assert.Equal(4u, first.Content.LayoutType);
                Assert.Equal(Bytes("AABBCC"), first.Content.Body.ToArray());
            },
            second =>
            {
                Assert.Equal(new NfsPnfsRange(16, ulong.MaxValue), second.Range);
                Assert.Equal(NfsPnfsIoMode.Read, second.IoMode);
                Assert.Empty(second.Content.Body.ToArray());
            });
        Assert.Null(layouts.WillSignalAvailability);
        Assert.Equal(0, layoutData.Remaining);
        Assert.Equal(Bytes("1020"), response.Results[1].Data!.Opaque());
        Assert.False(NfsV4CompoundResponse.CanDecodeV40Result(NfsV4Op.LayoutGet));
    }

    [Fact]
    public void CompoundPreservesDeviceMinCountAndLayoutAvailabilityErrorArms()
    {
        const uint tooSmall = 10005;
        const uint layoutTryLater = 10058;
        var device = NfsV4CompoundResponse.Decode(new XdrReader(Bytes("00002715 " + Tag +
            " 00000001 0000002F 00002715 00000200")), "pnfs", [NfsV4Op.Getdeviceinfo]);
        Assert.Equal(tooSmall, device.Status);
        var deviceInfo = NfsPnfsGetDeviceInfoResult.Decode(tooSmall, device.Results[0].Data!);
        Assert.Equal(512u, deviceInfo.MinimumCount);
        Assert.Null(deviceInfo.DeviceAddress);

        var layout = NfsV4CompoundResponse.Decode(new XdrReader(Bytes("0000274A " + Tag +
            " 00000001 00000032 0000274A 00000001")), "pnfs", [NfsV4Op.LayoutGet]);
        Assert.Equal(layoutTryLater, layout.Status);
        var layoutInfo = NfsPnfsLayoutGetResult.Decode(layoutTryLater, layout.Results[0].Data!);
        Assert.True(layoutInfo.WillSignalAvailability);
        Assert.Null(layoutInfo.StateId);
        Assert.Null(layoutInfo.Layouts);
        var noSignal = NfsPnfsLayoutGetResult.Decode(layoutTryLater, new XdrReader(Bytes("00000000")));
        Assert.False(noSignal.WillSignalAvailability);
    }

    [Fact]
    public void LayoutReturnPreservesFileScopeAndStateAndBulkScopesHaveNoPayload()
    {
        var file = new NfsPnfsLayoutReturnArgs(false, 4, NfsPnfsIoMode.Any,
            new NfsPnfsLayoutReturnScope.File(new NfsPnfsRange(4096, ulong.MaxValue),
                new NfsV4StateId(Bytes(State)), Bytes("1122")));
        Assert.Equal(Bytes("00000000 00000004 00000003 00000001 0000000000001000 FFFFFFFFFFFFFFFF " +
            State + " 00000002 11220000"), Encode(file.Encode));
        var fileSystem = file with { Scope = new NfsPnfsLayoutReturnScope.FileSystem() };
        var all = file with { Scope = new NfsPnfsLayoutReturnScope.All() };
        Assert.Equal(Bytes("00000000 00000004 00000003 00000002"), Encode(fileSystem.Encode));
        Assert.Equal(Bytes("00000000 00000004 00000003 00000003"), Encode(all.Encode));

        var present = NfsPnfsLayoutReturnResult.Decode(0, new XdrReader(Bytes("00000001 " + State)));
        var absent = NfsPnfsLayoutReturnResult.Decode(0, new XdrReader(Bytes("00000000")));
        Assert.Equal(Bytes(State), present.StateId!.Data);
        Assert.Null(absent.StateId);
    }

    [Fact]
    public void LayoutCommitPreservesOptionalOffsetSignedTimeAndNewZeroSize()
    {
        var args = new NfsPnfsLayoutCommitArgs(new NfsPnfsRange(0, 16), false,
            new NfsV4StateId(Bytes(State)), 0, new NfsPnfsModificationTime(-3, 123),
            new NfsPnfsOpaqueLayout(4, Bytes("1122")));
        Assert.Equal(Bytes("0000000000000000 0000000000000010 00000000 " + State +
            " 00000001 0000000000000000 00000001 FFFFFFFFFFFFFFFD 0000007B 00000004 00000002 11220000"),
            Encode(args.Encode));
        var unspecified = args with { LastWriteOffset = null, Modified = null };
        Assert.Equal(Bytes("0000000000000000 0000000000000010 00000000 " + State +
            " 00000000 00000000 00000004 00000002 11220000"), Encode(unspecified.Encode));

        var present = NfsPnfsLayoutCommitResult.Decode(0, new XdrReader(Bytes("00000001 0000000000000000")));
        var absent = NfsPnfsLayoutCommitResult.Decode(0, new XdrReader(Bytes("00000000")));
        Assert.Equal(0UL, present.NewSize);
        Assert.Null(absent.NewSize);
    }

    private static byte[] Bytes(string text) => Convert.FromHexString(text.Replace(" ", ""));

    private static byte[] Encode(Action<XdrWriter> encode)
    {
        var writer = new XdrWriter();
        encode(writer);
        return writer.ToArray();
    }
}
