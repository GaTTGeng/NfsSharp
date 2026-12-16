using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV42LayoutTelemetryTests
{
    private const string State = "000000050102030405060708090A0B0C";
    private const string Device = "00112233445566778899AABBCCDDEEFF";
    private const string Range = "0000000000001000 FFFFFFFFFFFFFFFF " + State;
    private static byte[] Bytes(string text) => Convert.FromHexString(text.Replace(" ", ""));

    [Fact]
    public void ErrorPreservesRangeStateAndDeviceStatus()
    {
        var bytes = Bytes(Range + " 00000001 " + Device + " 00000005 00000019");
        var r = new XdrReader(bytes);
        var result = NfsV42LayoutTelemetry.DecodeError(r);
        Assert.Equal(0, r.Remaining);
        Assert.Equal(0x1000UL, result.Offset);
        Assert.Equal(ulong.MaxValue, result.Length);
        Assert.Equal(Bytes(State), result.StateId.Data);
        var error = Assert.Single(result.Errors);
        Assert.Equal(Bytes(Device), error.DeviceId.ToArray());
        Assert.Equal(5u, error.Status);
        Assert.Equal(NfsV4Op.Read, error.Operation);
        var w = new XdrWriter();
        NfsV42LayoutTelemetry.EncodeError(w, result);
        Assert.Equal(bytes, w.ToArray());
    }

    [Fact]
    public void StatsKeepsDistinctCountersAndOpaqueUpdate()
    {
        var bytes = Bytes(Range +
            " 0000000100000001 0000000200000002 0000000300000003 0000000400000004 " +
            Device + " 00000004 00000003 01020300");
        var r = new XdrReader(bytes);
        var result = NfsV42LayoutTelemetry.DecodeStats(r);
        Assert.Equal(0, r.Remaining);
        Assert.Equal(new NfsV42LayoutIoInfo(0x100000001UL, 0x200000002UL), result.Read);
        Assert.Equal(new NfsV42LayoutIoInfo(0x300000003UL, 0x400000004UL), result.Write);
        Assert.Equal(4u, result.Update.LayoutType);
        Assert.Equal(new byte[] { 1, 2, 3 }, result.Update.Body.ToArray());
        var w = new XdrWriter();
        NfsV42LayoutTelemetry.EncodeStats(w, result);
        Assert.Equal(bytes, w.ToArray());
    }

    [Theory]
    [InlineData(NfsV4Op.LayoutError, "00000040")]
    [InlineData(NfsV4Op.LayoutStats, "00000041")]
    public void CorrelatedRepliesHaveNoPayload(NfsV4Op op, string opcode)
    {
        var ok = NfsV4CompoundResponse.Decode(new XdrReader(Bytes(
            "00000000 00000000 00000002 " + opcode + " 00000000 00000018 00000000")),
            "", [op, NfsV4Op.PutRootFh]);
        Assert.Equal(0, ok.Results[0].Data!.Remaining);
        Assert.Equal(NfsV4Op.PutRootFh, ok.Results[1].Op);
        var denied = NfsV4CompoundResponse.Decode(new XdrReader(Bytes(
            "00002714 00000000 00000001 " + opcode + " 00002714")), "", [op]);
        Assert.Equal(10004u, denied.Status);
        Assert.Null(Assert.Single(denied.Results).Data);
    }

    [Fact]
    public void RejectsCountsBeforeAllocating()
    {
        Assert.Throws<NfsException>(() => NfsV42LayoutTelemetry.DecodeError(
            new XdrReader(Bytes(Range + " 00000101"))));
        Assert.Throws<NfsException>(() => NfsV42LayoutTelemetry.DecodeStats(
            new XdrReader(Bytes(Range + " " + new string('0', 64) +
                " " + Device + " 00000004 00004001"))));
    }
}
