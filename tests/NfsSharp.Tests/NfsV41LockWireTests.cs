using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV41LockWireTests
{
    private const string StateHex = "000000030102030405060708090A0B0C";
    private const string RangeHex = "00000000000000020000000000000004";
    private const string OwnerHex = "00000000000000070000000161000000";
    private static readonly NfsV4StateId State = NfsV4StateId.Decode(new XdrReader(Convert.FromHexString(StateHex)));
    private static readonly NfsV41LockRange Range = new(2, 4);
    private static readonly NfsV41LockOwner Owner = new(7, new byte[] { 97 });

    [Theory]
    [InlineData(12, true, "0000000200000000" + RangeHex + "0000000100000000" + StateHex + "00000000" + OwnerHex)]
    [InlineData(12, false, "0000000200000000" + RangeHex + "00000000" + StateHex + "00000000")]
    [InlineData(13, false, "00000002" + RangeHex + OwnerHex)]
    [InlineData(14, false, "0000000200000000" + StateHex + RangeHex)]
    [InlineData(45, false, StateHex)]
    public void RequestArmsAreInRfcWireOrder(int operation, bool first, string expected)
    {
        var writer = new XdrWriter();
        switch (operation)
        {
            case 12 when first: NfsV41LockWire.EncodeFirstLock(writer, NfsV41LockType.Write, Range, State, Owner); break;
            case 12: NfsV41LockWire.EncodeExistingLock(writer, NfsV41LockType.Write, Range, State); break;
            case 13: NfsV41LockWire.EncodeTest(writer, NfsV41LockType.Write, Range, Owner); break;
            case 14: NfsV41LockWire.EncodeUnlock(writer, NfsV41LockType.Write, Range, State); break;
            case 45: NfsV41LockWire.EncodeFreeStateId(writer, State); break;
        }
        Assert.Equal(Convert.FromHexString(expected), writer.ToArray());
    }

    [Theory]
    [InlineData("0000000C", NfsV4Op.Lock)]
    [InlineData("0000000D", NfsV4Op.Lockt)]
    public void ConflictingOwnerAndRangeArePreservedOnDenied(string opHex, NfsV4Op operation)
    {
        var reply = NfsV4CompoundResponse.Decode(new XdrReader(Convert.FromHexString(
            "0000271A0000000000000001" + opHex + "0000271A" + RangeHex + "00000002" + OwnerHex)), "", [operation]);
        var denied = NfsV41LockDenied.Decode(reply.Results[0].Data!);
        Assert.Equal(NfsV4Status.Denied, reply.Status);
        Assert.Equal(Range, denied.Range);
        Assert.Equal(NfsV41LockType.Write, denied.Type);
        Assert.Equal(7UL, denied.Owner.ClientId);
        Assert.Equal("a"u8.ToArray(), denied.Owner.Owner.ToArray());
    }

    [Fact]
    public void SuccessfulResultsKeepStateIdsAndVoidArmsSeparate()
    {
        var reply = NfsV4CompoundResponse.Decode(new XdrReader(Convert.FromHexString(
            "0000000000000000000000040000000C00000000" + StateHex +
            "0000000D000000000000000E00000000" + StateHex +
            "0000002D00000000")), "", [NfsV4Op.Lock, NfsV4Op.Lockt, NfsV4Op.Locku, NfsV4Op.FreeStateId]);
        Assert.Equal(Convert.FromHexString(StateHex), NfsV4StateId.Decode(reply.Results[0].Data!).Data);
        Assert.Equal(0, reply.Results[1].Data!.Remaining);
        Assert.Equal(Convert.FromHexString(StateHex), NfsV4StateId.Decode(reply.Results[2].Data!).Data);
        Assert.Equal(0, reply.Results[3].Data!.Remaining);
    }

    [Fact]
    public void RangeAndOwnerBoundsKeepEofSentinelSeparate()
    {
        Assert.True(new NfsV41LockRange(2, ulong.MaxValue).IsValid);
        Assert.False(new NfsV41LockRange(0, 0).IsValid);
        Assert.False(new NfsV41LockRange(ulong.MaxValue, 2).IsValid);
        Assert.Throws<ArgumentOutOfRangeException>(() => new NfsV41LockOwner(1, new byte[1025]).Encode(new XdrWriter()));
    }
}
