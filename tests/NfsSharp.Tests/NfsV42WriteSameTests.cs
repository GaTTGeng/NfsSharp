using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV42WriteSameTests
{
    [Fact]
    public void WritesStateStabilityAndApplicationDataBlockInWireOrder()
    {
        byte[] state = Enumerable.Repeat((byte)7, 16).ToArray();
        var block = new NfsV42ApplicationDataBlock(16, 8, 2, null, 0, 3, new byte[] { 0xCA, 0xFE });
        var writer = new XdrWriter();
        new NfsV42WriteSameArgs(NfsV4StateId.Decode(new XdrReader(state)), NfsWriteStableHow.FileSync, block)
            .Encode(writer, 2);
        var reader = new XdrReader(writer.ToArray());
        Assert.Equal(state, reader.FixedBytes(16));
        Assert.Equal(2u, reader.UInt());
        Assert.Equal(16UL, reader.ULong());
        Assert.Equal(8UL, reader.ULong());
        Assert.Equal(2UL, reader.ULong());
        Assert.Equal(ulong.MaxValue, reader.ULong());
        Assert.Equal(0u, reader.UInt());
        Assert.Equal(3UL, reader.ULong());
        Assert.Equal(new byte[] { 0xCA, 0xFE }, reader.Opaque(2));
        Assert.Equal(0, reader.Remaining);
    }

    [Fact]
    public void OmittedPatternAndNumberedBlocksHaveIndependentFields()
    {
        var writer = new XdrWriter();
        new NfsV42ApplicationDataBlock(0, 8, 2, 4, 23, null, default).Encode(writer, 0);
        var reader = new XdrReader(writer.ToArray());
        Assert.Equal(0UL, reader.ULong());
        Assert.Equal(8UL, reader.ULong());
        Assert.Equal(2UL, reader.ULong());
        Assert.Equal(4UL, reader.ULong());
        Assert.Equal(23u, reader.UInt());
        Assert.Equal(ulong.MaxValue, reader.ULong());
        Assert.Empty(reader.Opaque(0));
    }

    [Fact]
    public void BoundsPatternFitAndRangeAsLocalPolicy()
    {
        var block = new NfsV42ApplicationDataBlock(0, 8, 2, null, 0, 2, new byte[2]);
        Assert.Throws<ArgumentOutOfRangeException>(() => block.Encode(new XdrWriter(), 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => (block with { PatternOffset = 7 }).Encode(new XdrWriter(), 2));
        Assert.Throws<ArgumentOutOfRangeException>(() => (block with { Offset = ulong.MaxValue }).Encode(new XdrWriter(), 2));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            (block with { BlockNumberOffset = 1, FirstBlockNumber = uint.MaxValue }).Encode(new XdrWriter(), 2));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CapturesWriteResponseBeforeFollowingOperation(bool callback)
    {
        var writer = Reply(0, 2);
        writer.UInt(70);
        writer.UInt(0);
        writer.UInt(callback ? 1u : 0u);
        if (callback) writer.FixedBytes(new byte[16]);
        writer.ULong(16);
        writer.UInt(2);
        writer.FixedBytes("12345678"u8);
        writer.UInt(71);
        writer.UInt(0);
        var reply = NfsV4CompoundResponse.Decode(new XdrReader(writer.ToArray()), "", [NfsV4Op.WriteSame, NfsV4Op.Clone]);
        var result = NfsV42WriteSameResult.Decode(reply.Results[0].Data!);
        Assert.Equal(callback, result.CallbackId is not null);
        Assert.Equal(16UL, result.Count);
        Assert.Equal(NfsWriteStableHow.FileSync, result.Committed);
        Assert.Equal("12345678"u8.ToArray(), result.Verifier);
        Assert.Equal(0, reply.Results[1].Data!.Remaining);
    }

    [Fact]
    public void NotSupportedHasNoPayload()
    {
        var writer = Reply(10004, 1);
        writer.UInt(70);
        writer.UInt(10004);
        var response = NfsV4CompoundResponse.Decode(new XdrReader(writer.ToArray()), "", [NfsV4Op.WriteSame]);
        Assert.Equal(10004u, response.Status);
        Assert.Null(response.Results[0].Data);
    }

    private static XdrWriter Reply(uint status, uint count)
    {
        var writer = new XdrWriter();
        writer.UInt(status);
        writer.Str("");
        writer.UInt(count);
        return writer;
    }
}
