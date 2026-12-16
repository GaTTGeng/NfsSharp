using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV42CopyTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CopySuccessPreservesCountVerifierRequirementsAndCallback(bool callback)
    {
        var writer = Result(0, 2);
        writer.UInt(60);
        writer.UInt(0);
        writer.UInt(callback ? 1u : 0u);
        if (callback) writer.FixedBytes(new byte[16]);
        writer.ULong(0x100000042);
        writer.UInt(2);
        writer.FixedBytes("12345678"u8);
        writer.Bool(true);
        writer.Bool(!callback);
        writer.UInt(71);
        writer.UInt(0);

        var result = NfsV4CompoundResponse.Decode(new XdrReader(writer.ToArray()), "", [NfsV4Op.Copy, NfsV4Op.Clone]);
        var copy = NfsV42CopyResult.Decode(result.Results[0].Data!);
        Assert.Equal(callback, copy.CallbackId is not null);
        Assert.Equal(0x100000042UL, copy.Count);
        Assert.Equal(NfsWriteStableHow.FileSync, copy.Committed);
        Assert.Equal("12345678"u8.ToArray(), copy.Verifier);
        Assert.Equal(new NfsV42CopyRequirements(true, !callback), copy.Requirements);
        Assert.Equal(0, result.Results[1].Data!.Remaining);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, true)]
    public void PartialCopyMayBeTreatedAsPrefixOnlyWhenConsecutive(bool consecutive, bool identifiesPrefix)
    {
        var result = new NfsV42CopyResult(null, 1, NfsWriteStableHow.Unstable, new byte[8],
            new(consecutive, true));
        var range = new NfsV42CopyRange(new NfsV4StateId(new byte[16]),
            new NfsV4StateId(new byte[16]), 8, 12, 3);
        if (identifiesPrefix)
            result.ValidateSynchronousPrefix(range);
        else
            Assert.Throws<NfsException>(() => result.ValidateSynchronousPrefix(range));
    }

    [Fact]
    public void CopyRequirementErrorPreservesStructuredResult()
    {
        var writer = Result(10094, 1);
        writer.UInt(60);
        writer.UInt(10094);
        writer.Bool(false);
        writer.Bool(true);
        var result = NfsV4CompoundResponse.Decode(new XdrReader(writer.ToArray()), "", [NfsV4Op.Copy]);
        Assert.Equal(10094u, result.Status);
        Assert.Equal(new NfsV42CopyRequirements(false, true), NfsV42CopyRequirements.Decode(result.Results[0].Data!));
    }

    [Fact]
    public void CopyRejectsInvalidCallbackArrayLength()
    {
        var writer = Result(0, 1);
        writer.UInt(60);
        writer.UInt(0);
        writer.UInt(2);
        Assert.Throws<NfsException>(() =>
            NfsV4CompoundResponse.Decode(new XdrReader(writer.ToArray()), "", [NfsV4Op.Copy]));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CopyAndCloneEncodeSourceAndDestinationStateAndRange(bool copy)
    {
        byte[] source = Enumerable.Repeat((byte)1, 16).ToArray();
        byte[] destination = Enumerable.Repeat((byte)2, 16).ToArray();
        var range = new NfsV42CopyRange(NfsV4StateId.Decode(new XdrReader(source)),
            NfsV4StateId.Decode(new XdrReader(destination)), 12, 34, 0x100000042);
        var writer = new XdrWriter();
        if (copy) range.EncodeIntraServerCopy(writer, consecutive: true);
        else range.EncodeClone(writer);
        var reader = new XdrReader(writer.ToArray());
        Assert.Equal(source, reader.FixedBytes(16));
        Assert.Equal(destination, reader.FixedBytes(16));
        Assert.Equal(12UL, reader.ULong());
        Assert.Equal(34UL, reader.ULong());
        Assert.Equal(0x100000042UL, reader.ULong());
        if (copy)
        {
            Assert.True(reader.Bool());
            Assert.True(reader.Bool());
            Assert.Equal(0u, reader.UInt());
        }
        Assert.Equal(0, reader.Remaining);
    }

    private static XdrWriter Result(uint status, uint count)
    {
        var writer = new XdrWriter();
        writer.UInt(status);
        writer.Str("");
        writer.UInt(count);
        return writer;
    }
}
