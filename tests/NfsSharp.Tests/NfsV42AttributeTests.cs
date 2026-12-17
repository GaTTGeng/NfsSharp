using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV42AttributeTests
{
    [Fact]
    public void DecodesZeroAndLabelFromTheThirdBitmapWord()
    {
        var reader = Reader("0000000300000000000000000001C0000000001C000000000000000000000000000000070000000B0000000361626300");
        var result = NfsV42Attributes.Decode(reader, 3);
        Assert.Equal(0UL, result.SpaceFreed);
        Assert.Equal(NfsV42ChangeAttrType.MonotonicIncrease, result.ChangeAttrType);
        Assert.NotNull(result.SecurityLabel);
        Assert.Equal(7u, result.SecurityLabel.LabelFormat);
        Assert.Equal(11u, result.SecurityLabel.PolicyIdentifier);
        Assert.Equal("abc"u8.ToArray(), result.SecurityLabel.Data);
    }

    [Fact]
    public void OmittedAttributesRemainAbsent()
    {
        var result = NfsV42Attributes.Decode(Reader("0000000000000000"), 0);
        Assert.Null(result.SpaceFreed);
        Assert.Null(result.ChangeAttrType);
        Assert.Null(result.SecurityLabel);
    }

    [Fact]
    public void UnknownChangeTypePreservesRawValue()
    {
        var result = NfsV42Attributes.Decode(Reader("00000003000000000000000000008000000000040000002A"), 0);
        Assert.Equal((NfsV42ChangeAttrType)42u, result.ChangeAttrType);
        Assert.Null(result.SpaceFreed);
    }

    [Fact]
    public void EncodesOpaqueLabelWithoutInterpretingIt()
    {
        var output = new XdrWriter();
        new NfsV42SecurityLabel(7, 11, "abc"u8.ToArray()).Encode(output, 3);
        Assert.Equal(Convert.FromHexString("000000070000000B0000000361626300"), output.ToArray());
    }

    [Fact]
    public void DedicatedDecoderRejectsUnrelatedBitmapBitsAndOversizedLabels()
    {
        Assert.Throws<NfsException>(() => NfsV42Attributes.Decode(Reader("0000000100000010000000080000000000000000"), 8));
        Assert.Throws<NfsException>(() => NfsV42Attributes.Decode(
            Reader("0000000300000000000000000001000000000010000000070000000B0000000361626300"), 2));
    }

    [Theory]
    [InlineData(false, 0xC000u)]
    [InlineData(true, 0x1C000u)]
    public void AttributeRequestContainsOnlyExplicitlySelectedBits(bool includeLabel, uint finalWord)
    {
        Assert.Equal(new uint[] { 0, 0, finalWord },
            NfsV4Client.RecommendedV42AttributeMask(includeLabel).Masks);
    }

    private static XdrReader Reader(string fixture) => new(Convert.FromHexString(fixture));
}
