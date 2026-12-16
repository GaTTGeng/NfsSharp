using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV42ReadPlusTests
{
    private static XdrReader Wire(string words) =>
        new(Convert.FromHexString(words.Replace(" ", "")));

    [Fact]
    public void CapturesBothArmsBeforeTheFollowingOperation()
    {
        var response = NfsV4CompoundResponse.Decode(Wire(
            "00000000 00000000 00000002 " + // status, tag, result count
            "00000044 00000000 00000001 00000002 " + // READ_PLUS, status, EOF, extent count
            "00000000 0000000000001000 00000003 A1B2C300 " +
            "00000001 0000000000001003 0000000000002000 " +
            "00000018 00000000"), "", [NfsV4Op.ReadPlus, NfsV4Op.PutRootFh]);
        var result = NfsV42ReadPlusResult.Decode(response.Results[0].Data!);
        Assert.True(result.EndOfFile);
        Assert.Collection(result.Extents,
            entry => Assert.Equal(new byte[] { 0xa1, 0xb2, 0xc3 }, Assert.IsType<NfsV42ReadData>(entry).Bytes),
            entry => Assert.Equal(new NfsV42ReadHole(0x1003, 0x2000), entry));
        Assert.Equal(NfsV4Op.PutRootFh, response.Results[1].Op);
    }

    [Fact]
    public void AdviceBitmapDoesNotConsumeTheFollowingReadResult()
    {
        var response = NfsV4CompoundResponse.Decode(Wire(
            "00000000 00000000 00000002 " +
            "0000003F 00000000 00000001 00000102 " + // IO_ADVISE, success, sequential and read bits
            "00000019 00000000 00000001 00000003 A1B2C300"), // READ, success, EOF, bytes
            "", [NfsV4Op.IoAdvise, NfsV4Op.Read]);
        Assert.Equal(new uint[] { 0x102 }, NfsV4Bitmap.Decode(response.Results[0].Data!).Masks);
        var read = response.Results[1].Data!;
        Assert.True(read.Bool());
        Assert.Equal(new byte[] { 0xa1, 0xb2, 0xc3 }, read.Opaque());
        Assert.Equal(0, read.Remaining);
    }

    [Fact]
    public void PreservesWholeHoleEvenWhenRequestWouldOnlyCoverItsMiddle()
    {
        // A request for [0x2000, 0x3000) can return the whole hole.
        var result = NfsV42ReadPlusResult.Decode(Wire(
            "00000000 00000001 00000001 0000000000001000 0000000000004000"));
        Assert.False(result.EndOfFile);
        Assert.Equal(new NfsV42ReadHole(0x1000, 0x4000), Assert.Single(result.Extents));
        result.ValidateRange(0x2000, 0x1000);
    }

    [Fact]
    public void DataMustFitTheRequestAndReturnAnActualPrefix()
    {
        var result = NfsV42ReadPlusResult.Decode(Wire(
            "00000000 00000001 00000000 0000000000001000 00000002 A1B20000"));
        result.ValidateRange(0x1000, 3);
        Assert.Throws<NfsException>(() => result.ValidateRange(0x1000, 1));
        Assert.Throws<NfsException>(() => result.ValidateRange(0x0fff, 4));
        Assert.Throws<NfsException>(() => result.ValidateRange(0x1000, 0));
    }

    [Fact]
    public void PreservesNotSupportedWithoutReadingAResultArm()
    {
        var response = NfsV4CompoundResponse.Decode(
            Wire("00002714 00000000 00000001 00000044 00002714"),
            "", [NfsV4Op.ReadPlus]);
        Assert.Equal(10004u, response.Status);
        Assert.Null(Assert.Single(response.Results).Data);
    }

    [Fact]
    public void RejectsAnUnexpectedOperation()
    {
        Assert.Throws<NfsException>(() => NfsV4CompoundResponse.Decode(
            Wire("00000000 00000000 00000001 00000018 00000000"), "", [NfsV4Op.ReadPlus]));
    }

    [Theory]
    [InlineData("00000000 00001001")] // Too many extents.
    [InlineData("00000000 00000001 00000000 0000000000000000 00000001")] // Missing data.
    [InlineData("00000000 00000002 00000001 0000000000000000 0000000000000001 00000001 0000000000000002 0000000000000001")] // Gap.
    public void RejectsInvalidResultShapes(string words) =>
        Assert.Throws<NfsException>(() => NfsV42ReadPlusResult.Decode(Wire(words)));
}
