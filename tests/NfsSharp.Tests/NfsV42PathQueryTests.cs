using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV42PathQueryTests
{
    [Fact]
    public void AccessReportsSupportedAndGrantedSeparately()
    {
        var reader = new XdrReader(Convert.FromHexString("0000002800000020"));
        var result = NfsV4Client.DecodeAccessResult(reader, NfsAccessMode.Read | NfsAccessMode.Extend | NfsAccessMode.Execute);
        Assert.Equal(NfsAccessMode.Extend | NfsAccessMode.Execute, result.Supported);
        Assert.Equal(NfsAccessMode.Execute, result.Granted);
    }

    [Theory]
    [InlineData("0000000400000000")]
    [InlineData("0000000000000001")]
    public void AccessRejectsInconsistentMasks(string payload) =>
        Assert.Throws<NfsException>(() =>
            NfsV4Client.DecodeAccessResult(new XdrReader(Convert.FromHexString(payload)), NfsAccessMode.Read));

    [Fact]
    public void ReadLinkKeepsLiteralRelativeTargetBytesAndFollowingResult()
    {
        var reader = new XdrReader(Convert.FromHexString(
            "0000000000000000000000020000001B00000000000000062E2E2F612F6200000000000A000000000000000101000000"));
        var response = NfsV4CompoundResponse.Decode(reader, "", [NfsV4Op.ReadLink, NfsV4Op.GetFh]);
        Assert.Equal("../a/b"u8.ToArray(), response.Results[0].Data!.Opaque());
        Assert.Equal(new byte[] { 1 }, response.Results[1].Data!.Opaque());
    }
}
