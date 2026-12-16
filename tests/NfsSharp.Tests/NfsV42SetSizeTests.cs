using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV42SetSizeTests
{
    [Fact]
    public void EncodesConfirmedStateAndFullUnsignedSizeAsTheOnlyAttribute()
    {
        const string stateHex = "000000030102030405060708090A0B0C";
        var state = new NfsV4StateId(Convert.FromHexString(stateHex));
        var writer = new XdrWriter();
        NfsV4Client.EncodeSetSize(writer, state, 0x0102030405060708UL);
        Assert.Equal(Convert.FromHexString(stateHex + "0000000100000010000000080102030405060708"), writer.ToArray());
    }

    [Theory]
    [InlineData("0000000100000010")]
    [InlineData("000000020000001000000000")]
    public void AcceptsOnlySizeBitInTheConfirmedOperationResult(string bitmap)
    {
        var compound = NfsV4CompoundResponse.Decode(new XdrReader(Convert.FromHexString(
            "0000000000000000000000010000002200000000" + bitmap)), "", [NfsV4Op.SetAttr]);
        Assert.Equal(NfsV4Status.Ok, compound.Status);
        NfsV4Client.VerifySetSizeResult(compound.Results[0].Data!);
    }

    [Theory]
    [InlineData("00000000")]
    [InlineData("0000000100000012")]
    [InlineData("000000020000001000000001")]
    public void RejectsAnOmittedSizeOrUnrequestedAttribute(string bitmap) =>
        Assert.Throws<NfsException>(() => NfsV4Client.VerifySetSizeResult(new XdrReader(Convert.FromHexString(bitmap))));
}
