using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV41ConnectionBindingWireTests
{
    private const string Id = "00112233445566778899AABBCCDDEEFF";
    private static readonly byte[] SessionId = Convert.FromHexString(Id);
    private static readonly NfsV41BackchannelSequence Sequence = new(SessionId, 13, 1, 4, true);

    [Theory]
    [InlineData(1u, "00000001")]
    [InlineData(2u, "00000002")]
    [InlineData(3u, "00000003")]
    [InlineData(7u, "00000007")]
    public void BindIsExactlyOneOperationAndNoSequence(uint request, string direction)
    {
        var expected = Convert.FromHexString("0000000158000000000000020000000100000029" + Id + direction + "00000000");
        Assert.Equal(expected, NfsV41ConnectionBindingWire.EncodeBind("X", 2, new(SessionId, (NfsV41BindClientDirection)request, false)));
    }

    [Theory]
    [InlineData(1, 1, false, false)]
    [InlineData(2, 2, false, false)]
    [InlineData(3, 1, true, false)]
    [InlineData(3, 3, false, false)]
    [InlineData(7, 2, false, false)]
    [InlineData(7, 3, true, true)]
    public void BindKeepsAcceptedSessionDirectionAndTransport(uint requested, uint direction, bool offerRdma, bool rdma)
    {
        var result = NfsV41ConnectionBindingWire.DecodeBind(BindResult(Id, direction, rdma), "X",
            new(SessionId, (NfsV41BindClientDirection)requested, offerRdma));
        Assert.Equal(0u, result.Status);
        var accepted = Assert.IsType<NfsV41BindAccepted>(result.Accepted);
        Assert.Equal(SessionId, accepted.SessionId.ToArray());
        Assert.Equal((NfsV41BindServerDirection)direction, accepted.Direction);
        Assert.Equal(rdma, accepted.UseRdma);
    }

    [Theory]
    [InlineData(1u, false, true)]
    [InlineData(3, false, false)]
    [InlineData(1, true, false)]
    [InlineData(7, false, false)]
    public void BindDoesNotAcceptDifferentSessionUnrequestedDirectionOrUnrequestedRdma(uint direction, bool rdma, bool other)
    {
        var id = other ? "10112233445566778899AABBCCDDEEFF" : Id;
        Assert.Throws<NfsException>(() => NfsV41ConnectionBindingWire.DecodeBind(BindResult(id, direction, rdma), "X",
            new(SessionId, NfsV41BindClientDirection.Fore, false)));
    }

    [Fact]
    public void BindRefusalDoesNotProduceAnAcceptedConnection()
    {
        var result = NfsV41ConnectionBindingWire.DecodeBind(Hex("000000160000000158000000000000010000002900000016"), "X",
            new(SessionId, NfsV41BindClientDirection.ForeOrBoth, false));
        Assert.Equal(22u, result.Status);
        Assert.Null(result.Accepted);
    }

    [Fact]
    public void BackchannelControlStartsWithSequenceAndPreservesSecurityArms()
    {
        var expected = Convert.FromHexString("0000000158000000000000020000000200000035" + Id +
            "0000000D000000010000000400000001" + // SEQUENCE
            "000000280000456700000003" + // BACKCHANNEL_CTL, program, three offers
            "00000000" + // AUTH_NONE
            "000000010000000A000000036C616200000007D1000007D200000002000007D3000007D4" + // AUTH_SYS
            "000000060000000300000002AABB000000000001CC000000"); // RPCSEC_GSS privacy
        Assert.Equal(expected, NfsV41ConnectionBindingWire.EncodeBackchannelControl("X", 2, Sequence, 0x4567, [
            new NfsV41CallbackSecurity.None(),
            new NfsV41CallbackSecurity.Sys(10, "lab"u8.ToArray(), 2001, 2002, [2003, 2004]),
            new NfsV41CallbackSecurity.Gss(RpcSecGssService.Privacy, new byte[] { 0xAA, 0xBB }, new byte[] { 0xCC })
        ]));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)] // NOENT: server does not have the offered context
    public void ControlResultKeepsSequenceMetadataEvenWhenControlItselfWasRefused(uint status)
    {
        var result = NfsV41ConnectionBindingWire.DecodeBackchannelControl(ControlResult(status, Id), "X", Sequence);
        Assert.Equal(status, result.Status);
        var verified = Assert.IsType<NfsV41BackchannelSequenceResult>(result.Sequence);
        Assert.Equal(SessionId, verified.SessionId.ToArray());
        Assert.Equal(13u, verified.SequenceId);
        Assert.Equal(1u, verified.SlotId);
        Assert.Equal(4u, verified.HighestSlotId);
        Assert.Equal(3u, verified.TargetHighestSlotId);
        Assert.Equal(1u, verified.StatusFlags);
    }

    [Fact]
    public void SequenceRefusalHasNoControlResultOrSequenceMetadata()
    {
        const uint badSession = 10052;
        var status = badSession.ToString("X8");
        var result = NfsV41ConnectionBindingWire.DecodeBackchannelControl(
            Hex(status + "00000001580000000000000100000035" + status), "X", Sequence);
        Assert.Equal(badSession, result.Status);
        Assert.Null(result.Sequence);
    }

    [Fact]
    public void ExactFramingRejectsWrongSequenceWrongTagAndExtraResultData()
    {
        Assert.Throws<NfsException>(() => NfsV41ConnectionBindingWire.DecodeBackchannelControl(
            ControlResult(0, "20112233445566778899AABBCCDDEEFF"), "X", Sequence));
        Assert.Throws<NfsException>(() => NfsV41ConnectionBindingWire.DecodeBackchannelControl(ControlResult(0, Id), "Y", Sequence));
        Assert.Throws<NfsException>(() => NfsV41ConnectionBindingWire.DecodeBackchannelControl(
            ControlResult(0, Id, "00000000"), "X", Sequence));
        Assert.Throws<NfsException>(() => NfsV41ConnectionBindingWire.DecodeBind(
            Hex("000000000000000158000000000000020000002900000000" + Id +
                "00000001000000000000002800000000"), "X", new(SessionId, NfsV41BindClientDirection.Fore, false)));
    }

    [Fact]
    public void WireHelpersRejectMinorZeroAndOutOfScopeSecurityOffers()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => NfsV41ConnectionBindingWire.EncodeBind(
            "X", 0, new(SessionId, NfsV41BindClientDirection.Fore, false)));
        Assert.Throws<ArgumentException>(() => NfsV41ConnectionBindingWire.EncodeBackchannelControl(
            "X", 2, Sequence, 1, [new NfsV41CallbackSecurity.Gss(RpcSecGssService.Integrity, new byte[401], new byte[] { 1 })]));
        Assert.False(NfsV4CompoundResponse.CanDecodeV40Result(NfsV4Op.BindConnToSession));
        Assert.False(NfsV4CompoundResponse.CanDecodeV40Result(NfsV4Op.BackchannelCtl));
    }

    private static XdrReader BindResult(string id, uint direction, bool rdma) =>
        Hex("000000000000000158000000000000010000002900000000" + id +
            direction.ToString("X8") + (rdma ? "00000001" : "00000000"));

    private static XdrReader ControlResult(uint status, string id, string extra = "") =>
        Hex(status.ToString("X8") + "0000000158000000000000020000003500000000" + id +
            "0000000D0000000100000004000000030000000100000028" + status.ToString("X8") + extra);

    private static XdrReader Hex(string text) => new(Convert.FromHexString(text));
}
