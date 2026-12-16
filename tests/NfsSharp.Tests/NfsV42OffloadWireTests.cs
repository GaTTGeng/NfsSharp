using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV42OffloadWireTests
{
    private const string State = "000000050102030405060708090A0B0C";
    private static byte[] Bytes(string words) => Convert.FromHexString(words.Replace(" ", ""));
    private static XdrReader Wire(string words) => new(Bytes(words));

    [Theory]
    [InlineData("00000000", null)]
    [InlineData("00000001 00000000", 0u)]
    [InlineData("00000001 0000001C", 28u)]
    public void StatusKeepsPartialCountAndDistinguishesActiveFromTerminal(string tail, uint? terminal)
    {
        var r = NfsV42OffloadWire.DecodeStatusSuccess(Wire("0000000100000007 " + tail));
        Assert.Equal(0x100000007ul, r.Count);
        Assert.Equal(terminal, r.CompletionStatus);
    }

    [Fact]
    public void EncodesCorrelationInputsWithoutChangingStateId()
    {
        var id = NfsV4StateId.Decode(Wire(State));
        var writer = new XdrWriter();
        NfsV42OffloadWire.EncodeStatusOrCancelArgs(writer, id);
        Assert.Equal(Bytes(State), writer.ToArray());

        writer = new XdrWriter();
        NfsV42OffloadWire.EncodeCopyNotifyArgs(writer, id, new NfsV42NetLocation.Name("dst"));
        Assert.Equal(Bytes(State + " 00000001 00000003 64737400"), writer.ToArray());
    }

    [Fact]
    public void CopyNotifyDecodesEachLocationArmAndPreservesFollowingOperation()
    {
        var reply = NfsV4CompoundResponse.Decode(Wire(
            "00000000 00000000 00000002 0000003D 00000000 " +
            "000000000000001E 00000004 " + State + " 00000003 " +
            "00000001 00000003 73726300 " +
            "00000002 0000000B 6E66733A2F2F7372632F7800 " +
            "00000003 00000003 74637000 00000009 3132372E302E302E31000000 " +
            "00000018 00000000"), "", [NfsV4Op.CopyNotify, NfsV4Op.PutRootFh]);
        var result = NfsV42OffloadWire.DecodeCopyNotifySuccess(reply.Results[0].Data!);
        Assert.Equal(30L, result.LeaseSeconds);
        Assert.Equal(4u, result.LeaseNanoseconds);
        Assert.Equal(Bytes(State), result.StateId.Data);
        Assert.Equal(new NfsV42NetLocation[]
        {
            new NfsV42NetLocation.Name("src"), new NfsV42NetLocation.Url("nfs://src/x"),
            new NfsV42NetLocation.NetAddress("tcp", "127.0.0.1")
        }, result.Sources);
        Assert.Equal(NfsV4Op.PutRootFh, reply.Results[1].Op);
    }

    [Theory]
    [InlineData(NfsV4Op.CopyNotify, "0000003D")]
    [InlineData(NfsV4Op.OffloadStatus, "00000043")]
    [InlineData(NfsV4Op.OffloadCancel, "00000042")]
    public void RejectingAnOperationPreservesItsStatusWithoutDecodingSuccess(NfsV4Op op, string opcode)
    {
        var reply = NfsV4CompoundResponse.Decode(Wire("00002714 00000000 00000001 " + opcode + " 00002714"), "", [op]);
        Assert.Equal(10004u, reply.Status);
        Assert.Null(Assert.Single(reply.Results).Data);
    }

    [Fact]
    public void CancelSuccessHasNoPayload()
    {
        var reply = NfsV4CompoundResponse.Decode(
            Wire("00000000 00000000 00000002 00000042 00000000 00000018 00000000"),
            "", [NfsV4Op.OffloadCancel, NfsV4Op.PutRootFh]);
        Assert.Equal(0, reply.Results[0].Data!.Remaining);
    }

    [Fact]
    public void RejectsOutOfBoundsArrays()
    {
        Assert.Throws<NfsException>(() => NfsV42OffloadWire.DecodeStatusSuccess(
            Wire("0000000000000001 00000002 00000000 00000000")));
        Assert.Throws<NfsException>(() => NfsV42OffloadWire.DecodeCopyNotifySuccess(
            Wire("0000000000000001 00000000 " + State + " 00000041")));
    }
}
