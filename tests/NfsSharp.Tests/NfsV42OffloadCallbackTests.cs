using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV42OffloadCallbackTests
{
    private const string Session = "00112233445566778899AABBCCDDEEFF";
    private const string RefSession = "0102030405060708090A0B0C0D0E0F10";
    private const string State = "000000050102030405060708090A0B0C";
    private const string Prefix =
        "00000001 61000000 00000002 00000000 00000002 0000000B " +
        Session + " 00000004 00000002 00000003 00000001 ";
    private const string Referrals = "00000001 " + RefSession + " 00000001 00000009 00000001 ";
    private const string Offload = "0000000F 00000003 01020300 " + State + " ";
    private const string Success = "00000000 00000000 0000000100000002 00000002 1234567890ABCDEF";
    private static byte[] Bytes(string text) => Convert.FromHexString(text.Replace(" ", ""));
    private static NfsV42OffloadCallback Decode(string text) => NfsV42OffloadCallback.Decode(new XdrReader(Bytes(text)));

    [Fact]
    public void DecodesSuccessAndCorrelatesTheExplicitReply()
    {
        var request = Decode(Prefix + Referrals + Offload + Success);
        Assert.Equal(Bytes(Session), request.Sequence.SessionId.ToArray());
        Assert.Equal(4u, request.Sequence.SequenceId);
        Assert.Equal(2u, request.Sequence.SlotId);
        Assert.Equal(3u, request.Sequence.HighestSlotId);
        Assert.True(request.Sequence.CacheThis);
        var list = Assert.Single(request.Sequence.ReferringCalls);
        Assert.Equal(Bytes(RefSession), list.SessionId.ToArray());
        Assert.Equal(new NfsV42ReferringCall(9, 1), Assert.Single(list.Calls));
        Assert.Equal(Bytes(State), request.StateId.Data);
        Assert.Equal(Bytes("010203"), request.FileHandle.ToArray());
        var outcome = Assert.IsType<NfsV42OffloadSuccess>(request.Outcome);
        Assert.Equal(0x100000002UL, outcome.Count);
        Assert.Equal(NfsWriteStableHow.FileSync, outcome.Committed);
        Assert.Equal(Bytes("1234567890ABCDEF"), outcome.Verifier.ToArray());

        Assert.Equal(Bytes("00000000 00000001 61000000 00000002 0000000B 00000000 " +
            Session + " 00000004 00000002 00000003 00000002 0000000F 00000000"),
            request.EncodeReply(0, 0, 3, 2));
    }

    [Fact]
    public void DecodesFailedTransferWithPartialCountAndCanAcknowledgeNotification()
    {
        var request = Decode(Prefix + "00000000 " + Offload + "0000001C 0000000000000007");
        Assert.Equal(new NfsV42OffloadFailure(28, 7), request.Outcome);
        Assert.Equal(Bytes("00000000"), request.EncodeReply(0, 0, 3, 2)[..4]);
        Assert.Equal(Bytes("00002744 00000001 61000000 00000001 0000000B 00002744"),
            request.EncodeReply(10052, 0, 3, 2));
    }

    [Theory]
    [InlineData("00000081")]
    [InlineData("00000001 " + RefSession + " 00001001")]
    public void RejectsExcessReferrals(string referrals) =>
        Assert.Throws<NfsException>(() => Decode(Prefix + referrals + Offload + Success));

    [Fact]
    public void RejectsCallbackIdInCompletedTransfer() =>
        Assert.Throws<NfsException>(() => Decode(Prefix + Referrals + Offload +
            "00000000 00000001 " + State + " 0000000000000001 00000002 1234567890ABCDEF"));

    [Fact]
    public void RejectsTruncationAndWrongOperationOrder()
    {
        Assert.Throws<NfsException>(() => Decode(Prefix + Referrals + Offload + Success[..^2]));
        Assert.Throws<NfsException>(() => Decode(Prefix + Referrals + "00000003 " + Offload[9..] + Success));
    }
}
