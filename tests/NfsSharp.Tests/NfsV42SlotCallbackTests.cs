using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV42SlotCallbackTests
{
    private const string Tag = "00000002 6F6B0000";
    private const string Session = "00112233445566778899AABBCCDDEEFF";
    private const string Args = "0000000B " + Session + " 00000007 00000000 00000000 00000001 00000000";
    private const string Results = "0000000B 00000000 " + Session + " 00000007 00000000 00000000 00000000";
    private static byte[] Bytes(string text) => Convert.FromHexString(text.Replace(" ", ""));

    [Fact]
    public void StandaloneSequenceHasNoRecallTargetOrResult()
    {
        var body = Tag + " 00000002 00000008 00000001 " + Args;
        var request = Assert.IsType<NfsV42SlotCallback>(NfsV42CallbackCompound.Decode(new XdrReader(Bytes(body))));

        Assert.Equal(Bytes("6F6B"), request.Tag.ToArray());
        Assert.Equal(8u, request.CallbackIdent);
        Assert.Equal(Bytes(Session), request.Sequence.SessionId.ToArray());
        Assert.Equal(7u, request.Sequence.SequenceId);
        Assert.Equal(0u, request.Sequence.SlotId);
        Assert.Equal(0u, request.Sequence.HighestSlotId);
        Assert.True(request.Sequence.CacheThis);
        Assert.Empty(request.Sequence.ReferringCalls);
        Assert.Null(request.RecallTargetHighestSlotId);
        Assert.Equal(Bytes("00000000 " + Tag + " 00000001 " + Results), request.EncodeReply(0, 0, 0, 0));
    }

    [Fact]
    public void ZeroIsAnExplicitRecallTargetAndRecallResultIsStatusOnly()
    {
        var body = Tag + " 00000002 00000000 00000002 " + Args + " 0000000A 00000000";
        var request = Assert.IsType<NfsV42SlotCallback>(NfsV42CallbackCompound.Decode(new XdrReader(Bytes(body))));
        Assert.Equal(0u, request.RecallTargetHighestSlotId);
        Assert.Equal(Bytes("00000000 " + Tag + " 00000002 " + Results + " 0000000A 00000000"),
            request.EncodeReply(0, 0, 0, 0));
        Assert.Equal(Bytes("00002718 " + Tag + " 00000002 " + Results + " 0000000A 00002718"),
            request.EncodeReply(0, 10008, 0, 0));
    }

    [Fact]
    public void FailedSequenceOmitsRecallResultAndSequenceSuccessFields()
    {
        var body = Tag + " 00000002 00000000 00000002 " + Args + " 0000000A 00000002";
        var request = Assert.IsType<NfsV42SlotCallback>(NfsV42CallbackCompound.Decode(new XdrReader(Bytes(body))));
        Assert.Equal(2u, request.RecallTargetHighestSlotId);
        Assert.Equal(Bytes("00002744 " + Tag + " 00000001 0000000B 00002744"),
            request.EncodeReply(10052, 0, 0, 0));
    }
}
