using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsPnfsLayoutRecallTests
{
    private const string Session = "00112233445566778899AABBCCDDEEFF";
    private const string Other = "0102030405060708090A0B0C";
    private const string CallbackHeader =
        "00000000 00000002 00000000 00000002 0000000B " + Session +
        " 00000005 00000000 00000000 00000001 00000000 00000005";
    private const string FileArgs =
        "00000004 00000003 00000001 00000001 00000003 AABBCC00 " +
        "0000000000000020 0000000000000010 00000002 " + Other;
    private const string FileSystemArgs =
        "00000004 00000001 00000000 00000002 0000000100000002 0000000300000004";
    private const string AllArgs = "00000004 00000003 00000000 00000003";
    private static readonly NfsPnfsFileSystemId FsId = new(0x100000002UL, 0x300000004UL);

    [Fact]
    public void DecodesLiteralFileRecallAndUsesAStatusOnlyResultAfterSequence()
    {
        var body = Bytes(CallbackHeader + " " + FileArgs);
        var callback = NfsV42LayoutRecallCallback.DecodeSequenced(new XdrReader(body));
        Assert.Equal(4u, callback.LayoutType);
        Assert.Equal(NfsPnfsIoMode.Any, callback.IoMode);
        Assert.True(callback.Changed);
        Assert.Equal(5u, callback.Sequence.SequenceId);
        var file = Assert.IsType<NfsPnfsLayoutRecallScope.File>(callback.Scope);
        Assert.Equal(Bytes("AABBCC"), file.FileHandle.ToArray());
        Assert.Equal(new NfsPnfsRange(32, 16), file.Range);
        Assert.Equal(State(2).Data, file.StateId.Data);
        Assert.Equal(Bytes("00000000 00000000 00000002 0000000B 00000000 " + Session +
            " 00000005 00000000 00000000 00000000 00000005 00000000"),
            callback.EncodeReply(0, 0, 0, 0));

        // The live callback profile has not enabled this parser or its policy.
        var unsupported = NfsV42CallbackCompound.Decode(new XdrReader(body), permitUnsupported: true);
        Assert.Equal(5u, Assert.IsType<NfsV42UnsupportedCallback>(unsupported).Operation);
    }

    [Fact]
    public void PartialFileRecallBlocksNewReadsAndReturnsExactScopeBeforeRetiringRemainder()
    {
        var lease = Acquire();
        using var inFlight = lease.TryBeginRead(new(32, 8));
        Assert.NotNull(inFlight);
        var callback = Decode(FileArgs);
        Assert.Equal(NfsV4Status.Ok, lease.AcceptSequencedRecall(callback, referringCallsSettled: true));

        Assert.Null(lease.TryBeginRead(new(0, 8)));
        Assert.Null(lease.TryTakeReturnPlan());
        inFlight.Dispose();
        var recall = Assert.IsType<NfsPnfsReadLease.ReturnPlan>(lease.TryTakeReturnPlan());
        Assert.Equal(Bytes("AABBCC"), recall.CurrentFileHandle!.Value.ToArray());
        Assert.True(recall.LayoutChanged);
        Assert.False(recall.IsResidualCleanup);
        Assert.False(recall.InvalidateDeviceMappings);
        Assert.Equal(NfsPnfsIoMode.Any, recall.Arguments.IoMode);
        var file = Assert.IsType<NfsPnfsLayoutReturnScope.File>(recall.Arguments.Scope);
        Assert.Equal(new NfsPnfsRange(32, 16), file.Range);
        Assert.Equal(State(2).Data, file.StateId.Data);
        Assert.Null(lease.TryTakeReturnPlan());

        Assert.True(lease.CompleteReturn(new(NfsV4Status.Ok, State(3))));
        var cleanup = Assert.IsType<NfsPnfsReadLease.ReturnPlan>(lease.TryTakeReturnPlan());
        Assert.True(cleanup.IsResidualCleanup);
        Assert.Equal(NfsPnfsIoMode.Read, cleanup.Arguments.IoMode);
        var remainingLayout = Assert.IsType<NfsPnfsLayoutReturnScope.File>(cleanup.Arguments.Scope);
        Assert.Equal(new NfsPnfsRange(0, 64), remainingLayout.Range);
        Assert.Equal(State(3).Data, remainingLayout.StateId.Data);
        Assert.True(lease.CompleteReturn(new(NfsV4Status.Ok, null)));
        Assert.Null(lease.TryBeginRead(new(0, 8)));
        Assert.Null(lease.TryTakeReturnPlan());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void BulkRecallKeepsScopeAndWaitsForLocalMappingInvalidation(bool all)
    {
        var callback = Decode(all ? AllArgs : FileSystemArgs);
        Assert.False(callback.Changed);
        if (all)
            Assert.IsType<NfsPnfsLayoutRecallScope.All>(callback.Scope);
        else
            Assert.Equal(FsId, Assert.IsType<NfsPnfsLayoutRecallScope.FileSystem>(callback.Scope).Id);

        var lease = Acquire();
        Assert.Equal(NfsV4Status.Ok, lease.AcceptSequencedRecall(callback, referringCallsSettled: true));
        Assert.Null(lease.TryBeginRead(new(0, 8)));
        Assert.Null(lease.TryTakeReturnPlan());

        var plan = Assert.IsType<NfsPnfsReadLease.ReturnPlan>(lease.TryTakeReturnPlan(deviceMappingsInvalidated: true));
        Assert.True(plan.InvalidateDeviceMappings);
        if (all)
        {
            Assert.IsType<NfsPnfsLayoutReturnScope.All>(plan.Arguments.Scope);
            Assert.Null(plan.CurrentFileHandle);
            Assert.Null(plan.RecalledFileSystem);
        }
        else
        {
            Assert.IsType<NfsPnfsLayoutReturnScope.FileSystem>(plan.Arguments.Scope);
            Assert.Equal(Bytes("AABBCC"), plan.CurrentFileHandle!.Value.ToArray());
            Assert.Equal(FsId, plan.RecalledFileSystem);
        }
        Assert.True(lease.CompleteReturn(new(NfsV4Status.Ok, null)));
    }

    [Fact]
    public void MissingReturnReplyLeavesTheLeaseClosedWithoutAutomaticReplay()
    {
        var lease = Acquire();
        var callback = Decode(AllArgs);
        Assert.Equal(NfsV4Status.Ok, lease.AcceptSequencedRecall(callback, referringCallsSettled: true));
        Assert.NotNull(lease.TryTakeReturnPlan(deviceMappingsInvalidated: true));
        lease.MarkReturnUnknown();
        Assert.Null(lease.TryTakeReturnPlan(deviceMappingsInvalidated: true));
        Assert.Null(lease.TryBeginRead(new(0, 8)));
    }

    private static NfsPnfsReadLease Acquire() =>
        new(Bytes(Session), Bytes("AABBCC"), FsId, State(1),
            new(new NfsPnfsRange(0, 64), NfsPnfsIoMode.Read,
                new NfsPnfsOpaqueLayout(4, ReadOnlyMemory<byte>.Empty)));

    private static NfsV42LayoutRecallCallback Decode(string arguments) =>
        NfsV42LayoutRecallCallback.DecodeSequenced(new XdrReader(Bytes(CallbackHeader + " " + arguments)));

    private static NfsV4StateId State(uint seq) => new(Bytes($"{seq:X8} " + Other));

    private static byte[] Bytes(string text) => Convert.FromHexString(text.Replace(" ", ""));
}
