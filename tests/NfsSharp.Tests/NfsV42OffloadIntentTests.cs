using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV42OffloadIntentTests
{
    private static readonly byte[] Session = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    private static readonly byte[] Destination = [1, 2, 3];
    private static readonly NfsV4StateId State = new([0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    private static readonly NfsV42OffloadInitiator Initiator = new(Session, 2, 5);

    [Fact]
    public async Task EarlyCallbackWaitsForMatchingCopyReplyAndCompletesOnce()
    {
        var intent = Create();
        var notify = Notify(early: true);
        Assert.Equal(NfsV42OffloadDisposition.Buffered, intent.ObserveCallback(notify));
        Assert.Equal(NfsV42OffloadDisposition.Buffered, intent.ObserveCallback(Notify(early: true)));
        Assert.False(intent.Completion.IsCompleted);
        Assert.Equal(NfsV42OffloadDisposition.Completed, intent.BindInitiatingReply(Initiator, State));
        Assert.Equal(0u, (await intent.Completion).Status);
        Assert.Equal(10UL, (await intent.Completion).Count);
        Assert.Equal(NfsV42OffloadDisposition.Closed, intent.ObserveCallback(notify));
    }

    [Fact]
    public async Task LateCallbackNeedsBoundHandleAndStateButNoReferringList()
    {
        var intent = Create();
        Assert.Equal(NfsV42OffloadDisposition.Bound, intent.BindInitiatingReply(Initiator, State));
        Assert.Equal(NfsV42OffloadDisposition.Bound, intent.BindInitiatingReply(Initiator, State));
        var late = Notify(early: false) with { Outcome = new NfsV42OffloadFailure(28, 4) };
        Assert.Equal(NfsV42OffloadDisposition.Completed, intent.ObserveCallback(late));
        Assert.Equal(new NfsV42OffloadCompletion(NfsV42OffloadEnd.Reported, 28, 4), await intent.Completion);
    }

    [Fact]
    public async Task ActiveAndTerminalStatusAreDistinct()
    {
        var intent = Create();
        intent.BindInitiatingReply(Initiator, State);
        Assert.Equal(NfsV42OffloadDisposition.Active, intent.ObserveStatus(Session, Destination, State, new(2, null)));
        Assert.Equal(2UL, intent.LatestActiveCount);
        Assert.False(intent.Completion.IsCompleted);
        Assert.Equal(NfsV42OffloadDisposition.TerminalReported, intent.ObserveStatus(Session, Destination, State, new(3, 28)));
        Assert.False(intent.Completion.IsCompleted);
        Assert.False(intent.TryBeginCancel());
        Assert.Equal(NfsV42OffloadDisposition.Completed,
            intent.ObserveCallback(Notify(early: false) with { Outcome = new NfsV42OffloadFailure(28, 3) }));
        Assert.Equal(new NfsV42OffloadCompletion(NfsV42OffloadEnd.Reported, 28, 3), await intent.Completion);
    }

    [Fact]
    public async Task InconsistentStatusAndCallbackCannotConfirmDurableBytes()
    {
        var intent = Create();
        intent.BindInitiatingReply(Initiator, State);
        Assert.Equal(NfsV42OffloadDisposition.TerminalReported,
            intent.ObserveStatus(Session, Destination, State, new(3, 28)));
        Assert.Equal(NfsV42OffloadDisposition.Rejected, intent.ObserveCallback(Notify(early: false)));
        Assert.Equal(NfsV42OffloadEnd.InvalidCorrelation, (await intent.Completion).End);
    }

    [Theory]
    [InlineData("unrelated")]
    [InlineData("handle")]
    [InlineData("state")]
    [InlineData("count")]
    [InlineData("copy-reply")]
    public async Task UncorrelatedNotificationOrReplyClosesWithoutSuccess(string mismatch)
    {
        var intent = Create();
        var notify = Notify(early: true);
        NfsV42OffloadDisposition result;
        if (mismatch == "copy-reply")
        {
            intent.ObserveCallback(notify);
            result = intent.BindInitiatingReply(Initiator with { SequenceId = 6 }, State);
        }
        else if (mismatch == "state")
        {
            intent.ObserveCallback(notify);
            result = intent.BindInitiatingReply(Initiator, NfsV4StateId.Zero);
        }
        else
        {
            notify = mismatch switch
            {
                "unrelated" => Notify(early: false),
                "handle" => notify with { FileHandle = new byte[] { 4 } },
                _ => notify with { Outcome = new NfsV42OffloadFailure(28, 11) }
            };
            result = intent.ObserveCallback(notify);
        }
        Assert.Equal(NfsV42OffloadDisposition.Rejected, result);
        Assert.Equal(new NfsV42OffloadCompletion(NfsV42OffloadEnd.InvalidCorrelation, null, null),
            await intent.Completion);
    }

    [Fact]
    public async Task CancelBookkeepingDoesNotTreatRefusalAsOutcomeOrRetry()
    {
        var intent = Create();
        Assert.False(intent.TryBeginCancel());
        intent.BindInitiatingReply(Initiator, State);
        Assert.True(intent.TryBeginCancel());
        Assert.False(intent.TryBeginCancel());
        Assert.Equal(NfsV42OffloadDisposition.Active, intent.RecordCancelReply(Session, Destination, State, 10004));
        Assert.Equal(NfsV42OffloadDisposition.Active, intent.RecordCancelReply(Session, Destination, State, 10004));
        Assert.False(intent.Completion.IsCompleted);
        Assert.False(intent.TryBeginCancel());
        Assert.Equal(NfsV42OffloadDisposition.Completed, intent.ObserveCallback(Notify(early: false)));
        Assert.Equal(0u, (await intent.Completion).Status);
    }

    [Fact]
    public async Task AcceptedCancelClosesWithNoInventedCount()
    {
        var intent = Create();
        intent.BindInitiatingReply(Initiator, State);
        Assert.True(intent.TryBeginCancel());
        Assert.Equal(NfsV42OffloadDisposition.Completed, intent.RecordCancelReply(Session, Destination, State, 0));
        Assert.Equal(NfsV42OffloadDisposition.Closed, intent.ObserveCallback(Notify(early: false)));
        Assert.Equal(new NfsV42OffloadCompletion(NfsV42OffloadEnd.Canceled, null, null), await intent.Completion);
    }

    private static NfsV42OffloadIntent Create() => new(Initiator, Destination, 10, 20);
    private static NfsV42OffloadCallback Notify(bool early) => new(
        default, 0,
        new(Session, 8, 0, 0, false, early ? [new(Session, [new(5, 2)])] : []),
        Destination, State, new NfsV42OffloadSuccess(10, NfsWriteStableHow.FileSync, new byte[8]));
}
