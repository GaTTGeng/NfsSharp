using NfsSharp.Client;
using NfsSharp.Protocol;
using static NfsSharp.Client.NfsV41SingleSlot;

namespace NfsSharp.Tests;

// Local state transitions only. No NFS session or socket is opened by these cases.
public sealed class NfsV41SingleSlotTests
{
    private static readonly byte[] Session = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(5);

    private static Task<Reply<uint>> SequenceNumber(Request request, CancellationToken _) =>
        Task.FromResult(new Reply<uint>(0, request, request.SequenceId));

    private static async Task AssertRetiredAsync(NfsV41SingleSlot slot)
    {
        var calls = 0;
        var error = await Assert.ThrowsAsync<NfsException>(() => slot.ExecuteOnceAsync((request, ct) =>
        {
            calls++;
            return SequenceNumber(request, ct);
        }, CancellationToken.None).WaitAsync(Limit));
        Assert.Contains("retired", error.Message);
        Assert.Equal(0, calls);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(17)]
    public void RequiresAnExactSessionId(int length) =>
        Assert.Throws<ArgumentException>(() => new NfsV41SingleSlot(new byte[length]));

    [Fact]
    public async Task OneOwnerAtATimeAndFailedSuffixStillConsumesSequence()
    {
        var id = Session.ToArray();
        var slot = new NfsV41SingleSlot(id);
        id[0] = 0;
        using var timeout = new CancellationTokenSource(Limit);
        var entered = new TaskCompletionSource<Request>(TaskCreationOptions.RunContinuationsAsynchronously);
        var result = new TaskCompletionSource<Reply<uint>>(TaskCreationOptions.RunContinuationsAsynchronously);
        var first = slot.ExecuteOnceAsync((request, _) =>
        {
            entered.SetResult(request);
            return result.Task;
        }, timeout.Token);
        var ticket = await entered.Task.WaitAsync(timeout.Token);
        Assert.Equal(Session, ticket.SessionId.ToArray());
        Assert.Equal(0u, ticket.SlotId);
        Assert.Equal(1u, ticket.SequenceId);

        var second = slot.ExecuteOnceAsync(SequenceNumber, timeout.Token);
        Assert.False(second.IsCompleted);
        using var waiting = new CancellationTokenSource();
        var canceled = slot.ExecuteOnceAsync(SequenceNumber, waiting.Token);
        waiting.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => canceled.WaitAsync(timeout.Token));
        Assert.False(second.IsCompleted);

        // The reply contains a separate copy of the opaque session ID.
        result.SetResult(new(0, ticket with { SessionId = Session.ToArray() }, NfsV4Status.Access));
        Assert.Equal(NfsV4Status.Access, await first.WaitAsync(timeout.Token));
        Assert.Equal(2u, await second.WaitAsync(timeout.Token));
        Assert.Equal(3u, await slot.ExecuteOnceAsync(SequenceNumber, timeout.Token));
    }

    [Fact]
    public void SequenceNumbersWrapThroughZero()
    {
        Assert.Equal(0u, Successor(uint.MaxValue));
        Assert.Equal(1u, Successor(0));
    }

    [Fact]
    public async Task CancellationBeforeDispatchLeavesTheFirstNumberAvailable()
    {
        var slot = new NfsV41SingleSlot(Session);
        var calls = 0;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => slot.ExecuteOnceAsync((request, ct) =>
        {
            calls++;
            return SequenceNumber(request, ct);
        }, new CancellationToken(true)));
        Assert.Equal(0, calls);
        Assert.Equal(1u, await slot.ExecuteOnceAsync(SequenceNumber, CancellationToken.None).WaitAsync(Limit));
    }

    [Theory]
    [InlineData(10052u)] // BADSESSION
    [InlineData(10053u)] // BADSLOT
    [InlineData(10063u)] // SEQ_MISORDERED
    [InlineData(10077u)] // BAD_HIGH_SLOT
    [InlineData(10078u)] // DEADSESSION
    public async Task SequenceErrorPreservesStatusAndStopsTheSession(uint status)
    {
        var slot = new NfsV41SingleSlot(Session);
        var error = await Assert.ThrowsAsync<NfsException>(() => slot.ExecuteOnceAsync(
            (_, _) => Task.FromResult(new Reply<uint>(status, default, 0)), CancellationToken.None));
        Assert.Equal(status, error.Status);
        await AssertRetiredAsync(slot);
    }

    [Theory]
    [InlineData("session")]
    [InlineData("slot")]
    [InlineData("sequence")]
    public async Task UnmatchedReplyCannotAdvanceTheSlot(string field)
    {
        var slot = new NfsV41SingleSlot(Session);
        var error = await Assert.ThrowsAsync<NfsException>(() => slot.ExecuteOnceAsync((request, _) =>
        {
            var echo = field switch
            {
                "session" => request with { SessionId = new byte[16] },
                "slot" => request with { SlotId = 1 },
                _ => request with { SequenceId = 2 }
            };
            return Task.FromResult(new Reply<uint>(0, echo, 0));
        }, CancellationToken.None));
        Assert.Contains("mismatch", error.Message);
        await AssertRetiredAsync(slot);
    }

    [Theory]
    [InlineData("timeout")]
    [InlineData("disconnect")]
    [InlineData("cancel")]
    public async Task AmbiguousCompletionDoesNotRepeatAMutationOrDispatchTheWaiter(string outcome)
    {
        var slot = new NfsV41SingleSlot(Session);
        using var cancel = new CancellationTokenSource();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var result = new TaskCompletionSource<Reply<uint>>(TaskCreationOptions.RunContinuationsAsynchronously);
        var mutations = 0;
        var first = slot.ExecuteOnceAsync((_, _) =>
        {
            mutations++;
            started.SetResult();
            return result.Task; // Model a pending exchange even if its caller stops waiting.
        }, cancel.Token);
        await started.Task.WaitAsync(Limit);
        var waiting = AssertRetiredAsync(slot);

        if (outcome == "cancel")
        {
            cancel.Cancel();
            var error = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first.WaitAsync(Limit));
            Assert.Equal(cancel.Token, error.CancellationToken);
            Assert.Contains("unknown", error.Message);
            // A late completion cannot reopen the retired slot.
            result.SetResult(new(0, new Request(Session, 0, 1), 0));
            await AssertRetiredAsync(slot);
        }
        else
        {
            Exception cause = outcome == "timeout" ? new TimeoutException() : new IOException();
            result.SetException(cause);
            var error = await Assert.ThrowsAsync<NfsException>(() => first.WaitAsync(Limit));
            Assert.Same(cause, error.InnerException);
            Assert.Contains("unknown", error.Message);
        }
        await waiting;
        Assert.Equal(1, mutations);
    }

    [Fact]
    public async Task KnownResultSurvivesDisconnectionAndLateCancellation()
    {
        var slot = new NfsV41SingleSlot(Session);
        using var cancel = new CancellationTokenSource();
        var result = await slot.ExecuteOnceAsync((request, _) =>
        {
            cancel.Cancel();
            return Task.FromResult(new Reply<uint>(0, request, 42, ConnectionClosed: true));
        }, cancel.Token);
        Assert.Equal(42u, result);
        await AssertRetiredAsync(slot);
    }
}
