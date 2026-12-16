using NfsSharp.Protocol;

namespace NfsSharp.Client;

internal readonly record struct NfsV42OffloadInitiator(
    ReadOnlyMemory<byte> SessionId, uint SlotId, uint SequenceId);

internal enum NfsV42OffloadDisposition
{
    Buffered, Bound, Active, TerminalReported, Completed, Closed, Rejected
}

internal enum NfsV42OffloadEnd { Reported, Canceled, InvalidCorrelation, Abandoned }

internal sealed record NfsV42OffloadCompletion(
    NfsV42OffloadEnd End, uint? Status, ulong? Count, NfsV42OffloadSuccess? WriteResult = null);

/// <summary>
/// Single pending transfer's metadata only. The owner authenticates callbacks and validates
/// their backchannel sequence before calling this type. No I/O, timeout, or replay takes place here.
/// </summary>
internal sealed class NfsV42OffloadIntent
{
    // The coordinator must specify its own strict maximum for this operation.
    private readonly byte[] _session;
    private readonly byte[] _destination;
    private readonly uint _slot, _sequence;
    private readonly ulong _requested;
    private readonly NfsV4StateId? _expectedState;
    private readonly object _gate = new();
    private readonly TaskCompletionSource<NfsV42OffloadCompletion> _completion =
        new(TaskCreationOptions.RunContinuationsAsynchronously);
    private NfsV4StateId? _bound;
    private (NfsV4StateId State, NfsV42OffloadOutcome Outcome)? _early;
    private bool _cancelRequested;
    private bool _cancelReplySeen;
    private ulong? _latestActiveCount;
    private uint? _terminalStatus;

    internal NfsV42OffloadIntent(NfsV42OffloadInitiator start, ReadOnlySpan<byte> destination,
        ulong requested, ulong maximumRequested, NfsV4StateId? expectedState = null)
    {
        if (start.SessionId.Length != 16 || destination.Length is < 1 or > 128)
            throw new ArgumentException("Expected a session ID and destination filehandle.");
        if (requested == 0 || requested > maximumRequested)
            throw new ArgumentOutOfRangeException(nameof(requested));
        _session = start.SessionId.ToArray();
        _destination = destination.ToArray();
        _slot = start.SlotId;
        _sequence = start.SequenceId;
        _requested = requested;
        _expectedState = expectedState is null ? null : new(expectedState.Data);
    }

    internal Task<NfsV42OffloadCompletion> Completion => _completion.Task;
    internal bool HasBufferedCallback
    {
        get { lock (_gate) return _early is not null; }
    }

    // A verified synchronous response or definite rejection must not coexist
    // with an observed callback for the same initiating COMPOUND.
    internal bool FinishWithoutCallback()
    {
        lock (_gate)
        {
            if (_completion.Task.IsCompleted || _early is not null) return false;
            Close(new(NfsV42OffloadEnd.Abandoned, null, null));
            return true;
        }
    }

    internal ulong? LatestActiveCount
    {
        get { lock (_gate) return _latestActiveCount; }
    }

    internal NfsV42OffloadDisposition BindInitiatingReply(
        NfsV42OffloadInitiator reply, NfsV4StateId stateId)
    {
        lock (_gate)
        {
            if (_completion.Task.IsCompleted) return NfsV42OffloadDisposition.Closed;
            if (!SameSession(reply.SessionId) || reply.SlotId != _slot || reply.SequenceId != _sequence ||
                (_expectedState is not null && !SameState(_expectedState, stateId)))
                return Reject();
            if (_bound is not null)
                return SameState(_bound, stateId) ? NfsV42OffloadDisposition.Bound : Reject();
            _bound = new NfsV4StateId(stateId.Data);
            if (_early is not { } early) return NfsV42OffloadDisposition.Bound;
            _early = null;
            return SameState(_bound, early.State) ? Report(early.Outcome) : Reject();
        }
    }

    internal NfsV42OffloadDisposition ObserveCallback(NfsV42OffloadCallback callback)
    {
        lock (_gate)
        {
            if (_completion.Task.IsCompleted) return NfsV42OffloadDisposition.Closed;
            if (!SameSession(callback.Sequence.SessionId) || !SameDestination(callback.FileHandle) ||
                !TryGetCount(callback.Outcome, out var count) || count > _requested ||
                (_expectedState is not null && !SameState(_expectedState, callback.StateId)))
                return Reject();

            if (_bound is not null)
                return SameState(_bound, callback.StateId) ? Report(callback.Outcome) : Reject();

            if (!callback.Sequence.ReferringCalls.Any(list => SameSession(list.SessionId) &&
                list.Calls.Any(call => call.SlotId == _slot && call.SequenceId == _sequence)))
                return Reject();

            if (_early is { } previous)
                return SameState(previous.State, callback.StateId) && SameOutcome(previous.Outcome, callback.Outcome)
                    ? NfsV42OffloadDisposition.Buffered : Reject();

            _early = (new NfsV4StateId(callback.StateId.Data),
                callback.Outcome is NfsV42OffloadSuccess s ? s with { Verifier = s.Verifier.ToArray() } : callback.Outcome);
            return NfsV42OffloadDisposition.Buffered;
        }
    }

    internal NfsV42OffloadDisposition ObserveStatus(ReadOnlyMemory<byte> session,
        ReadOnlyMemory<byte> destination, NfsV4StateId stateId, NfsV42OffloadStatusResult status)
    {
        lock (_gate)
        {
            if (_completion.Task.IsCompleted) return NfsV42OffloadDisposition.Closed;
            if (!MatchesBound(session, destination, stateId) || status.Count > _requested)
                return Reject();
            if (_terminalStatus is uint prior && prior != status.CompletionStatus)
                return Reject();
            if (status.CompletionStatus is uint terminal)
            {
                // RFC 7862 §15.9: STATUS does not carry stability or a write
                // verifier. The server still delivers final results by callback.
                _terminalStatus = terminal;
                return NfsV42OffloadDisposition.TerminalReported;
            }
            _latestActiveCount = status.Count;
            return NfsV42OffloadDisposition.Active;
        }
    }

    internal bool CanQueryStatus
    {
        get { lock (_gate) return !_completion.Task.IsCompleted && _bound is not null; }
    }

    internal bool CanRequestCancel
    {
        get { lock (_gate) return HasCancelableTransfer; }
    }

    private bool HasCancelableTransfer =>
        !_completion.Task.IsCompleted && _bound is not null && !_cancelRequested && !_terminalStatus.HasValue;

    // Merely requesting OFFLOAD_CANCEL does not prove that cancellation won the race.
    internal bool TryBeginCancel()
    {
        lock (_gate)
        {
            if (!HasCancelableTransfer) return false;
            _cancelRequested = true;
            return true;
        }
    }

    internal NfsV42OffloadDisposition RecordCancelReply(ReadOnlyMemory<byte> session,
        ReadOnlyMemory<byte> destination, NfsV4StateId stateId, uint operationStatus)
    {
        lock (_gate)
        {
            if (_completion.Task.IsCompleted) return NfsV42OffloadDisposition.Closed;
            if (!_cancelRequested || !MatchesBound(session, destination, stateId)) return Reject();
            if (_cancelReplySeen) return NfsV42OffloadDisposition.Active;
            _cancelReplySeen = true;
            // A refused cancel does not provide a terminal transfer status and is not retried.
            return operationStatus == NfsV4Status.Ok
                ? Close(new(NfsV42OffloadEnd.Canceled, null, null))
                : NfsV42OffloadDisposition.Active;
        }
    }

    internal void Abandon()
    {
        lock (_gate)
            Close(new(NfsV42OffloadEnd.Abandoned, null, null));
    }

    private bool SameSession(ReadOnlyMemory<byte> other) => other.Span.SequenceEqual(_session);
    private bool SameDestination(ReadOnlyMemory<byte> other) => other.Span.SequenceEqual(_destination);
    private static bool SameState(NfsV4StateId left, NfsV4StateId right) =>
        left.Data.AsSpan().SequenceEqual(right.Data);
    private bool MatchesBound(ReadOnlyMemory<byte> session, ReadOnlyMemory<byte> destination, NfsV4StateId stateId) =>
        _bound is not null && SameSession(session) && SameDestination(destination) && SameState(_bound, stateId);

    private static bool TryGetCount(NfsV42OffloadOutcome outcome, out ulong count)
    {
        count = outcome switch
        {
            NfsV42OffloadSuccess success => success.Count,
            NfsV42OffloadFailure failure => failure.BytesCopied,
            _ => 0
        };
        return outcome is NfsV42OffloadSuccess or NfsV42OffloadFailure { Status: not NfsV4Status.Ok };
    }

    private static bool SameOutcome(NfsV42OffloadOutcome x, NfsV42OffloadOutcome y) =>
        (x, y) switch
        {
            (NfsV42OffloadSuccess a, NfsV42OffloadSuccess b) => a.Count == b.Count &&
                a.Committed == b.Committed && a.Verifier.Span.SequenceEqual(b.Verifier.Span),
            (NfsV42OffloadFailure a, NfsV42OffloadFailure b) => a == b,
            _ => false
        };

    private NfsV42OffloadDisposition Report(NfsV42OffloadOutcome outcome) =>
        outcome switch
        {
            NfsV42OffloadSuccess success when _terminalStatus is null or NfsV4Status.Ok => Close(new(NfsV42OffloadEnd.Reported, NfsV4Status.Ok, success.Count,
                success with { Verifier = success.Verifier.ToArray() })),
            NfsV42OffloadFailure failure when _terminalStatus is null || failure.Status == _terminalStatus => Close(new(NfsV42OffloadEnd.Reported, failure.Status, failure.BytesCopied)),
            _ => Reject()
        };

    private NfsV42OffloadDisposition Reject()
    {
        Close(new(NfsV42OffloadEnd.InvalidCorrelation, null, null));
        return NfsV42OffloadDisposition.Rejected;
    }

    private NfsV42OffloadDisposition Close(NfsV42OffloadCompletion completion)
    {
        _early = null;
        return _completion.TrySetResult(completion)
            ? NfsV42OffloadDisposition.Completed : NfsV42OffloadDisposition.Closed;
    }
}
