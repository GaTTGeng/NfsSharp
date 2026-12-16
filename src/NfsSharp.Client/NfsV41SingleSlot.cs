using NfsSharp.Protocol;

namespace NfsSharp.Client;

/// <summary>
/// Local ownership policy for one forechannel slot in one session. Negotiation
/// and transport are owned by the caller. There are no retries or recovery.
/// </summary>
internal sealed class NfsV41SingleSlot
{
    internal readonly record struct Request(ReadOnlyMemory<byte> SessionId, uint SlotId, uint SequenceId);
    internal readonly record struct Reply<T>(uint SequenceStatus, Request Echo, T Result, bool ConnectionClosed = false);

    private readonly byte[] _sessionId;
    private readonly SemaphoreSlim _owner = new(1, 1);
    private uint _nextSequence = 1;
    private bool _retired;

    internal NfsV41SingleSlot(ReadOnlySpan<byte> sessionId)
    {
        if (sessionId.Length != 16)
            throw new ArgumentException("Expected a 16-byte NFSv4.1 session ID.", nameof(sessionId));
        _sessionId = sessionId.ToArray();
    }

    // RFC 8881 section 2.10.6.1: sequence IDs are per-slot, modulo 2^32.
    internal static uint Successor(uint sequenceId) => unchecked(sequenceId + 1);
    internal bool IsRetired => Volatile.Read(ref _retired);

    /// <summary>
    /// The callback must honor its deadline, dispatch at most once and return a
    /// validated reply even if a later operation failed. Entering it is the
    /// point after which cancellation no longer proves the request was unsent.
    /// </summary>
    internal async Task<T> ExecuteOnceAsync<T>(
        Func<Request, CancellationToken, Task<Reply<T>>> dispatch, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(dispatch);
        await _owner.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_retired)
                throw new NfsException("NFSv4.1 slot retired. Automatic session recovery is unavailable.");
            ct.ThrowIfCancellationRequested();

            var request = new Request(_sessionId, 0, _nextSequence);
            // Fail closed unless a correlated, successful SEQUENCE result arrives.
            _retired = true;
            Reply<T> reply;
            try
            {
                reply = await dispatch(request, ct).WaitAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException ex)
            {
                throw new OperationCanceledException(
                    "NFSv4.1 canceled after dispatch. Completion is unknown; the slot is retired.", ex, ex.CancellationToken);
            }
            catch (Exception ex)
            {
                throw new NfsException("NFSv4.1 completion is unknown after dispatch; the slot is retired.", ex);
            }

            // A failed SEQUENCE has no successful-result arm or echoed identifiers.
            if (reply.SequenceStatus != 0)
                throw new NfsException($"NFSv4.1 SEQUENCE failed ({reply.SequenceStatus}); the slot is retired.",
                    reply.SequenceStatus);
            if (reply.Echo.SlotId != request.SlotId || reply.Echo.SequenceId != request.SequenceId ||
                !reply.Echo.SessionId.Span.SequenceEqual(_sessionId))
                throw new NfsException("NFSv4.1 SEQUENCE reply mismatch. Completion is unknown; the slot is retired.");

            // SEQUENCE success consumes the number even if the COMPOUND suffix failed.
            // A late cancellation or disconnect does not erase an accepted result.
            _nextSequence = Successor(request.SequenceId);
            _retired = reply.ConnectionClosed;
            return reply.Result;
        }
        finally
        {
            _owner.Release();
        }
    }
}
