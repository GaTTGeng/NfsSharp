using NfsSharp.Protocol;

namespace NfsSharp.Client;

internal sealed partial class NfsV41Session
{
    internal const ulong MaxPrivateAsyncCopyBytes = 64 * 1024 * 1024;
    private int _asyncCopyPending;
    private int _asyncCopyRetired;

    internal bool HasPrivateCopyBackchannel =>
        _backchannel?.CanReceiveOffload == true && !ReportedCallbackPathDown && !IsRetired;

    // The caller retains both matching OPENs until this method returns.
    internal async Task<ulong> CopyWithOffloadAsync(ReadOnlyMemory<byte> source, ReadOnlyMemory<byte> destination,
        NfsV42CopyRange range, CancellationToken cancellationToken,
        NfsV42OffloadControlMailbox? controls = null)
    {
        ValidatePrivateAsyncCopyRange(range.SourceOffset, range.DestinationOffset, range.Count);
        if (source.Length is < 1 or > 128 || destination.Length is < 1 or > 128 ||
            source.Span.SequenceEqual(destination.Span))
            throw new ArgumentException("Private asynchronous COPY needs two distinct local filehandles.");
        if (!HasPrivateCopyBackchannel || _backchannel is not { } backchannel)
            throw new NfsException("Private asynchronous COPY requires a working negotiated backchannel.");
        cancellationToken.ThrowIfCancellationRequested();
        if (Interlocked.CompareExchange(ref _asyncCopyPending, 1, 0) != 0)
            throw new NfsException("Another asynchronous COPY already owns this session.");

        var sourceHandle = source.ToArray();
        var destinationHandle = destination.ToArray();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(30));
        var ct = deadline.Token;
        NfsV42OffloadIntent? intent = null;
        NfsV42OffloadInitiator initiator = default;
        var uncertain = false;
        try
        {
            var copied = await CompoundCoreAsync("private-async-copy", ct, ticket =>
            {
                if (ReportedCallbackPathDown)
                    throw new NfsException("The backchannel became unavailable before COPY.");
                initiator = new(ticket.SessionId, ticket.SlotId, ticket.SequenceId);
                intent = new(initiator, destinationHandle, range.Count, MaxPrivateAsyncCopyBytes);
                backchannel.ReserveOffload(intent);
                uncertain = true;
            }, BindCopyReply, null, (NfsV4Op.Putfh, w => w.Opaque(sourceHandle)), (NfsV4Op.SaveFh, null),
                (NfsV4Op.Putfh, w => w.Opaque(destinationHandle)),
                (NfsV4Op.Copy, w => range.EncodeIntraServerCopy(w, consecutive: true, synchronous: false)));
            if (copied.Status != NfsV4Status.Ok)
            {
                // The verified COMPOUND explicitly rejected the operation, or
                // stopped at an earlier operation. Never resubmit this COPY.
                uncertain = intent?.HasBufferedCallback == true;
                var op = copied.Results[^1];
                if (op is { Op: NfsV4Op.Copy, Status: NfsV4Status.OffloadNoReqs, Data: { } body })
                {
                    var required = NfsV42CopyRequirements.Decode(body);
                    throw new NfsException(
                        $"Asynchronous COPY requirements were refused (consecutive: {required.Consecutive}, synchronous: {required.Synchronous}).",
                        copied.Status);
                }
                throw new NfsException("Asynchronous COPY was rejected.", copied.Status);
            }

            if (intent is null) throw new NfsException("COPY was dispatched without an offload intent.");
            if (ReportedCallbackPathDown && !intent.Completion.IsCompleted)
                throw new NfsException("The server reported its callback path down; completion is unknown.");
            var completion = await intent.Completion.WaitAsync(ct);
            if (completion.End == NfsV42OffloadEnd.Canceled)
            {
                uncertain = false;
                throw new NfsException("The server accepted asynchronous COPY cancellation; the destination may contain partial data.");
            }
            if (completion is not { End: NfsV42OffloadEnd.Reported, Status: uint status })
                throw new NfsException("Asynchronous COPY could not verify callback correlation. Verify the destination before retrying.");
            uncertain = false; // Verified terminal state; no active transfer remains.
            if (status != NfsV4Status.Ok)
                throw new NfsException("The server reported a terminal asynchronous COPY error.", status);
            if (completion.WriteResult is not { Count: > 0 } write || write.Count > range.Count)
                throw new NfsException("The terminal callback did not verify a positive copied range.");

            if (write.Committed != NfsWriteStableHow.FileSync)
            {
                var committed = await CompoundAsync("private-async-copy-commit", ct,
                    (NfsV4Op.Putfh, w => w.Opaque(destinationHandle)),
                    (NfsV4Op.Commit, w =>
                    {
                        w.ULong(range.DestinationOffset);
                        w.UInt(checked((uint)write.Count));
                    }));
                if (committed.Status != NfsV4Status.Ok)
                    throw new NfsException("Asynchronous COPY completed but COMMIT failed; durability is unknown.", committed.Status);
                if (!write.Verifier.Span.SequenceEqual(committed.Results[^1].Data!.FixedBytes(8)))
                    throw new NfsException("The COPY callback and COMMIT verifiers differ; durability is unknown.");
            }
            return write.Count;
        }
        catch (OperationCanceledException ex) when (uncertain)
        {
            var reason = cancellationToken.IsCancellationRequested
                ? "was canceled by the caller" : "timed out";
            var evidence = backchannel.ObservedCallbackRecord
                ? "Callback traffic arrived, but did not establish completion."
                : "No callback record arrived on the negotiated connection.";
            throw new OperationCanceledException(
                $"Asynchronous COPY {reason}; completion is unknown. {evidence} Verify the destination before retrying.",
                ex, ex.CancellationToken);
        }
        finally
        {
            if (intent is not null)
                backchannel.ReleaseOffload(intent);
            if (uncertain)
            {
                Volatile.Write(ref _asyncCopyRetired, 1);
                backchannel.Retire();
                // Do not send CLOSE, another COPY, or a speculative cancel to a
                // session with an uncertain COPY. The server owns lease cleanup.
                if (_rpc is RpcClient rpc)
                {
                    try { await rpc.StopAndCloseActiveConnectionAsync(); }
                    catch { /* Preserve the original outcome. */ }
                }
            }
            Volatile.Write(ref _asyncCopyPending, 0);
        }

        void BindCopyReply(NfsV4CompoundResponse reply)
        {
            if (reply.Status != NfsV4Status.Ok) return;
            var result = NfsV42CopyResult.Decode(reply.Results[^1].Data!);
            if (intent is null || result.CallbackId is not { } transfer || result.Requirements.Synchronous ||
                !result.Requirements.Consecutive || result.Count > range.Count)
                throw new NfsException("The server did not confirm consecutive asynchronous COPY. Verify the destination before retrying.");
            var id = transfer.Data;
            if (id.All(b => b == 0) || id.All(b => b == 0xff) ||
                id.AsSpan().SequenceEqual(range.Source.Data) ||
                id.AsSpan().SequenceEqual(range.Destination.Data))
                throw new NfsException("COPY did not return a distinct offload stateid.");

            if (intent.BindCopyReply(initiator, transfer) == NfsV42OffloadDisposition.Bound &&
                !ReportedCallbackPathDown)
                controls?.TryPublish(CreateOffloadControls(intent, initiator, destinationHandle, transfer));
        }
    }

    internal static void ValidatePrivateAsyncCopyRange(ulong sourceOffset, ulong destinationOffset, ulong count)
    {
        if (count == 0 || count > MaxPrivateAsyncCopyBytes ||
            sourceOffset > ulong.MaxValue - count || destinationOffset > ulong.MaxValue - count)
            throw new ArgumentOutOfRangeException(nameof(count), "Private asynchronous COPY needs a bounded positive range.");
    }
}
