using NfsSharp.Protocol;

namespace NfsSharp.Client;

internal sealed partial class NfsV41Session
{
    private const ulong MaxPrivateWriteSameBytes = 64 * 1024 * 1024;
    private const int MaxPrivateAdbPattern = 4096;

    internal static void ValidatePrivateWriteSame(NfsV42ApplicationDataBlock block, NfsWriteStableHow stability)
    {
        if (block.BlockSize == 0 || block.BlockCount > MaxPrivateWriteSameBytes / block.BlockSize)
            throw new ArgumentOutOfRangeException(nameof(block), "Private WRITE_SAME needs a bounded range.");
        new NfsV42WriteSameArgs(NfsV4StateId.Zero, stability, block).Encode(new XdrWriter(), MaxPrivateAdbPattern);
    }

    // RFC 7862 §15.12. The caller retains the confirmed write OPEN until
    // terminal completion and any required COMMIT. No repeated WRITE fallback.
    internal async Task<ulong> WriteSameWithOffloadAsync(ReadOnlyMemory<byte> destination,
        NfsV42WriteSameArgs request, CancellationToken cancellationToken)
    {
        ValidatePrivateWriteSame(request.Block, request.Stability);
        if (destination.Length is < 1 or > 128 ||
            request.State.Data.All(value => value == 0) || request.State.Data.All(value => value == 0xff))
            throw new ArgumentException("Private WRITE_SAME requires a local filehandle and confirmed open state.");
        if (!HasPrivateOffloadBackchannel || _backchannel is not { } backchannel)
            throw new NfsException("Private WRITE_SAME requires a working negotiated backchannel.");
        cancellationToken.ThrowIfCancellationRequested();
        if (Interlocked.CompareExchange(ref _offloadPending, 1, 0) != 0)
            throw new NfsException("Another offload already owns this session.");

        var handle = destination.ToArray();
        var expected = request.Block.BlockSize * request.Block.BlockCount;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(30));
        var ct = deadline.Token;
        NfsV42OffloadIntent? intent = null;
        NfsV42OffloadInitiator initiator = default;
        NfsV42OffloadSuccess? synchronous = null;
        var uncertain = false;
        try
        {
            var written = await CompoundCoreAsync("private-write-same", ct, ticket =>
            {
                if (ReportedCallbackPathDown)
                    throw new NfsException("The backchannel became unavailable before WRITE_SAME.");
                initiator = new(ticket.SessionId, ticket.SlotId, ticket.SequenceId);
                intent = new(initiator, handle, expected, MaxPrivateWriteSameBytes, request.State);
                backchannel.ReserveOffload(intent);
                uncertain = true;
            }, ObserveReply, null, (NfsV4Op.Putfh, w => w.Opaque(handle)),
                (NfsV4Op.WriteSame, w => request.Encode(w, MaxPrivateAdbPattern)));
            if (written.Status != NfsV4Status.Ok)
                throw new NfsException("WRITE_SAME was rejected.", written.Status);
            if (intent is null)
                throw new NfsException("WRITE_SAME was dispatched without an offload intent.");

            var result = synchronous;
            if (result is null)
            {
                if (ReportedCallbackPathDown && !intent.Completion.IsCompleted)
                    throw new NfsException("The server reported its callback path down; WRITE_SAME completion is unknown.");
                var completion = await intent.Completion.WaitAsync(ct);
                if (completion is not { End: NfsV42OffloadEnd.Reported, Status: uint status })
                    throw new NfsException("WRITE_SAME callback correlation failed; completion is unknown.");
                uncertain = false;
                if (status != NfsV4Status.Ok)
                    throw new NfsException("The server reported a terminal WRITE_SAME error.", status);
                result = completion.WriteResult ?? throw new NfsException("WRITE_SAME callback did not report a write result.");
            }

            if (result.Count != expected)
                throw new NfsException("WRITE_SAME did not complete the exact requested byte range.");
            if (result.Committed != NfsWriteStableHow.FileSync)
            {
                var committed = await CompoundAsync("private-write-same-commit", ct,
                    (NfsV4Op.Putfh, w => w.Opaque(handle)),
                    (NfsV4Op.Commit, w =>
                    {
                        w.ULong(request.Block.Offset);
                        w.UInt(checked((uint)result.Count));
                    }));
                if (committed.Status != NfsV4Status.Ok)
                    throw new NfsException("WRITE_SAME completed but COMMIT failed; durability is unknown.", committed.Status);
                if (!result.Verifier.Span.SequenceEqual(committed.Results[^1].Data!.FixedBytes(8)))
                    throw new NfsException("The WRITE_SAME and COMMIT verifiers differ; durability is unknown.");
            }
            return result.Count;
        }
        catch (OperationCanceledException ex) when (uncertain)
        {
            throw new OperationCanceledException(
                "WRITE_SAME was interrupted; completion is unknown. Verify the destination before retrying.",
                ex, ex.CancellationToken);
        }
        finally
        {
            if (intent is not null)
                backchannel.ReleaseOffload(intent);
            if (uncertain)
            {
                Volatile.Write(ref _offloadRetired, 1);
                backchannel.Retire();
                // Let the server's lease own cleanup, not a premature CLOSE.
                if (_rpc is RpcClient rpc)
                {
                    try { await rpc.StopAndCloseActiveConnectionAsync(); }
                    catch { /* Preserve the original outcome. */ }
                }
            }
            Volatile.Write(ref _offloadPending, 0);
        }

        void ObserveReply(NfsV4CompoundResponse reply)
        {
            if (intent is null)
                throw new NfsException("WRITE_SAME reply arrived without an offload intent.");
            if (reply.Status != NfsV4Status.Ok)
            {
                uncertain = !intent.FinishWithoutCallback();
                return;
            }
            var result = NfsV42WriteSameResult.Decode(reply.Results[^1].Data!);
            if (result.CallbackId is { } state)
            {
                // Unlike COPY, WRITE_SAME must return the initiating open stateid.
                if (!state.Data.AsSpan().SequenceEqual(request.State.Data) || result.Count > expected ||
                    intent.BindInitiatingReply(initiator, state) is NfsV42OffloadDisposition.Rejected or NfsV42OffloadDisposition.Closed)
                    throw new NfsException("WRITE_SAME did not verify the initiating open stateid; completion is unknown.");
                return;
            }
            if (!intent.FinishWithoutCallback())
                throw new NfsException("WRITE_SAME returned conflicting callback and synchronous outcomes.");
            uncertain = false;
            synchronous = new(result.Count, result.Committed, result.Verifier);
        }
    }
}
