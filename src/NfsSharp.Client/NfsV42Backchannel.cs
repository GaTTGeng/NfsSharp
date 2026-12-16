using NfsSharp.Protocol;

namespace NfsSharp.Client;

/// <summary>Private single-slot callback profile on one trusted, established AUTH_SYS connection.</summary>
internal sealed class NfsV42Backchannel(uint callbackUser, uint callbackGroup)
{
    internal const uint ConnectionBackchannel = 0x0002;
    internal const uint Program = 0x4000_0000;
    // RFC 7863 NFS_CB RPC program version, distinct from the NFS protocol
    // major/minor values. Linux uses this XDR program version on the wire.
    internal const uint Version = 1;
    internal static readonly NfsV41ChannelAttributes Offer = new(0, 65536, 65536, 4096, 2, 1, null);

    private const uint BadSession = 10052;
    private const uint BadSlot = 10053;
    private const uint SeqMisordered = 10063;
    private const uint RetryUncached = 10068;
    private const uint SeqFalseRetry = 10076;
    private const uint BadHighSlot = 10077;
    private const uint ReplyTooBig = 10066;
    private const uint ReplyTooBigToCache = 10067;
    private const int AcceptedRpcHeaderBytes = 24;
    // Enough for the largest locally accepted tag and the two-operation result.
    private const uint MinimumNegotiatedReplySize = 1152;
    private const uint AuthSys = 1;

    private sealed record Negotiated(byte[] SessionId, NfsV41ChannelAttributes Limits,
        Func<CancellationToken, Task> ReportForechannelLimit);
    private readonly CancellationTokenSource _stop = new();
    private Negotiated? _negotiated;
    private NfsV42OffloadIntent? _offload;
    private uint? _lastSequence;
    private byte[]? _lastRequest;
    private byte[]? _lastResult;
    private int _recallPending;
    private int _recallFailed;
    private int _observedNull;
    private int _observedCallbackRecord;

    internal bool ObservedNull => Volatile.Read(ref _observedNull) != 0;
    internal bool ObservedCallbackRecord => Volatile.Read(ref _observedCallbackRecord) != 0;
    internal bool CanReceiveOffload =>
        Volatile.Read(ref _negotiated) is { Limits.MaxOperations: >= 2, Limits.MaxRequests: >= 1 };

    internal void EncodeOffer(XdrWriter writer)
    {
        writer.UInt(Program);
        writer.UInt(1); // callback security array: only AUTH_SYS
        writer.UInt(AuthSys);
        writer.Raw(RpcAuthSys.Encode(0, "nfssharp", callbackUser, callbackGroup, []));
    }

    internal void Activate(byte[] sessionId, NfsV41ChannelAttributes limits,
        Func<CancellationToken, Task> reportForechannelLimit)
    {
        if (limits.MaxRequestSize < 128 || limits.MaxResponseSize < MinimumNegotiatedReplySize ||
            limits.MaxResponseSizeCached > limits.MaxResponseSize)
            throw new NfsException("CREATE_SESSION negotiated insufficient backchannel resources.");

        Volatile.Write(ref _negotiated, new(sessionId.ToArray(), limits, reportForechannelLimit));
    }

    internal void Retire()
    {
        Volatile.Write(ref _negotiated, null);
        Interlocked.Exchange(ref _offload, null)?.Abandon();
        _stop.Cancel();
    }

    internal void ReserveOffload(NfsV42OffloadIntent intent)
    {
        if (!CanReceiveOffload ||
            Interlocked.CompareExchange(ref _offload, intent, null) is not null)
            throw new NfsException("No negotiated backchannel is available for asynchronous COPY.");
        if (!CanReceiveOffload)
        {
            ReleaseOffload(intent);
            throw new NfsException("The backchannel retired before asynchronous COPY.");
        }
    }

    internal void ReleaseOffload(NfsV42OffloadIntent intent)
    {
        Interlocked.CompareExchange(ref _offload, null, intent);
        intent.Abandon();
    }

    internal byte[] HandleRecord(ReadOnlyMemory<byte> record)
    {
        Volatile.Write(ref _observedCallbackRecord, 1);
        var reader = new XdrReader(record.ToArray());
        var xid = reader.UInt();
        if (reader.UInt() != 0 || reader.UInt() != 2)
            return Rejected(xid, rejectStatus: 0, minimum: 2, maximum: 2); // RPC_MISMATCH
        if (reader.UInt() != Program)
            return Accepted(xid, 1); // PROG_UNAVAIL
        if (reader.UInt() != Version)
            return Accepted(xid, 2); // PROG_MISMATCH
        var procedure = reader.UInt();
        if (procedure > 1)
            return Accepted(xid, 3); // PROC_UNAVAIL

        var flavor = reader.UInt();
        var credential = reader.Opaque(400);
        var verifierFlavor = reader.UInt();
        var verifier = reader.Opaque(400);
        if (flavor != AuthSys || verifierFlavor != 0 || verifier.Length != 0 || !MatchesCredential(credential))
            return Rejected(xid, rejectStatus: 1, minimum: 1); // AUTH_ERROR / AUTH_BADCRED

        if (procedure == 0)
        {
            if (reader.Remaining != 0)
                return Accepted(xid, 4); // GARBAGE_ARGS
            Volatile.Write(ref _observedNull, 1);
            return Accepted(xid, 0);
        }
        var requestBody = reader.ReadRemainingBytes();
        NfsV42CallbackCompound callback;
        try
        {
            callback = NfsV42CallbackCompound.Decode(new XdrReader(requestBody), permitUnsupported: true);
        }
        catch (NfsException)
        {
            return Accepted(xid, 4); // GARBAGE_ARGS
        }

        return Accepted(xid, 0, ReplyToCompound(callback, requestBody, record.Length));
    }

    private bool MatchesCredential(byte[] credential)
    {
        try
        {
            var reader = new XdrReader(credential);
            reader.UInt(); // stamp is generated by the peer
            reader.SkipOpaque(RpcAuthSys.MaxMachineNameLength); // descriptive peer machine name
            return reader.UInt() == callbackUser && reader.UInt() == callbackGroup &&
                reader.UInt() == 0 && reader.Remaining == 0;
        }
        catch (NfsException)
        {
            return false;
        }
    }

    // The connection reader invokes this synchronously and serially. No callback
    // handler blocks on the forechannel or mutates the filesystem.
    private byte[] ReplyToCompound(NfsV42CallbackCompound callback, byte[] request, int recordBytes)
    {
        var active = Volatile.Read(ref _negotiated);
        var sequence = callback.Sequence;
        if (active is null || !sequence.SessionId.Span.SequenceEqual(active.SessionId))
            return Encode(BadSession, 0, 0);
        if (sequence.SlotId != 0)
            return Encode(BadSlot, 0, 0);
        if (sequence.HighestSlotId != 0)
            return Encode(BadHighSlot, 0, 0);
        if (recordBytes > active.Limits.MaxRequestSize)
            return Encode(10065, 0, 0); // REQ_TOO_BIG

        if (sequence.SequenceId == _lastSequence)
        {
            if (_lastRequest is null || !request.AsSpan().SequenceEqual(_lastRequest))
                return Encode(SeqFalseRetry, 0, 0);
            return _lastResult ?? Encode(RetryUncached, 0, 0);
        }
        if (sequence.SequenceId != (_lastSequence is uint last ? NfsV41SingleSlot.Successor(last) : 1u))
            return Encode(SeqMisordered, 0, 0);

        var followUpStatus = 0u;
        var scheduleRecall = false;
        if (callback is NfsV42SlotCallback { RecallTargetHighestSlotId: uint target })
        {
            if (target != 0)
                followUpStatus = BadHighSlot;
            else if (Volatile.Read(ref _recallFailed) != 0 || Volatile.Read(ref _recallPending) != 0)
                followUpStatus = NfsV4Status.Delay;
            else
                scheduleRecall = true;
        }

        if (callback is NfsV42OffloadCallback)
            followUpStatus = NfsV4Status.BadStateId;
        var result = Encode(0, followUpStatus, 0);
        if (result.Length + AcceptedRpcHeaderBytes > active.Limits.MaxResponseSize)
            return Encode(ReplyTooBig, 0, 0);
        if (sequence.CacheThis && result.Length + AcceptedRpcHeaderBytes > active.Limits.MaxResponseSizeCached)
            return Encode(ReplyTooBigToCache, 0, 0);

        // Only the authorized, sequenced, reply-sized callback can reach the
        // intent. Acknowledgement success and BAD_STATEID have the same size.
        if (callback is NfsV42OffloadCallback offload)
        {
            var disposition = Volatile.Read(ref _offload)?.ObserveCallback(offload);
            if (disposition is NfsV42OffloadDisposition.Buffered or NfsV42OffloadDisposition.Completed)
                result = Encode(0, NfsV4Status.Ok, 0);
        }

        _lastSequence = sequence.SequenceId;
        _lastRequest = request;
        _lastResult = sequence.CacheThis ? result : null;
        if (scheduleRecall)
            ScheduleRecall(active);
        return result;

        byte[] Encode(uint sequenceStatus, uint recallStatus, uint highestSlotId) => callback switch
        {
            NfsV42SlotCallback slot => slot.EncodeReply(sequenceStatus, recallStatus, highestSlotId, 0),
            NfsV42OffloadCallback copy => copy.EncodeReply(sequenceStatus, recallStatus, highestSlotId, 0),
            NfsV42UnsupportedCallback unsupported => unsupported.EncodeReply(sequenceStatus, highestSlotId, 0),
            _ => throw new NfsException("Unexpected callback result type.")
        };
    }

    private void ScheduleRecall(Negotiated active)
    {
        Volatile.Write(ref _recallPending, 1);
        _ = Task.Run(async () =>
        {
            try
            {
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
                deadline.CancelAfter(TimeSpan.FromSeconds(10));
                await active.ReportForechannelLimit(deadline.Token);
            }
            catch (Exception)
            {
                // A failed control message is never replayed. Future recalls receive DELAY.
                Volatile.Write(ref _recallFailed, 1);
            }
            finally
            {
                Volatile.Write(ref _recallPending, 0);
            }
        });
    }

    private static byte[] Accepted(uint xid, uint status, byte[]? result = null)
    {
        var writer = new XdrWriter();
        writer.UInt(xid);
        writer.UInt(1); // REPLY
        writer.UInt(0); // MSG_ACCEPTED
        writer.UInt(0); // AUTH_NONE verifier
        writer.UInt(0); // empty verifier
        writer.UInt(status);
        if (status == 2)
        {
            writer.UInt(Version);
            writer.UInt(Version);
        }
        if (result is not null)
            writer.Raw(result);
        return writer.ToArray();
    }

    private static byte[] Rejected(uint xid, uint rejectStatus, uint minimum, uint? maximum = null)
    {
        var writer = new XdrWriter();
        writer.UInt(xid);
        writer.UInt(1); // REPLY
        writer.UInt(1); // MSG_DENIED
        writer.UInt(rejectStatus);
        writer.UInt(minimum);
        if (maximum is uint upper)
            writer.UInt(upper);
        return writer.ToArray();
    }
}
