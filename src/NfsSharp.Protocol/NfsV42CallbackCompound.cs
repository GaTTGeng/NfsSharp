namespace NfsSharp.Protocol;

internal readonly record struct NfsV42ReferringCall(uint SequenceId, uint SlotId);
internal sealed record NfsV42ReferringCallList(
    ReadOnlyMemory<byte> SessionId, IReadOnlyList<NfsV42ReferringCall> Calls);

internal sealed record NfsV42CallbackSequence(
    ReadOnlyMemory<byte> SessionId, uint SequenceId, uint SlotId, uint HighestSlotId,
    bool CacheThis, IReadOnlyList<NfsV42ReferringCallList> ReferringCalls);

/// <summary>
/// Pure v4.2 CB_COMPOUND codec for CB_SEQUENCE alone or followed by CB_RECALL_SLOT
/// or CB_OFFLOAD. A private pNFS decoder can opt in to CB_LAYOUTRECALL framing.
/// It does not validate session state or execute callbacks.
/// </summary>
internal abstract record NfsV42CallbackCompound(
    ReadOnlyMemory<byte> Tag, uint CallbackIdent, NfsV42CallbackSequence Sequence)
{
    private const uint CbSequence = 11;
    protected const uint CbLayoutRecall = 5;
    protected const uint CbRecallSlot = 10;
    protected const uint CbOffload = 15;

    // Local allocation limits, not protocol maxima.
    private const int MaxTag = 1024;
    private const int MaxReferringLists = 128;
    private const int MaxReferringCalls = 4096;

    internal static NfsV42CallbackCompound Decode(XdrReader reader) => Decode(reader, permitUnsupported: false);

    internal static NfsV42CallbackCompound Decode(XdrReader reader, bool permitUnsupported,
        bool decodeLayoutRecall = false)
    {
        var tag = reader.Opaque(MaxTag);
        if (reader.UInt() != 2)
            throw new NfsException("The callback compound requires minor version 2.");
        var callbackIdent = reader.UInt();
        var operationCount = reader.UInt();
        if (operationCount is < 1 or > 2 || reader.UInt() != CbSequence)
            throw new NfsException("Expected CB_SEQUENCE and at most one following callback operation.");

        var sequence = DecodeSequence(reader);
        NfsV42CallbackCompound callback;
        if (operationCount == 1)
            callback = new NfsV42SlotCallback(tag, callbackIdent, sequence, null);
        else
        {
            callback = reader.UInt() switch
            {
                CbRecallSlot => new NfsV42SlotCallback(tag, callbackIdent, sequence, reader.UInt()),
                CbOffload => NfsV42OffloadCallback.DecodeOperation(reader, tag, callbackIdent, sequence),
                CbLayoutRecall when decodeLayoutRecall =>
                    NfsV42LayoutRecallCallback.DecodeOperation(reader, tag, callbackIdent, sequence),
                var op when permitUnsupported => new NfsV42UnsupportedCallback(tag, callbackIdent, sequence, op),
                _ => throw new NfsException("Unsupported callback operation after CB_SEQUENCE.")
            };
        }

        if (callback is not NfsV42UnsupportedCallback && reader.Remaining != 0)
            throw new NfsException("Unexpected trailing bytes in CB_COMPOUND.");
        return callback;
    }

    // RFC 8881 §20.9. The session checks the IDs, slot limits and sequence numbers.
    private static NfsV42CallbackSequence DecodeSequence(XdrReader reader)
    {
        var sessionId = reader.FixedBytes(16);
        var sequenceId = reader.UInt();
        var slotId = reader.UInt();
        var highestSlotId = reader.UInt();
        var cacheThis = reader.Bool();
        var listCount = reader.UInt();
        if (listCount > MaxReferringLists || listCount > reader.Remaining / 20)
            throw new NfsException("Invalid callback referring-list count.");

        var lists = new NfsV42ReferringCallList[listCount];
        var remainingCalls = MaxReferringCalls;
        for (var i = 0; i < lists.Length; i++)
        {
            var referringSession = reader.FixedBytes(16);
            var callCount = reader.UInt();
            if (callCount > remainingCalls || callCount > reader.Remaining / 8)
                throw new NfsException("Invalid callback referring-call count.");
            remainingCalls -= (int)callCount;
            var calls = new NfsV42ReferringCall[callCount];
            for (var j = 0; j < calls.Length; j++)
                calls[j] = new(reader.UInt(), reader.UInt());
            lists[i] = new(referringSession, Array.AsReadOnly(calls));
        }

        return new(sessionId, sequenceId, slotId, highestSlotId, cacheThis, Array.AsReadOnly(lists));
    }

    protected byte[] EncodeCompoundReply(uint sequenceStatus, uint highestSlotId, uint targetHighestSlotId,
        uint? followUpOperation, uint followUpStatus)
    {
        var writer = new XdrWriter();
        var passedSequence = sequenceStatus == NfsV4Status.Ok;
        var includeFollowUp = passedSequence && followUpOperation.HasValue;
        writer.UInt(includeFollowUp ? followUpStatus : sequenceStatus);
        writer.Opaque(Tag.Span);
        writer.UInt(includeFollowUp ? 2u : 1u);
        writer.UInt(CbSequence);
        writer.UInt(sequenceStatus);
        if (passedSequence)
        {
            writer.FixedBytes(Sequence.SessionId.Span);
            writer.UInt(Sequence.SequenceId);
            writer.UInt(Sequence.SlotId);
            writer.UInt(highestSlotId);
            writer.UInt(targetHighestSlotId);
            if (includeFollowUp)
            {
                writer.UInt(followUpOperation.GetValueOrDefault());
                writer.UInt(followUpStatus);
            }
        }

        return writer.ToArray();
    }
}

/// <summary>
/// A plain CB_SEQUENCE or a CB_RECALL_SLOT following CB_SEQUENCE. The recall target
/// concerns the forechannel, distinct from the slot fields in the callback sequence.
/// </summary>
internal sealed record NfsV42SlotCallback(
    ReadOnlyMemory<byte> Tag, uint CallbackIdent, NfsV42CallbackSequence Sequence,
    uint? RecallTargetHighestSlotId) : NfsV42CallbackCompound(Tag, CallbackIdent, Sequence)
{
    internal byte[] EncodeReply(uint sequenceStatus, uint recallStatus,
        uint highestSlotId, uint targetHighestSlotId) =>
        EncodeCompoundReply(sequenceStatus, highestSlotId, targetHighestSlotId,
            RecallTargetHighestSlotId.HasValue ? CbRecallSlot : null, recallStatus);
}


internal sealed record NfsV42UnsupportedCallback(
    ReadOnlyMemory<byte> Tag, uint CallbackIdent, NfsV42CallbackSequence Sequence, uint Operation)
    : NfsV42CallbackCompound(Tag, CallbackIdent, Sequence)
{
    private const uint CbIllegal = 10044;

    internal byte[] EncodeReply(uint sequenceStatus, uint highestSlotId, uint targetHighestSlotId)
    {
        // Defined optional operations can be reported as unsupported. An unknown
        // operation aborts the remaining compound without interpreting its arguments.
        var definedOptional = Operation is >= 3 and <= 14 && Operation is not (CbRecallSlot or 11);
        return EncodeCompoundReply(sequenceStatus, highestSlotId, targetHighestSlotId,
            definedOptional ? Operation : CbIllegal, definedOptional ? NfsV4Status.NotSupp : CbIllegal);
    }
}
