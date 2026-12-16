namespace NfsSharp.Protocol;

internal abstract record NfsV42OffloadOutcome;
internal sealed record NfsV42OffloadSuccess(
    ulong Count, NfsWriteStableHow Committed, ReadOnlyMemory<byte> Verifier) : NfsV42OffloadOutcome;
internal sealed record NfsV42OffloadFailure(uint Status, ulong BytesCopied) : NfsV42OffloadOutcome;

/// <summary>
/// Pure CB_COMPOUND body codec for CB_SEQUENCE followed by CB_OFFLOAD.
/// It neither validates live session state nor executes or dispatches callbacks.
/// See RFC 7863, RFC 7862 §16.1, and RFC 8881 §20.9.
/// </summary>
internal sealed record NfsV42OffloadCallback(
    ReadOnlyMemory<byte> Tag, uint CallbackIdent, NfsV42CallbackSequence Sequence,
    ReadOnlyMemory<byte> FileHandle, NfsV4StateId StateId, NfsV42OffloadOutcome Outcome)
    : NfsV42CallbackCompound(Tag, CallbackIdent, Sequence)
{
    internal static new NfsV42OffloadCallback Decode(XdrReader reader) =>
        NfsV42CallbackCompound.Decode(reader) as NfsV42OffloadCallback
        ?? throw new NfsException("Expected CB_OFFLOAD after CB_SEQUENCE.");

    internal static NfsV42OffloadCallback DecodeOperation(XdrReader reader,
        ReadOnlyMemory<byte> tag, uint callbackIdent, NfsV42CallbackSequence sequence)
    {
        var fileHandle = reader.Opaque(128);
        var stateId = NfsV4StateId.Decode(reader);
        var status = reader.UInt();
        NfsV42OffloadOutcome outcome;
        if (status == NfsV4Status.Ok)
        {
            if (reader.UInt() != 0)
                throw new NfsException("A completed CB_OFFLOAD must not include a callback ID.");
            var count = reader.ULong();
            var committed = (NfsWriteStableHow)reader.UInt();
            if (!Enum.IsDefined(committed))
                throw new NfsException("Unknown CB_OFFLOAD write stability.");
            outcome = new NfsV42OffloadSuccess(count, committed, reader.FixedBytes(8));
        }
        else
        {
            outcome = new NfsV42OffloadFailure(status, reader.ULong());
        }

        return new(tag, callbackIdent, sequence, fileHandle, stateId, outcome);
    }

    /// <summary>
    /// Encodes a reply after the caller decides operation status and slot limits.
    /// The reported offload outcome is distinct from acceptance of the notification.
    /// </summary>
    internal byte[] EncodeReply(uint sequenceStatus, uint offloadStatus, uint highestSlotId, uint targetHighestSlotId) =>
        EncodeCompoundReply(sequenceStatus, highestSlotId, targetHighestSlotId, CbOffload, offloadStatus);
}
