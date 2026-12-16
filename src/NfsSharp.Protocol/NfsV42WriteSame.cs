namespace NfsSharp.Protocol;

// RFC 7862 §§8.1 and 15.12, RFC 7863. Wire codec only: a usable client
// also needs CB_OFFLOAD, and some server implementations return NOTSUPP.
internal readonly record struct NfsV42ApplicationDataBlock(ulong Offset, ulong BlockSize,
    ulong BlockCount, ulong? BlockNumberOffset, uint FirstBlockNumber,
    ulong? PatternOffset, ReadOnlyMemory<byte> Pattern)
{
    internal void Encode(XdrWriter writer, int maxPatternBytes)
    {
        if (BlockSize == 0 || BlockCount == 0 || BlockCount > (ulong.MaxValue - Offset) / BlockSize)
            throw new ArgumentOutOfRangeException(nameof(BlockCount), "ADB range must be nonempty and not overflow.");
        if (BlockNumberOffset is ulong numberOffset &&
            (numberOffset > BlockSize || BlockSize - numberOffset < sizeof(uint) ||
             BlockCount - 1 > uint.MaxValue - FirstBlockNumber))
            throw new ArgumentOutOfRangeException(nameof(BlockNumberOffset), "ADB numbering does not fit.");
        if (maxPatternBytes < 0 || Pattern.Length > maxPatternBytes ||
            (PatternOffset is ulong patternOffset
                ? patternOffset > BlockSize || (ulong)Pattern.Length > BlockSize - patternOffset
                : !Pattern.IsEmpty))
            throw new ArgumentOutOfRangeException(nameof(Pattern), "ADB pattern does not fit.");

        writer.ULong(Offset);
        writer.ULong(BlockSize);
        writer.ULong(BlockCount);
        writer.ULong(BlockNumberOffset ?? ulong.MaxValue);
        writer.UInt(BlockNumberOffset.HasValue ? FirstBlockNumber : 0);
        writer.ULong(PatternOffset ?? ulong.MaxValue);
        writer.Opaque(Pattern.Span);
    }
}

internal readonly record struct NfsV42WriteSameArgs(NfsV4StateId State,
    NfsWriteStableHow Stability, NfsV42ApplicationDataBlock Block)
{
    internal void Encode(XdrWriter writer, int maxPatternBytes)
    {
        if (!Enum.IsDefined(Stability))
            throw new ArgumentOutOfRangeException(nameof(Stability));
        State.Encode(writer);
        writer.UInt((uint)Stability);
        Block.Encode(writer, maxPatternBytes);
    }
}

internal sealed record NfsV42WriteSameResult(NfsV4StateId? CallbackId, ulong Count,
    NfsWriteStableHow Committed, byte[] Verifier)
{
    internal static NfsV42WriteSameResult Decode(XdrReader reader)
    {
        var callbackCount = reader.UInt();
        if (callbackCount > 1)
            throw new NfsException("WRITE_SAME callback stateid array exceeds its XDR limit.");
        var callback = callbackCount == 1 ? NfsV4StateId.Decode(reader) : null;
        var count = reader.ULong();
        var committed = (NfsWriteStableHow)reader.UInt();
        if (!Enum.IsDefined(committed))
            throw new NfsException("WRITE_SAME returned an invalid stability level.");
        return new(callback, count, committed, reader.FixedBytes(8));
    }

    internal void Encode(XdrWriter writer)
    {
        writer.UInt(CallbackId is null ? 0u : 1u);
        CallbackId?.Encode(writer);
        writer.ULong(Count);
        writer.UInt((uint)Committed);
        writer.FixedBytes(Verifier);
    }
}
