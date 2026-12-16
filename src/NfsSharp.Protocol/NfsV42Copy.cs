namespace NfsSharp.Protocol;

// RFC 7862 §§15.2 and 15.13, with XDR layouts from RFC 7863.
internal readonly record struct NfsV42CopyRequirements(bool Consecutive, bool Synchronous)
{
    internal static NfsV42CopyRequirements Decode(XdrReader reader) => new(reader.Bool(), reader.Bool());

    internal void Encode(XdrWriter writer)
    {
        writer.Bool(Consecutive);
        writer.Bool(Synchronous);
    }
}

internal sealed record NfsV42CopyResult(NfsV4StateId? CallbackId, ulong Count,
    NfsWriteStableHow Committed, byte[] Verifier, NfsV42CopyRequirements Requirements)
{
    internal static NfsV42CopyResult Decode(XdrReader reader)
    {
        var callbacks = reader.UInt();
        if (callbacks > 1)
            throw new NfsException("COPY callback stateid array exceeds its XDR limit.");
        var callback = callbacks == 1 ? NfsV4StateId.Decode(reader) : null;
        var count = reader.ULong();
        var committed = (NfsWriteStableHow)reader.UInt();
        if (!Enum.IsDefined(committed))
            throw new NfsException("COPY returned an invalid stability level.");
        return new(callback, count, committed, reader.FixedBytes(8), NfsV42CopyRequirements.Decode(reader));
    }

    internal void ValidateSynchronousPrefix(NfsV42CopyRange range)
    {
        if (CallbackId is not null || !Requirements.Synchronous || !Requirements.Consecutive)
            throw new NfsException("The server did not guarantee a synchronous, consecutive COPY. Verify the destination before retrying.");
        if ((range.Count != 0 && Count > range.Count) ||
            Count > ulong.MaxValue - range.SourceOffset || Count > ulong.MaxValue - range.DestinationOffset)
            throw new NfsException("COPY returned a count outside the requested file range.");
    }

    internal void Encode(XdrWriter writer)
    {
        writer.UInt(CallbackId is null ? 0u : 1u);
        CallbackId?.Encode(writer);
        writer.ULong(Count);
        writer.UInt((uint)Committed);
        writer.FixedBytes(Verifier);
        Requirements.Encode(writer);
    }
}

internal readonly record struct NfsV42CopyRange(NfsV4StateId Source, NfsV4StateId Destination,
    ulong SourceOffset, ulong DestinationOffset, ulong Count)
{
    internal void EncodeClone(XdrWriter writer) => EncodeStateAndRange(writer);

    internal void EncodeStateAndRange(XdrWriter writer)
    {
        Source.Encode(writer);
        Destination.Encode(writer);
        writer.ULong(SourceOffset);
        writer.ULong(DestinationOffset);
        writer.ULong(Count);
    }

    internal void EncodeIntraServerCopy(XdrWriter writer, bool consecutive, bool synchronous = true)
    {
        EncodeStateAndRange(writer);
        writer.Bool(consecutive);
        writer.Bool(synchronous);
        writer.UInt(0); // No source-server list for intra-server COPY.
    }
}
