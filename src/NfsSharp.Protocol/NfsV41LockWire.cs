namespace NfsSharp.Protocol;

// RFC 8881 §§18.10–18.12, 18.38; RFC 7863 XDR. No dispatch or retry policy.
internal enum NfsV41LockType : uint { Read = 1, Write = 2, ReadWait = 3, WriteWait = 4 }

internal readonly record struct NfsV41LockRange(ulong Offset, ulong Length)
{
    internal bool IsValid => Length != 0 && (Length == ulong.MaxValue || Offset <= ulong.MaxValue - Length);

    internal void Encode(XdrWriter writer)
    {
        if (!IsValid)
            throw new ArgumentOutOfRangeException(nameof(Length));
        writer.ULong(Offset);
        writer.ULong(Length);
    }
}

internal readonly record struct NfsV41LockOwner(ulong ClientId, ReadOnlyMemory<byte> Owner)
{
    internal const int MaxLength = 1024;

    internal static NfsV41LockOwner Decode(XdrReader reader) => new(reader.ULong(), reader.Opaque(MaxLength));

    internal void Encode(XdrWriter writer)
    {
        if (Owner.Length > MaxLength)
            throw new ArgumentOutOfRangeException(nameof(Owner));
        writer.ULong(ClientId);
        writer.Opaque(Owner.Span);
    }
}

internal readonly record struct NfsV41LockDenied(
    NfsV41LockRange Range, NfsV41LockType Type, NfsV41LockOwner Owner)
{
    internal static NfsV41LockDenied Decode(XdrReader reader)
    {
        var range = new NfsV41LockRange(reader.ULong(), reader.ULong());
        var type = (NfsV41LockType)reader.UInt();
        if (!range.IsValid || !Enum.IsDefined(type))
            throw new NfsException("Invalid DENIED lock range or type.");
        return new(range, type, NfsV41LockOwner.Decode(reader));
    }

    internal void Encode(XdrWriter writer)
    {
        Range.Encode(writer);
        writer.UInt((uint)Type);
        Owner.Encode(writer);
    }
}

internal static class NfsV41LockWire
{
    internal static void EncodeFirstLock(XdrWriter writer, NfsV41LockType type, NfsV41LockRange range,
        NfsV4StateId openState, NfsV41LockOwner owner)
    {
        EncodeLockPrefix(writer, type, range);
        writer.Bool(true);
        writer.UInt(0); // v4.1 session sequencing replaces open-owner seqid.
        openState.Encode(writer);
        writer.UInt(0); // lock-owner seqid is also unused.
        owner.Encode(writer);
    }

    internal static void EncodeExistingLock(XdrWriter writer, NfsV41LockType type, NfsV41LockRange range,
        NfsV4StateId lockState)
    {
        EncodeLockPrefix(writer, type, range);
        writer.Bool(false);
        lockState.Encode(writer);
        writer.UInt(0);
    }

    internal static void EncodeTest(XdrWriter writer, NfsV41LockType type, NfsV41LockRange range,
        NfsV41LockOwner owner)
    {
        EncodeType(writer, type);
        range.Encode(writer);
        owner.Encode(writer);
    }

    internal static void EncodeUnlock(XdrWriter writer, NfsV41LockType type, NfsV41LockRange range,
        NfsV4StateId lockState)
    {
        EncodeType(writer, type);
        writer.UInt(0);
        lockState.Encode(writer);
        range.Encode(writer);
    }

    internal static void EncodeFreeStateId(XdrWriter writer, NfsV4StateId state) => state.Encode(writer);

    private static void EncodeLockPrefix(XdrWriter writer, NfsV41LockType type, NfsV41LockRange range)
    {
        EncodeType(writer, type);
        writer.Bool(false); // Fresh acquisition only; no reclaim workflow.
        range.Encode(writer);
    }

    private static void EncodeType(XdrWriter writer, NfsV41LockType type)
    {
        if (!Enum.IsDefined(type))
            throw new ArgumentOutOfRangeException(nameof(type));
        writer.UInt((uint)type);
    }
}
