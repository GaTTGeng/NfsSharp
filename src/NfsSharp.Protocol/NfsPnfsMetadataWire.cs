using System.Buffers.Binary;

namespace NfsSharp.Protocol;

internal enum NfsPnfsIoMode : uint
{
    Read = 1,
    ReadWrite = 2,
    Any = 3
}

internal readonly record struct NfsPnfsRange(ulong Offset, ulong Length)
{
    // UINT64_MAX as the length is the through-EOF wire sentinel, not a sum.
    internal bool IsValid => Length == ulong.MaxValue || Length <= ulong.MaxValue - Offset;

    internal bool ContainsFileOffset(ulong offset) =>
        offset < ulong.MaxValue && offset >= Offset &&
        (Length == ulong.MaxValue || offset - Offset < Length);

    internal void Encode(XdrWriter writer)
    {
        if (!IsValid)
            throw new ArgumentOutOfRangeException(nameof(Length), "The pNFS range overflows the wire offset.");
        writer.ULong(Offset);
        writer.ULong(Length);
    }

    internal static NfsPnfsRange Decode(XdrReader reader)
    {
        var range = new NfsPnfsRange(reader.ULong(), reader.ULong());
        if (!range.IsValid)
            throw new NfsException("The pNFS response range overflows the wire offset.");
        return range;
    }
}

/// <summary>A layout-type discriminant plus unparsed bytes from the layout-specific protocol.</summary>
internal readonly record struct NfsPnfsOpaqueLayout(uint LayoutType, ReadOnlyMemory<byte> Body)
{
    internal void Encode(XdrWriter writer)
    {
        writer.UInt(LayoutType);
        NfsPnfsMetadataWire.EncodeOpaque(writer, Body);
    }

    internal static NfsPnfsOpaqueLayout Decode(XdrReader reader, int maximum = NfsPnfsMetadataWire.MaxOpaqueBytes) =>
        new(reader.UInt(), reader.Opaque(maximum));
}

internal readonly record struct NfsPnfsGetDeviceInfoArgs(
    ReadOnlyMemory<byte> DeviceId, uint LayoutType, uint MaxCount, NfsV4Bitmap NotifyTypes)
{
    internal void Encode(XdrWriter writer)
    {
        if (DeviceId.Length != 16)
            throw new ArgumentException("A pNFS device ID must contain 16 bytes.", nameof(DeviceId));
        NfsPnfsMetadataWire.CheckMaxCount(MaxCount);
        if (NotifyTypes.Masks.Length > 64)
            throw new ArgumentOutOfRangeException(nameof(NotifyTypes), "The pNFS notification bitmap exceeds the local wire budget.");
        writer.FixedBytes(DeviceId.Span);
        writer.UInt(LayoutType);
        writer.UInt(MaxCount); // zero means update device notifications only
        NotifyTypes.Encode(writer);
    }
}

internal sealed record NfsPnfsGetDeviceInfoResult(
    uint Status, NfsPnfsOpaqueLayout? DeviceAddress, NfsV4Bitmap? Notifications, uint? MinimumCount)
{
    internal static NfsPnfsGetDeviceInfoResult Decode(uint status, XdrReader reader, XdrWriter? capture = null)
    {
        switch (status)
        {
            case NfsV4Status.Ok:
                var address = NfsPnfsOpaqueLayout.Decode(reader);
                var notifications = NfsV4Bitmap.Decode(reader);
                if (capture is not null)
                {
                    address.Encode(capture);
                    notifications.Encode(capture);
                }
                return new(status, address, notifications, null);
            case NfsV4Status.TooSmall:
                var minimumCount = reader.UInt();
                capture?.UInt(minimumCount);
                return new(status, null, null, minimumCount);
            default:
                return new(status, null, null, null);
        }
    }
}

internal readonly record struct NfsPnfsLayoutGetArgs(
    bool SignalLayoutAvailability, uint LayoutType, NfsPnfsIoMode IoMode, NfsPnfsRange Range,
    ulong MinimumLength, NfsV4StateId StateId, uint MaxCount)
{
    internal void Encode(XdrWriter writer)
    {
        NfsPnfsMetadataWire.CheckIoMode(IoMode, allowAny: false);
        if (MinimumLength > Range.Length || !new NfsPnfsRange(Range.Offset, MinimumLength).IsValid)
            throw new ArgumentOutOfRangeException(nameof(MinimumLength), "The minimum layout must fit the requested range.");
        NfsPnfsMetadataWire.CheckMaxCount(MaxCount);
        writer.Bool(SignalLayoutAvailability);
        writer.UInt(LayoutType);
        writer.UInt((uint)IoMode);
        Range.Encode(writer);
        writer.ULong(MinimumLength);
        StateId.Encode(writer);
        writer.UInt(MaxCount);
    }
}

internal sealed record NfsPnfsLayoutSegment(NfsPnfsRange Range, NfsPnfsIoMode IoMode, NfsPnfsOpaqueLayout Content)
{
    internal void Encode(XdrWriter writer)
    {
        Range.Encode(writer);
        writer.UInt((uint)IoMode);
        Content.Encode(writer);
    }
}

internal sealed record NfsPnfsLayoutGetResult(
    uint Status, bool? ReturnOnClose, NfsV4StateId? StateId,
    IReadOnlyList<NfsPnfsLayoutSegment>? Layouts, bool? WillSignalAvailability)
{
    private const int MinLayoutBytes = 28; // range, iomode, layout type, opaque length
    private const int MaxSegments = 1024;

    internal static NfsPnfsLayoutGetResult Decode(uint status, XdrReader reader, XdrWriter? capture = null)
    {
        if (status == NfsPnfsMetadataWire.LayoutTryLater)
        {
            var willSignal = reader.Bool();
            capture?.Bool(willSignal);
            return new(status, null, null, null, willSignal);
        }
        if (status != NfsV4Status.Ok)
            return new(status, null, null, null, null);

        var initialRemaining = reader.Remaining;
        var returnOnClose = reader.Bool();
        var stateId = NfsV4StateId.Decode(reader);
        var count = reader.UInt();
        if (count > MaxSegments || count > reader.Remaining / MinLayoutBytes)
            throw new NfsException("Invalid pNFS layout segment count.");

        if (capture is not null)
        {
            capture.Bool(returnOnClose);
            stateId.Encode(capture);
            capture.UInt(count);
        }
        var layouts = new NfsPnfsLayoutSegment[count];
        for (var i = 0; i < layouts.Length; i++)
        {
            var left = NfsPnfsMetadataWire.MaxResultBytes - (initialRemaining - reader.Remaining);
            if (left < MinLayoutBytes)
                throw new NfsException("The pNFS layout array exceeds its byte budget.");
            var range = NfsPnfsRange.Decode(reader);
            var mode = (NfsPnfsIoMode)reader.UInt();
            if (mode is not (NfsPnfsIoMode.Read or NfsPnfsIoMode.ReadWrite))
                throw new NfsException("Invalid pNFS layout segment I/O mode.");
            var content = NfsPnfsOpaqueLayout.Decode(reader,
                Math.Min(NfsPnfsMetadataWire.MaxOpaqueBytes, (left - MinLayoutBytes) & ~3));
            layouts[i] = new(range, mode, content);
            if (capture is not null)
                layouts[i].Encode(capture);
        }
        return new(status, returnOnClose, stateId, Array.AsReadOnly(layouts), null);
    }
}

internal abstract record NfsPnfsLayoutReturnScope
{
    internal sealed record File(NfsPnfsRange Range, NfsV4StateId StateId, ReadOnlyMemory<byte> Body)
        : NfsPnfsLayoutReturnScope;
    internal sealed record FileSystem : NfsPnfsLayoutReturnScope;
    internal sealed record All : NfsPnfsLayoutReturnScope;
}

internal readonly record struct NfsPnfsLayoutReturnArgs(
    bool Reclaim, uint LayoutType, NfsPnfsIoMode IoMode, NfsPnfsLayoutReturnScope Scope)
{
    internal void Encode(XdrWriter writer)
    {
        NfsPnfsMetadataWire.CheckIoMode(IoMode, allowAny: true);
        if (Reclaim && Scope is not NfsPnfsLayoutReturnScope.File)
            throw new ArgumentException("Only a file-specific layout return can set reclaim.", nameof(Scope));
        writer.Bool(Reclaim);
        writer.UInt(LayoutType);
        writer.UInt((uint)IoMode);
        switch (Scope)
        {
            case NfsPnfsLayoutReturnScope.File file:
                if (BinaryPrimitives.ReadUInt32BigEndian(file.StateId.Data) == 0)
                    throw new ArgumentException("A file layout return requires a nonzero state sequence.", nameof(Scope));
                writer.UInt(1);
                file.Range.Encode(writer);
                file.StateId.Encode(writer);
                NfsPnfsMetadataWire.EncodeOpaque(writer, file.Body);
                break;
            case NfsPnfsLayoutReturnScope.FileSystem:
                writer.UInt(2);
                break;
            case NfsPnfsLayoutReturnScope.All:
                writer.UInt(3);
                break;
            default:
                throw new ArgumentException("A pNFS layout return scope is required.", nameof(Scope));
        }
    }
}

internal readonly record struct NfsPnfsLayoutReturnResult(uint Status, NfsV4StateId? StateId)
{
    internal static NfsPnfsLayoutReturnResult Decode(uint status, XdrReader reader, XdrWriter? capture = null)
    {
        if (status != NfsV4Status.Ok)
            return new(status, null);

        var present = reader.Bool();
        capture?.Bool(present);
        var state = present ? NfsV4StateId.Decode(reader) : null;
        if (capture is not null)
            state?.Encode(capture);
        return new(status, state);
    }
}

internal readonly record struct NfsPnfsModificationTime(long Seconds, uint Nanoseconds)
{
    internal void Encode(XdrWriter writer)
    {
        if (Nanoseconds >= 1_000_000_000)
            throw new ArgumentOutOfRangeException(nameof(Nanoseconds), "An NFS timestamp has fewer than one billion nanoseconds.");
        writer.ULong(unchecked((ulong)Seconds)); // nfstime4 uses a signed XDR hyper
        writer.UInt(Nanoseconds);
    }
}

internal readonly record struct NfsPnfsLayoutCommitArgs(
    NfsPnfsRange Range, bool Reclaim, NfsV4StateId StateId, ulong? LastWriteOffset,
    NfsPnfsModificationTime? Modified, NfsPnfsOpaqueLayout Update)
{
    internal void Encode(XdrWriter writer)
    {
        if (LastWriteOffset is ulong offset && !Range.ContainsFileOffset(offset))
            throw new ArgumentOutOfRangeException(nameof(LastWriteOffset), "The last written byte must be within the committed range.");
        Range.Encode(writer);
        writer.Bool(Reclaim);
        StateId.Encode(writer);
        writer.Bool(LastWriteOffset.HasValue);
        if (LastWriteOffset is ulong last)
            writer.ULong(last);
        writer.Bool(Modified.HasValue);
        Modified?.Encode(writer);
        Update.Encode(writer);
    }
}

internal readonly record struct NfsPnfsLayoutCommitResult(uint Status, ulong? NewSize)
{
    internal static NfsPnfsLayoutCommitResult Decode(uint status, XdrReader reader, XdrWriter? capture = null)
    {
        if (status != NfsV4Status.Ok)
            return new(status, null);

        var changed = reader.Bool();
        capture?.Bool(changed);
        if (!changed)
            return new(status, null);
        var size = reader.ULong();
        capture?.ULong(size);
        return new(status, size);
    }
}

/// <summary>Bounded metadata-only wire helpers for RFC 8881 §§18.40 and 18.42–18.44.</summary>
internal static class NfsPnfsMetadataWire
{
    internal const uint LayoutTryLater = 10058;
    internal const int MaxResultBytes = 65536;
    internal const int MaxOpaqueBytes = 32768;

    internal static void CheckMaxCount(uint count)
    {
        if (count > MaxResultBytes)
            throw new ArgumentOutOfRangeException(nameof(count), "The pNFS result count exceeds the local wire budget.");
    }

    internal static void CheckIoMode(NfsPnfsIoMode mode, bool allowAny)
    {
        if (mode is not (NfsPnfsIoMode.Read or NfsPnfsIoMode.ReadWrite) && !(allowAny && mode == NfsPnfsIoMode.Any))
            throw new ArgumentOutOfRangeException(nameof(mode), "Invalid I/O mode for this pNFS operation.");
    }

    internal static void EncodeOpaque(XdrWriter writer, ReadOnlyMemory<byte> body)
    {
        if (body.Length > MaxOpaqueBytes)
            throw new ArgumentOutOfRangeException(nameof(body), "The opaque pNFS body exceeds the local wire budget.");
        writer.Opaque(body.Span);
    }

    internal static bool HasErrorPayload(NfsV4Op operation, uint status) =>
        (operation == NfsV4Op.Getdeviceinfo && status == NfsV4Status.TooSmall) ||
        (operation == NfsV4Op.LayoutGet && status == LayoutTryLater);

    internal static void CaptureResult(NfsV4Op operation, uint status, XdrReader reader, XdrWriter writer)
    {
        switch (operation)
        {
            case NfsV4Op.Getdeviceinfo:
                NfsPnfsGetDeviceInfoResult.Decode(status, reader, writer);
                break;
            case NfsV4Op.LayoutGet:
                NfsPnfsLayoutGetResult.Decode(status, reader, writer);
                break;
            case NfsV4Op.LayoutReturn:
                NfsPnfsLayoutReturnResult.Decode(status, reader, writer);
                break;
            case NfsV4Op.LayoutCommit:
                NfsPnfsLayoutCommitResult.Decode(status, reader, writer);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(operation));
        }
    }
}
