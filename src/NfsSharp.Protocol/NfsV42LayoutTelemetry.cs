namespace NfsSharp.Protocol;

internal sealed record NfsV42DeviceError(ReadOnlyMemory<byte> DeviceId, uint Status, NfsV4Op Operation);
internal readonly record struct NfsV42LayoutIoInfo(ulong Count, ulong Bytes);
internal sealed record NfsV42LayoutUpdate(uint LayoutType, ReadOnlyMemory<byte> Body);

internal sealed record NfsV42LayoutErrorArgs(ulong Offset, ulong Length,
    NfsV4StateId StateId, IReadOnlyList<NfsV42DeviceError> Errors);
internal sealed record NfsV42LayoutStatsArgs(ulong Offset, ulong Length,
    NfsV4StateId StateId, NfsV42LayoutIoInfo Read, NfsV42LayoutIoInfo Write,
    ReadOnlyMemory<byte> DeviceId, NfsV42LayoutUpdate Update);

/// <summary>
/// RFC 7862 §§15.6–15.7 and RFC 7863 request bodies. The caller supplies the
/// current filehandle and verifies live layout state. Layout-specific bodies
/// remain opaque. Both operation replies carry only their NFS status.
/// </summary>
internal static class NfsV42LayoutTelemetry
{
    private const int DeviceIdLength = 16;
    private const int MaxErrors = 256;
    private const int MaxUpdateBody = 16 * 1024;

    internal static void EncodeError(XdrWriter writer, NfsV42LayoutErrorArgs args)
    {
        if (args.Errors.Count > MaxErrors)
            throw new ArgumentException("Too many layout device errors.", nameof(args));
        writer.ULong(args.Offset);
        writer.ULong(args.Length);
        args.StateId.Encode(writer);
        writer.UInt((uint)args.Errors.Count);
        foreach (var error in args.Errors)
        {
            EncodeDevice(writer, error.DeviceId);
            writer.UInt(error.Status);
            writer.UInt((uint)error.Operation);
        }
    }

    internal static NfsV42LayoutErrorArgs DecodeError(XdrReader reader)
    {
        var offset = reader.ULong();
        var length = reader.ULong();
        var state = NfsV4StateId.Decode(reader);
        var count = reader.UInt();
        if (count > MaxErrors || count > reader.Remaining / (DeviceIdLength + 8))
            throw new NfsException("Invalid LAYOUTERROR device error count.");
        var errors = new NfsV42DeviceError[count];
        for (var i = 0; i < errors.Length; i++)
            errors[i] = new(reader.FixedBytes(DeviceIdLength), reader.UInt(), (NfsV4Op)reader.UInt());
        return new(offset, length, state, Array.AsReadOnly(errors));
    }

    internal static void EncodeStats(XdrWriter writer, NfsV42LayoutStatsArgs args)
    {
        if (args.Update.Body.Length > MaxUpdateBody)
            throw new ArgumentException("Layout update exceeds the local size limit.", nameof(args));
        writer.ULong(args.Offset);
        writer.ULong(args.Length);
        args.StateId.Encode(writer);
        writer.ULong(args.Read.Count);
        writer.ULong(args.Read.Bytes);
        writer.ULong(args.Write.Count);
        writer.ULong(args.Write.Bytes);
        EncodeDevice(writer, args.DeviceId);
        writer.UInt(args.Update.LayoutType);
        writer.Opaque(args.Update.Body.Span);
    }

    internal static NfsV42LayoutStatsArgs DecodeStats(XdrReader reader) =>
        new(reader.ULong(), reader.ULong(), NfsV4StateId.Decode(reader),
            new(reader.ULong(), reader.ULong()), new(reader.ULong(), reader.ULong()),
            reader.FixedBytes(DeviceIdLength), new(reader.UInt(), reader.Opaque(MaxUpdateBody)));

    private static void EncodeDevice(XdrWriter writer, ReadOnlyMemory<byte> id)
    {
        if (id.Length != DeviceIdLength)
            throw new ArgumentException("A layout device ID occupies exactly 16 bytes.", nameof(id));
        writer.FixedBytes(id.Span);
    }
}
