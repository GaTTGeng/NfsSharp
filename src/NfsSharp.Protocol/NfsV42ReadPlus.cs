namespace NfsSharp.Protocol;

internal abstract record NfsV42ReadExtent(ulong Offset, ulong Length);
internal sealed record NfsV42ReadData(ulong Start, byte[] Bytes)
    : NfsV42ReadExtent(Start, (ulong)Bytes.Length);
internal sealed record NfsV42ReadHole(ulong Start, ulong Size)
    : NfsV42ReadExtent(Start, Size);

/// <summary>
/// A successful READ_PLUS result (RFC 7862 §15.10, RFC 7863). EndOfFile is the
/// server's EOF flag; a short response is not itself EOF. Hole extents may
/// extend outside the request. They represent zeros without allocating bytes.
/// </summary>
internal sealed record NfsV42ReadPlusResult(bool EndOfFile, IReadOnlyList<NfsV42ReadExtent> Extents)
{
    // A local resource bound, not an XDR limit.
    private const int MaxExtents = 4096;

    internal static NfsV42ReadPlusResult Decode(XdrReader reader, XdrWriter? capture = null)
    {
        var eof = reader.Bool();
        var count = reader.UInt();
        // Each arm has at least a discriminator, offset and length word.
        if (count > MaxExtents || count > reader.Remaining / 16)
            throw new NfsException("Invalid READ_PLUS extent count.");

        capture?.Bool(eof);
        capture?.UInt(count);
        var extents = new NfsV42ReadExtent[count];
        ulong? previousEnd = null;
        for (var i = 0; i < extents.Length; i++)
        {
            var kind = reader.UInt();
            if (kind is not (0 or 1))
                throw new NfsException("Unknown READ_PLUS content type.");
            var offset = reader.ULong();
            NfsV42ReadExtent extent = kind == 0
                ? new NfsV42ReadData(offset, reader.Opaque())
                : new NfsV42ReadHole(offset, reader.ULong());
            if (extent.Length > ulong.MaxValue - offset ||
                (previousEnd.HasValue && offset != previousEnd.Value))
                throw new NfsException("Invalid READ_PLUS extent range.");

            previousEnd = offset + extent.Length;
            extents[i] = extent;
            capture?.UInt(kind);
            capture?.ULong(offset);
            if (extent is NfsV42ReadData data)
                capture?.Opaque(data.Bytes);
            else
                capture?.ULong(extent.Length);
        }

        return new(eof, Array.AsReadOnly(extents));
    }

    internal void ValidateRange(ulong offset, uint count)
    {
        if (count == 0)
        {
            if (Extents.Any(extent => extent.Length != 0))
                throw new NfsException("READ_PLUS returned a nonempty extent for a zero-length read.");
            return;
        }
        var end = checked(offset + count);
        var covered = offset;
        foreach (var extent in Extents)
        {
            if (extent is NfsV42ReadData && extent.Length == 0 && EndOfFile)
                continue;
            var extentEnd = extent.Offset + extent.Length; // Decode checked overflow.
            if (extent.Length == 0 || extent.Offset > covered || extentEnd <= covered ||
                extent.Offset >= end ||
                (extent is NfsV42ReadData && (extent.Offset < offset || extentEnd > end)))
                throw new NfsException("READ_PLUS returned data outside the requested contiguous range.");
            covered = Math.Min(extentEnd, end);
        }
        if (covered == offset && !EndOfFile)
            throw new NfsException("READ_PLUS made no progress.");
    }
}
