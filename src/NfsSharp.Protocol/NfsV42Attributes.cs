namespace NfsSharp.Protocol;

// RFC 7862 §12.2.3. Unknown wire values are retained, not mapped to a known guarantee.
internal enum NfsV42ChangeAttrType : uint
{
    MonotonicIncrease = 0,
    VersionCounter = 1,
    VersionCounterWithoutPnfsGuarantee = 2,
    MetadataTime = 3,
    Undefined = 4
}

// RFC 7862 §12.2.4 / RFC 7863 sec_label4. This codec does not interpret labels.
internal sealed record NfsV42SecurityLabel(uint LabelFormat, uint PolicyIdentifier, byte[] Data)
{
    internal static NfsV42SecurityLabel Decode(XdrReader values, int maxLabelBytes) =>
        new(values.UInt(), values.UInt(), values.Opaque(maxLabelBytes));

    internal void Encode(XdrWriter writer, int maxLabelBytes)
    {
        if (maxLabelBytes < 0 || Data.Length > maxLabelBytes)
            throw new ArgumentOutOfRangeException(nameof(maxLabelBytes));
        writer.UInt(LabelFormat);
        writer.UInt(PolicyIdentifier);
        writer.Opaque(Data);
    }
}

internal sealed record NfsV42Attributes(ulong? SpaceFreed, NfsV42ChangeAttrType? ChangeAttrType,
    NfsV42SecurityLabel? SecurityLabel)
{
    // fattr4 for a dedicated request containing only attributes 78–80.
    // Reject unrelated bitmap bits rather than guessing their wire lengths.
    internal static NfsV42Attributes Decode(XdrReader reply, int maxLabelBytes)
    {
        const int fixedBytes = 8 + 4 + 8 + 4;
        const uint allowed = (1u << (78 - 64)) | (1u << (79 - 64)) | (1u << (80 - 64));
        if (maxLabelBytes < 0 || maxLabelBytes > 64 * 1024 * 1024 - fixedBytes - 3)
            throw new ArgumentOutOfRangeException(nameof(maxLabelBytes));

        var bitmap = NfsV4Bitmap.Decode(reply);
        var masks = bitmap.Masks;
        for (var i = 0; i < masks.Length; i++)
            if ((masks[i] & ~(i == 2 ? allowed : 0u)) != 0)
                throw new NfsException("Unexpected attribute in NFSv4.2 attribute result.");

        var values = new XdrReader(reply.Opaque(fixedBytes + ((maxLabelBytes + 3) & ~3)));
        ulong? freed = bitmap.HasAttr(NfsV4Attr.SpaceFreed) ? values.ULong() : null;
        NfsV42ChangeAttrType? change = bitmap.HasAttr(NfsV4Attr.ChangeAttrType)
            ? (NfsV42ChangeAttrType)values.UInt() : null;
        var label = bitmap.HasAttr(NfsV4Attr.SecLabel) ? NfsV42SecurityLabel.Decode(values, maxLabelBytes) : null;
        if (values.Remaining != 0 || reply.Remaining != 0)
            throw new NfsException("Unexpected trailing NFSv4.2 attribute data.");
        return new(freed, change, label);
    }
}
