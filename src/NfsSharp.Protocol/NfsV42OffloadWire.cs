using System.Text;

namespace NfsSharp.Protocol;

// These are wire identifiers, not resolved or selected endpoints.
internal abstract record NfsV42NetLocation
{
    internal sealed record Name(string Value) : NfsV42NetLocation;
    internal sealed record Url(string Value) : NfsV42NetLocation;
    internal sealed record NetAddress(string NetworkId, string UniversalAddress) : NfsV42NetLocation;
}

internal readonly record struct NfsV42OffloadStatusResult(ulong Count, uint? CompletionStatus);
internal sealed record NfsV42CopyNotifyResult(long LeaseSeconds, uint LeaseNanoseconds,
    NfsV4StateId StateId, IReadOnlyList<NfsV42NetLocation> Sources);

/// <summary>Pure XDR for RFC 7862 §§15.3, 15.8, 15.9 and RFC 7863.</summary>
internal static class NfsV42OffloadWire
{
    private const int MaxLocations = 64;
    private const int MaxTextBytes = 1024;
    private static readonly UTF8Encoding Utf8 = new(false, true);

    internal static void EncodeStatusOrCancelArgs(XdrWriter writer, NfsV4StateId stateId) =>
        stateId.Encode(writer);

    internal static void EncodeCopyNotifyArgs(XdrWriter writer, NfsV4StateId sourceStateId,
        NfsV42NetLocation destination)
    {
        sourceStateId.Encode(writer);
        EncodeLocation(writer, destination);
    }

    // RFC 7862 sections 15.2.3 and 15.3.2: reuse the notification state ID
    // and the complete ordered source list, without resolving or selecting it.
    internal static void EncodeNotifiedCopyArgs(XdrWriter writer, NfsV42CopyNotifyResult notification,
        NfsV4StateId destination, ulong sourceOffset, ulong destinationOffset, ulong count,
        NfsV42CopyRequirements requirements)
    {
        ArgumentNullException.ThrowIfNull(notification);
        ArgumentNullException.ThrowIfNull(destination);
        if (notification.Sources.Count is < 1 or > MaxLocations)
            throw new ArgumentException("Expected a nonempty bounded COPY_NOTIFY source list.", nameof(notification));
        if (count > ulong.MaxValue - sourceOffset || count > ulong.MaxValue - destinationOffset)
            throw new ArgumentOutOfRangeException(nameof(count), "The COPY range overflows a wire offset.");

        new NfsV42CopyRange(notification.StateId, destination, sourceOffset, destinationOffset, count)
            .EncodeStateAndRange(writer);
        requirements.Encode(writer);
        writer.UInt((uint)notification.Sources.Count);
        foreach (var source in notification.Sources)
            EncodeLocation(writer, source);
    }

    internal static NfsV42OffloadStatusResult DecodeStatusSuccess(XdrReader reader, XdrWriter? capture = null)
    {
        var count = reader.ULong();
        var length = reader.UInt();
        if (length > 1)
            throw new NfsException("Invalid OFFLOAD_STATUS completion count.");
        uint? complete = length == 1 ? reader.UInt() : null;
        capture?.ULong(count);
        capture?.UInt(length);
        if (complete is uint status)
            capture?.UInt(status);
        return new(count, complete);
    }

    internal static NfsV42CopyNotifyResult DecodeCopyNotifySuccess(XdrReader reader, XdrWriter? capture = null)
    {
        var seconds = unchecked((long)reader.ULong());
        var nanos = reader.UInt();
        if (seconds < 0 || nanos >= 1_000_000_000)
            throw new NfsException("Invalid COPY_NOTIFY lease duration.");
        var stateId = NfsV4StateId.Decode(reader);
        var count = reader.UInt();
        if (count > MaxLocations || count > reader.Remaining / 8)
            throw new NfsException("Invalid COPY_NOTIFY source list length.");

        capture?.ULong((ulong)seconds);
        capture?.UInt(nanos);
        if (capture is not null)
            stateId.Encode(capture);
        capture?.UInt(count);
        var sources = new NfsV42NetLocation[count];
        for (var i = 0; i < sources.Length; i++)
        {
            sources[i] = DecodeLocation(reader);
            if (capture is not null)
                EncodeLocation(capture, sources[i]);
        }
        return new(seconds, nanos, stateId, Array.AsReadOnly(sources));
    }

    private static NfsV42NetLocation DecodeLocation(XdrReader reader) => reader.UInt() switch
    {
        1 => new NfsV42NetLocation.Name(ReadText(reader)),
        2 => new NfsV42NetLocation.Url(ReadText(reader)),
        3 => new NfsV42NetLocation.NetAddress(ReadText(reader), ReadText(reader)),
        _ => throw new NfsException("Unknown COPY_NOTIFY netloc type.")
    };

    private static string ReadText(XdrReader reader)
    {
        try { return Utf8.GetString(reader.Opaque(MaxTextBytes)); }
        catch (DecoderFallbackException ex) { throw new NfsException("Invalid netloc text.", ex); }
    }

    private static void EncodeLocation(XdrWriter writer, NfsV42NetLocation location)
    {
        switch (location)
        {
            case NfsV42NetLocation.Name name:
                writer.UInt(1);
                WriteText(writer, name.Value);
                break;
            case NfsV42NetLocation.Url url:
                writer.UInt(2);
                WriteText(writer, url.Value);
                break;
            case NfsV42NetLocation.NetAddress address:
                writer.UInt(3);
                WriteText(writer, address.NetworkId);
                WriteText(writer, address.UniversalAddress);
                break;
            default:
                throw new ArgumentException("Unknown COPY_NOTIFY netloc type.", nameof(location));
        }
    }

    private static void WriteText(XdrWriter writer, string text)
    {
        if (Utf8.GetByteCount(text) > MaxTextBytes)
            throw new ArgumentException("Netloc text exceeds the local limit.", nameof(text));
        writer.Opaque(Utf8.GetBytes(text));
    }
}
