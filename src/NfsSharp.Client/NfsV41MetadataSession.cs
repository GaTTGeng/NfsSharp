using System.Text;
using NfsSharp.Protocol;

namespace NfsSharp.Client;

/// <summary>
/// One bounded, read-only batch on an exclusive, already connected AUTH_SYS
/// stream. Not a public NfsV4Client connection path.
/// </summary>
internal static class NfsV41MetadataSession
{
    internal readonly record struct Entry(uint Status, NfsV4FType? Type);

    // Validate the entire batch before registering any client or session.
    internal static async Task<Entry[]> ReadTypesAsync(
        IRpcCallClient rpc, IReadOnlyList<string> names, CancellationToken ct, uint minorVersion = 1)
    {
        ArgumentNullException.ThrowIfNull(rpc);
        ArgumentNullException.ThrowIfNull(names);
        var count = names.Count;
        if (count is < 1 or > 32)
            throw new ArgumentOutOfRangeException(nameof(names));
        var encoded = new byte[count][];
        var utf8 = new UTF8Encoding(false, true);
        for (var i = 0; i < encoded.Length; i++)
        {
            var name = names[i];
            if (string.IsNullOrEmpty(name) || name is "." or ".." || name.Contains('/') ||
                name.Contains('\0') || utf8.GetByteCount(name) > 255)
                throw new ArgumentException("Expected a root child name of at most 255 UTF-8 bytes.", nameof(names));
            encoded[i] = utf8.GetBytes(name);
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(15));
        var session = await NfsV41Session.OpenAsync(rpc, deadline.Token, minorVersion);
        var complete = false;
        try
        {
            var entries = new Entry[encoded.Length];
            for (var i = 0; i < entries.Length; i++)
            {
                var name = encoded[i];
                var reply = await session.CompoundAsync("type", deadline.Token,
                    (NfsV4Op.PutRootFh, null),
                    (NfsV4Op.Lookup, w => w.Opaque(name)),
                    (NfsV4Op.GetAttr, w => NfsV4Bitmap.Of(NfsV4Attr.Type).Encode(w)));
                entries[i] = DecodeType(reply);
            }
            complete = true;
            return entries;
        }
        finally
        {
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            try
            {
                await session.CloseAsync(cleanup.Token);
            }
            catch when (!complete)
            {
                // Preserve the primary failure.
            }
        }
    }

    private static Entry DecodeType(NfsV4CompoundResponse reply)
    {
        if (reply.Status != 0)
            return new Entry(reply.Status, null);
        var attributes = reply.Results[^1].Data!;
        var masks = NfsV4Bitmap.Decode(attributes).Masks;
        if (masks.Length == 0 || masks[0] != 2 || masks.Skip(1).Any(m => m != 0))
            throw new NfsException("GETATTR did not return exactly the type attribute.");
        var type = (NfsV4FType)new XdrReader(attributes.Opaque(4)).UInt();
        if (!Enum.IsDefined(type) || attributes.Remaining != 0)
            throw new NfsException("Invalid NFSv4 file type result.");
        return new Entry(0, type);
    }
}
