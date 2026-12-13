using System.Security.Cryptography;
using System.Text;
using NfsSharp.Protocol;

namespace NfsSharp.Client;

/// <summary>
/// One bounded, read-only batch on an exclusive, already connected AUTH_SYS
/// stream. The caller supplies a single-connection RPC client without retries
/// and disposes it after the batch. Not a public NfsV4Client connection path.
/// </summary>
internal sealed class NfsV41MetadataSession
{
    internal readonly record struct Entry(uint Status, NfsV4FType? Type);

    private static readonly NfsV41ChannelAttributes Channel = new(0, 65536, 65536, 4096, 16, 1, null);
    private static readonly NfsV41CreateSessionChannels Offer = new(Channel, Channel);
    private readonly IRpcCallClient _rpc;

    private NfsV41MetadataSession(IRpcCallClient rpc) => _rpc = rpc;

    // Each lookup starts at the server root and requests only FATTR4_TYPE.
    // Validate the entire batch before registering any client or session.
    internal static async Task<Entry[]> ReadTypesAsync(
        IRpcCallClient rpc, IReadOnlyList<string> names, CancellationToken ct)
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
        return await new NfsV41MetadataSession(rpc).ReadBatchAsync(encoded, deadline.Token);
    }

    private async Task<Entry[]> ReadBatchAsync(byte[][] names, CancellationToken ct)
    {
        var (client, sequence) = await ExchangeAsync(ct);
        var created = await CreateAsync(client, sequence, ct);
        var complete = false;
        try
        {
            created.Channels.ValidateReplyLimits(Offer);
            var fore = created.Channels.Fore;
            // Four operations, one slot. Both messages fit in 1 KiB including
            // the bounded AUTH_SYS RPC header and one 255-byte component.
            if (fore.MaxRequests < 1 || fore.MaxOperations < 4 ||
                fore.MaxRequestSize < 1024 || fore.MaxResponseSize < 1024)
                throw new NfsException("CREATE_SESSION negotiated insufficient metadata resources.");

            var slot = new NfsV41SingleSlot(created.Id);
            var entries = new Entry[names.Length];
            for (var i = 0; i < names.Length; i++)
            {
                var name = names[i];
                entries[i] = await slot.ExecuteOnceAsync<Entry>(
                    (ticket, token) => LookupAsync(ticket, name, token), ct);
            }
            complete = true;
            return entries;
        }
        finally
        {
            // RFC 8881 §§18.37, 18.50: destroy only our own session, on the
            // same connection. Never release the client ID before that succeeds.
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            try
            {
                var destroyed = await SingleAsync(NfsV4Op.DestroySession, w => w.FixedBytes(created.Id), cleanup.Token);
                End(destroyed);
                var released = await SingleAsync(NfsV4Op.DestroyClientId, w => w.ULong(client), cleanup.Token);
                End(released);
            }
            catch when (!complete)
            {
                // Preserve the primary failure. No reconnect or second attempt.
            }
        }
    }

    // RFC 8881 §18.35. Use an independent owner and verifier, not a persistent
    // machine identity. Never adopt or tear down a previously confirmed owner.
    private async Task<(ulong Client, uint Sequence)> ExchangeAsync(CancellationToken ct)
    {
        var reply = await SingleAsync(NfsV4Op.ExchangeId, w =>
        {
            w.FixedBytes(RandomNumberGenerator.GetBytes(8));
            w.Opaque(RandomNumberGenerator.GetBytes(16));
            w.UInt(0x10000); // USE_NON_PNFS
            w.UInt(0); // SP4_NONE
            w.UInt(0); // no implementation ID
        }, ct);
        var client = reply.ULong();
        var sequence = reply.UInt();
        var flags = reply.UInt();
        if ((flags & 0x80000000) != 0 || (flags & 0x70000) != 0x10000 || reply.UInt() != 0)
            throw new NfsException("EXCHANGE_ID requires a fresh non-pNFS client with SP4_NONE.");
        reply.ULong(); // server owner minor ID
        reply.SkipOpaque(1024); // server owner major ID
        reply.SkipOpaque(1024); // server scope
        var count = reply.UInt();
        if (count > 1)
            throw new NfsException("EXCHANGE_ID returned multiple implementation IDs.");
        if (count == 1)
        {
            reply.SkipOpaque(1024);
            reply.SkipOpaque(1024);
            reply.ULong();
            if (reply.UInt() >= 1_000_000_000)
                throw new NfsException("Invalid EXCHANGE_ID implementation date.");
        }
        End(reply);
        return (client, sequence);
    }

    private async Task<(byte[] Id, NfsV41CreateSessionChannels Channels)> CreateAsync(
        ulong client, uint sequence, CancellationToken ct)
    {
        var reply = await SingleAsync(NfsV4Op.CreateSession, w =>
        {
            w.ULong(client);
            w.UInt(sequence);
            w.UInt(0); // no persistence, backchannel binding or RDMA
            Offer.Encode(w);
            w.UInt(0); // no callback program
            w.UInt(0); // no callback credentials
        }, ct);
        var id = reply.FixedBytes(16);
        if (reply.UInt() != sequence || reply.UInt() != 0)
            throw new NfsException("Unexpected CREATE_SESSION sequence or flags.");
        var channels = NfsV41CreateSessionChannels.Decode(reply);
        End(reply);
        return (id, channels);
    }

    private async Task<NfsV41SingleSlot.Reply<Entry>> LookupAsync(
        NfsV41SingleSlot.Request ticket, byte[] name, CancellationToken ct)
    {
        var reply = await CallAsync("type", ct,
            (NfsV4Op.Sequence, w =>
            {
                w.FixedBytes(ticket.SessionId.Span);
                w.UInt(ticket.SequenceId);
                w.UInt(ticket.SlotId);
                w.UInt(0); // only slot 0 is in use
                w.Bool(false);
            }),
            (NfsV4Op.PutRootFh, null),
            (NfsV4Op.Lookup, w => w.Opaque(name)),
            (NfsV4Op.GetAttr, w => NfsV4Bitmap.Of(NfsV4Attr.Type).Encode(w)));

        if (reply.Results.Count == 0 || reply.Results[0].Status != 0)
            return new(reply.Status, default, default);
        var result = reply.Results[0].Data!;
        var id = result.FixedBytes(16);
        var sequence = result.UInt();
        var echo = new NfsV41SingleSlot.Request(id, result.UInt(), sequence);
        result.UInt(); // highest slot accepted, always covers slot zero
        result.UInt(); // target highest slot, no additional slots requested
        var flags = result.UInt();
        // RFC 8881 §18.46: CB_PATH_DOWN is expected on a forechannel-only
        // session. These lookups acquire no recallable state.
        const uint callbackPathDown = 1;
        if ((flags & ~callbackPathDown) != 0)
            throw new NfsException($"Unsupported SEQUENCE status flags: {flags}.");
        if (reply.Status != 0)
            return new(0, echo, new Entry(reply.Status, null));

        var attributes = reply.Results[^1].Data!;
        var masks = NfsV4Bitmap.Decode(attributes).Masks;
        if (masks.Length == 0 || masks[0] != 2 || masks.Skip(1).Any(m => m != 0))
            throw new NfsException("GETATTR did not return exactly the type attribute.");
        var type = (NfsV4FType)new XdrReader(attributes.Opaque(4)).UInt();
        if (!Enum.IsDefined(type))
            throw new NfsException("Unknown NFSv4 file type.");
        return new(0, echo, new Entry(0, type));
    }

    private async Task<XdrReader> SingleAsync(NfsV4Op op, Action<XdrWriter> encode, CancellationToken ct)
    {
        var reply = await CallAsync(op.ToString(), ct, (op, encode));
        if (reply.Status != 0)
            throw new NfsException($"NFSv4.1 {op} failed with status {reply.Status}.", reply.Status);
        return reply.Results[0].Data!;
    }

    private async Task<NfsV4CompoundResponse> CallAsync(string tag, CancellationToken ct,
        params (NfsV4Op Op, Action<XdrWriter>? Encode)[] operations)
    {
        ct.ThrowIfCancellationRequested();
        var request = new XdrWriter();
        request.Str(tag);
        request.UInt(1); // minor version
        request.UInt((uint)operations.Length);
        foreach (var (op, encode) in operations)
        {
            request.UInt((uint)op);
            encode?.Invoke(request);
        }
        var reader = await _rpc.CallAsync(NfsRpcConstants.ProgNfs, 4, 1, request.ToArray(), ct);
        // EXCHANGE_ID includes variable-size owner, scope and implementation
        // strings. The remaining operations all have small, bounded results.
        if (reader.Remaining > (operations[0].Op == NfsV4Op.ExchangeId ? 8192 : 1024))
            throw new NfsException("NFSv4.1 reply exceeds the metadata batch limit.");
        return NfsV4CompoundResponse.Decode(reader, tag, operations.Select(item => item.Op).ToArray());
    }

    private static void End(XdrReader reader)
    {
        if (reader.Remaining != 0)
            throw new NfsException("Unexpected trailing NFSv4.1 operation data.");
    }
}
