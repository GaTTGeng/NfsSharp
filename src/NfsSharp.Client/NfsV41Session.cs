using System.Security.Cryptography;
using System.Text;
using NfsSharp.Protocol;

namespace NfsSharp.Client;

/// <summary>
/// An NFSv4.1-style forechannel session on an exclusive RPC connection without retries.
/// The caller owns the transport. No backchannel or recovery of prior state.
/// </summary>
internal sealed partial class NfsV41Session
{
    private const int AuthSysEnvelopeAllowance = 512;
    private const int SequenceAndCompoundWords = 12;
    private static readonly NfsV41ChannelAttributes Channel = new(0, 65536, 65536, 4096, 16, 1, null);
    private static readonly NfsV41CreateSessionChannels Offer = new(Channel, Channel);

    private readonly IRpcCallClient _rpc;
    private readonly uint _minorVersion;
    private readonly ulong _client;
    private readonly byte[] _id;
    private readonly NfsV41ChannelAttributes _fore;
    private readonly NfsV41SingleSlot _slot;
    private readonly SemaphoreSlim _lifetime = new(1, 1);
    private bool _closed;

    internal bool IsRetired => _slot.IsRetired;
    internal ulong ClientId => _client;
    internal int MaxWritePayload => (int)_fore.MaxRequestSize - 1024;
    internal int MaxResultPayload => (int)_fore.MaxResponseSize - AuthSysEnvelopeAllowance;

    private NfsV41Session(IRpcCallClient rpc, uint minorVersion, ulong client, byte[] id, NfsV41ChannelAttributes fore)
    {
        _rpc = rpc;
        _minorVersion = minorVersion;
        _client = client;
        _id = id;
        _fore = fore;
        _slot = new NfsV41SingleSlot(id);
    }

    internal static async Task<NfsV41Session> OpenAsync(IRpcCallClient rpc, CancellationToken ct, uint minorVersion = 1, bool negotiateFencing = true)
    {
        ArgumentNullException.ThrowIfNull(rpc);
        if (minorVersion is not (1 or 2))
            throw new ArgumentOutOfRangeException(nameof(minorVersion));
        var (client, sequence) = await ExchangeAsync(rpc, minorVersion, ct, negotiateFencing);
        var created = await CreateAsync(rpc, minorVersion, client, sequence, ct);
        var fore = created.Channels.Fore;
        var session = new NfsV41Session(rpc, minorVersion, client, created.Id, fore);
        try
        {
            created.Channels.ValidateReplyLimits(Offer);
            if (fore.MaxRequests < 1 || fore.MaxOperations < 4 ||
                fore.MaxRequestSize < 1024 || fore.MaxResponseSize < 1024)
                throw new NfsException("CREATE_SESSION negotiated insufficient forechannel resources.");
            return session;
        }
        catch
        {
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            try { await session.CloseAsync(cleanup.Token); }
            catch { /* Preserve the negotiation failure. */ }
            throw;
        }
    }

    internal Task<NfsV4CompoundResponse> CompoundAsync(string tag, CancellationToken ct,
        params (NfsV4Op Op, Action<XdrWriter>? Encode)[] operations) =>
        CompoundCoreAsync(tag, ct, null, operations);

    private async Task<NfsV4CompoundResponse> CompoundCoreAsync(string tag, CancellationToken ct,
        Action? verifyProtectedContext,
        params (NfsV4Op Op, Action<XdrWriter>? Encode)[] operations)
    {
        ct.ThrowIfCancellationRequested();
        tag = PrepareTag(tag, _minorVersion);
        if (operations.Length + 1 > _fore.MaxOperations)
            throw new NfsException($"NFSv4.{_minorVersion} COMPOUND exceeds the negotiated operation limit.");

        var suffix = new XdrWriter();
        var cacheReply = false;
        var expected = new NfsV4Op[operations.Length + 1];
        expected[0] = NfsV4Op.Sequence;
        for (var i = 0; i < operations.Length; i++)
        {
            var (op, encode) = operations[i];
            if (!IsSupportedOperation(op) &&
                !(verifyProtectedContext is not null && _minorVersion == 2 && i == 1 &&
                  operations is [(NfsV4Op.Putfh, _), (NfsV4Op.SecInfoNoName, _)]))
                throw new NfsException($"NFSv4.{_minorVersion} operation {op} is not available in this session.");
            cacheReply |= NeedsCachedReply(op);
            expected[i + 1] = op;
            suffix.UInt((uint)op);
            encode?.Invoke(suffix);
        }
        var arguments = suffix.ToArray();
        var paddedTag = (Encoding.UTF8.GetByteCount(tag) + 3L) & ~3L;
        if (AuthSysEnvelopeAllowance + paddedTag + SequenceAndCompoundWords * 4 + arguments.Length > _fore.MaxRequestSize)
            throw new NfsException($"NFSv4.{_minorVersion} COMPOUND exceeds the negotiated request size.");
        if (cacheReply && _fore.MaxResponseSizeCached < 1024)
            throw new NfsException($"NFSv4.{_minorVersion} negotiated insufficient reply cache for file-state operations.");

        await _lifetime.WaitAsync(ct);
        try
        {
            if (_closed)
                throw new NfsException($"NFSv4.{_minorVersion} session is closed.");
            if (verifyProtectedContext is not null)
            {
                ct.ThrowIfCancellationRequested();
                verifyProtectedContext();
            }
            return await _slot.ExecuteOnceAsync(DispatchAsync, ct);
        }
        finally
        {
            _lifetime.Release();
        }

        async Task<NfsV41SingleSlot.Reply<NfsV4CompoundResponse>> DispatchAsync(
            NfsV41SingleSlot.Request ticket, CancellationToken token)
        {
            var request = Header(tag, _minorVersion, expected.Length);
            request.UInt((uint)NfsV4Op.Sequence);
            request.FixedBytes(ticket.SessionId.Span);
            request.UInt(ticket.SequenceId);
            request.UInt(ticket.SlotId);
            request.UInt(0); // only slot zero is in use
            request.Bool(cacheReply);
            request.Raw(arguments);
            var reply = await CallAsync(_rpc, request, tag, _minorVersion, expected, _fore.MaxResponseSize, token);
            if (reply.Results.Count == 0 || reply.Results[0].Status != 0)
                return new(reply.Status, default, reply);
            var sequence = reply.Results[0].Data!;
            var id = sequence.FixedBytes(16);
            var number = sequence.UInt();
            var echo = new NfsV41SingleSlot.Request(id, sequence.UInt(), number);
            sequence.UInt(); // highest slot accepted, always covers slot zero
            sequence.UInt(); // target highest slot, no additional slots requested
            var flags = sequence.UInt();
            // RFC 8881 §18.46. These operations need no backchannel or recallable state.
            const uint callbackPathDown = 1;
            if ((flags & ~callbackPathDown) != 0)
                throw new NfsException($"Unsupported SEQUENCE status flags: {flags}.");
            reply.Results.RemoveAt(0); // Return the requested operations, not the session header.
            return new(0, echo, reply);
        }
    }

    internal async Task CloseAsync(CancellationToken ct)
    {
        await _lifetime.WaitAsync(ct);
        try
        {
            if (_closed) return;
            _closed = true;
            // Destroy only the verified session and release its client ID only after that succeeds.
            var destroyed = await SingleAsync(_rpc, _minorVersion, NfsV4Op.DestroySession, w => w.FixedBytes(_id), ct);
            End(destroyed);
            var released = await SingleAsync(_rpc, _minorVersion, NfsV4Op.DestroyClientId, w => w.ULong(_client), ct);
            End(released);
        }
        finally
        {
            _lifetime.Release();
        }
    }

    private bool IsSupportedOperation(NfsV4Op op) =>
        op is NfsV4Op.PutRootFh or NfsV4Op.Putfh or NfsV4Op.Lookup or
            NfsV4Op.GetFh or NfsV4Op.GetAttr or NfsV4Op.ReadDir or NfsV4Op.SecInfo or
            NfsV4Op.ReclaimComplete or NfsV4Op.Read or NfsV4Op.Create or NfsV4Op.Open or
            NfsV4Op.Write or NfsV4Op.Commit or NfsV4Op.Close or NfsV4Op.Remove or
            NfsV4Op.SaveFh or NfsV4Op.Rename ||
        (_minorVersion == 2 && op is (NfsV4Op.Allocate or NfsV4Op.Deallocate or NfsV4Op.Seek or
            NfsV4Op.ReadPlus or NfsV4Op.IoAdvise or NfsV4Op.Copy or NfsV4Op.Clone or NfsV4Op.Access or NfsV4Op.ReadLink or
            NfsV4Op.Lock or NfsV4Op.Lockt or NfsV4Op.Locku or NfsV4Op.FreeStateId or NfsV4Op.SetAttr or NfsV4Op.Link));

    private static bool NeedsCachedReply(NfsV4Op op) =>
        op is NfsV4Op.ReclaimComplete or NfsV4Op.Create or NfsV4Op.Open or NfsV4Op.Write or
            NfsV4Op.Commit or NfsV4Op.Close or NfsV4Op.Remove or NfsV4Op.Rename or NfsV4Op.Allocate or
            NfsV4Op.Deallocate or NfsV4Op.Copy or NfsV4Op.Clone or
            NfsV4Op.Lock or NfsV4Op.Locku or NfsV4Op.FreeStateId or NfsV4Op.SetAttr or NfsV4Op.Link;

    // RFC 8881 §18.35. Use an independent owner and verifier, not a persistent
    // machine identity. Never adopt or tear down a previously confirmed owner.
    private static async Task<(ulong Client, uint Sequence)> ExchangeAsync(
        IRpcCallClient rpc, uint minorVersion, CancellationToken ct, bool negotiateFencing)
    {
        XdrReader reply;
        try
        {
            reply = await RequestAsync(requestFencing: minorVersion == 2 && negotiateFencing);
        }
        catch (NfsException ex) when (negotiateFencing && minorVersion == 2 && ex.Status == NfsV4Status.Inval)
        {
            // Some v4.2 implementations reject the recommended fencing bit.
            // This is a definitive registration refusal, not a lost or uncertain reply.
            // Try one fresh identity at the same minor version without the optional bit.
            reply = await RequestAsync(requestFencing: false);
        }
        var client = reply.ULong();
        var sequence = reply.UInt();
        var flags = reply.UInt();
        var protection = reply.UInt();
        const uint confirmed = 0x8000_0000;
        const uint nonPnfs = 0x0001_0000;
        const uint metadataServer = 0x0002_0000;
        const uint dataServer = 0x0004_0000;
        var roles = flags & (nonPnfs | metadataServer | dataServer);
        // RFC 8881 §13.1: both ordinary and metadata-server roles can serve
        // metadata directly. Reject data-only and contradictory roles; no layouts are used.
        var canServeMetadata = roles is nonPnfs or metadataServer or (nonPnfs | dataServer) or (metadataServer | dataServer);
        if ((flags & confirmed) != 0 || !canServeMetadata || protection != 0)
            throw new NfsException($"EXCHANGE_ID requires a fresh metadata-serving role with SP4_NONE (flags 0x{flags:X}, state protection {protection}).");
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

        Task<XdrReader> RequestAsync(bool requestFencing) => SingleAsync(rpc, minorVersion, NfsV4Op.ExchangeId, w =>
        {
            w.FixedBytes(RandomNumberGenerator.GetBytes(8));
            w.Opaque(RandomNumberGenerator.GetBytes(16));
            const uint useNonPnfs = 0x10000;
            const uint supportsFencedOperations = 0x0004; // RFC 7862 §14.1
            w.UInt(useNonPnfs | (requestFencing ? supportsFencedOperations : 0));
            w.UInt(0); // SP4_NONE
            w.UInt(0); // no implementation ID
        }, ct);
    }

    private static async Task<(byte[] Id, NfsV41CreateSessionChannels Channels)> CreateAsync(
        IRpcCallClient rpc, uint minorVersion, ulong client, uint sequence, CancellationToken ct)
    {
        var reply = await SingleAsync(rpc, minorVersion, NfsV4Op.CreateSession, w =>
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

    private static async Task<XdrReader> SingleAsync(IRpcCallClient rpc, uint minorVersion, NfsV4Op op,
        Action<XdrWriter> encode, CancellationToken ct)
    {
        var tag = PrepareTag(op.ToString(), minorVersion);
        var request = Header(tag, minorVersion, 1);
        request.UInt((uint)op);
        encode(request);
        var reply = await CallAsync(rpc, request, tag, minorVersion, [op], op == NfsV4Op.ExchangeId ? 8192u : 1024u, ct);
        if (reply.Status != 0)
            throw new NfsException($"NFSv4.{minorVersion} {op} failed with status {reply.Status}.", reply.Status);
        return reply.Results[0].Data!;
    }

    private static XdrWriter Header(string tag, uint minorVersion, int count)
    {
        var request = new XdrWriter();
        request.Str(tag);
        request.UInt(minorVersion);
        request.UInt((uint)count);
        return request;
    }

    private static string PrepareTag(string tag, uint minorVersion)
    {
        if (minorVersion != 2) return tag;

        // Use an aligned tag body for session helpers. Keep exact tag matching
        // and strict XDR decoding rather than accepting non-canonical tag echoes.
        var remainder = Encoding.UTF8.GetByteCount(tag) & 3;
        return remainder == 0 ? tag : tag + new string(' ', 4 - remainder);
    }

    private static async Task<NfsV4CompoundResponse> CallAsync(IRpcCallClient rpc, XdrWriter request,
        string tag, uint minorVersion, NfsV4Op[] operations, uint maxReplySize, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var reader = await rpc.CallAsync(NfsRpcConstants.ProgNfs, 4, 1, request.ToArray(), ct);
        if (reader.Remaining > maxReplySize)
            throw new NfsException($"NFSv4.{minorVersion} reply exceeds the channel limit.");
        return NfsV4CompoundResponse.Decode(reader, tag, operations);
    }

    private static void End(XdrReader reader)
    {
        if (reader.Remaining != 0)
            throw new NfsException("Unexpected trailing NFSv4 session operation data.");
    }
}
