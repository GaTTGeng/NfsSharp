using System.Security.Cryptography;
using System.Text;
using NfsSharp.Protocol;

namespace NfsSharp.Client;

/// <summary>
/// An NFSv4.1-style forechannel session on an exclusive RPC connection without retries.
/// The caller owns the transport. No recovery of prior state.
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
    private readonly NfsV42Backchannel? _backchannel;
    private readonly bool _pnfsMetadataOnly;
    private readonly SemaphoreSlim _lifetime = new(1, 1);
    private bool _closed;
    private int _callbackPathDown;

    internal bool ObservedCallbackNull => _backchannel?.ObservedNull == true;
    internal bool ReportedCallbackPathDown => Volatile.Read(ref _callbackPathDown) != 0;
    internal bool IsRetired => _slot.IsRetired || Volatile.Read(ref _offloadRetired) != 0 ||
        Volatile.Read(ref _pnfsFixtureRetired) != 0;
    internal ulong ClientId => _client;
    internal int MaxWritePayload => (int)_fore.MaxRequestSize - 1024;
    internal int MaxResultPayload => (int)_fore.MaxResponseSize - AuthSysEnvelopeAllowance;

    private NfsV41Session(IRpcCallClient rpc, uint minorVersion, ulong client, byte[] id,
        NfsV41ChannelAttributes fore, NfsV42Backchannel? backchannel, bool pnfsMetadataOnly)
    {
        _rpc = rpc;
        _minorVersion = minorVersion;
        _client = client;
        _id = id;
        _fore = fore;
        _slot = new NfsV41SingleSlot(id);
        _backchannel = backchannel;
        _pnfsMetadataOnly = pnfsMetadataOnly;
    }

    internal static Task<NfsV41Session> OpenAsync(IRpcCallClient rpc, CancellationToken ct, uint minorVersion = 1,
        bool negotiateFencing = true) => OpenCoreAsync(rpc, ct, minorVersion, null, negotiateFencing);

    /// <summary>Internal test profile. Public clients do not negotiate a backchannel.</summary>
    internal static Task<NfsV41Session> OpenWithBackchannelAsync(RpcClient rpc, uint callbackUser,
        uint callbackGroup, CancellationToken ct) =>
        OpenCoreAsync(rpc, ct, 2, new NfsV42Backchannel(callbackUser, callbackGroup), negotiateFencing: true);

    /// <summary>
    /// Internal MDS identity and same-stream backchannel negotiation only.
    /// General layout and data operations stay gated; only the dedicated loopback test can request a read layout.
    /// </summary>
    internal static Task<NfsV41Session> OpenPnfsMetadataOnlyAsync(RpcClient rpc, uint callbackUser,
        uint callbackGroup, CancellationToken ct) =>
        OpenCoreAsync(rpc, ct, 2, new NfsV42Backchannel(callbackUser, callbackGroup),
            negotiateFencing: true, pnfsMetadataOnly: true);

    private static async Task<NfsV41Session> OpenCoreAsync(IRpcCallClient rpc, CancellationToken ct,
        uint minorVersion, NfsV42Backchannel? backchannel, bool negotiateFencing, bool pnfsMetadataOnly = false)
    {
        ArgumentNullException.ThrowIfNull(rpc);
        if (minorVersion is not (1 or 2))
            throw new ArgumentOutOfRangeException(nameof(minorVersion));
        var callbackRpc = backchannel is not null ? (RpcClient)rpc : null;
        callbackRpc?.EnsureDedicatedConnectionForBackchannel();
        NfsV41Session? session = null;
        try
        {
            var (client, sequence) = await ExchangeAsync(rpc, minorVersion, ct, negotiateFencing, pnfsMetadataOnly);
            var offer = Offer;
            if (backchannel is not null)
            {
                offer = new(Offer.Fore, NfsV42Backchannel.Offer);
                callbackRpc!.EnableCallbackHandler(backchannel.HandleRecord,
                    (int)offer.Back.MaxRequestSize, (int)offer.Back.MaxResponseSize);
            }

            var created = await CreateAsync(rpc, minorVersion, client, sequence, offer, backchannel, ct);
            var fore = created.Channels.Fore;
            session = new NfsV41Session(rpc, minorVersion, client, created.Id, fore, backchannel, pnfsMetadataOnly);
            created.Channels.ValidateReplyLimits(offer);
            if (fore.MaxRequests < 1 || fore.MaxOperations < 4 ||
                fore.MaxRequestSize < 1024 || fore.MaxResponseSize < 1024)
                throw new NfsException("CREATE_SESSION negotiated insufficient forechannel resources.");
            if (backchannel is not null)
            {
                if (created.Flags != NfsV42Backchannel.ConnectionBackchannel)
                    throw new NfsException("CREATE_SESSION did not accept the requested backchannel.");
                backchannel.Activate(created.Id, created.Channels.Back, session.ReportForechannelLimitAsync);
            }

            return session;
        }
        catch
        {
            if (session is not null)
            {
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                try { await session.CloseAsync(cleanup.Token); }
                catch { /* Preserve the negotiation failure. */ }
            }

            if (backchannel is not null)
            {
                backchannel.Retire();
                try { await callbackRpc!.StopAndCloseActiveConnectionAsync(); }
                catch { /* Preserve the negotiation failure. */ }
            }

            throw;
        }
    }

    private async Task ReportForechannelLimitAsync(CancellationToken ct)
    {
        // Recall work is queued outside the connection reader. The session lock
        // waits for any current slot owner before issuing this standalone SEQUENCE.
        var reply = await CompoundAsync("recall-slot", ct);
        if (reply.Status != NfsV4Status.Ok)
            throw new NfsException("Could not advertise the recalled forechannel limit.", reply.Status);
    }

    internal Task<NfsV4CompoundResponse> CompoundAsync(string tag, CancellationToken ct,
        params (NfsV4Op Op, Action<XdrWriter>? Encode)[] operations) =>
        CompoundCoreAsync(tag, ct, null, null, null, operations);

    private Task<NfsV4CompoundResponse> CompoundCoreAsync(string tag, CancellationToken ct,
        Action<NfsV41SingleSlot.Request>? beforeDispatch, Action<NfsV4CompoundResponse>? afterReply,
        Action? checkWhileOwningSlot, params (NfsV4Op Op, Action<XdrWriter>? Encode)[] operations) =>
        CompoundProfileAsync(tag, ct, beforeDispatch, afterReply, checkWhileOwningSlot, false, false, operations);

    private async Task<NfsV4CompoundResponse> CompoundProfileAsync(string tag, CancellationToken ct,
        Action<NfsV41SingleSlot.Request>? beforeDispatch, Action<NfsV4CompoundResponse>? afterReply,
        Action? checkWhileOwningSlot, bool pnfsReadFixture, bool protectedSecInfo, params (NfsV4Op Op, Action<XdrWriter>? Encode)[] operations)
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
            if (!IsSupportedOperation(op) && !(pnfsReadFixture && _pnfsMetadataOnly &&
                op is (NfsV4Op.Open or NfsV4Op.Close or NfsV4Op.LayoutGet or NfsV4Op.Getdeviceinfo or NfsV4Op.LayoutReturn)) &&
                !(protectedSecInfo && _minorVersion == 2 && i == 1 && operations is [(NfsV4Op.Putfh, _), (NfsV4Op.SecInfoNoName, _)]) &&
                !(_minorVersion == 2 && _backchannel is not null && checkWhileOwningSlot is not null &&
                  op is (NfsV4Op.OffloadStatus or NfsV4Op.OffloadCancel)))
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
            if (_closed || Volatile.Read(ref _offloadRetired) != 0 || Volatile.Read(ref _pnfsFixtureRetired) != 0)
                throw new NfsException($"NFSv4.{_minorVersion} session is closed.");
            ct.ThrowIfCancellationRequested();
            if (checkWhileOwningSlot is not null && _slot.IsRetired)
                throw new NfsException($"NFSv4.{_minorVersion} slot is retired.");
            checkWhileOwningSlot?.Invoke();
            var reply = await _slot.ExecuteOnceAsync(DispatchAsync, ct);
            afterReply?.Invoke(reply);
            return reply;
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
            beforeDispatch?.Invoke(ticket);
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
            if (_backchannel is not null && (flags & callbackPathDown) != 0)
                Volatile.Write(ref _callbackPathDown, 1);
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
            _backchannel?.Retire();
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

    private bool IsSupportedOperation(NfsV4Op op) => _pnfsMetadataOnly
        ? op is NfsV4Op.PutRootFh or NfsV4Op.Putfh or NfsV4Op.Lookup or NfsV4Op.GetFh or
            NfsV4Op.GetAttr or NfsV4Op.ReadDir or NfsV4Op.SecInfo or NfsV4Op.ReclaimComplete
        : op is NfsV4Op.PutRootFh or NfsV4Op.Putfh or NfsV4Op.Lookup or
            NfsV4Op.GetFh or NfsV4Op.GetAttr or NfsV4Op.ReadDir or NfsV4Op.SecInfo or
            NfsV4Op.ReclaimComplete or NfsV4Op.Read or NfsV4Op.Create or NfsV4Op.Open or
            NfsV4Op.Write or NfsV4Op.Commit or NfsV4Op.Close or NfsV4Op.Remove or
            NfsV4Op.SaveFh or NfsV4Op.Rename ||
        (_minorVersion == 2 && op is (NfsV4Op.Allocate or NfsV4Op.Deallocate or NfsV4Op.Seek or
            NfsV4Op.ReadPlus or NfsV4Op.IoAdvise or NfsV4Op.Copy or NfsV4Op.Clone or NfsV4Op.Access or NfsV4Op.ReadLink or
            NfsV4Op.Lock or NfsV4Op.Lockt or NfsV4Op.Locku or NfsV4Op.FreeStateId or NfsV4Op.SetAttr)) ||
        (_minorVersion == 2 && op == NfsV4Op.WriteSame && _backchannel?.CanReceiveOffload == true);

    private static bool NeedsCachedReply(NfsV4Op op) =>
        op is NfsV4Op.ReclaimComplete or NfsV4Op.Create or NfsV4Op.Open or NfsV4Op.Write or
            NfsV4Op.Commit or NfsV4Op.Close or NfsV4Op.Remove or NfsV4Op.Rename or NfsV4Op.Allocate or
            NfsV4Op.Deallocate or NfsV4Op.Copy or NfsV4Op.Clone or
            NfsV4Op.Lock or NfsV4Op.Locku or NfsV4Op.FreeStateId or NfsV4Op.SetAttr or NfsV4Op.OffloadCancel or NfsV4Op.WriteSame or NfsV4Op.LayoutGet or NfsV4Op.LayoutReturn;

    // RFC 8881 §18.35. Use an independent owner and verifier, not a persistent
    // machine identity. Never adopt or tear down a previously confirmed owner.
    private static async Task<(ulong Client, uint Sequence)> ExchangeAsync(
        IRpcCallClient rpc, uint minorVersion, CancellationToken ct, bool negotiateFencing, bool pnfsMetadataOnly)
    {
        const uint nonPnfs = 0x0001_0000;
        const uint metadataServer = 0x0002_0000;
        const uint dataServer = 0x0004_0000;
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
        var roles = flags & (nonPnfs | metadataServer | dataServer);
        // RFC 8881 §13.1 permits MDS and MDS|DS for the pNFS role. This
        // session never acts in the returned DS role or follows DS addresses.
        var canServeMetadata = roles is metadataServer or (metadataServer | dataServer) ||
            (!pnfsMetadataOnly && (roles is nonPnfs or (nonPnfs | dataServer)));
        if ((flags & confirmed) != 0 || !canServeMetadata || protection != 0)
        {
            var role = pnfsMetadataOnly ? "pNFS metadata server" : "metadata-serving role";
            throw new NfsException($"EXCHANGE_ID requires a fresh {role} with SP4_NONE (flags 0x{flags:X}, state protection {protection}).");
        }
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
            const uint supportsFencedOperations = 0x0004; // RFC 7862 §14.1
            var requestedRole = pnfsMetadataOnly ? metadataServer : nonPnfs;
            w.UInt(requestedRole | (requestFencing ? supportsFencedOperations : 0));
            w.UInt(0); // SP4_NONE
            w.UInt(0); // no implementation ID
        }, ct);
    }

    private static async Task<(byte[] Id, uint Flags, NfsV41CreateSessionChannels Channels)> CreateAsync(
        IRpcCallClient rpc, uint minorVersion, ulong client, uint sequence,
        NfsV41CreateSessionChannels offer, NfsV42Backchannel? backchannel, CancellationToken ct)
    {
        var reply = await SingleAsync(rpc, minorVersion, NfsV4Op.CreateSession, w =>
        {
            w.ULong(client);
            w.UInt(sequence);
            w.UInt(backchannel is null ? 0 : NfsV42Backchannel.ConnectionBackchannel);
            offer.Encode(w);
            if (backchannel is not null)
                backchannel.EncodeOffer(w);
            else
            {
                w.UInt(0); // no callback program
                w.UInt(0); // no callback credentials
            }
        }, ct);
        var id = reply.FixedBytes(16);
        var echoedSequence = reply.UInt();
        var flags = reply.UInt();
        var offeredFlags = backchannel is null ? 0 : NfsV42Backchannel.ConnectionBackchannel;
        if (echoedSequence != sequence || (flags & ~offeredFlags) != 0)
            throw new NfsException("Unexpected CREATE_SESSION sequence or flags.");
        var channels = NfsV41CreateSessionChannels.Decode(reply);
        End(reply);
        return (id, flags, channels);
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
