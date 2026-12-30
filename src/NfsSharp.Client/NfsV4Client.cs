using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using NfsSharp.Protocol;

namespace NfsSharp.Client;

/// <summary>
/// Direct NFSv4 client for the documented v4.0, v4.1, and limited v4.2 TCP/AUTH_SYS profiles.
/// </summary>
/// <remarks>Raw COMPOUND remains experimental. There is no automatic reconnect, replay, or lease recovery.</remarks>
// Public methods expose the documented direct client API to external consumers.
// ReSharper disable UnusedMember.Global
public sealed class NfsV4Client : IAsyncDisposable
{
    private const uint ProgPortmap = 100000;
    private const uint ProgNfs = 100003;
    private const uint IpprotoTcp = 6;
    private const int DefaultNfsPort = 2049;
    private readonly IPAddress _ip;
    private readonly NfsClientOptions _options;
    private readonly byte[] _credBody;
    // One COMPOUND at a time: the connection is a single RPC stream without demultiplexing.
    private readonly SemaphoreSlim _rpcLock = new(1, 1);
    private readonly ILogger? _logger;
    private readonly uint _minorVersion;

    private Conn? _nfs;
    private RpcClient? _v41Rpc;
    private NfsV41Session? _v41;
    private int _disposingV41;
    private uint _xid;

    private ulong _clientId;
    private readonly byte[] _clientVerifier = new byte[8];
    private long _nextOpenOwner;

    private NfsV4Client(IPAddress ip, NfsClientOptions options, uint minorVersion)
    {
        _ip = ip;
        _options = options;
        _credBody = BuildAuthSysBody(options);
        _logger = options.Logger;
        _minorVersion = minorVersion;
        new Random().NextBytes(_clientVerifier);
    }

    // The enclosing authenticated session owns teardown; this view only issues file operations.
    internal static NfsV4Client BorrowAuthenticatedV42(
        NfsClientOptions options, RpcClient rpc, NfsV41Session session) =>
        new(IPAddress.Loopback, options, 2)
        {
            _v41 = session,
            _v41Rpc = rpc,
            _clientId = session.ClientId,
        };

    private static void RequireV40(uint minorVersion)
    {
        if (minorVersion is 1 or 2)
            throw new NfsException($"NFSv4.{minorVersion} sessions are not supported by the raw COMPOUND API.");
        if (minorVersion != 0)
            throw new NfsException($"Unsupported NFSv4 minor version: {minorVersion}.");
    }

    /// <summary>Connect using AUTH_SYS. Set PortmapPort to zero for direct TCP port 2049.</summary>
    /// <remarks>
    /// Minor versions 1 and 2 require an explicit direct connection and manage one
    /// session slot. Set PortmapPort to zero and select minor version 2 explicitly
    /// for the limited NFSv4.2 profile. There is no minor-version fallback.
    /// A positive <see cref="NfsClientOptions.CommandTimeout"/> bounds a v4.0 portmapper lookup.
    /// </remarks>
    // ReSharper disable once MemberCanBePrivate.Global
    public static async Task<NfsV4Client> ConnectAsync(
        string server,
        uint minorVersion,
        NfsClientOptions? options,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(server))
            throw new NfsException("NFS server is empty.");
        if (minorVersion > 2)
            throw new NfsException($"Unsupported NFSv4 minor version: {minorVersion}.");

        options ??= NfsClientOptions.Default;
        options.Validate(allowDirectNfs: true);
        if (minorVersion != 0 && options.PortmapPort != 0)
            throw new NfsException($"NFSv4.{minorVersion} requires a direct connection: set PortmapPort to zero.");
        if (options.GssMechanism is not null || options.GssMechanismFactory is not null)
            throw new NfsException("RPCSEC_GSS is not supported by this NFSv4 client.");

        // Resolve first; every later socket open reuses this address.
        var ip = await ResolveAddressAsync(server, ct);
        var client = new NfsV4Client(ip, options, minorVersion);

        // Portmapper is optional; without it NFSv4 conventionally listens on 2049.
        var nfsPort = options.PortmapPort > 0
            ? await client.DiscoverNfsPortAsync(ct)
            : DefaultNfsPort;

        client._nfs = await client.OpenAsync(nfsPort, ct);

        try
        {
            if (minorVersion != 0)
            {
                // Bind this session to this stream; never reconnect or replay RPC calls on its behalf.
                var rpc = new RpcClient(client._nfs.Stream,
                    options with { MaxRetries = 0, MaxOutstandingRpcCallsPerConnection = 1 });
                client._v41Rpc = rpc;
                var session = await NfsV41Session.OpenAsync(rpc, ct, minorVersion);
                client._v41 = session;
                client._clientId = session.ClientId;
                // Fresh client identity: signal that there is no state to reclaim before normal OPENs.
                var fresh = await session.CompoundAsync("fresh-client", ct,
                    (NfsV4Op.ReclaimComplete, w => w.Bool(false)));
                EnsureCompoundOk(fresh, "RECLAIM_COMPLETE");
            }
            else
            {
                await client.SetClientIdAsync(ct);
            }

            client._logger?.LogInformation("NFSv4.{Minor} connected to {Server}:{Port}", minorVersion, server, nfsPort);
            return client;
        }
        catch
        {
            await client.DisposeAsync();
            throw;
        }
    }

    /// <summary>Connect to an NFSv4.0 server.</summary>
    public static Task<NfsV4Client> ConnectAsync(string server, CancellationToken ct) =>
        ConnectAsync(server, 0, null, ct);

    /// <summary>Execute an experimental raw v4.0 COMPOUND. Results are positional and match the request operations.</summary>
    /// <remarks>
    /// Set MinorVersion to zero. A later minor version or an operation without a supported result
    /// layout is rejected before sending the request, even in the final position.
    /// </remarks>
    // ReSharper disable once MemberCanBePrivate.Global
    public async Task<NfsV4CompoundResponse> CompoundAsync(NfsV4CompoundRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (_minorVersion != 0)
            throw new NfsException($"Raw COMPOUND is not available on NFSv4.{_minorVersion} connections.");
        RequireV40(request.MinorVersion);
        var tag = request.Tag;
        var operations = request.Operations;
        if (operations.Count > 4096)
            throw new NfsException("NFSv4 COMPOUND exceeds the client operation limit.");

        // Use the same operation codes for validation, encoding and matching replies.
        // The caller's operation list is mutable and this call may wait for the stream.
        var expected = new NfsV4Op[operations.Count];
        byte[]?[] arguments = new byte[expected.Length][];
        for (var i = 0; i < expected.Length; i++)
        {
            var operation = operations[i];
            var code = operation.Op;
            // RFC 7531: v4.0 request opcodes run from ACCESS (3) to RELEASE_LOCKOWNER (39).
            if ((uint)code < (uint)NfsV4Op.Access || (uint)code > (uint)NfsV4Op.ReleaseLockOwner)
                throw new NfsException($"NFSv4.0 COMPOUND op[{i}] {code} is not a v4.0 request operation.");
            if (!NfsV4CompoundResponse.CanDecodeV40Result(code))
                throw new NfsException($"NFSv4.0 COMPOUND op[{i}] {code} has no supported result layout.");
            expected[i] = code;
            arguments[i] = operation.Args;
        }

        // Serialize COMPOUNDs: this client has no XID demultiplexing and shares one stream.
        await _rpcLock.WaitAsync(ct);
        try
        {
            using var timeoutCts = CreateCallTimeout(ct, out var token);
            var xid = unchecked(++_xid);

            // CALL envelope (RFC 5531) followed by the COMPOUND body.
            var writer = new XdrWriter();
            writer.UInt(xid);
            writer.UInt(0); // CALL
            writer.UInt(2); // RPC version
            writer.UInt(ProgNfs);
            writer.UInt(4); // NFSv4
            writer.UInt(1); // NFSPROC4_COMPOUND (procedure 0 is NULL)
            writer.UInt(1); // AUTH_SYS
            writer.Opaque(_credBody);
            writer.UInt(0); // AUTH_NONE verifier
            writer.UInt(0);

            EncodeCompoundRequest(writer, tag, expected, arguments);

            var conn = RequireNfs();
            try
            {
                await SendRecordAsync(conn.Stream, writer.ToArray(), token);
                var reply = await RpcRecordStream.ReceiveAsync(conn.Stream, token);
                var body = RpcReplyParser.Decode(reply, xid).Body;
                return NfsV4CompoundResponse.Decode(body, tag, expected);
            }
            catch
            {
                // This stream has no reply dispatcher. Never consume a late reply as the
                // next operation's result or replay an uncertain mutation on a fresh socket.
                await DisconnectAsync();
                throw;
            }
        }
        catch (OperationCanceledException ex) when (!ct.IsCancellationRequested && _options.CommandTimeout > TimeSpan.Zero)
        {
            throw new NfsException($"RPC call timed out after {_options.CommandTimeout}.", ex);
        }
        finally
        {
            _rpcLock.Release();
        }
    }

    private async Task<NfsV4CompoundResponse> HelperCompoundAsync(NfsV4CompoundRequest request, CancellationToken ct)
    {
        if (_minorVersion == 0)
            return await CompoundAsync(request, ct);

        await _rpcLock.WaitAsync(ct);
        try
        {
            if (Volatile.Read(ref _disposingV41) != 0 || _v41 is not { } session)
                throw new NfsException($"NFSv4.{_minorVersion} session is not established.");

            var operations = request.Operations.Select(operation =>
            {
                Action<XdrWriter>? encode = operation.Args is { Length: > 0 } args ? w => w.Raw(args) : null;
                return (operation.Op, encode);
            }).ToArray();
            try
            {
                return await session.CompoundAsync(request.Tag, ct, operations);
            }
            catch when (session.IsRetired)
            {
                // Do not run another compound or session teardown on an uncertain connection.
                await DisconnectV41Async();
                throw;
            }
        }
        finally
        {
            _rpcLock.Release();
        }
    }

    /// <summary>PUTROOTFH + LOOKUP path, then GETATTR.</summary>
    /// <remarks>Use <see cref="NfsV4Fattr.HasAttribute"/> to distinguish omitted attributes from returned default values.</remarks>
    public async Task<NfsV4Fattr> GetAttributesAsync(string path, CancellationToken ct) =>
        DecodeFattr(await ReadPathAttributesAsync(path, "getattr", FileAttributes, ct));

    /// <summary>Reads the filesystem's advertised NFSv4 READ and WRITE byte limits for the given path.</summary>
    /// <remarks>
    /// A limit is null when the server omits that attribute. This query does not change client or session limits.
    /// </remarks>
    public async Task<NfsV4IoLimits> GetFileSystemIoLimitsAsync(string path, CancellationToken ct)
    {
        var reply = await ReadPathAttributesAsync(path, "get-io-limits", IoLimitAttributes, ct);
        var attributes = DecodeAttributes(reply, IoLimitAttributes);
        return new NfsV4IoLimits(
            attributes.HasAttribute(NfsV4Attr.Maxread) ? attributes.Maxread : null,
            attributes.HasAttribute(NfsV4Attr.Maxwrite) ? attributes.Maxwrite : null);
    }

    private async Task<XdrReader> ReadPathAttributesAsync(
        string path, string tag, NfsV4Bitmap requested, CancellationToken ct)
    {
        var ops = new List<NfsV4Operation> { MakeOp(NfsV4Op.PutRootFh) };
        foreach (var part in SplitPath(path))
            ops.Add(MakeLookupOp(part));
        ops.Add(MakeOp(NfsV4Op.GetAttr, requested.Encode));

        var resp = await HelperCompoundAsync(new NfsV4CompoundRequest { Tag = tag, Operations = ops }, ct);
        EnsureCompoundOk(resp, "GETATTR");

        return resp.Results[^1].Data!;
    }

    /// <summary>PUTROOTFH + LOOKUP path, then READ. A single call can return fewer bytes than requested.</summary>
    public async Task<byte[]> ReadAsync(string path, ulong offset, uint count, CancellationToken ct)
    {
        var ops = new List<NfsV4Operation> { MakeOp(NfsV4Op.PutRootFh) };
        foreach (var part in SplitPath(path))
            ops.Add(MakeLookupOp(part));
        return (await ReadChunkAsync(ops, offset, count, ct)).Data;
    }

    private async Task<(byte[] Data, bool Eof)> ReadChunkAsync(
        List<NfsV4Operation> ops, ulong offset, uint count, CancellationToken ct)
    {
        var requestCount = _v41 is { } session ? Math.Min(count, (uint)(session.MaxResultPayload - 256)) : count;
        ops.Add(MakeReadOp(offset, requestCount, NfsV4StateId.Anonymous));

        var resp = await HelperCompoundAsync(new NfsV4CompoundRequest { Tag = "read", Operations = ops }, ct);
        EnsureCompoundOk(resp, "READ");

        var readResult = resp.Results[^1];
        var eof = readResult.Data!.Bool();
        var data = readResult.Data.Opaque((int)Math.Min(requestCount, RpcRecordStream.MaxRecordLength));
        if (!eof && count != 0 && data.Length == 0)
            throw new NfsException("NFSv4 READ made no progress.");
        return (data, eof);
    }

    /// <summary>Read up to a bounded number of bytes using sequential READ requests.</summary>
    /// <remarks>
    /// The helper stops at the protocol EOF flag or at <paramref name="maxBytes"/>. It does not
    /// open reusable state, retry a request, or replay a mutation; a lost connection remains
    /// observable to the caller. One filehandle is retained across chunks, not a snapshot of file contents.
    /// The returned array is limited to <see cref="Array.MaxLength"/>.
    /// </remarks>
    public async Task<byte[]> ReadBoundedAsync(
        string path, ulong offset, ulong maxBytes, uint chunkSize, CancellationToken ct)
    {
        if (maxBytes > (ulong)Array.MaxLength)
            throw new ArgumentOutOfRangeException(nameof(maxBytes), "The returned buffer cannot exceed Array.MaxLength bytes.");
        if (chunkSize == 0 || chunkSize > RpcRecordStream.MaxRecordLength)
            throw new ArgumentOutOfRangeException(nameof(chunkSize), "The chunk size must be within the RPC record limit.");
        ct.ThrowIfCancellationRequested();
        if (maxBytes == 0)
            return [];

        var requestLimit = chunkSize;
        if (_v41 is { } session)
        {
            var negotiatedLimit = session.MaxResultPayload - 256;
            if (negotiatedLimit <= 0)
                throw new NfsException("NFSv4 session has no usable READ response capacity.");
            requestLimit = Math.Min(requestLimit, (uint)negotiatedLimit);
        }

        var handle = await ResolveFileHandleAsync(path, ct);
        var put = MakeOp(NfsV4Op.Putfh, w => w.Opaque(handle));
        using var result = new MemoryStream((int)Math.Min(maxBytes, 1024UL * 1024UL));
        var nextOffset = offset;
        while ((ulong)result.Length < maxBytes)
        {
            var requested = (uint)Math.Min((ulong)requestLimit, maxBytes - (ulong)result.Length);
            var (chunk, eof) = await ReadChunkAsync([put], nextOffset, requested, ct);
            if (chunk.Length == 0)
                break;

            result.Write(chunk, 0, chunk.Length);
            if (eof || (ulong)result.Length == maxBytes)
                break;
            if (nextOffset > ulong.MaxValue - (ulong)chunk.Length)
                throw new NfsException("NFSv4 bounded read offset overflowed.");
            nextOffset += (ulong)chunk.Length;
        }

        return result.ToArray();
    }

    /// <summary>PUTROOTFH + LOOKUP path, then WRITE. For minor versions 1 and 2 use <see cref="OpenWriteCloseAsync"/>.</summary>
    public async Task<int> WriteAsync(string path, ulong offset, ReadOnlyMemory<byte> data, NfsWriteStableHow stableHow, CancellationToken ct)
    {
        if (_minorVersion != 0)
            throw new NfsException($"Use OpenWriteCloseAsync for writes on NFSv4.{_minorVersion} connections.");
        ValidateWrite(data, stableHow);
        var stateId = NfsV4StateId.Anonymous;
        var ops = new List<NfsV4Operation> { MakeOp(NfsV4Op.PutRootFh) };
        foreach (var part in SplitPath(path))
            ops.Add(MakeLookupOp(part));
        ops.Add(MakeWriteOp(offset, data.ToArray(), stableHow, stateId));

        var resp = await CompoundAsync(new NfsV4CompoundRequest { Tag = "write", Operations = ops }, ct);
        EnsureCompoundOk(resp, "WRITE");

        return DecodeWrite(resp.Results[^1].Data!, data.Length, null);
    }

    private static void ValidateWrite(ReadOnlyMemory<byte> data, NfsWriteStableHow stableHow)
    {
        if (!Enum.IsDefined(stableHow) || data.Length > RpcRecordStream.MaxRecordLength)
            throw new NfsException("Invalid NFSv4 write stability or data length.");
    }

    private static int DecodeWrite(XdrReader result, int requested, XdrReader? commit)
    {
        var count = result.UInt();
        var stability = result.UInt();
        var verifier = result.FixedBytes(8);
        if (count > requested || (count == 0 && requested != 0) || stability > (uint)NfsWriteStableHow.FileSync)
            throw new NfsException("Invalid NFSv4 WRITE count or stability.");
        if (commit is not null && !verifier.AsSpan().SequenceEqual(commit.FixedBytes(8)))
            throw new NfsException("NFSv4 WRITE and COMMIT verifiers differ; write durability is unknown.");
        return (int)count;
    }

    /// <summary>Create a directory with CREATE or a regular file with guarded OPEN.</summary>
    public async Task CreateAsync(string dirPath, string name, NfsV4FType type, NfsSetAttributes? attributes, CancellationToken ct)
    {
        ValidateName(name);
        if (type is not (NfsV4FType.Dir or NfsV4FType.Reg) ||
            (attributes is not null && attributes != new NfsSetAttributes { Mode = attributes.Mode }))
            throw new NfsException("NFSv4 CREATE supports only directories and regular files with optional mode.");

        var ops = new List<NfsV4Operation> { MakeOp(NfsV4Op.PutRootFh) };
        foreach (var part in SplitPath(dirPath))
            ops.Add(MakeLookupOp(part));
        if (type == NfsV4FType.Reg)
        {
            ops.Add(MakeGuardedOpen(name, attributes?.Mode ?? 0x180));
            await WithOpenFileAsync(ops, static (_, _) => Task.FromResult(0), ct);
            return;
        }
        ops.Add(MakeCreateOp(name, type, attributes));

        var resp = await HelperCompoundAsync(new NfsV4CompoundRequest { Tag = "create", Operations = ops }, ct);
        EnsureCompoundOk(resp, "CREATE");
    }

    // RFC 8881 §18.4: CREATE changes CURRENT_FH to the newly created object.
    // GETFH verifies that object in the same compound; the target is never followed.
    internal async Task<byte[]> CreateV42SymbolicLinkAsync(string directory, string name,
        ReadOnlyMemory<byte> literalTarget, CancellationToken ct)
    {
        RequireV42("CREATE(NF4LNK)");
        var create = MakeV42SymbolicLinkCreateOp(name, literalTarget.Span);
        var operations = new List<NfsV4Operation> { MakeOp(NfsV4Op.PutRootFh) };
        foreach (var part in SplitPath(directory))
            operations.Add(MakeLookupOp(part));
        operations.Add(create);
        operations.Add(MakeOp(NfsV4Op.GetFh));
        var response = await HelperCompoundAsync(new NfsV4CompoundRequest
        {
            Tag = "create-symlink",
            Operations = operations
        }, ct);
        EnsureCompoundOk(response, "CREATE(NF4LNK)/GETFH");
        var body = response.Results[^1].Data!;
        var handle = body.Opaque(128);
        if (handle.Length == 0 || body.Remaining != 0)
            throw new NfsException("CREATE(NF4LNK) did not return a usable filehandle.");
        return handle;
    }

    internal static NfsV4Operation MakeV42SymbolicLinkCreateOp(string name, ReadOnlySpan<byte> literalTarget)
    {
        ValidateName(name);
        // This narrow profile only accepts a short literal sibling name.
        if (literalTarget.Length is < 1 or > 128 || literalTarget.SequenceEqual("."u8) ||
            literalTarget.SequenceEqual(".."u8))
            throw new ArgumentException("Expected a short literal sibling target.", nameof(literalTarget));
        foreach (var b in literalTarget)
            if (!(b is >= (byte)'a' and <= (byte)'z' or >= (byte)'A' and <= (byte)'Z' or
                  >= (byte)'0' and <= (byte)'9' or (byte)'.' or (byte)'_' or (byte)'-'))
                throw new ArgumentException("Expected a literal ASCII sibling target.", nameof(literalTarget));
        var target = literalTarget.ToArray();
        return MakeOp(NfsV4Op.Create, w =>
        {
            w.UInt((uint)NfsV4FType.Lnk);
            w.Opaque(target); // createtype4.linkdata comes before the object component
            w.Str(name);
            NfsV4Bitmap.Of().Encode(w);
            w.UInt(0); // empty attribute values
        });
    }

    /// <summary>PUTROOTFH + LOOKUP dir, then REMOVE.</summary>
    public async Task RemoveAsync(string dirPath, string name, CancellationToken ct)
    {
        var ops = new List<NfsV4Operation> { MakeOp(NfsV4Op.PutRootFh) };
        foreach (var part in SplitPath(dirPath))
            ops.Add(MakeLookupOp(part));
        ValidateName(name);
        ops.Add(MakeRemoveOp(name));

        var resp = await HelperCompoundAsync(new NfsV4CompoundRequest { Tag = "remove", Operations = ops }, ct);
        EnsureCompoundOk(resp, "REMOVE");
    }

    /// <summary>PUTROOTFH + LOOKUP dir, then RENAME.</summary>
    public async Task RenameAsync(string fromDir, string fromName, string toDir, string toName, CancellationToken ct)
    {
        var ops = new List<NfsV4Operation> { MakeOp(NfsV4Op.PutRootFh) };
        foreach (var part in SplitPath(fromDir))
            ops.Add(MakeLookupOp(part));
        // SAVEFH parks the source directory; RENAME needs both source and target dirs current.
        ops.Add(MakeOp(NfsV4Op.SaveFh));
        ops.Add(MakeOp(NfsV4Op.PutRootFh));
        foreach (var part in SplitPath(toDir))
            ops.Add(MakeLookupOp(part));
        ValidateName(fromName);
        ValidateName(toName);
        ops.Add(MakeRenameOp(fromName, toName));

        var resp = await HelperCompoundAsync(new NfsV4CompoundRequest { Tag = "rename", Operations = ops }, ct);
        EnsureCompoundOk(resp, "RENAME");
    }

    // RFC 8881 §18.9. Resolve the parent once so both names use the same
    // directory, even if its pathname is moved during the operation.
    internal async Task LinkWithinV42DirectoryAsync(string directoryPath, string sourceName, string aliasName,
        CancellationToken ct)
    {
        RequireV42("LINK");
        ValidateName(sourceName);
        ValidateName(aliasName);
        var directory = await GetV42FileHandleAsync(directoryPath, ct);
        var putDirectory = MakeOp(NfsV4Op.Putfh, w => w.Opaque(directory));
        var response = await HelperCompoundAsync(new NfsV4CompoundRequest
        {
            Tag = "hard-link",
            Operations = [putDirectory, MakeLookupOp(sourceName), MakeOp(NfsV4Op.SaveFh), putDirectory,
                MakeOp(NfsV4Op.Link, w => w.Str(aliasName))]
        }, ct);
        EnsureCompoundOk(response, "LINK");
    }

    internal Task<byte[]> GetV42FileHandleAsync(string path, CancellationToken ct)
    {
        RequireV42("GETFH");
        return ResolveFileHandleAsync(path, ct);
    }

    private async Task<byte[]> ResolveFileHandleAsync(string path, CancellationToken ct)
    {
        var operations = new List<NfsV4Operation> { MakeOp(NfsV4Op.PutRootFh) };
        foreach (var component in SplitPath(path))
            operations.Add(MakeLookupOp(component));
        operations.Add(MakeOp(NfsV4Op.GetFh));
        var response = await HelperCompoundAsync(new NfsV4CompoundRequest
        {
            Tag = "get-filehandle",
            Operations = operations
        }, ct);
        EnsureCompoundOk(response, "GETFH");
        var result = response.Results[^1].Data!;
        var handle = result.Opaque(128);
        if (handle.Length == 0 || result.Remaining != 0)
            throw new NfsException("GETFH did not return one usable filehandle.");
        return handle;
    }

    /// <summary>Enumerate READDIR pages using the directory handle, cookie and verifier.</summary>
    /// <remarks>
    /// Returned names are literal server components. A backslash is not a separator here, unlike in input paths.
    /// Use <see cref="NfsV4Fattr.HasAttribute"/> to check which attributes each entry includes.
    /// </remarks>
    public async Task<List<NfsV4DirEntry>> ReadDirAsync(string path, CancellationToken ct)
    {
        var ops = new List<NfsV4Operation> { MakeOp(NfsV4Op.PutRootFh) };
        foreach (var part in SplitPath(path))
            ops.Add(MakeLookupOp(part));
        ops.Add(MakeOp(NfsV4Op.GetFh));
        var resolved = await HelperCompoundAsync(new NfsV4CompoundRequest { Tag = "readdir-handle", Operations = ops }, ct);
        EnsureCompoundOk(resolved, "READDIR handle lookup");
        var handle = resolved.Results[^1].Data!.Opaque(128);
        if (handle.Length == 0)
            throw new NfsException("Empty NFSv4 READDIR file handle.");

        // Use PUTFH for the first page as well as continuation. Some servers select
        // different cookie formats for a path-derived handle and a decoded handle.
        var put = MakeOp(NfsV4Op.Putfh, w => w.Opaque(handle));
        var entries = new List<NfsV4DirEntry>();
        var seen = new HashSet<ulong>();
        var verifier = new byte[8];
        ulong cookie = 0;
        while (true)
        {
            var response = await HelperCompoundAsync(new NfsV4CompoundRequest
            {
                Tag = "readdir",
                Operations = [put, MakeReadDirOp(cookie, verifier)]
            }, ct);
            EnsureCompoundOk(response, "READDIR");

            var page = response.Results[^1].Data!;
            if (page.Remaining > _options.ReaddirCount)
                throw new NfsException("NFSv4 READDIR exceeded the requested maxcount.");
            verifier = page.FixedBytes(8);
            var start = entries.Count;
            while (page.Bool())
            {
                cookie = page.ULong();
                if (cookie <= 2 || !seen.Add(cookie) || entries.Count >= 1_000_000)
                    throw new NfsException("Invalid NFSv4 READDIR cookie or entry limit exceeded.");
                var name = page.Str();
                if (IsInvalidComponent(name))
                    throw new NfsException("Invalid NFSv4 READDIR component.");
                var attr = DecodeAttributes(page, DirectoryAttributes);
                entries.Add(new NfsV4DirEntry { Cookie = cookie, Name = name, Attributes = attr });
            }
            if (page.Bool()) return entries;
            if (start == entries.Count)
                throw new NfsException("NFSv4 READDIR made no progress.");
        }
    }

    /// <summary>OPEN an existing file, confirm when requested, WRITE, COMMIT, then CLOSE.</summary>
    public async Task<int> OpenWriteCloseAsync(string path, ulong offset, ReadOnlyMemory<byte> data, NfsWriteStableHow stableHow, CancellationToken ct)
    {
        ValidateWrite(data, stableHow);
        if (_v41 is { } session && data.Length > session.MaxWritePayload)
            throw new NfsException($"NFSv4.{_minorVersion} write exceeds the negotiated request limit.");
        var ops = MakeParentLookupOps(path, out var name);
        ops.Add(MakeOpenOp(name, NfsV4OpenShareAccess.Write, NfsV4OpenShareDeny.None));
        return await WithOpenFileAsync(ops, async (put, state) =>
        {
            var response = await HelperCompoundAsync(new NfsV4CompoundRequest
            {
                Tag = "write-commit",
                Operations = [put, MakeWriteOp(offset, data.ToArray(), stableHow, state), MakeCommitOp(offset, (uint)data.Length)]
            }, ct);
            EnsureCompoundOk(response, "WRITE/COMMIT");
            return DecodeWrite(response.Results[1].Data!, data.Length, response.Results[2].Data);
        }, ct);
    }

    internal Task SetV42FileSizeAsync(string path, ulong size, CancellationToken ct)
    {
        RequireV42("SETATTR size");
        var ops = MakeParentLookupOps(path, out var name);
        ops.Add(MakeOpenOp(name, NfsV4OpenShareAccess.Write, NfsV4OpenShareDeny.None));
        return WithOpenFileAsync(ops, async (put, state) =>
        {
            var response = await HelperCompoundAsync(new NfsV4CompoundRequest
            {
                Tag = "set-size",
                Operations = [put, MakeOp(NfsV4Op.SetAttr, w => EncodeSetSize(w, state, size))]
            }, ct);
            EnsureCompoundOk(response, "SETATTR size");
            VerifySetSizeResult(response.Results[1].Data!);
            return 0;
        }, ct);
    }

    internal static void EncodeSetSize(XdrWriter writer, NfsV4StateId state, ulong size)
    {
        state.Encode(writer);
        NfsV4Bitmap.Of(NfsV4Attr.Size).Encode(writer);
        writer.UInt(sizeof(ulong));
        writer.ULong(size);
    }

    internal static void VerifySetSizeResult(XdrReader result)
    {
        var masks = NfsV4Bitmap.Decode(result).Masks;
        if (masks.Length == 0 || masks[0] != (1u << (int)NfsV4Attr.Size) ||
            masks.Skip(1).Any(mask => mask != 0) || result.Remaining != 0)
            throw new NfsException("SETATTR did not confirm exactly the requested size attribute.");
    }

    private async Task<T> WithOpenFileAsync<T>(List<NfsV4Operation> ops,
        Func<NfsV4Operation, NfsV4StateId, Task<T>> operation, CancellationToken ct)
    {
        ops.Add(MakeOp(NfsV4Op.GetFh));
        var response = await HelperCompoundAsync(new NfsV4CompoundRequest { Tag = "open", Operations = ops }, ct);
        // An error at GETFH means OPEN succeeded, but we cannot address that open.
        if (response.Status != 0 && response.Results.Count == ops.Count)
            await RetireConnectionAsync();
        EnsureCompoundOk(response, "OPEN");

        (NfsV4Operation put, NfsV4StateId state, uint sequence) opened;
        try
        {
            opened = await ConfirmOpenAsync(response, ct);
        }
        catch
        {
            // No usable confirmed stateid: let this unique client's lease expire.
            await RetireConnectionAsync();
            throw;
        }

        // An operation error stops its COMPOUND. CLOSE must run separately,
        // without replaying the operation or hiding its original status.
        var completed = false;
        try
        {
            var result = await operation(opened.put, opened.state);
            completed = true;
            return result;
        }
        finally
        {
            try
            {
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                var close = MakeOp(NfsV4Op.Close, w => { w.UInt(opened.sequence); opened.state.Encode(w); });
                var closed = await HelperCompoundAsync(new NfsV4CompoundRequest
                {
                    Tag = "close", Operations = [opened.put, close]
                }, cleanup.Token);
                EnsureCompoundOk(closed, "CLOSE");
            }
            catch
            {
                await RetireConnectionAsync();
                if (completed) throw;
            }
        }
    }

    private async Task<(NfsV4Operation, NfsV4StateId, uint)> ConfirmOpenAsync(
        NfsV4CompoundResponse response, CancellationToken ct)
    {
        var result = response.Results[^2].Data!;
        var state = NfsV4StateId.Decode(result);
        result.Bool(); // change_info4
        result.ULong();
        result.ULong();
        var flags = result.UInt();
        NfsV4Bitmap.Decode(result);
        var delegation = result.UInt();
        if (delegation != 0 && !(_minorVersion != 0 && delegation == 3)) // OPEN_DELEGATE_NONE_EXT
            throw new NfsException("Unexpected OPEN delegation: this client has no callback channel.");
        if (_minorVersion != 0 && (flags & 2) != 0)
            throw new NfsException($"NFSv4.{_minorVersion} OPEN unexpectedly requires OPEN_CONFIRM.");
        var handle = response.Results[^1].Data!.Opaque(128);
        if (handle.Length == 0)
            throw new NfsException("Empty NFSv4 OPEN file handle.");
        var put = MakeOp(NfsV4Op.Putfh, w => w.Opaque(handle));

        // Every OPEN uses its own owner, starting at seqid 0. OPEN_CONFIRM and CLOSE
        // advance the owner sequence independently of the server-issued stateid.
        var sequence = _minorVersion == 0 ? 1u : 0u;
        if (_minorVersion == 0 && (flags & 2) != 0)
        {
            var confirm = MakeOp(NfsV4Op.OpenConfirm, w => { state.Encode(w); w.UInt(sequence); });
            var confirmed = await CompoundAsync(new NfsV4CompoundRequest
            {
                Tag = "open-confirm", Operations = [put, confirm]
            }, ct);
            EnsureCompoundOk(confirmed, "OPEN_CONFIRM");
            state = NfsV4StateId.Decode(confirmed.Results[^1].Data!);
            sequence++;
        }

        return (put, state, sequence);
    }

    /// <summary>SECINFO — discover security flavors for a path.</summary>
    public async Task<List<uint>> SecInfoAsync(string path, CancellationToken ct)
    {
        var ops = MakeParentLookupOps(path, out var name);
        ops.Add(MakeOp(NfsV4Op.SecInfo, w => { w.Str(name); }));

        var resp = await HelperCompoundAsync(new NfsV4CompoundRequest { Tag = "secinfo", Operations = ops }, ct);
        EnsureCompoundOk(resp, "SECINFO");

        var secResult = resp.Results[^1];
        return DecodeSecInfoFlavors(secResult.Data!);
    }

    private static List<uint> DecodeSecInfoFlavors(XdrReader reader)
    {
        var flavors = new List<uint>();
        var count = reader.UInt();
        for (var i = 0; i < count; i++)
        {
            var flavor = reader.UInt();
            if (flavor == 6)
            {
                reader.SkipOpaque(); // sec_oid4
                reader.UInt(); // qop
                reader.UInt(); // service
            }
            flavors.Add(flavor);
        }
        return flavors;
    }

    // --- Client registration ---

    /// <summary>NFSv4.0 client id negotiation: SETCLIENTID followed by SETCLIENTID_CONFIRM.</summary>
    private async Task SetClientIdAsync(CancellationToken ct)
    {
        // Step 1: SETCLIENTID returns the server-assigned clientid plus a confirm verifier.
        var ops = new List<NfsV4Operation> { MakeSetClientIdOp() };
        var resp = await CompoundAsync(new NfsV4CompoundRequest { Tag = "setclientid", Operations = ops }, ct);
        EnsureCompoundOk(resp, "SETCLIENTID");

        var result = resp.Results[0].Data!;
        var clientId = result.ULong();
        var confirm = result.FixedBytes(8); // server verifier, not the client's boot verifier

        // Step 2: confirm the id; until this succeeds the server may reclaim it after a restart.
        var confirmOps = new List<NfsV4Operation>
        {
            MakeOp(NfsV4Op.SetClientIdConfirm, w => { w.ULong(clientId); w.FixedBytes(confirm); })
        };
        var confirmResp = await CompoundAsync(new NfsV4CompoundRequest { Tag = "setclientid-confirm", Operations = confirmOps }, ct);
        EnsureCompoundOk(confirmResp, "SETCLIENTID_CONFIRM");
        _clientId = clientId;
    }

    // --- NFSv4.2 Operations ---

    /// <summary>Read one sparse response with data/hole extents and explicit EOF (experimental v4.2).</summary>
    /// <remarks>
    /// The client bounds the request to the negotiated channel. A short response is not necessarily EOF.
    /// A hole can extend beyond the requested range and represents zeros without a data allocation.
    /// </remarks>
    internal async Task<NfsV42ReadPlusResult> ReadPlusAsync(string path, ulong offset, uint count, CancellationToken ct)
    {
        RequireV42("READ_PLUS");
        var requestCount = BoundV42Read(offset, count, envelopeAllowance: 256);
        var ops = MakeParentLookupOps(path, out var name);
        ops.Add(MakeOpenOp(name, NfsV4OpenShareAccess.Read, NfsV4OpenShareDeny.None));
        return await WithOpenFileAsync(ops, async (put, state) =>
        {
            var read = MakeOp(NfsV4Op.ReadPlus, w =>
            {
                state.Encode(w);
                w.ULong(offset);
                w.UInt(requestCount);
            });
            var response = await HelperCompoundAsync(new NfsV4CompoundRequest
            {
                Tag = "read-plus",
                Operations = [put, read]
            }, ct);
            EnsureCompoundOk(response, "READ_PLUS");
            var result = NfsV42ReadPlusResult.Decode(response.Results[^1].Data!);
            result.ValidateRange(offset, requestCount);
            return result;
        }, ct);
    }

    /// <summary>Give the server I/O advice and read on the same open state (experimental v4.2).</summary>
    /// <remarks>
    /// The returned bits describe the server's response, not a guarantee of changed behavior.
    /// An unsupported IO_ADVISE is surfaced before READ; no plain READ is substituted.
    /// </remarks>
    internal async Task<(byte[] Data, NfsV4Bitmap AcceptedHints)> ReadWithAdviceAsync(
        string path, ulong offset, uint count, IReadOnlyList<NfsV42IoAdviceHint> hints, CancellationToken ct)
    {
        RequireV42("IO_ADVISE");
        ArgumentNullException.ThrowIfNull(hints);
        if (hints.Count is < 1 or > 11 || hints.Any(hint => !Enum.IsDefined(hint)))
            throw new ArgumentException("Specify one or more defined IO_ADVISE hints.", nameof(hints));
        var requestedHints = NfsV4Bitmap.Of(hints.Select(hint => (uint)hint).ToArray());
        var requestCount = BoundV42Read(offset, count, envelopeAllowance: 384);
        var ops = MakeParentLookupOps(path, out var name);
        ops.Add(MakeOpenOp(name, NfsV4OpenShareAccess.Read, NfsV4OpenShareDeny.None));
        return await WithOpenFileAsync(ops, async (put, state) =>
        {
            var advise = MakeOp(NfsV4Op.IoAdvise, w =>
            {
                state.Encode(w);
                w.ULong(offset);
                w.ULong(requestCount);
                requestedHints.Encode(w);
            });
            var response = await HelperCompoundAsync(new NfsV4CompoundRequest
            {
                Tag = "advise-read",
                Operations = [put, advise, MakeReadOp(offset, requestCount, state)]
            }, ct);
            EnsureCompoundOk(response, "IO_ADVISE/READ");
            var accepted = NfsV4Bitmap.Decode(response.Results[1].Data!);
            var result = response.Results[2].Data!;
            var eof = result.Bool();
            var data = result.Opaque((int)requestCount);
            if (!eof && requestCount != 0 && data.Length == 0)
                throw new NfsException("NFSv4 READ made no progress.");
            return (data, accepted);
        }, ct);
    }

    private uint BoundV42Read(ulong offset, uint count, int envelopeAllowance)
    {
        if (offset > ulong.MaxValue - count)
            throw new ArgumentOutOfRangeException(nameof(count), "The read range must not overflow.");
        var session = _v41 ?? throw new NfsException("NFSv4.2 session is not established.");
        return Math.Min(count, (uint)(session.MaxResultPayload - envelopeAllowance));
    }

    /// <summary>Find data or a hole in a sparse file on a v4.2 connection.</summary>
    /// <remarks>IsHole identifies a hole found before EOF. Use <see cref="SeekExtentAsync"/> for the explicit EOF flag.</remarks>
    public async Task<(ulong Offset, bool IsHole)> SeekAsync(string path, ulong offset, bool seekHole, CancellationToken ct)
    {
        var result = await SeekExtentAsync(path, offset, seekHole, ct);
        return (result.Offset, seekHole && !result.EndOfFile);
    }

    /// <summary>Find the next data or hole and return the server's EOF flag on a v4.2 connection.</summary>
    public async Task<(ulong Offset, bool EndOfFile)> SeekExtentAsync(
        string path, ulong offset, bool seekHole, CancellationToken ct)
    {
        RequireV42("SEEK");
        var ops = MakeParentLookupOps(path, out var name);
        ops.Add(MakeOpenOp(name, NfsV4OpenShareAccess.Read, NfsV4OpenShareDeny.None));
        return await WithOpenFileAsync(ops, async (put, state) =>
        {
            var response = await HelperCompoundAsync(new NfsV4CompoundRequest
            {
                Tag = "seek",
                Operations = [put, MakeSeekOp(state, offset, seekHole)]
            }, ct);
            EnsureCompoundOk(response, "SEEK");
            var result = response.Results[^1].Data!;
            var eof = result.Bool();
            var foundOffset = result.ULong();
            if (!eof && foundOffset < offset)
                throw new NfsException("NFSv4.2 SEEK returned an offset before the requested offset.");
            return (foundOffset, eof);
        }, ct);
    }

    /// <summary>Reserve space in an existing file, extending it when needed (v4.2).</summary>
    public Task AllocateAsync(string path, ulong offset, ulong length, CancellationToken ct) =>
        ChangeSpaceReservationAsync(path, offset, length, NfsV4Op.Allocate, ct);

    /// <summary>Release space in a file range without truncating the file (v4.2).</summary>
    public Task DeallocateAsync(string path, ulong offset, ulong length, CancellationToken ct) =>
        ChangeSpaceReservationAsync(path, offset, length, NfsV4Op.Deallocate, ct);

    private async Task ChangeSpaceReservationAsync(
        string path, ulong offset, ulong length, NfsV4Op operation, CancellationToken ct)
    {
        var operationName = operation == NfsV4Op.Allocate ? "ALLOCATE" : "DEALLOCATE";
        RequireV42(operationName);
        if (length == 0 || offset > ulong.MaxValue - length)
            throw new ArgumentOutOfRangeException(nameof(length), "The file range must be nonempty and not overflow.");
        var ops = MakeParentLookupOps(path, out var name);
        ops.Add(MakeOpenOp(name, NfsV4OpenShareAccess.Write, NfsV4OpenShareDeny.None));
        await WithOpenFileAsync(ops, async (put, state) =>
        {
            var range = MakeOp(operation, w =>
            {
                state.Encode(w);
                w.ULong(offset);
                w.ULong(length);
            });
            var response = await HelperCompoundAsync(new NfsV4CompoundRequest
            {
                Tag = operationName,
                Operations = [put, range]
            }, ct);
            EnsureCompoundOk(response, operationName);
            return 0;
        }, ct);
    }

    /// <summary>Query which requested classic ACCESS bits the server supports and grants.</summary>
    /// <remarks>NFSv4.2 only. This query does not replace authorization of the actual operation.</remarks>
    public async Task<(NfsAccessMode Supported, NfsAccessMode Granted)> AccessAsync(
        string path, NfsAccessMode requested, CancellationToken ct = default)
    {
        RequireV42("ACCESS");
        const NfsAccessMode classic = NfsAccessMode.Read | NfsAccessMode.Lookup | NfsAccessMode.Modify |
            NfsAccessMode.Extend | NfsAccessMode.Delete | NfsAccessMode.Execute;
        if ((requested & ~classic) != 0)
            throw new ArgumentOutOfRangeException(nameof(requested));
        var result = await QueryPathAsync(path, "access", MakeOp(NfsV4Op.Access, w => w.UInt((uint)requested)), ct);
        return DecodeAccessResult(result, requested);
    }

    internal static (NfsAccessMode Supported, NfsAccessMode Granted) DecodeAccessResult(
        XdrReader result, NfsAccessMode requested)
    {
        var supported = (NfsAccessMode)result.UInt();
        var granted = (NfsAccessMode)result.UInt();
        if ((supported & ~requested) != 0 || (granted & ~supported) != 0)
            throw new NfsException("ACCESS returned inconsistent permission masks.");
        return (supported, granted);
    }

    /// <summary>Read the unmodified target bytes of a symbolic link without following it.</summary>
    /// <remarks>NFSv4.1 and NFSv4.2. Returned bytes are never normalized or used as a lookup path.</remarks>
    public async Task<byte[]> ReadLinkAsync(string path, CancellationToken ct = default)
    {
        if (_minorVersion is not (1 or 2))
            throw new NfsException("READLINK requires NFSv4.1 or NFSv4.2.");
        var result = await QueryPathAsync(path, "readlink", MakeOp(NfsV4Op.ReadLink), ct);
        return result.Opaque();
    }

    private async Task<XdrReader> QueryPathAsync(
        string path, string tag, NfsV4Operation query, CancellationToken ct)
    {
        var operations = new List<NfsV4Operation> { MakeOp(NfsV4Op.PutRootFh) };
        foreach (var part in SplitPath(path))
            operations.Add(MakeLookupOp(part));
        operations.Add(query);
        var response = await HelperCompoundAsync(new NfsV4CompoundRequest { Tag = tag, Operations = operations }, ct);
        EnsureCompoundOk(response, tag.ToUpperInvariant());
        return response.Results[^1].Data!;
    }

    // Experimental internal query. Never print or otherwise surface opaque policy labels.
    internal async Task<NfsV42Attributes> GetRecommendedV42AttributesAsync(
        string path, CancellationToken ct, bool includeSecurityLabel = false)
    {
        RequireV42("NFSv4.2 GETATTR recommendations");
        const int maxLabelBytes = 4096;
        var attributes = RecommendedV42AttributeMask(includeSecurityLabel);
        var operations = new List<NfsV4Operation> { MakeOp(NfsV4Op.PutRootFh) };
        foreach (var part in SplitPath(path))
            operations.Add(MakeLookupOp(part));
        operations.Add(MakeOp(NfsV4Op.GetAttr, attributes.Encode));
        var response = await HelperCompoundAsync(new NfsV4CompoundRequest
        {
            Tag = "v42-recommended-attributes",
            Operations = operations
        }, ct);
        EnsureCompoundOk(response, "GETATTR");
        var result = NfsV42Attributes.Decode(response.Results[^1].Data!, includeSecurityLabel ? maxLabelBytes : 0);
        if (!includeSecurityLabel && result.SecurityLabel is not null)
            throw new NfsException("GETATTR returned an unrequested security label.");
        return result;
    }

    internal static NfsV4Bitmap RecommendedV42AttributeMask(bool includeSecurityLabel) => includeSecurityLabel
        ? NfsV4Bitmap.Of(NfsV4Attr.SpaceFreed, NfsV4Attr.ChangeAttrType, NfsV4Attr.SecLabel)
        : NfsV4Bitmap.Of(NfsV4Attr.SpaceFreed, NfsV4Attr.ChangeAttrType);

    internal async Task<NfsV41LockDenied?> TestV42WriteLockAsync(
        string path, NfsV41LockRange range, CancellationToken ct)
    {
        RequireV42("LOCKT");
        var owner = new NfsV41LockOwner(_clientId, Guid.NewGuid().ToByteArray());
        var operations = new List<NfsV4Operation> { MakeOp(NfsV4Op.PutRootFh) };
        foreach (var part in SplitPath(path))
            operations.Add(MakeLookupOp(part));
        operations.Add(MakeOp(NfsV4Op.Lockt,
            w => NfsV41LockWire.EncodeTest(w, NfsV41LockType.Write, range, owner)));
        var response = await HelperCompoundAsync(new NfsV4CompoundRequest
        {
            Tag = "lock-test", Operations = operations
        }, ct);
        return DecodeLockOutcome(response, NfsV4Op.Lockt, "LOCKT");
    }

    // Scope one nonblocking range to a new owner and the OPEN that created it.
    internal Task<NfsV41LockDenied?> WithV42WriteLockAsync(
        string path, NfsV41LockRange range, Func<CancellationToken, Task> whileHeld, CancellationToken ct)
    {
        RequireV42("LOCK");
        ArgumentNullException.ThrowIfNull(whileHeld);
        if (!range.IsValid)
            throw new ArgumentOutOfRangeException(nameof(range));
        var owner = new NfsV41LockOwner(_clientId, Guid.NewGuid().ToByteArray());
        var operations = MakeParentLookupOps(path, out var name);
        operations.Add(MakeOpenOp(name, NfsV4OpenShareAccess.Write, NfsV4OpenShareDeny.None));
        return WithOpenFileAsync<NfsV41LockDenied?>(operations, async (put, openState) =>
        {
            var acquired = await HelperCompoundAsync(new NfsV4CompoundRequest
            {
                Tag = "lock",
                Operations = [put, MakeOp(NfsV4Op.Lock,
                    w => NfsV41LockWire.EncodeFirstLock(w, NfsV41LockType.Write, range, openState, owner))]
            }, ct);
            if (DecodeLockOutcome(acquired, NfsV4Op.Lock, "LOCK") is { } denial)
                return denial;

            var lockState = NfsV4StateId.Decode(acquired.Results[^1].Data!);
            var primaryFailed = true;
            try
            {
                await whileHeld(ct);
                primaryFailed = false;
                return null;
            }
            finally
            {
                try
                {
                    // A retired session cannot issue another request. Do not try
                    // to release or reclaim this state through any replacement.
                    if (_v41 is { IsRetired: false })
                    {
                        using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                        var unlocked = await HelperCompoundAsync(new NfsV4CompoundRequest
                        {
                            Tag = "unlock",
                            Operations = [put, MakeOp(NfsV4Op.Locku,
                                w => NfsV41LockWire.EncodeUnlock(w, NfsV41LockType.Write, range, lockState))]
                        }, cleanup.Token);
                        EnsureCompoundOk(unlocked, "LOCKU");
                        var unlockedState = NfsV4StateId.Decode(unlocked.Results[^1].Data!);
                        var released = await HelperCompoundAsync(new NfsV4CompoundRequest
                        {
                            Tag = "free-lock-state",
                            Operations = [MakeOp(NfsV4Op.FreeStateId,
                                w => NfsV41LockWire.EncodeFreeStateId(w, unlockedState))]
                        }, cleanup.Token);
                        EnsureCompoundOk(released, "FREE_STATEID");
                    }
                    else if (!primaryFailed)
                    {
                        throw new NfsException("Cannot verify lock cleanup after losing the session.");
                    }
                }
                catch
                {
                    try { await RetireConnectionAsync(); }
                    catch { /* Preserve the operation or cleanup failure. */ }
                    if (!primaryFailed) throw;
                }
            }
        }, ct);
    }

    private static NfsV41LockDenied? DecodeLockOutcome(
        NfsV4CompoundResponse response, NfsV4Op expected, string operation)
    {
        if (response.Status == NfsV4Status.Denied &&
            response.Results.Count != 0 && response.Results[^1].Op == expected)
            return NfsV41LockDenied.Decode(response.Results[^1].Data!);
        EnsureCompoundOk(response, operation);
        return null;
    }

    private void RequireV42(string operation)
    {
        if (_minorVersion != 2)
            throw new NfsException($"{operation} requires NFSv4.2+.");
    }

    /// <summary>Synchronously copy a range between existing files on one server (experimental v4.2).</summary>
    /// <remarks>
    /// The destination range is overwritten without truncating the rest of the file.
    /// A count of zero requests all remaining source bytes. A short count identifies a consecutive prefix.
    /// Check the destination after an ambiguous error; the client never repeats the mutation.
    /// </remarks>
    public async Task<ulong> CopyAsync(string srcPath, ulong srcOffset, string dstPath, ulong dstOffset,
        ulong count, CancellationToken ct)
    {
        RequireV42("COPY");
        return await WithCopyFilesAsync(srcPath, srcOffset, dstPath, dstOffset, count, async (source, destination, range) =>
        {
            var copied = await HelperCompoundAsync(new NfsV4CompoundRequest
            {
                Tag = "copy",
                Operations = [source, MakeOp(NfsV4Op.SaveFh), destination, MakeCopyOp(range)]
            }, ct);
            if (copied.Status == NfsV4Status.OffloadNoReqs && copied.Results.LastOrDefault() is
                { Op: NfsV4Op.Copy, Data: { } requirements })
            {
                var required = NfsV42CopyRequirements.Decode(requirements);
                throw new NfsException(
                    $"COPY requirements were not met (consecutive: {required.Consecutive}, synchronous: {required.Synchronous}).",
                    copied.Status);
            }
            EnsureCompoundOk(copied, "COPY");
            var result = NfsV42CopyResult.Decode(copied.Results[^1].Data!);
            result.ValidateSynchronousPrefix(range);

            if (result.Count != 0 && result.Committed != NfsWriteStableHow.FileSync)
            {
                // A zero COMMIT count commits from the requested offset to EOF.
                var commitCount = result.Count > uint.MaxValue ? 0u : (uint)result.Count;
                var committed = await HelperCompoundAsync(new NfsV4CompoundRequest
                {
                    Tag = "copy-commit",
                    Operations = [destination, MakeCommitOp(dstOffset, commitCount)]
                }, ct);
                EnsureCompoundOk(committed, "COPY/COMMIT");
                if (!result.Verifier.AsSpan().SequenceEqual(committed.Results[^1].Data!.FixedBytes(8)))
                    throw new NfsException("COPY and COMMIT verifiers differ; copy durability is unknown.");
            }
            return result.Count;
        }, ct);
    }

    /// <summary>Clone all source bytes to an existing destination file (experimental v4.2).</summary>
    public Task CloneAsync(string srcPath, string dstPath, CancellationToken ct) =>
        CloneRangeAsync(srcPath, 0, dstPath, 0, 0, ct);

    /// <summary>Reflink a range on one compatible backing filesystem (experimental v4.2).</summary>
    /// <remarks>Respect the server's clone block size. A zero count requests all remaining source bytes.</remarks>
    public async Task CloneRangeAsync(string srcPath, ulong srcOffset, string dstPath, ulong dstOffset,
        ulong count, CancellationToken ct)
    {
        RequireV42("CLONE");
        await WithCopyFilesAsync(srcPath, srcOffset, dstPath, dstOffset, count, async (source, destination, range) =>
        {
            var cloned = await HelperCompoundAsync(new NfsV4CompoundRequest
            {
                Tag = "clone",
                Operations = [source, MakeOp(NfsV4Op.SaveFh), destination, MakeCloneOp(range)]
            }, ct);
            EnsureCompoundOk(cloned, "CLONE");
            return 0;
        }, ct);
    }

    /// <summary>Return the reported CLONE alignment in bytes, or null when omitted (experimental v4.2).</summary>
    public async Task<uint?> GetCloneBlockSizeAsync(string path, CancellationToken ct)
    {
        RequireV42("CLONE_BLKSIZE");
        var ops = new List<NfsV4Operation> { MakeOp(NfsV4Op.PutRootFh) };
        foreach (var part in SplitPath(path))
            ops.Add(MakeLookupOp(part));
        ops.Add(MakeOp(NfsV4Op.GetAttr, NfsV4Bitmap.Of(NfsV4Attr.CloneBlockSize).Encode));
        var response = await HelperCompoundAsync(new NfsV4CompoundRequest { Tag = "clone-blksize", Operations = ops }, ct);
        EnsureCompoundOk(response, "GETATTR(CLONE_BLKSIZE)");
        var body = response.Results[^1].Data!;
        var mask = NfsV4Bitmap.Decode(body);
        var values = body.Opaque(sizeof(uint));
        var present = mask.HasAttr(NfsV4Attr.CloneBlockSize);
        var words = mask.Masks;
        for (var i = 0; i < words.Length; i++)
            if (words[i] != (present && i == 2 ? 1u << (int)(NfsV4Attr.CloneBlockSize % 32) : 0))
                throw new NfsException("Unexpected attributes in the CLONE_BLKSIZE reply.");
        if (body.Remaining != 0 || values.Length != (present ? sizeof(uint) : 0))
            throw new NfsException("Invalid CLONE_BLKSIZE reply.");
        return present ? new XdrReader(values).UInt() : null;
    }

    private Task<T> WithCopyFilesAsync<T>(string sourcePath, ulong sourceOffset, string destinationPath,
        ulong destinationOffset, ulong count, Func<NfsV4Operation, NfsV4Operation, NfsV42CopyRange, Task<T>> operation,
        CancellationToken ct)
    {
        if (sourceOffset > ulong.MaxValue - count || destinationOffset > ulong.MaxValue - count)
            throw new ArgumentOutOfRangeException(nameof(count), "The requested file range must not overflow.");
        var src = MakeParentLookupOps(sourcePath, out var sourceName);
        var dst = MakeParentLookupOps(destinationPath, out var destinationName);
        src.Add(MakeOpenOp(sourceName, NfsV4OpenShareAccess.Read, NfsV4OpenShareDeny.None));
        dst.Add(MakeOpenOp(destinationName, NfsV4OpenShareAccess.Write, NfsV4OpenShareDeny.None));
        return WithOpenFileAsync(src, (source, sourceState) => WithOpenFileAsync(dst,
            (destination, destinationState) => operation(source, destination,
                new NfsV42CopyRange(sourceState, destinationState, sourceOffset, destinationOffset, count)), ct), ct);
    }

    // --- Operation Builders ---

    private static NfsV4Operation MakeOp(NfsV4Op op, Action<XdrWriter>? encode = null)
    {
        if (encode == null)
            return new NfsV4Operation { Op = op };

        var w = new XdrWriter();
        encode(w);
        return new NfsV4Operation { Op = op, Args = w.ToArray() };
    }

    private static NfsV4Operation MakeLookupOp(string name) =>
        MakeOp(NfsV4Op.Lookup, w => w.Str(name));

    /// <summary>PUTROOTFH + LOOKUP of every parent component; the leaf name is returned for ops like SECINFO.</summary>
    private static List<NfsV4Operation> MakeParentLookupOps(string path, out string name)
    {
        var parts = SplitPath(path).ToArray();
        if (parts.Length == 0)
            throw new NfsException("Path must include an object name.");

        name = parts[^1];
        var ops = new List<NfsV4Operation> { MakeOp(NfsV4Op.PutRootFh) };
        for (var i = 0; i < parts.Length - 1; i++)
            ops.Add(MakeLookupOp(parts[i]));
        return ops;
    }

    private static readonly NfsV4Bitmap FileAttributes = NfsV4Bitmap.Of(NfsV4Attr.Type, NfsV4Attr.Size,
        NfsV4Attr.Mode, NfsV4Attr.Numinlinks, NfsV4Attr.Owner, NfsV4Attr.OwnerGroup,
        NfsV4Attr.TimeAccess, NfsV4Attr.TimeModify);
    private static readonly NfsV4Bitmap IoLimitAttributes = NfsV4Bitmap.Of(NfsV4Attr.Maxread, NfsV4Attr.Maxwrite);
    private static readonly NfsV4Bitmap DirectoryAttributes = NfsV4Bitmap.Of(NfsV4Attr.Type, NfsV4Attr.Fileid);

    private NfsV4Operation MakeReadOp(ulong offset, uint count, NfsV4StateId stateId) =>
        MakeOp(NfsV4Op.Read, w => { stateId.Encode(w); w.ULong(offset); w.UInt(count); });

    private NfsV4Operation MakeWriteOp(ulong offset, byte[] data, NfsWriteStableHow stableHow, NfsV4StateId stateId) =>
        MakeOp(NfsV4Op.Write, w => { stateId.Encode(w); w.ULong(offset); w.UInt((uint)stableHow); w.Opaque(data); });

    private NfsV4Operation MakeCommitOp(ulong offset, uint count) =>
        MakeOp(NfsV4Op.Commit, w => { w.ULong(offset); w.UInt(count); });

    private NfsV4Operation MakeOpenOp(string name, NfsV4OpenShareAccess access, NfsV4OpenShareDeny deny) =>
        EncodeOpen(name, access, deny, null);

    private NfsV4Operation MakeGuardedOpen(string name, uint mode) =>
        EncodeOpen(name, NfsV4OpenShareAccess.Write, NfsV4OpenShareDeny.None, mode);

    private NfsV4Operation EncodeOpen(string name, NfsV4OpenShareAccess access, NfsV4OpenShareDeny deny, uint? createMode) =>
        MakeOp(NfsV4Op.Open, w =>
        {
            w.UInt(0); // seqid
            const uint wantNoDelegation = 0x0400;
            w.UInt((uint)access | (_minorVersion != 0 ? wantNoDelegation : 0));
            w.UInt((uint)deny);
            w.ULong(_clientId);
            w.Str($"owner-{_clientId}-{Interlocked.Increment(ref _nextOpenOwner) - 1}");
            w.Bool(createMode.HasValue);
            if (createMode.HasValue)
            {
                w.UInt((uint)NfsV4CreateMode.Guarded);
                NfsV4Bitmap.Of(NfsV4Attr.Mode).Encode(w);
                w.UInt(4);
                w.UInt(createMode.Value);
            }
            w.UInt((uint)NfsV4OpenClaimType.Null);
            w.Str(name);
        });

    private NfsV4Operation MakeCreateOp(string name, NfsV4FType type, NfsSetAttributes? attrs) =>
        MakeOp(NfsV4Op.Create, w =>
        {
            w.UInt((uint)type);
            w.Str(name);
            if (attrs?.Mode.HasValue == true)
            {
                NfsV4Bitmap.Of(NfsV4Attr.Mode).Encode(w);
                w.UInt(4); // attr data length
                w.UInt(attrs.Mode.Value);
            }
            else
            {
                NfsV4Bitmap.Of().Encode(w);
                w.UInt(0); // empty attr data
            }
        });

    private NfsV4Operation MakeRemoveOp(string name) =>
        MakeOp(NfsV4Op.Remove, w => w.Str(name));

    private NfsV4Operation MakeRenameOp(string fromName, string toName) =>
        MakeOp(NfsV4Op.Rename, w => { w.Str(fromName); w.Str(toName); });

    private NfsV4Operation MakeReadDirOp(ulong cookie, byte[] verifier) =>
        MakeOp(NfsV4Op.ReadDir, w =>
        {
            w.ULong(cookie);
            w.FixedBytes(verifier);
            var max = (uint)Math.Min(_options.ReaddirCount, _v41?.MaxResultPayload ?? 1024 * 1024);
            w.UInt(max / 2);
            w.UInt(max);
            DirectoryAttributes.Encode(w);
        });

    // A fresh identity per connection avoids replacing another live client's state.
    private NfsV4Operation MakeSetClientIdOp() =>
        MakeOp(NfsV4Op.SetClientId, w =>
        {
            w.FixedBytes(_clientVerifier);
            w.Str($"nfs-sharp-{Guid.NewGuid():N}");
            w.UInt(0); // cb_program: this client offers no callback channel
            w.Str(""); // r_netid
            w.Str(""); // r_addr
            w.UInt(0); // callback_ident
        });

    private NfsV4Operation MakeSeekOp(NfsV4StateId state, ulong offset, bool seekHole) =>
        MakeOp(NfsV4Op.Seek, w =>
        {
            state.Encode(w);
            w.ULong(offset);
            w.UInt(seekHole ? 1u : 0u); // SEEK_HOLE=1, SEEK_DATA=0
        });

    private static NfsV4Operation MakeCopyOp(NfsV42CopyRange range) =>
        MakeOp(NfsV4Op.Copy, w => range.EncodeIntraServerCopy(w, consecutive: true));

    private static NfsV4Operation MakeCloneOp(NfsV42CopyRange range) =>
        MakeOp(NfsV4Op.Clone, range.EncodeClone);

    // --- Encoding / Decoding ---

    private void EncodeCompoundRequest(XdrWriter writer, string tag, NfsV4Op[] codes, byte[]?[] arguments)
    {
        writer.Str(tag);
        writer.UInt(_minorVersion);
        writer.UInt((uint)codes.Length);
        for (var i = 0; i < codes.Length; i++)
        {
            writer.UInt((uint)codes[i]);
            if (arguments[i] is { Length: > 0 } args)
                writer.Raw(args);
        }
    }

    private NfsV4Fattr DecodeFattr(XdrReader reader) => DecodeAttributes(reader, FileAttributes);

    /// <summary>Decode the understood fattr4 subset in attribute-number order, gated by the returned bitmap.</summary>
    private static NfsV4Fattr DecodeAttributes(XdrReader reader, NfsV4Bitmap requested)
    {
        var bitmap = NfsV4Bitmap.Decode(reader);
        var allowed = requested.Masks;
        var words = bitmap.Masks;
        for (var i = 0; i < words.Length; i++)
            if ((words[i] & ~allowed.ElementAtOrDefault(i)) != 0)
                throw new NfsException("Unexpected NFSv4 attribute in reply bitmap.");
        var attrReader = new XdrReader(reader.Opaque());
        var attr = new NfsV4Fattr
        {
            ReturnedAttributeMask = words.ElementAtOrDefault(0) | ((ulong)words.ElementAtOrDefault(1) << 32)
        };

        if (bitmap.HasAttr(NfsV4Attr.Type))
            attr = attr with { Type = (NfsV4FType)attrReader.UInt() };
        if (bitmap.HasAttr(NfsV4Attr.Size))
            attr = attr with { Size = attrReader.ULong() };
        if (bitmap.HasAttr(NfsV4Attr.Fileid))
            attr = attr with { Fileid = attrReader.ULong() };
        if (bitmap.HasAttr(NfsV4Attr.Maxread))
            attr = attr with { Maxread = attrReader.ULong() };
        if (bitmap.HasAttr(NfsV4Attr.Maxwrite))
            attr = attr with { Maxwrite = attrReader.ULong() };
        if (bitmap.HasAttr(NfsV4Attr.Mode))
            attr = attr with { Mode = attrReader.UInt() };
        if (bitmap.HasAttr(NfsV4Attr.Numinlinks))
            attr = attr with { Numinlinks = attrReader.UInt() };
        if (bitmap.HasAttr(NfsV4Attr.Owner))
            attr = attr with { Owner = attrReader.Str() };
        if (bitmap.HasAttr(NfsV4Attr.OwnerGroup))
            attr = attr with { OwnerGroup = attrReader.Str() };
        if (bitmap.HasAttr(NfsV4Attr.TimeAccess))
            attr = attr with { TimeAccess = DecodeNfsTime(attrReader) };
        if (bitmap.HasAttr(NfsV4Attr.TimeModify))
            attr = attr with { TimeModify = DecodeNfsTime(attrReader) };

        if (attrReader.Remaining != 0)
            throw new NfsException("Unexpected trailing NFSv4 attribute data.");
        return attr;
    }

    private static DateTime DecodeNfsTime(XdrReader reader)
    {
        // RFC 7530 nfstime4 is signed seconds followed by unsigned nanoseconds.
        var seconds = unchecked((long)reader.ULong());
        var nanoseconds = reader.UInt();
        if (nanoseconds >= 1_000_000_000)
            throw new NfsException("Invalid NFSv4 timestamp nanoseconds.");
        if (seconds is < -62135596800 or > 253402300799)
            throw new NfsException("NFSv4 timestamp is outside the DateTime range.");
        return DateTimeOffset.FromUnixTimeSeconds(seconds).UtcDateTime.AddTicks(nanoseconds / 100);
    }

    // --- Connection Infrastructure ---

    /// <summary>Ask the portmapper for the NFSv4 TCP port; falls back to 2049 when unmapped.</summary>
    private async Task<int> DiscoverNfsPortAsync(CancellationToken ct)
    {
        // One timeout covers the dedicated connection and its GETPORT exchange.
        using var timeout = CreateCallTimeout(ct, out var token);
        try
        {
            await using var pm = await OpenAsync(_options.PortmapPort, token);
            var writer = new XdrWriter();
            writer.UInt(ProgNfs);
            writer.UInt(4);
            writer.UInt(IpprotoTcp);
            writer.UInt(0);
            var reader = await CallRawAsync(pm, ProgPortmap, 2, 3, writer.ToArray(), token);
            var port = (int)reader.UInt();
            if (port is < 0 or > 65535)
                throw new NfsException("Invalid NFSv4 TCP port in GETPORT reply.");
            // Zero means "not registered"; NFSv4 commonly still listens on the well-known port.
            return port > 0 ? port : DefaultNfsPort;
        }
        catch (OperationCanceledException ex) when (!ct.IsCancellationRequested && timeout?.IsCancellationRequested == true)
        {
            throw new NfsException($"NFSv4 portmapper GETPORT timed out after {_options.CommandTimeout}.", ex);
        }
    }

    /// <summary>One raw RPC call on an arbitrary connection (used for portmap lookups, not NFS COMPOUND).</summary>
    private async Task<XdrReader> CallRawAsync(Conn conn, uint prog, uint vers, uint proc, byte[] args, CancellationToken ct)
    {
        // Minimal CALL envelope with AUTH_SYS; no retries because this path is setup-only.
        var xid = unchecked(++_xid);
        var writer = new XdrWriter();
        writer.UInt(xid);
        writer.UInt(0);
        writer.UInt(2);
        writer.UInt(prog);
        writer.UInt(vers);
        writer.UInt(proc);
        writer.UInt(1);
        writer.Opaque(_credBody);
        writer.UInt(0);
        writer.UInt(0);
        writer.Raw(args);

        await SendRecordAsync(conn.Stream, writer.ToArray(), ct);
        var reply = await RpcRecordStream.ReceiveAsync(conn.Stream, ct);

        return RpcReplyParser.Decode(reply, xid).Body;
    }

    private Conn RequireNfs() => _nfs ?? throw new NfsException("NFS connection is not established.");

    private async Task<Conn> OpenAsync(int port, CancellationToken ct)
    {
        var socket = new Socket(_ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await socket.ConnectAsync(_ip, port, ct);
            if (_options.TcpNoDelay) socket.NoDelay = true;
            return new Conn(socket);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private CancellationTokenSource? CreateCallTimeout(CancellationToken outer, out CancellationToken token)
    {
        if (_options.CommandTimeout <= TimeSpan.Zero)
        {
            token = outer;
            return null;
        }
        var cts = CancellationTokenSource.CreateLinkedTokenSource(outer);
        cts.CancelAfter(_options.CommandTimeout);
        token = cts.Token;
        return cts;
    }

    /// <summary>Send one RPC record with the RFC 5531 record-marking header (last-fragment bit set).</summary>
    private static async Task SendRecordAsync(Stream stream, byte[] message, CancellationToken ct)
    {
        var header = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(header, 0x8000_0000u | (uint)message.Length);
        await stream.WriteAsync(header, ct);
        await stream.WriteAsync(message, ct);
        await stream.FlushAsync(ct);
    }

    /// <summary>Throw unless the overall status and every per-operation status is OK.</summary>
    private static void EnsureCompoundOk(NfsV4CompoundResponse resp, string operation)
    {
        for (var i = 0; i < resp.Results.Count; i++)
        {
            var result = resp.Results[i];
            if (result.Status != NfsV4Status.Ok)
                throw new NfsException($"{operation} op[{i}] {result.Op} failed (nfsstat4={NfsV4Status.Describe(result.Status)}).", result.Status);
        }
        if (resp.Status != NfsV4Status.Ok)
            throw new NfsException($"{operation} failed (nfsstat4={NfsV4Status.Describe(resp.Status)}).", resp.Status);
    }

    private static byte[] BuildAuthSysBody(NfsClientOptions options)
    {
        string machine;
        try { machine = Dns.GetHostName(); } catch { machine = "nfs-sharp"; }
        return RpcAuthSys.Encode(0, machine, options.UserId, options.GroupId, options.AuxiliaryGroups);
    }

    private static async Task<IPAddress> ResolveAddressAsync(string server, CancellationToken ct)
    {
        if (IPAddress.TryParse(server, out var direct))
            return direct;
        var addresses = await Dns.GetHostAddressesAsync(server, ct);
        return addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
               ?? addresses.FirstOrDefault()
               ?? throw new NfsException($"Unable to resolve NFS server: {server}");
    }

    private static bool IsInvalidComponent(string name) =>
        string.IsNullOrEmpty(name) || name is "." or ".." || name.Contains('/') || name.Contains('\0');

    private static void ValidateName(string name)
    {
        if (IsInvalidComponent(name) || name.Contains('\\'))
            throw new NfsException("Expected a single NFSv4 path component.");
    }

    /// <summary>Split a path into components; rejects ".." so paths stay below the pseudo-root.</summary>
    private static IEnumerable<string> SplitPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || path is "." or "/")
            yield break;
        foreach (var part in path.Replace('\\', '/').Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (part == ".") continue;
            if (part == "..") throw new NfsException("Parent path traversal is not allowed.");
            ValidateName(part);
            yield return part;
        }
    }

    private async ValueTask DisconnectAsync()
    {
        if (Interlocked.Exchange(ref _nfs, null) is { } connection)
            await connection.DisposeAsync();
    }

    /// <inheritdoc />
    public ValueTask DisposeAsync() => _minorVersion != 0 ? DisposeV41Async() : DisconnectAsync();

    private async ValueTask DisconnectV41Async()
    {
        Interlocked.Exchange(ref _v41, null);
        var rpc = Interlocked.Exchange(ref _v41Rpc, null);
        try
        {
            if (rpc is not null) await rpc.DisposeAsync();
        }
        finally
        {
            await DisconnectAsync();
        }
    }

    private ValueTask RetireConnectionAsync() => _minorVersion != 0 ? DisconnectV41Async() : DisconnectAsync();

    private async ValueTask DisposeV41Async()
    {
        if (Interlocked.Exchange(ref _disposingV41, 1) != 0)
            return;
        if (!_rpcLock.Wait(0))
        {
            // Disposal must not wait indefinitely behind a running command.
            await DisconnectV41Async();
            return;
        }
        try
        {
            if (_v41 is { IsRetired: false } session)
            {
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                try { await session.CloseAsync(deadline.Token); }
                catch (Exception ex) when (ex is NfsException or IOException or SocketException or OperationCanceledException)
                {
                    _logger?.LogDebug("NFSv4.{Minor} session cleanup did not complete before closing the connection.", _minorVersion);
                }
            }
        }
        finally
        {
            try { await DisconnectV41Async(); }
            finally { _rpcLock.Release(); }
        }
    }

    private sealed class Conn(Socket socket) : IAsyncDisposable
    {
        public NetworkStream Stream { get; } = new(socket, ownsSocket: false);
        public async ValueTask DisposeAsync()
        {
            // Always release the socket even if the stream reports a close failure.
            try { await Stream.DisposeAsync(); }
            finally { socket.Dispose(); }
        }
    }
}
// ReSharper restore UnusedMember.Global
