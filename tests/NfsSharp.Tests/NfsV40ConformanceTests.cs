using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

// The peer uses RFC 7531 numbers, not the constants under test. It checks whole
// requests, including the suffix that the server must skip after a failed op.
public sealed class NfsV40ConformanceTests
{
    private delegate void Exchange(XdrReader request, XdrWriter response);
    private sealed record Op(uint Code, Action<XdrReader>? Args = null, Action<XdrWriter>? Result = null, uint Error = 0);
    private sealed record PeerSession(Exchange[] Replies, Exchange? NoReply = null, bool ExpectClientClose = false);

    private static Exchange Call(string tag, params Op[] operations) => (r, w) =>
    {
        Assert.Equal(tag, r.Str());
        Assert.Equal(0u, r.UInt()); // minor version
        Assert.Equal((uint)operations.Length, r.UInt());
        foreach (var op in operations)
        {
            Assert.Equal(op.Code, r.UInt());
            op.Args?.Invoke(r);
        }
        var failure = Array.FindIndex(operations, op => op.Error != 0);
        var count = failure == -1 ? operations.Length : failure + 1;
        w.UInt(failure == -1 ? 0 : operations[failure].Error);
        w.Str(tag);
        w.UInt((uint)count);
        foreach (var op in operations.Take(count))
        {
            w.UInt(op.Code);
            w.UInt(op.Error);
            op.Result?.Invoke(w);
        }
    };

    private static Exchange SetId(uint error = 0) => Call("setclientid", new Op(35, r =>
    {
        r.FixedBytes(8);
        Assert.NotEmpty(r.Opaque(1024));
        Assert.Equal(0u, r.UInt());
        Assert.Empty(r.Str());
        Assert.Empty(r.Str());
        Assert.Equal(0u, r.UInt());
    }, w =>
    {
        if (error == 10017) { w.Str("tcp"); w.Str("127.0.0.1.8.1"); }
        else { w.ULong(42); w.ULong(77); }
    }, error));

    private static Exchange ConfirmId(uint error = 0) => Call("setclientid-confirm", new Op(36, r =>
    {
        Assert.Equal(42UL, r.ULong());
        Assert.Equal(77UL, r.ULong()); // the server's confirmation verifier
    }, Error: error));

    private static Task Session(Func<NfsV4Client, CancellationToken, Task> exercise, params Exchange[] script) =>
        Run(async (options, ct) =>
        {
            await using var client = await NfsV4Client.ConnectAsync("127.0.0.1", 0, options, ct);
            await exercise(client, ct);
        }, [SetId(), ConfirmId(), .. script]);

    private static Task Run(Func<NfsClientOptions, CancellationToken, Task> exercise, params Exchange[] script) =>
        RunSessions(exercise, new PeerSession(script));

    private static async Task RunSessions(Func<NfsClientOptions, CancellationToken, Task> exercise, params PeerSession[] sessions)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var ct = timeout.Token;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        await Task.WhenAll(ServeAsync(), exercise(new NfsClientOptions { PortmapPort = port }, ct));

        async Task ServeAsync()
        {
            foreach (var session in sessions)
            {
                using (var pm = await listener.AcceptTcpClientAsync(ct))
                {
                    await Reply(pm.GetStream(), 100000, 2, 3, (r, w) =>
                    {
                        Assert.Equal(100003u, r.UInt());
                        Assert.Equal(4u, r.UInt());
                        Assert.Equal(6u, r.UInt());
                        Assert.Equal(0u, r.UInt());
                        w.UInt((uint)port);
                    });
                }
                using var peer = await listener.AcceptTcpClientAsync(ct);
                var stream = peer.GetStream();
                foreach (var step in session.Replies)
                    await Reply(stream, 100003, 4, 1, step);
                if (session.NoReply is { } last)
                    await Reply(stream, 100003, 4, 1, last, sendResponse: false);
                if (session.ExpectClientClose)
                    Assert.Equal(0, await stream.ReadAsync(new byte[1], ct));
            }
        }

        async Task Reply(NetworkStream stream, uint program, uint version, uint procedure, Exchange step,
            bool sendResponse = true)
        {
            var request = new XdrReader(await RpcRecordStream.ReceiveAsync(stream, ct));
            var xid = request.UInt();
            Assert.Equal(0u, request.UInt());
            Assert.Equal(2u, request.UInt());
            Assert.Equal(program, request.UInt());
            Assert.Equal(version, request.UInt());
            Assert.Equal(procedure, request.UInt());
            Assert.Equal(1u, request.UInt()); // AUTH_SYS
            request.SkipOpaque();
            Assert.Equal(0u, request.UInt());
            Assert.Empty(request.Opaque());
            var reply = new XdrWriter();
            reply.UInt(xid);
            reply.UInt(1);
            reply.UInt(0);
            reply.UInt(0);
            reply.UInt(0);
            reply.UInt(0);
            step(request, reply);
            Assert.Equal(0, request.Remaining);
            if (!sendResponse) return;
            var body = reply.ToArray();
            var marker = new byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(marker, 0x80000000u | (uint)body.Length);
            await stream.WriteAsync(marker, ct);
            await stream.WriteAsync(body, ct);
        }
    }

    private static readonly Op Root = new(24);
    private static readonly Op Export = new(15, r => Assert.Equal("export", r.Str()));
    private static readonly Op Leaf = new(15, r => Assert.Equal("file", r.Str()));
    private static readonly Op GetFh = new(10, Result: w => w.Opaque([3, 4, 5]));
    private static readonly Op PutFh = new(22, r => Assert.Equal(new byte[] { 3, 4, 5 }, r.Opaque()));
    private static Exchange ReadHandle(ulong offset, uint count, byte[] bytes, bool eof) =>
        Call("read", PutFh, new(25, r =>
        {
            Assert.Equal(new byte[16], r.FixedBytes(16));
            Assert.Equal(offset, r.ULong());
            Assert.Equal(count, r.UInt());
        }, w => { w.Bool(eof); w.Opaque(bytes); }));

    [Fact]
    public Task BoundedReadUsesOneHandleAndContinuesShortNonEofResults() => Session(async (client, ct) =>
    {
        Assert.Equal(new byte[] { 1, 2, 3 }, await client.ReadBoundedAsync("/export/file", 17, 8, 4, ct));
    }, Call("get-filehandle", Root, Export, Leaf, GetFh),
        ReadHandle(17, 4, [1], false), ReadHandle(18, 4, [2, 3], true));

    [Fact]
    public Task BoundedReadStopsAtByteLimitWithoutAnotherRequest() => Session(async (client, ct) =>
    {
        Assert.Equal(new byte[] { 1, 2, 3 }, await client.ReadBoundedAsync("/export/file", 0, 3, 2, ct));
    }, Call("get-filehandle", Root, Export, Leaf, GetFh),
        ReadHandle(0, 2, [1, 2], false), ReadHandle(2, 1, [3], false));

    [Fact]
    public Task BoundedReadRejectsZeroProgressWithoutRetry() => Session(async (client, ct) =>
    {
        var ex = await Assert.ThrowsAsync<NfsException>(() => client.ReadBoundedAsync("/export/file", 0, 2, 2, ct));
        Assert.Contains("no progress", ex.Message);
    }, Call("get-filehandle", Root, Export, Leaf, GetFh), ReadHandle(0, 2, [], false));

    private static void Change(XdrWriter w) { w.Bool(true); w.ULong(10); w.ULong(11); }
    private static void FileMask(XdrReader r) =>
        Assert.Equal([0x12u, 0x20803au], NfsV4Bitmap.Decode(r).Masks);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public Task ClientRegistrationErrorsPreserveTheFailingStatus(bool first) => Run(async (options, ct) =>
    {
        var ex = await Assert.ThrowsAsync<NfsException>(() => NfsV4Client.ConnectAsync("127.0.0.1", 0, options, ct));
        Assert.Equal(first ? 10017u : 10022u, ex.Status);
    }, first ? [SetId(10017)] : [SetId(), ConfirmId(10022)]);

    [Theory]
    [InlineData(1000, false)]
    [InlineData(30000, true)]
    [InlineData(0, true)]
    public async Task PortDiscoveryDistinguishesCommandTimeoutFromCallerCancellation(int timeoutMs, bool cancelByCaller)
    {
        using var watchdog = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var caller = CancellationTokenSource.CreateLinkedTokenSource(watchdog.Token);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var options = new NfsClientOptions
        {
            PortmapPort = ((IPEndPoint)listener.LocalEndpoint).Port,
            CommandTimeout = TimeSpan.FromMilliseconds(timeoutMs)
        };
        var requestReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        async Task ConnectAsync()
        {
            await using var client = await NfsV4Client.ConnectAsync("127.0.0.1", 0, options, caller.Token);
        }

        var connection = ConnectAsync();
        await Task.WhenAll(ObservePortmapperAsync(), CheckResultAsync());
        Assert.False(listener.Pending());

        async Task ObservePortmapperAsync()
        {
            using var peer = await listener.AcceptTcpClientAsync(watchdog.Token);
            var stream = peer.GetStream();
            var request = new XdrReader(await RpcRecordStream.ReceiveAsync(stream, watchdog.Token));
            request.UInt(); // XID
            Assert.Equal(0u, request.UInt()); // CALL
            Assert.Equal(2u, request.UInt()); // RPC version
            Assert.Equal(100000u, request.UInt()); // portmapper
            Assert.Equal(2u, request.UInt());
            Assert.Equal(3u, request.UInt()); // GETPORT
            Assert.Equal(1u, request.UInt()); // AUTH_SYS
            request.SkipOpaque();
            Assert.Equal(0u, request.UInt()); // AUTH_NONE verifier
            Assert.Empty(request.Opaque());
            Assert.Equal(100003u, request.UInt()); // NFS
            Assert.Equal(4u, request.UInt());
            Assert.Equal(6u, request.UInt()); // TCP
            Assert.Equal(0u, request.UInt());
            Assert.Equal(0, request.Remaining);
            requestReceived.SetResult();
            // No reply: the portmapper connection must close on timeout or cancellation.
            Assert.Equal(0, await stream.ReadAsync(new byte[1], watchdog.Token));
        }

        async Task CheckResultAsync()
        {
            if (cancelByCaller)
            {
                await requestReceived.Task.WaitAsync(watchdog.Token);
                Assert.False(connection.IsCompleted);
                await caller.CancelAsync();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => connection);
            }
            else
            {
                var error = await Assert.ThrowsAsync<NfsException>(() => connection);
                Assert.Contains("GETPORT timed out", error.Message);
                Assert.IsAssignableFrom<OperationCanceledException>(error.InnerException);
                Assert.Null(error.Status);
            }
        }
    }

    [Theory]
    [InlineData(1u)]
    [InlineData(2u)]
    public async Task SessionVersionsFailBeforePortDiscovery(uint minor)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        var options = new NfsClientOptions { PortmapPort = port };
        var error = await Assert.ThrowsAsync<NfsException>(() =>
            NfsV4Client.ConnectAsync("127.0.0.1", minor, options, timeout.Token));
        Assert.False(listener.Pending());
        Assert.Contains("requires a direct connection", error.Message);
        Assert.Null(error.Status); // local rejection, not a status from a server
    }

    [Theory]
    [InlineData(1u)]
    [InlineData(2u)]
    public Task RawCompoundDoesNotDowngradeAnExplicitSessionVersion(uint minor) => Session(async (client, ct) =>
    {
        var request = new NfsV4CompoundRequest
        {
            Tag = "handle", MinorVersion = minor,
            Operations = [new() { Op = NfsV4Op.PutRootFh }, new() { Op = NfsV4Op.GetFh }]
        };
        var error = await Assert.ThrowsAsync<NfsException>(() => client.CompoundAsync(request, ct));
        Assert.Contains($"NFSv4.{minor} sessions are not supported", error.Message);
        Assert.Equal(minor, request.MinorVersion);
        Assert.Empty(await client.ReadDirAsync("/export", ct));
    }, ResolveExportDirectory(), DirectoryPage());

    [Fact]
    public Task LaterOpcodesCannotBeSentThroughAV40Compound() => Session(async (client, ct) =>
    {
        // Check a non-leading operation. The peer must receive only the final v4.0 call.
        for (uint code = 40; code <= 71; code++) // all v4.1 and v4.2 opcodes
        {
            var request = new NfsV4CompoundRequest
            {
                Operations = [new() { Op = NfsV4Op.PutRootFh }, new() { Op = (NfsV4Op)code }]
            };
            var error = await Assert.ThrowsAsync<NfsException>(() => client.CompoundAsync(request, ct));
            Assert.Contains($"op[1] {(NfsV4Op)code}", error.Message);
            Assert.Null(error.Status);
        }
        Assert.Empty(await client.ReadDirAsync("/export", ct));
    }, ResolveExportDirectory(), DirectoryPage());

    [Fact]
    public Task V42HelpersDoNotReachTheV40Peer() => Session(async (client, ct) =>
    {
        await Assert.ThrowsAsync<NfsException>(() => client.SeekAsync("/file", 0, false, ct));
        await Assert.ThrowsAsync<NfsException>(() => client.AllocateAsync("/file", 0, 1, ct));
        await Assert.ThrowsAsync<NfsException>(() => client.DeallocateAsync("/file", 0, 1, ct));
        await Assert.ThrowsAsync<NfsException>(() => client.CopyAsync("/file", 0, "/other", 0, 1, ct));
        await Assert.ThrowsAsync<NfsException>(() => client.CloneAsync("/file", "/other", ct));
        await Assert.ThrowsAsync<NfsException>(() => client.AccessAsync("/file", NfsAccessMode.Read, ct));
        await Assert.ThrowsAsync<NfsException>(() => client.ReadLinkAsync("/file", ct));
        Assert.Empty(await client.ReadDirAsync("/export", ct));
    }, ResolveExportDirectory(), DirectoryPage());

    [Fact]
    public Task RawCompoundReturnsOrderedResultsWithoutMutatingTheRequest() => Session(async (client, ct) =>
    {
        var request = new NfsV4CompoundRequest
        {
            Tag = "handle", MinorVersion = 0,
            Operations = [new() { Op = NfsV4Op.PutRootFh }, new() { Op = NfsV4Op.GetFh }]
        };
        var response = await client.CompoundAsync(request, ct);
        Assert.Equal(0u, request.MinorVersion);
        Assert.Equal(0u, response.Status);
        Assert.Equal([NfsV4Op.PutRootFh, NfsV4Op.GetFh], response.Results.Select(result => result.Op));
        Assert.Equal(new byte[] { 3, 4, 5 }, response.Results[1].Data!.Opaque());
    }, Call("handle", Root, GetFh));

    [Fact]
    public Task RawCompoundDecodesAccessBeforeASecondResult() => Session(async (client, ct) =>
    {
        var mask = new XdrWriter();
        mask.UInt(3); // Read and lookup.
        var response = await client.CompoundAsync(new()
        {
            Tag = "access-handle",
            Operations = [new() { Op = NfsV4Op.PutRootFh },
                new() { Op = NfsV4Op.Access, Args = mask.ToArray() }, new() { Op = NfsV4Op.GetFh }]
        }, ct);
        Assert.Equal(0u, response.Status);
        var access = response.Results[1].Data!;
        Assert.Equal(3u, access.UInt());
        Assert.Equal(1u, access.UInt());
        Assert.Equal(0, access.Remaining);
        Assert.Equal(new byte[] { 3, 4, 5 }, response.Results[2].Data!.Opaque());
    }, Call("access-handle", Root,
        new(3, r => Assert.Equal(3u, r.UInt()), w => { w.UInt(3); w.UInt(1); }), GetFh));

    [Theory]
    [InlineData(0u)]
    [InlineData(13u)]
    public Task RawSetAttrPreservesTheStatusAndAppliedBitmap(uint status) => Session(async (client, ct) =>
    {
        var arg = new XdrWriter();
        NfsV4StateId.Anonymous.Encode(arg);
        NfsV4Bitmap.Of(NfsV4Attr.Size, NfsV4Attr.Mode).Encode(arg);
        arg.UInt(12);
        arg.ULong(17);
        arg.UInt(384);
        var name = new XdrWriter();
        name.Str("file");
        var response = await client.CompoundAsync(new()
        {
            Tag = "set-attrs",
            Operations = [new() { Op = NfsV4Op.PutRootFh },
                new() { Op = NfsV4Op.Lookup, Args = name.ToArray() },
                new() { Op = NfsV4Op.SetAttr, Args = arg.ToArray() }, new() { Op = NfsV4Op.GetFh }]
        }, ct);
        Assert.Equal(status, response.Status);
        Assert.Equal(status == 0 ? 4 : 3, response.Results.Count);
        var result = response.Results[2];
        Assert.Equal(NfsV4Op.SetAttr, result.Op);
        Assert.Equal(status, result.Status);
        Assert.Equal([status == 0 ? 0x10u : 0u, 0x2u], NfsV4Bitmap.Decode(result.Data!).Masks);
        Assert.Equal(0, result.Data!.Remaining);
        if (status == 0)
            Assert.Equal(new byte[] { 3, 4, 5 }, response.Results[3].Data!.Opaque());
        Assert.Empty(await client.ReadDirAsync("/export", ct));
    }, Call("set-attrs", Root, Leaf,
        new(34, r =>
        {
            Assert.Equal(new byte[16], r.FixedBytes(16));
            Assert.Equal([0x10u, 0x2u], NfsV4Bitmap.Decode(r).Masks);
            Assert.Equal(12u, r.UInt());
            Assert.Equal(17UL, r.ULong());
            Assert.Equal(384u, r.UInt());
        }, w => { w.UInt(2); w.UInt(status == 0 ? 0x10u : 0u); w.UInt(0x2); }, status), GetFh),
        ResolveExportDirectory(), DirectoryPage());

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task UnhandledV40ResultLayoutsAreRejectedBeforeSending(bool final) => Session(async (client, ct) =>
    {
        // OPENATTR is a v4.0 opcode, but this client does not support named attributes.
        var operations = new List<NfsV4Operation> { new() { Op = NfsV4Op.PutRootFh },
            new() { Op = NfsV4Op.OpenAttr, Args = [0, 0, 0, 0] } };
        if (!final) operations.Add(new() { Op = NfsV4Op.GetFh });
        var error = await Assert.ThrowsAsync<NfsException>(() =>
            client.CompoundAsync(new() { Operations = operations }, ct));
        Assert.Contains("op[1] OpenAttr", error.Message);
        Assert.Contains("no supported result layout", error.Message);
        Assert.Null(error.Status);
        Assert.Empty(await client.ReadDirAsync("/export", ct));
    }, ResolveExportDirectory(), DirectoryPage());

    [Fact]
    public Task LookupFailureStopsThePrefixAndANewRequestCanSucceed() => Session(async (client, ct) =>
    {
        var ex = await Assert.ThrowsAsync<NfsException>(() => client.GetAttributesAsync("/export/file", ct));
        Assert.True(ex.IsNotFound);
        Assert.Contains("op[1] Lookup", ex.Message);
        var attr = await client.GetAttributesAsync("/export/file", ct);
        Assert.Equal(64UL, attr.Size);
        Assert.Equal("staff", attr.OwnerGroup);
        Assert.Equal(DateTime.UnixEpoch.AddSeconds(1), attr.TimeAccess);
        Assert.Equal(DateTime.UnixEpoch.AddSeconds(2).AddTicks(3), attr.TimeModify);
        var raw = await client.CompoundAsync(new NfsV4CompoundRequest
        {
            Tag = "raw", Operations = [new() { Op = NfsV4Op.PutRootFh }, new() { Op = NfsV4Op.GetFh }]
        }, ct);
        Assert.Equal(10008u, raw.Status); // NFS4ERR_DELAY
        var failed = Assert.Single(raw.Results);
        Assert.Equal(NfsV4Op.PutRootFh, failed.Op);
        Assert.Equal(raw.Status, failed.Status);
        Assert.Null(failed.Data);
    },
    Call("getattr", Root, Export with { Error = 2 }, Leaf, new(9, FileMask)),
    Call("getattr", Root, Export, Leaf, new(9, FileMask, w =>
    {
        w.UInt(2); w.UInt(0x12); w.UInt(0x20803a);
        var a = new XdrWriter();
        a.UInt(1); a.ULong(64); a.UInt(420); a.UInt(1); a.Str("user"); a.Str("staff");
        a.ULong(1); a.UInt(0); a.ULong(2); a.UInt(300);
        w.Opaque(a.ToArray());
    })),
    Call("raw", Root with { Error = 10008 }, GetFh));

    [Fact]
    public Task GetAttributesCarriesTheReturnedMaskEvenForZeroValues() => Session(async (client, ct) =>
    {
        var absent = await client.GetAttributesAsync("/", ct);
        var zero = await client.GetAttributesAsync("/", ct);
        var nonzero = await client.GetAttributesAsync("/", ct);

        Assert.Equal(0UL, absent.Size);
        Assert.False(absent.HasAttribute(NfsV4Attr.Size));
        Assert.Equal(0UL, zero.Size);
        Assert.True(zero.HasAttribute(NfsV4Attr.Size));
        Assert.Equal(64UL, nonzero.Size);
        Assert.True(nonzero.HasAttribute(NfsV4Attr.Size));

        foreach (var attrs in new[] { absent, zero, nonzero })
        {
            Assert.Equal(0u, attrs.Mode);
            Assert.True(attrs.HasAttribute(NfsV4Attr.Mode));
            Assert.False(attrs.HasAttribute(NfsV4Attr.Owner));
            Assert.False(attrs.HasAttribute(68)); // Must not wrap to the Size bit.
            Assert.Null(attrs.SupportedAttrs);
        }

        Assert.True((zero with { Size = 15 }).HasAttribute(NfsV4Attr.Size));
        Assert.False(new NfsV4Fattr { Size = 15 }.HasAttribute(NfsV4Attr.Size));
    }, AttributeReply(null), AttributeReply(0), AttributeReply(64));

    [Fact]
    public Task FileSystemIoLimitsPreserveWidthAndDistinguishOmittedValuesFromZero() => Session(async (client, ct) =>
    {
        const string path = "/export/file";
        Assert.Equal(new NfsV4IoLimits(0x100000011UL, 0x8000000000000022UL),
            await client.GetFileSystemIoLimitsAsync(path, ct));
        Assert.Equal(new NfsV4IoLimits(0, null), await client.GetFileSystemIoLimitsAsync(path, ct));
        Assert.Equal(new NfsV4IoLimits(null, 0), await client.GetFileSystemIoLimitsAsync(path, ct));
        Assert.Equal(new NfsV4IoLimits(null, null), await client.GetFileSystemIoLimitsAsync(path, ct));

        // The ordinary metadata and directory operations still send their original masks.
        var attributes = await client.GetAttributesAsync("/", ct);
        Assert.Equal(19UL, attributes.Size);
        Assert.False(attributes.HasAttribute(30));
        Assert.False(attributes.HasAttribute(31));
        Assert.Empty(await client.ReadDirAsync("/export", ct));
    },
    IoLimitsReply(0xC0000000, "00000001000000118000000000000022"),
    IoLimitsReply(0x40000000, "0000000000000000"),
    IoLimitsReply(0x80000000, "0000000000000000"),
    IoLimitsReply(null, ""),
    AttributeReply(19), ResolveExportDirectory(), DirectoryPage());

    [Theory]
    [InlineData(0x20000000u, "0000000000000011")] // Unrequested bit 29.
    [InlineData(0x40000000u, "00000001")] // Fewer than eight bytes for bit 30.
    [InlineData(0x80000000u, "000000000000000100000002")] // Extra bytes after bit 31.
    public Task FileSystemIoLimitsRejectUnexpectedAttributeBitsOrValueLengths(uint mask, string values) =>
        Session(async (client, ct) =>
        {
            await Assert.ThrowsAsync<NfsException>(() => client.GetFileSystemIoLimitsAsync("/export/file", ct));
        }, IoLimitsReply(mask, values));

    [Fact]
    public Task FileSystemIoLimitsReportAccessDeniedInsteadOfMissingValues() => Session(async (client, ct) =>
    {
        var denied = await Assert.ThrowsAsync<NfsException>(() => client.GetFileSystemIoLimitsAsync("/export/file", ct));
        Assert.Equal(13u, denied.Status);
        Assert.Contains("GetAttr", denied.Message);
        Assert.Equal(new NfsV4IoLimits(null, null), await client.GetFileSystemIoLimitsAsync("/export/file", ct));
    }, Call("get-io-limits", Root, Export, Leaf, new(9, IoLimitsRequest, Error: 13)), IoLimitsReply(null, ""));

    private static void IoLimitsRequest(XdrReader r)
    {
        Assert.Equal(1u, r.UInt());
        Assert.Equal(0xC0000000u, r.UInt()); // MAXREAD (30), MAXWRITE (31).
    }

    private static Exchange IoLimitsReply(uint? mask, string values) =>
        Call("get-io-limits", Root, Export, Leaf, new(9, IoLimitsRequest, w =>
        {
            w.UInt(mask.HasValue ? 1u : 0u);
            if (mask is uint word) w.UInt(word);
            w.Opaque(Convert.FromHexString(values));
        }));

    private static Exchange AttributeReply(ulong? size) =>
        Call("getattr", Root, new(9, FileMask, w =>
        {
            w.UInt(2);
            w.UInt(size.HasValue ? 0x10u : 0u); // Size, bit 4.
            w.UInt(0x2u); // Mode, bit 33.
            var a = new XdrWriter();
            if (size.HasValue) a.ULong(size.Value);
            a.UInt(0);
            w.Opaque(a.ToArray());
        }));

    [Fact]
    public Task DirectoryEntriesCarryTheirOwnReturnedAttributeMask() => Session(async (client, ct) =>
    {
        var entries = await client.ReadDirAsync("/export", ct);
        Assert.Equal(["absent", "zero", "nonzero"], entries.Select(entry => entry.Name));
        var attrs = entries.Select(entry => Assert.IsType<NfsV4Fattr>(entry.Attributes)).ToArray();
        Assert.Equal([0UL, 0UL, 51UL], attrs.Select(a => a.Fileid));
        Assert.Equal([false, true, true], attrs.Select(a => a.HasAttribute(NfsV4Attr.Fileid)));
        Assert.All(attrs, a =>
        {
            Assert.Equal(NfsV4FType.Reg, a.Type);
            Assert.True(a.HasAttribute(NfsV4Attr.Type));
            Assert.False(a.HasAttribute(NfsV4Attr.Size));
        });
    }, ResolveExportDirectory(), Call("readdir", PutFh, new(26, Page(0, 0), w =>
    {
        w.ULong(27);
        Entry(3, "absent", null);
        Entry(4, "zero", 0);
        Entry(5, "nonzero", 51);
        w.Bool(false);
        w.Bool(true);

        void Entry(ulong cookie, string name, ulong? fileid)
        {
            w.Bool(true);
            w.ULong(cookie);
            w.Str(name);
            w.UInt(1);
            w.UInt(fileid.HasValue ? 0x100002u : 0x2u); // File ID, bit 20; type, bit 1.
            var a = new XdrWriter();
            a.UInt(1);
            if (fileid.HasValue) a.ULong(fileid.Value);
            w.Opaque(a.ToArray());
        }
    })));

    private const ulong DirectoryCookie = 0x52A1_0000_0000_0041UL;

    [Fact]
    public Task DirectoryPagesCarryTheVerifierAndDirectoryHandle() => Session(async (client, ct) =>
    {
        var entries = await client.ReadDirAsync("/export", ct);
        var entry = Assert.Single(entries);
        Assert.Equal(51UL, entry.Attributes!.Fileid);
        Assert.Equal("file", entry.Name);
        Assert.Equal(DirectoryCookie, entry.Cookie);
    },
    ResolveExportDirectory(), FirstDirectoryPage(),
    Call("readdir", PutFh, new(26, Page(DirectoryCookie, 27), w => { w.ULong(27); w.Bool(false); w.Bool(true); })));

    [Fact]
    public Task StaleDirectoryHandleFailsTheWholeListingButNotTheConnection() => Session(async (client, ct) =>
    {
        var failure = await Assert.ThrowsAsync<NfsException>(() => client.ReadDirAsync("/export", ct));
        Assert.Equal(70u, failure.Status); // NFS4ERR_STALE
        Assert.Contains("op[0] Putfh", failure.Message);
        Assert.Equal("fresh", Assert.Single(await client.ReadDirAsync("/export", ct)).Name);
    }, ResolveExportDirectory(), FirstDirectoryPage(), Call("readdir", PutFh with { Error = 70 }, new(26, Page(DirectoryCookie, 27))),
        ResolveExportDirectory(), DirectoryPage("fresh"));

    [Fact]
    public Task MissingDirectoryHandleFailsBeforeReadingAPage() => Session(async (client, ct) =>
    {
        var failure = await Assert.ThrowsAsync<NfsException>(() => client.ReadDirAsync("/export", ct));
        Assert.True(failure.IsNotFound);
        Assert.Contains("op[1] Lookup", failure.Message);
        Assert.Empty(await client.ReadDirAsync("/export", ct));
    }, Call("readdir-handle", Root, Export with { Error = 2 }, GetFh), ResolveExportDirectory(), DirectoryPage());

    private static Exchange ResolveExportDirectory() => Call("readdir-handle", Root, Export, GetFh);

    private static Exchange FirstDirectoryPage() =>
        Call("readdir", PutFh, new(26, Page(0, 0), w =>
        {
            w.ULong(27); w.Bool(true); w.ULong(DirectoryCookie); w.Str("file");
            w.UInt(1); w.UInt(0x100002); w.UInt(12); w.UInt(1); w.ULong(51);
            w.Bool(false); w.Bool(false);
        }));

    [Fact]
    public Task ReadDirPreservesLiteralBackslashesAndFollowingEntries() => Session(async (client, ct) =>
    {
        var entries = await client.ReadDirAsync("/export", ct);
        Assert.Equal([@"a\b", "next"], entries.Select(entry => entry.Name));
    }, ResolveExportDirectory(), DirectoryPage(@"a\b", "next"));

    [Theory]
    [InlineData("")]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("a/b")]
    [InlineData("a\0b")]
    public Task ReadDirRejectsInvalidReturnedComponents(string name) => Session(async (client, ct) =>
    {
        await Assert.ThrowsAsync<NfsException>(() => client.ReadDirAsync("/export", ct));
    }, ResolveExportDirectory(), DirectoryPage(name));

    private static Exchange DirectoryPage(params string[] names) =>
        Call("readdir", PutFh, new(26, Page(0, 0), w =>
        {
            w.ULong(27);
            ulong cookie = 3;
            foreach (var name in names)
            {
                w.Bool(true); w.ULong(++cookie); w.Str(name);
                w.UInt(0); w.UInt(0); // Empty attribute bitmap and values.
            }
            w.Bool(false); w.Bool(true);
        }));

    private static Action<XdrReader> Page(ulong cookie, ulong verifier) => r =>
    {
        Assert.Equal(cookie, r.ULong());
        Assert.Equal(verifier, r.ULong());
        Assert.Equal(16384u, r.UInt());
        Assert.Equal(32768u, r.UInt());
        Assert.Equal([0x100002u], NfsV4Bitmap.Decode(r).Masks);
    };

    [Theory]
    [InlineData(0u)]
    [InlineData(13u)]
    public Task NamespaceAndAnonymousIoReportPerOperationResults(uint error) => Session(async (client, ct) =>
    {
        async Task Check(Func<Task> call)
        {
            if (error == 0) await call();
            else Assert.Equal(error, (await Assert.ThrowsAsync<NfsException>(call)).Status);
        }
        await Check(() => client.CreateAsync("/export", "dir", NfsV4FType.Dir, new() { Mode = 493 }, ct));
        await Check(() => client.RenameAsync("/export", "a", "/export/dir", "b", ct));
        await Check(() => client.RemoveAsync("/export", "dir", ct));
        await Check(async () => Assert.Equal([1u], await client.SecInfoAsync("/export/file", ct)));
        await Check(async () => Assert.Equal(new byte[] { 6 }, await client.ReadAsync("/export/file", 12, 3, ct)));
        await Check(async () => Assert.Equal(2, await client.WriteAsync("/export/file", 12, Payload, NfsWriteStableHow.FileSync, ct)));
    },
    Call("create", Root, Export, new(6, r =>
    {
        Assert.Equal(2u, r.UInt());
        Assert.Equal("dir", r.Str());
        Assert.Equal([0u, 2u], NfsV4Bitmap.Decode(r).Masks);
        Assert.Equal(4u, r.UInt());
        Assert.Equal(493u, r.UInt());
    }, error == 0 ? w => { Change(w); w.UInt(0); } : null, error)),
    Rename(error),
    Call("remove", Root, Export, new(28, r => Assert.Equal("dir", r.Str()), error == 0 ? Change : null, error)),
    Call("secinfo", Root, Export, new(33, r => Assert.Equal("file", r.Str()),
        error == 0 ? w => { w.UInt(1); w.UInt(1); } : null, error)),
    Call("read", Root, Export, Leaf, new(25, r =>
    {
        Assert.Equal(new byte[16], r.FixedBytes(16));
        Assert.Equal(12UL, r.ULong());
        Assert.Equal(3u, r.UInt());
    }, error == 0 ? w => { w.Bool(true); w.Opaque([6]); } : null, error)),
    Call("write", Root, Export, Leaf, Write(new byte[16], error)));

    [Fact]
    public Task SaveFhFailureStopsRenameBeforeTheTargetLookup() => Session(async (client, ct) =>
    {
        var failure = await Assert.ThrowsAsync<NfsException>(() =>
            client.RenameAsync("/export", "a", "/export/dir", "b", ct));
        Assert.Equal(10018u, failure.Status); // NFS4ERR_RESOURCE
        Assert.Contains("op[2] SaveFh", failure.Message);
        Assert.Equal("a", Assert.Single(await client.ReadDirAsync("/export", ct)).Name);
    }, Rename(saveError: 10018), ResolveExportDirectory(), DirectoryPage("a"));

    private static Exchange Rename(uint error = 0, uint saveError = 0) =>
        Call("rename", Root, Export, new(32, Error: saveError), Root, Export, new(15, r => Assert.Equal("dir", r.Str())),
            new(29, r => { Assert.Equal("a", r.Str()); Assert.Equal("b", r.Str()); },
                error == 0 ? w => { Change(w); Change(w); } : null, error));

    private static readonly byte[] Payload = [6, 7];
    private static readonly byte[] Initial = Enumerable.Repeat((byte)2, 16).ToArray();
    private static readonly byte[] Confirmed = Enumerable.Repeat((byte)3, 16).ToArray();

    private static Op Write(byte[] state, uint error) => new(38, r =>
    {
        Assert.Equal(state, r.FixedBytes(16));
        Assert.Equal(12UL, r.ULong());
        Assert.Equal(2u, r.UInt());
        Assert.Equal(Payload, r.Opaque());
    }, error == 0 ? w => { w.UInt(2); w.UInt(2); w.ULong(11); } : null, error);

    private static Exchange Open(bool create, bool confirm, uint error = 0, uint handleError = 0) =>
        Call("open", Root, Export, new(18, r =>
        {
            Assert.Equal(0u, r.UInt());
            Assert.Equal(2u, r.UInt());
            Assert.Equal(0u, r.UInt());
            Assert.Equal(42UL, r.ULong());
            Assert.Equal("owner-42-0", r.Str());
            Assert.Equal(create, r.Bool());
            if (create)
            {
                Assert.Equal(1u, r.UInt()); // GUARDED4
                Assert.Equal([0u, 2u], NfsV4Bitmap.Decode(r).Masks);
                Assert.Equal(4u, r.UInt());
                Assert.Equal(384u, r.UInt()); // private by default
            }
            Assert.Equal(0u, r.UInt()); // CLAIM_NULL
            Assert.Equal("file", r.Str());
        }, error == 0 ? w =>
        {
            w.FixedBytes(Initial); Change(w); w.UInt(confirm ? 2u : 0u); w.UInt(0); w.UInt(0);
        } : null, error), handleError == 0 ? GetFh : new(10, Error: handleError));

    private static Exchange Close(byte[] state, uint sequence, uint error = 0) =>
        Call("close", PutFh, new(4, r =>
        {
            Assert.Equal(sequence, r.UInt());
            Assert.Equal(state, r.FixedBytes(16));
        }, error == 0 ? w => w.FixedBytes(new byte[16]) : null, error));

    [Fact]
    public Task GuardedOpenCollisionSkipsGetFhAndKeepsTheConnection() => Session(async (client, ct) =>
    {
        var failure = await Assert.ThrowsAsync<NfsException>(() =>
            client.CreateAsync("/export", "file", NfsV4FType.Reg, null, ct));
        Assert.Equal(17u, failure.Status); // NFS4ERR_EXIST
        Assert.Contains("op[2] Open", failure.Message);
        Assert.Equal("file", Assert.Single(await client.ReadDirAsync("/export", ct)).Name);
    }, Open(true, false, error: 17), ResolveExportDirectory(), DirectoryPage("file"));

    [Fact]
    public Task GetFhFailureAfterSuccessfulOpenRetiresTheConnection() => Session(async (client, ct) =>
    {
        var failure = await Assert.ThrowsAsync<NfsException>(() =>
            client.OpenWriteCloseAsync("/export/file", 12, Payload, NfsWriteStableHow.FileSync, ct));
        Assert.Equal(10006u, failure.Status); // NFS4ERR_SERVERFAULT
        Assert.Contains("op[3] GetFh", failure.Message);
        var retired = await Assert.ThrowsAsync<NfsException>(() => client.ReadDirAsync("/export", ct));
        Assert.Contains("not established", retired.Message);
    }, Open(false, false, handleError: 10006));

    [Fact]
    public Task GuardedCreationWithoutConfirmationUsesFirstCloseSequence() =>
        Session((client, ct) => client.CreateAsync("/export", "file", NfsV4FType.Reg, null, ct),
            Open(true, false), Close(Initial, 1));

    [Theory]
    [InlineData("success", 0u)]
    [InlineData("open", 13u)]
    [InlineData("confirm", 10025u)]
    [InlineData("write", 28u)]
    [InlineData("commit", 5u)]
    [InlineData("close", 10026u)]
    public Task OpenStateAndOwnerSequenceAreCarriedThroughCleanup(string failure, uint status)
    {
        var script = new List<Exchange> { Open(false, true, failure == "open" ? status : 0) };
        if (failure != "open")
            script.Add(Call("open-confirm", PutFh, new(20, r =>
            {
                Assert.Equal(Initial, r.FixedBytes(16));
                Assert.Equal(1u, r.UInt());
            }, failure == "confirm" ? null : w => w.FixedBytes(Confirmed), failure == "confirm" ? status : 0)));

        if (failure is not ("open" or "confirm"))
        {
            script.Add(Call("write-commit", PutFh, Write(Confirmed, failure == "write" ? status : 0),
                new(5, r => { Assert.Equal(12UL, r.ULong()); Assert.Equal(2u, r.UInt()); },
                    failure == "commit" ? null : w => w.ULong(11), failure == "commit" ? status : 0)));
            script.Add(Close(Confirmed, 2, failure == "close" ? status : 0));
        }
        return Session(async (client, ct) =>
        {
            Task<int> WriteFile() => client.OpenWriteCloseAsync("/export/file", 12, Payload, NfsWriteStableHow.FileSync, ct);
            if (status == 0) Assert.Equal(2, await WriteFile());
            else Assert.Equal(status, (await Assert.ThrowsAsync<NfsException>(WriteFile)).Status);
        }, script.ToArray());
    }

    [Fact]
    public Task NonTerminalEmptyPageFailsRatherThanLooping() => Session(async (client, ct) =>
    {
        var ex = await Assert.ThrowsAsync<NfsException>(() => client.ReadDirAsync("/export", ct));
        Assert.Contains("progress", ex.Message);
    }, ResolveExportDirectory(), Call("readdir", PutFh, new(26, Page(0, 0),
        w => { w.ULong(0); w.Bool(false); w.Bool(false); })));

    [Theory]
    [InlineData("getattr")]
    [InlineData("readdir")]
    public Task MetadataErrorsAreNotDecodedAsSuccessfulPayloads(string tag) => Session(async (client, ct) =>
    {
        var ex = await Assert.ThrowsAsync<NfsException>(async () =>
        {
            if (tag == "getattr") await client.GetAttributesAsync("/export", ct);
            else await client.ReadDirAsync("/export", ct);
        });
        Assert.Equal(13u, ex.Status);
    }, tag == "getattr" ? [Call(tag, Root, Export, new(9, FileMask, Error: 13))] :
        [ResolveExportDirectory(), Call(tag, PutFh, new(26, Page(0, 0), Error: 13))]);

    [Fact]
    public Task UnsupportedMinorVersionHasNoResultPrefix() => Session(async (client, ct) =>
    {
        var ex = await Assert.ThrowsAsync<NfsException>(() => client.GetAttributesAsync("/", ct));
        Assert.Equal(10021u, ex.Status);
    }, (r, w) =>
    {
        r.ReadRemainingBytes();
        w.UInt(10021); w.Str("getattr"); w.UInt(0);
    });

    [Fact]
    public Task VerifierMismatchIsNotReportedAsACommittedWrite() => Session(async (client, ct) =>
    {
        var ex = await Assert.ThrowsAsync<NfsException>(() =>
            client.OpenWriteCloseAsync("/export/file", 12, Payload, NfsWriteStableHow.FileSync, ct));
        Assert.Contains("verifiers differ", ex.Message);
    }, Open(false, false),
    Call("write-commit", PutFh, Write(Initial, 0),
        new(5, r => { r.ULong(); r.UInt(); }, w => w.ULong(12))),
    Close(Initial, 1));

    [Fact]
    public Task LostWriteReplyRequiresExplicitReconnectionAndIsNotReplayed()
    {
        byte[] contents = [];
        var lostReply = Call("write-commit", PutFh, Write(Initial, 0), new(5, r =>
        {
            Assert.Equal(12UL, r.ULong());
            Assert.Equal(2u, r.UInt());
            contents = Payload;
        }, w => w.ULong(11)));
        var checkWrite = Call("read", Root, Export, Leaf, new(25, r =>
        {
            Assert.Equal(new byte[16], r.FixedBytes(16));
            Assert.Equal(12UL, r.ULong());
            Assert.Equal(2u, r.UInt());
        }, w => { w.Bool(true); w.Opaque(contents); }));

        return RunSessions(async (options, ct) =>
        {
            await using var first = await NfsV4Client.ConnectAsync("127.0.0.1", 0, options, ct);
            var lost = await Assert.ThrowsAsync<NfsException>(() =>
                first.OpenWriteCloseAsync("/export/file", 12, Payload, NfsWriteStableHow.FileSync, ct));
            Assert.Contains("Truncated RPC record", lost.Message);
            Assert.Null(lost.Status); // Neither an NFS reply nor evidence the write did not happen.
            var retired = await Assert.ThrowsAsync<NfsException>(() => first.GetAttributesAsync("/export/file", ct));
            Assert.Contains("not established", retired.Message);

            await using var second = await NfsV4Client.ConnectAsync("127.0.0.1", 0, options, ct);
            Assert.Equal(Payload, await second.ReadAsync("/export/file", 12, 2, ct));
        }, new PeerSession([SetId(), ConfirmId(), Open(false, false)], lostReply),
           new PeerSession([SetId(), ConfirmId(), checkWrite]));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task InterruptingAnInFlightCompoundRetiresItsConnection(bool byCaller)
    {
        var requestReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var noReply = Call("getattr", Root, new(9, FileMask, _ => requestReceived.SetResult()));
        return RunSessions(async (options, ct) =>
        {
            var configured = options with { CommandTimeout = TimeSpan.FromMilliseconds(byCaller ? 30000 : 1000) };
            await using var client = await NfsV4Client.ConnectAsync("127.0.0.1", 0, configured, ct);
            using var caller = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var outstanding = client.GetAttributesAsync("/", caller.Token);
            await requestReceived.Task.WaitAsync(ct);
            if (byCaller)
            {
                await caller.CancelAsync();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => outstanding);
            }
            else
            {
                var timedOut = await Assert.ThrowsAsync<NfsException>(() => outstanding);
                Assert.Contains("timed out", timedOut.Message);
                Assert.IsAssignableFrom<OperationCanceledException>(timedOut.InnerException);
            }
            var retired = await Assert.ThrowsAsync<NfsException>(() => client.GetAttributesAsync("/", ct));
            Assert.Contains("not established", retired.Message);
        }, new PeerSession([SetId(), ConfirmId()], noReply, ExpectClientClose: true));
    }

    [Fact]
    public Task AlreadyCanceledCompoundLeavesTheConnectionUsable() => Session(async (client, ct) =>
    {
        using var caller = new CancellationTokenSource();
        await caller.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.GetAttributesAsync("/", caller.Token));
        Assert.Empty(await client.ReadDirAsync("/export", ct));
    }, ResolveExportDirectory(), DirectoryPage());

    [Theory]
    [InlineData("unexpected")]
    [InlineData("trailing")]
    [InlineData("short")]
    public Task RejectsInconsistentAttributePayloads(string fault) => Session(async (client, ct) =>
    {
        await Assert.ThrowsAsync<NfsException>(() => client.GetAttributesAsync("/", ct));
    }, Call("getattr", Root, new(9, FileMask, w =>
    {
        w.UInt(1);
        w.UInt(fault == "unexpected" ? 1u << 19 : 1u << 4);
        w.Opaque(new byte[fault == "short" ? 4 : fault == "trailing" ? 12 : 8]);
    })));

    [Fact]
    public Task InvalidNamesAndUnsupportedCreationDoNotReachTheServer() => Session(async (client, ct) =>
    {
        await Assert.ThrowsAsync<NfsException>(() => client.GetAttributesAsync("/export/../other", ct));
        await Assert.ThrowsAsync<NfsException>(() => client.RemoveAsync("/export", "a/b", ct));
        await Assert.ThrowsAsync<NfsException>(() => client.RemoveAsync("/export", @"a\b", ct));
        await Assert.ThrowsAsync<NfsException>(() => client.CreateAsync("/export", "file", NfsV4FType.Lnk, null, ct));
        await Assert.ThrowsAsync<NfsException>(() =>
            client.CreateAsync("/export", "file", NfsV4FType.Reg, new() { Uid = 1 }, ct));
        await Assert.ThrowsAsync<NfsException>(() =>
            client.OpenWriteCloseAsync("/", 0, Payload, NfsWriteStableHow.FileSync, ct));
        Assert.Equal([1u], await client.SecInfoAsync("/file", ct));
    }, Call("secinfo", Root, new(33, r => Assert.Equal("file", r.Str()), w => { w.UInt(1); w.UInt(1); })));

    [Theory]
    [InlineData("count")]
    [InlineData("tag")]
    [InlineData("order")]
    [InlineData("status")]
    [InlineData("suffix")]
    [InlineData("truncated")]
    [InlineData("trailing")]
    public Task MalformedCompoundRetiresTheStream(string fault) => Session(async (client, ct) =>
    {
        var ex = await Assert.ThrowsAsync<NfsException>(() => client.GetAttributesAsync("/", ct));
        Assert.NotEmpty(ex.Message);
        var retired = await Assert.ThrowsAsync<NfsException>(() => client.GetAttributesAsync("/", ct));
        Assert.Contains("not established", retired.Message);
    }, (r, w) =>
    {
        r.ReadRemainingBytes();
        w.UInt(fault == "status" ? 13u : 0u);
        w.Str(fault == "tag" ? "other" : "getattr");
        w.UInt(fault == "count" ? 1u : 2u);
        w.UInt(fault == "order" ? 32u : 24u);
        w.UInt(fault == "suffix" ? 2u : 0u);
        w.UInt(9); w.UInt(0);
        w.UInt(0); w.UInt(fault == "truncated" ? 4u : 0u);
        if (fault == "trailing") w.UInt(0);
    });
}
