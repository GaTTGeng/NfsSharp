using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

/// <summary>
/// Architectural seams of the NFSv3 stack in isolation: protocol client vs facade, path resolution,
/// directory-cache coherence, and RPC transport/client/connection behavior (multiplexing, retries, faults).
/// </summary>
public sealed class NfsV3ArchitectureTests
{
    [Fact]
    public async Task ProtocolClient_EncodesLookupAndDecodesReplyWithoutFacade()
    {
        var response = new XdrWriter();
        response.UInt(NfsV3Status.Ok);
        response.Opaque([9, 8, 7]);
        response.Bool(false);
        response.Bool(false);
        var rpc = new RecordingRpcClient(response.ToArray());
        var protocol = new NfsV3ProtocolClient(
            rpc,
            NfsClientOptions.Default,
            new NfsDirectoryCache(NfsClientOptions.Default));

        var result = await protocol.LookupAsync([1, 2, 3], "item", CancellationToken.None);

        Assert.Equal(new byte[] { 9, 8, 7 }, result.Handle);
        Assert.Null(result.Attr);
        Assert.Equal(NfsRpcConstants.ProgNfs, rpc.Program);
        Assert.Equal(NfsRpcConstants.VerNfs, rpc.Version);
        Assert.Equal(NfsRpcConstants.NfsLookup, rpc.Procedure);
        var arguments = new XdrReader(rpc.Arguments);
        Assert.Equal(new byte[] { 1, 2, 3 }, arguments.Opaque());
        Assert.Equal("item", arguments.Str());
        Assert.Equal(0, arguments.Remaining);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ProtocolClient_ExclusiveCreateWritesTheFixedVerifierAndPreservesOptionalHandle(bool includesHandle)
    {
        byte[] reply = includesHandle
            ? Convert.FromHexString("00000000000000010000000309080700000000000000000000000000")
            : Convert.FromHexString("0000000000000000000000000000000000000000");
        var rpc = new RecordingRpcClient(reply);
        var options = NfsClientOptions.Default;
        var protocol = new NfsV3ProtocolClient(rpc, options, new NfsDirectoryCache(options));
        byte[] verifier = [0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe];

        var result = await protocol.CreateFileExclusiveAsync([1, 2, 3], "file", verifier, CancellationToken.None);

        Assert.Equal(1, rpc.Calls);
        Assert.Equal(100003u, rpc.Program);
        Assert.Equal(3u, rpc.Version);
        Assert.Equal(8u, rpc.Procedure);
        Assert.Equal(Convert.FromHexString("00000003010203000000000466696c65000000021032547698badcfe"),
            rpc.Arguments);
        if (includesHandle)
            Assert.Equal(new byte[] { 9, 8, 7 }, result.Handle);
        else
            Assert.Null(result.Handle);
        Assert.Null(result.Attr);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(7)]
    [InlineData(9)]
    public async Task ProtocolClient_ExclusiveCreateRejectsVerifierLengthsWithoutAnRpc(int length)
    {
        var rpc = new RecordingRpcClient([]);
        var options = NfsClientOptions.Default;
        var protocol = new NfsV3ProtocolClient(rpc, options, new NfsDirectoryCache(options));

        var error = await Assert.ThrowsAsync<ArgumentException>(() =>
            protocol.CreateFileExclusiveAsync([1], "file", new byte[length], CancellationToken.None));
        Assert.Equal("createVerifier", error.ParamName);
        Assert.Equal(0, rpc.Calls);
    }

    [Theory]
    [InlineData(17u)] // EXIST
    [InlineData(10004u)] // NOTSUPP
    public async Task ProtocolClient_ExclusiveCreatePreservesServerStatusAndDoesNotFallBack(uint status)
    {
        var reply = new byte[12]; // status and absent pre/post directory WCC.
        BinaryPrimitives.WriteUInt32BigEndian(reply, status);
        var rpc = new RecordingRpcClient(reply);
        var options = NfsClientOptions.Default;
        var protocol = new NfsV3ProtocolClient(rpc, options, new NfsDirectoryCache(options));

        var error = await Assert.ThrowsAsync<NfsException>(() =>
            protocol.CreateFileExclusiveAsync([1], "file", new byte[8], CancellationToken.None));

        Assert.Equal(status, error.Status);
        Assert.Equal(1, rpc.Calls);
    }

    [Fact]
    public async Task PathResolver_ResolvesParentAndRejectsTraversal()
    {
        var observed = new List<string>();
        var resolver = new NfsPathResolver(
            () => [1],
            (parentHandle, childName, _) =>
            {
                observed.Add(childName);
                return Task.FromResult(new NfsLookup([checked((byte)(parentHandle[0] + 1))],
                    new NfsFattr(NfsType.Dir, 0, null)));
            },
            (_, _) => throw new InvalidOperationException());

        var (parent, name) = await resolver.ResolveParentAsync("/one/./two/file", CancellationToken.None);

        Assert.Equal(new[] { "one", "two" }, observed);
        Assert.Equal(new byte[] { 3 }, parent);
        Assert.Equal("file", name);
        Assert.Throws<NfsException>(() => NfsPathResolver.Split("../outside").ToArray());
    }

    [Fact]
    // The cache must hand out clones so callers cannot corrupt stored entries, and must invalidate the parent directory of a mutated path.
    public void DirectoryCache_ClonesResultsAndInvalidatesContainingDirectory()
    {
        var options = NfsClientOptions.Default with
        {
            EnableDirectoryCache = true,
            DirectoryCacheTtl = TimeSpan.FromMinutes(1)
        };
        var cache = new NfsDirectoryCache(options);
        var directory = new byte[] { 1 };
        var child = new byte[] { 2 };
        cache.Store(
            directory,
            [new NfsEntryPlus("child", 1, null, child)],
            cache.CaptureMutationGeneration());

        Assert.True(cache.TryGet(directory, out var first));
        first[0].Handle![0] = 99;
        Assert.True(cache.TryGet(directory, out var second));
        Assert.Equal(2, second[0].Handle![0]);

        cache.InvalidateForMutation(child);
        Assert.False(cache.TryGet(directory, out _));
    }

    [Fact]
    // A readdir that started before a mutation may complete after it; its stale snapshot must not overwrite the invalidated entry.
    public void DirectoryCache_DoesNotPublishReadThatRacedWithMutation()
    {
        var options = NfsClientOptions.Default with { EnableDirectoryCache = true };
        var cache = new NfsDirectoryCache(options);
        var generation = cache.CaptureMutationGeneration();

        cache.Invalidate([1]);
        cache.Store([1], [new NfsEntryPlus("stale", 1, null, [2])], generation);

        Assert.False(cache.TryGet([1], out _));
    }

    [Fact]
    public void DirectoryCache_ExpiryCheckDoesNotRemoveConcurrentRefresh()
    {
        var now = new DateTime(2026, 10, 12, 0, 0, 0, DateTimeKind.Utc);
        var refreshDuringExpiryCheck = false;
        NfsDirectoryCache? cache = null;
        var options = NfsClientOptions.Default with
        {
            EnableDirectoryCache = true,
            DirectoryCacheTtl = TimeSpan.FromMinutes(1)
        };
        byte[] directory = [1];
        // This clock callback deliberately refreshes the cache during expiry evaluation.
        // ReSharper disable AccessToModifiedClosure
        cache = new NfsDirectoryCache(options, () =>
        {
            if (refreshDuringExpiryCheck)
            {
                refreshDuringExpiryCheck = false;
                cache!.Store(directory, [new NfsEntryPlus("fresh", 2, null, [3])], cache.CaptureMutationGeneration());
            }

            return now;
        });
        // ReSharper restore AccessToModifiedClosure
        cache.Store(directory, [new NfsEntryPlus("expired", 1, null, [2])], cache.CaptureMutationGeneration());
        now = now.AddMinutes(2);
        refreshDuringExpiryCheck = true;

        Assert.False(cache.TryGet(directory, out _));
        Assert.True(cache.TryGet(directory, out var refreshed));
        Assert.Equal("fresh", Assert.Single(refreshed).Name);
        Assert.Equal(new byte[] { 3 }, refreshed[0].Handle);
    }

    [Fact]
    public async Task Transport_RecordSeamWritesAndReadsDeterministicFrames()
    {
        var stream = new MemoryStream();
        await RpcTransport.SendRecordAsync(stream, new byte[] { 1, 2, 3 }, CancellationToken.None);
        var frame = stream.ToArray();
        Assert.Equal(0x8000_0003u, BinaryPrimitives.ReadUInt32BigEndian(frame));

        stream.Position = 0;
        Assert.Equal(new byte[] { 1, 2, 3 },
            await RpcTransport.ReceiveRecordAsync(stream, CancellationToken.None));
    }

    [Fact]
    public async Task RpcClient_EncodesEnvelopeAndExposesOnlyProcedurePayload()
    {
        // Scripted MSG_ACCEPTED reply with a single procedure result word (0xCAFE_BABE) after the accept arm.
        var reply = new XdrWriter();
        reply.UInt(1);
        reply.UInt(1);
        reply.UInt(0);
        reply.UInt(0);
        reply.Opaque([]);
        reply.UInt(0);
        reply.UInt(0xCAFE_BABE);
        // maxReadSize=3 forces the reader to reassemble the reply across multiple ReadAsync calls.
        var stream = new ScriptedDuplexStream(Frame(reply.ToArray()), maxReadSize: 3);
        await using var rpc = new RpcClient(stream, NfsClientOptions.Default with { MaxRetries = 0 });

        var body = await rpc.CallAsync(100003, 3, 1, [0x01, 0x02, 0x03, 0x04], CancellationToken.None);

        // CallAsync returns an XdrReader positioned at the procedure payload only; the RPC envelope is consumed.
        Assert.Equal(0xCAFE_BABEu, body.UInt());
        // The outgoing frame is a single last-fragment record: high bit set plus the message length.
        var written = stream.Written;
        Assert.Equal(0x8000_0000u | (uint)(written.Length - 4), BinaryPrimitives.ReadUInt32BigEndian(written));
        // Call envelope fields in wire order: xid, msg_type=CALL, rpcvers, prog, vers, proc, then AUTH_SYS credentials.
        var call = new XdrReader(written[4..]);
        Assert.Equal(1u, call.UInt());
        Assert.Equal(0u, call.UInt());
        Assert.Equal(2u, call.UInt());
        Assert.Equal(100003u, call.UInt());
        Assert.Equal(3u, call.UInt());
        Assert.Equal(1u, call.UInt());
        Assert.Equal(1u, call.UInt());
        _ = call.Opaque();
        Assert.Equal(0u, call.UInt());
        Assert.Empty(call.Opaque());
        Assert.Equal(new byte[] { 1, 2, 3, 4 }, call.FixedBytes(4));
    }

    [Fact]
    public async Task RpcClient_DistinguishesCommandTimeoutFromRequestedCancellation()
    {
        var options = NfsClientOptions.Default with
        {
            CommandTimeout = TimeSpan.FromMilliseconds(20),
            MaxRetries = 0
        };
        await using var timedRpc = new RpcClient(new ScriptedDuplexStream([], stallReads: true), options);
        var timeout = await Assert.ThrowsAsync<NfsException>(
            () => timedRpc.CallAsync(100003, 3, 1, [], CancellationToken.None));
        Assert.Contains("timed out", timeout.Message, StringComparison.OrdinalIgnoreCase);

        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();
        await using var cancelledRpc = new RpcClient(new ScriptedDuplexStream([], stallReads: true), options);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => cancelledRpc.CallAsync(100003, 3, 1, [], cancellation.Token));
    }

    [Fact]
    public async Task RpcClient_DispatchesConcurrentRepliesByXidWhenTheyArriveOutOfOrder()
    {
        var stream = new MultiplexingTestStream(autoReplyAfterTwoRequests: true);
        var options = NfsClientOptions.Default with
        {
            MaxRetries = 0,
            MaxOutstandingRpcCallsPerConnection = 2
        };
        await using var rpc = new RpcClient(stream, options);

        var first = rpc.CallAsync(100003, 3, 1, UIntArgument(101), CancellationToken.None);
        var second = rpc.CallAsync(100003, 3, 1, UIntArgument(202), CancellationToken.None);
        await stream.WaitForRequestsAsync(2);

        Assert.Equal(101u, (await first).UInt());
        Assert.Equal(202u, (await second).UInt());
        Assert.Equal(0, rpc.PendingCallCountForTesting);
        Assert.Equal(2, rpc.PendingCallHighWaterMarkForTesting);
        Assert.True(stream.RepliesWereSentInReverseOrder);
    }

    [Fact]
    public async Task RpcClient_CancellingOnePendingCallDoesNotAffectOtherCallsOrLateReplies()
    {
        var stream = new MultiplexingTestStream(autoReplyAfterTwoRequests: false);
        var options = NfsClientOptions.Default with
        {
            MaxRetries = 0,
            MaxOutstandingRpcCallsPerConnection = 2
        };
        await using var rpc = new RpcClient(stream, options);
        using var cancellation = new CancellationTokenSource();

        var cancelled = rpc.CallAsync(100003, 3, 1, UIntArgument(1), cancellation.Token);
        var survivor = rpc.CallAsync(100003, 3, 1, UIntArgument(2), CancellationToken.None);
        await stream.WaitForRequestsAsync(2);
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelled);

        await stream.ReplyForXidAsync(0xDEAD_BEEFu, 99); // Unknown XID is discarded.
        await stream.ReplyToAsync(2);
        await stream.ReplyToAsync(2); // Duplicate reply is discarded.
        Assert.Equal(2u, (await survivor).UInt());
        await stream.ReplyToAsync(1); // Late XID is discarded after its caller has left.

        var later = rpc.CallAsync(100003, 3, 1, UIntArgument(3), CancellationToken.None);
        await stream.WaitForRequestsAsync(3);
        await stream.ReplyToAsync(3);
        Assert.Equal(3u, (await later).UInt());
        Assert.Equal(0, rpc.PendingCallCountForTesting);
    }

    [Fact]
    public async Task RpcClient_AppliesConfiguredOutstandingCallBound()
    {
        var stream = new MultiplexingTestStream(autoReplyAfterTwoRequests: false);
        var options = NfsClientOptions.Default with
        {
            MaxRetries = 0,
            MaxOutstandingRpcCallsPerConnection = 1
        };
        await using var rpc = new RpcClient(stream, options);

        var first = rpc.CallAsync(100003, 3, 1, UIntArgument(1), CancellationToken.None);
        await stream.WaitForRequestsAsync(1);
        var second = rpc.CallAsync(100003, 3, 1, UIntArgument(2), CancellationToken.None);
        await Task.Delay(20);
        Assert.Equal(1, stream.RequestCount);

        await stream.ReplyToAsync(1);
        Assert.Equal(1u, (await first).UInt());
        await stream.WaitForRequestsAsync(2);
        await stream.ReplyToAsync(2);
        Assert.Equal(2u, (await second).UInt());
    }

    [Fact]
    // The XID counter wraps through int.MinValue; a wrapped XID still held by a pending call must be skipped to avoid reply misrouting.
    public async Task RpcClient_XidWraparoundSkipsAnIdStillPendingOnTheConnection()
    {
        var stream = new MultiplexingTestStream(autoReplyAfterTwoRequests: false);
        await using var rpc = new RpcClient(stream, NfsClientOptions.Default with
        {
            MaxRetries = 0,
            MaxOutstandingRpcCallsPerConnection = 2
        });
        typeof(RpcClient).GetField("_xid", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!
            .SetValue(rpc, -2);

        var first = rpc.CallAsync(100003, 3, 1, UIntArgument(1), CancellationToken.None);
        await stream.WaitForRequestsAsync(1);
        typeof(RpcClient).GetField("_xid", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!
            .SetValue(rpc, -2);
        var second = rpc.CallAsync(100003, 3, 1, UIntArgument(2), CancellationToken.None);
        await stream.WaitForRequestsAsync(2);

        Assert.Equal(new[] { uint.MaxValue, 0u }, stream.RequestXids);
        await stream.ReplyToAsync(1);
        await stream.ReplyToAsync(2);
        Assert.Equal(1u, (await first).UInt());
        Assert.Equal(2u, (await second).UInt());
    }

    [Fact]
    // A protocol-level decode failure poisons the connection: every outstanding call fails and the next call reconnects.
    public async Task RpcClient_MalformedReplyFailsEveryCallOnThatConnection()
    {
        var stream = new MultiplexingTestStream(autoReplyAfterTwoRequests: false);
        await using var rpc = new RpcClient(stream, NfsClientOptions.Default with
        {
            MaxRetries = 0,
            MaxOutstandingRpcCallsPerConnection = 2
        });
        var first = rpc.CallAsync(100003, 3, 1, UIntArgument(1), CancellationToken.None);
        var second = rpc.CallAsync(100003, 3, 1, UIntArgument(2), CancellationToken.None);
        await stream.WaitForRequestsAsync(2);

        await stream.SendRawReplyAsync([0x01, 0x02]);

        await Assert.ThrowsAsync<NfsException>(() => first);
        await Assert.ThrowsAsync<NfsException>(() => second);
        Assert.Equal(0, rpc.PendingCallCountForTesting);
    }

    [Fact]
    public async Task RpcClient_DisposalCompletesAllPendingCallsAndStopsTheReceiveLoop()
    {
        var stream = new MultiplexingTestStream(autoReplyAfterTwoRequests: false);
        var rpc = new RpcClient(stream, NfsClientOptions.Default with
        {
            MaxRetries = 0,
            MaxOutstandingRpcCallsPerConnection = 2
        });
        var first = rpc.CallAsync(100003, 3, 1, UIntArgument(1), CancellationToken.None);
        var second = rpc.CallAsync(100003, 3, 1, UIntArgument(2), CancellationToken.None);
        await stream.WaitForRequestsAsync(2);

        await rpc.DisposeAsync();

        await Assert.ThrowsAsync<NfsException>(() => first);
        await Assert.ThrowsAsync<NfsException>(() => second);
        Assert.Equal(0, rpc.PendingCallCountForTesting);
        await rpc.DisposeAsync();
    }

    [Fact]
    // A per-call command timeout must not cancel sibling in-flight calls on the same connection.
    public async Task RpcClient_OneCommandTimeoutDoesNotInterruptAnotherOutstandingCall()
    {
        var stream = new MultiplexingTestStream(autoReplyAfterTwoRequests: false);
        await using var rpc = new RpcClient(stream, NfsClientOptions.Default with
        {
            MaxRetries = 0,
            MaxOutstandingRpcCallsPerConnection = 2,
            CommandTimeout = TimeSpan.FromMilliseconds(250)
        });
        var timedOut = rpc.CallAsync(100003, 3, 1, UIntArgument(1), CancellationToken.None);
        var survivor = rpc.CallAsync(100003, 3, 1, UIntArgument(2), CancellationToken.None);
        await stream.WaitForRequestsAsync(2);
        await stream.ReplyToAsync(2);

        Assert.Equal(2u, (await survivor).UInt());
        var timeout = await Assert.ThrowsAsync<NfsException>(() => timedOut);
        Assert.Contains("timed out", timeout.Message, StringComparison.OrdinalIgnoreCase);

        var later = rpc.CallAsync(100003, 3, 1, UIntArgument(3), CancellationToken.None);
        await stream.WaitForRequestsAsync(3);
        await stream.ReplyToAsync(3);
        Assert.Equal(3u, (await later).UInt());
    }

    [Fact]
    public async Task RpcClient_CommandTimeoutInterruptsAStalledRecordWriteAndClosesConnection()
    {
        var stream = new FaultingRpcStream(blockedWriteNumber: 2);
        await using var rpc = new RpcClient(stream, NfsClientOptions.Default with
        {
            MaxRetries = 0,
            CommandTimeout = TimeSpan.FromMilliseconds(100)
        });

        var call = rpc.CallAsync(100003, 3, 1, UIntArgument(1), CancellationToken.None);
        await stream.WaitForBlockedWriteAsync();

        var timeout = await Assert.ThrowsAsync<NfsException>(() => call);
        Assert.Contains("timed out", timeout.Message, StringComparison.OrdinalIgnoreCase);
        Assert.True(stream.IsDisposed);
        Assert.Equal(0, rpc.PendingCallCountForTesting);
    }

    [Fact]
    // A receive-loop failure while another call is blocked in a write must fail every pending call with "receive failed", not a misleading timeout.
    public async Task RpcConnection_ReceiveFailureDuringWritePropagatesConnectionFailure()
    {
        var stream = new FaultingRpcStream(blockedWriteNumber: 4);
        await using var connection = new RpcConnection(stream, maxOutstandingCalls: 2);
        Assert.True(connection.TryRegister(1, out var firstPending));
        Assert.True(connection.TryRegister(2, out var secondPending));

        var first = connection.SendAndReceiveAsync(1, firstPending, [1], CancellationToken.None);
        await stream.WaitForReadAsync();
        var second = connection.SendAndReceiveAsync(2, secondPending, [2], CancellationToken.None);
        await stream.WaitForBlockedWriteAsync();

        stream.FailRead();

        var firstFailure = await Assert.ThrowsAsync<NfsException>(() => first);
        var secondFailure = await Assert.ThrowsAsync<NfsException>(() => second);
        Assert.Contains("receive failed", firstFailure.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("receive failed", secondFailure.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("timed out", secondFailure.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, connection.PendingCallCount);
    }

    [Fact]
    // A replacement connection that failed after being swapped in must not be reused; reconnect again until a healthy one is obtained.
    public async Task RpcClient_ReconnectRefreshesAnAlreadyFailedReplacementConnection()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var options = NfsClientOptions.Default with { MaxRetries = 1 };
        await using var rpc = new RpcClient(new ScriptedDuplexStream([], stallReads: true), options);
        // Reflection reaches the private connection state and ReconnectAsync so the swap logic can be driven directly.
        var activeConnectionField = typeof(RpcClient).GetField(
            "_activeConnection",
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
        var activePortField = typeof(RpcClient).GetField(
            "_activePort",
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
        var original = (RpcConnection)activeConnectionField.GetValue(rpc)!;
        activePortField.SetValue(rpc, port);
        var reconnectMethod = typeof(RpcClient).GetMethod(
            "ReconnectAsync",
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
        Task<RpcConnection?> ReconnectAsync(RpcConnection failed) =>
            (Task<RpcConnection?>)reconnectMethod.Invoke(rpc, [failed, CancellationToken.None])!;

        // First reconnect: a healthy replacement is dialed and accepted by the listener.
        var firstAccept = listener.AcceptSocketAsync();
        var replacement = await ReconnectAsync(original);
        using var firstAccepted = await firstAccept;
        Assert.NotNull(replacement);
        Assert.True(replacement.IsHealthy);

        // Fail the replacement after it was swapped in, then reconnect again with the same "failed" original.
        await replacement.DisposeAsync();
        Assert.False(replacement.IsHealthy);

        var secondAccept = listener.AcceptSocketAsync();
        var refreshed = await ReconnectAsync(original);
        using var secondAccepted = await secondAccept;

        // A dead replacement must be discarded, not reused, even when the caller still names the original failure.
        Assert.NotNull(refreshed);
        Assert.NotSame(replacement, refreshed);
        Assert.True(refreshed.IsHealthy);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RpcConnection_IncompleteReplyRecordTimesOutAndRetiresConnection(bool partialHeader)
    {
        var partialReply = partialHeader
            ? new byte[] { 0x80 }
            : new byte[] { 0x80, 0x00, 0x00, 0x04, 0x00, 0x00 };
        var stream = new ScriptedDuplexStream(partialReply, stallReads: true);
        await using var connection = new RpcConnection(
            stream,
            maxOutstandingCalls: 1,
            recordCompletionTimeout: TimeSpan.FromMilliseconds(50));
        Assert.True(connection.TryRegister(1, out var pending));

        var call = connection.SendAndReceiveAsync(1, pending, [1], CancellationToken.None);
        var failure = await Assert.ThrowsAsync<NfsException>(() => call.WaitAsync(TimeSpan.FromSeconds(2)));

        Assert.Contains("receive failed", failure.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(connection.IsHealthy);
        Assert.Equal(0, connection.PendingCallCount);
    }

    [Fact]
    public async Task RpcClient_ReconnectsOnNextCallAfterFatalProtocolReceiveError()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var options = NfsClientOptions.Default with
        {
            MaxRetries = 0,
            UsePrivilegedSourcePort = false
        };
        // The scripted stream answers the first call with an undecodable reply body to poison the connection.
        await using var rpc = new RpcClient(new ScriptedDuplexStream(Frame([1, 2])), options);
        var activeConnectionField = typeof(RpcClient).GetField(
            "_activeConnection",
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
        var activePortField = typeof(RpcClient).GetField(
            "_activePort",
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
        activePortField.SetValue(rpc, port);

        var protocolFailure = await Assert.ThrowsAsync<NfsException>(
            () => rpc.CallAsync(100003, 3, 1, UIntArgument(1), CancellationToken.None));
        Assert.Contains("receive failed", protocolFailure.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(((RpcConnection)activeConnectionField.GetValue(rpc)!).IsHealthy);

        // The next call must open a real TCP connection to the redirected port instead of reusing the poisoned one.
        var nextServerConnection = listener.AcceptSocketAsync();
        var nextCall = rpc.CallAsync(100003, 3, 1, UIntArgument(2), CancellationToken.None);
        using var socket = await nextServerConnection.WaitAsync(TimeSpan.FromSeconds(2));
        await using var stream = new NetworkStream(socket, ownsSocket: false);
        // Serve the replacement connection by hand: echo the request XID into a minimal MSG_ACCEPTED reply.
        var request = await RpcRecordStream.ReceiveAsync(stream, CancellationToken.None)
            .WaitAsync(TimeSpan.FromSeconds(2));
        var xid = BinaryPrimitives.ReadUInt32BigEndian(request);
        var reply = new XdrWriter();
        reply.UInt(xid);
        reply.UInt(1);
        reply.UInt(0);
        reply.UInt(0);
        reply.Opaque([]);
        reply.UInt(0);
        reply.UInt(0xCAFE_BABE);
        await RpcTransport.SendRecordAsync(stream, reply.ToArray(), CancellationToken.None);

        Assert.Equal(0xCAFE_BABEu, (await nextCall).UInt());
    }

    [Fact]
    public async Task RpcClient_RetriesReadOnFreshTcpConnectionAfterPeerDisconnect()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var options = NfsClientOptions.Default with
        {
            MaxRetries = 1,
            RetryDelay = TimeSpan.Zero,
            UsePrivilegedSourcePort = false
        };
        await using var rpc = new RpcClient(new ScriptedDuplexStream([], stallReads: true), options);
        await rpc.ConnectAsync(port, CancellationToken.None);

        var peer = Task.Run(async () =>
        {
            // The first TCP connection receives a complete request, then closes without a reply.
            uint firstRequestXid;
            // The peer task owns each socket until it has read the corresponding request.
            // ReSharper disable once AccessToDisposedClosure
            using (var firstSocket = await listener.AcceptSocketAsync().WaitAsync(TimeSpan.FromSeconds(2)))
            await using (var firstStream = new NetworkStream(firstSocket, ownsSocket: false))
            {
                var firstRequest = await RpcRecordStream.ReceiveAsync(firstStream, CancellationToken.None)
                    .WaitAsync(TimeSpan.FromSeconds(2));
                firstRequestXid = BinaryPrimitives.ReadUInt32BigEndian(firstRequest);
            }

            // A complete request with no reply models a peer disappearing after receipt.
            // The peer task owns this socket until it has read and answered the retry.
            // ReSharper disable once AccessToDisposedClosure
            using var retrySocket = await listener.AcceptSocketAsync().WaitAsync(TimeSpan.FromSeconds(2));
            await using var retryStream = new NetworkStream(retrySocket, ownsSocket: false);
            var retryRequest = await RpcRecordStream.ReceiveAsync(retryStream, CancellationToken.None)
                .WaitAsync(TimeSpan.FromSeconds(2));
            var retryRequestXid = BinaryPrimitives.ReadUInt32BigEndian(retryRequest);
            var reply = new XdrWriter();
            reply.UInt(retryRequestXid);
            reply.UInt(1);
            reply.UInt(0);
            reply.UInt(0);
            reply.Opaque([]);
            reply.UInt(0);
            reply.UInt(0xCAFE_BABE);
            await RpcTransport.SendRecordAsync(retryStream, reply.ToArray(), CancellationToken.None);
            return (firstXid: firstRequestXid, retryXid: retryRequestXid);
        });

        var result = await rpc.CallAsync(
            NfsRpcConstants.ProgNfs,
            NfsRpcConstants.VerNfs,
            NfsRpcConstants.NfsGetAttr,
            UIntArgument(1),
            CancellationToken.None);

        Assert.Equal(0xCAFE_BABEu, result.UInt());
        var (firstXid, retryXid) = await peer;
        Assert.NotEqual(firstXid, retryXid);
    }

    [Fact]
    public async Task RpcClient_ExplicitStopClosesTheConnectionAndPreventsFurtherCalls()
    {
        await using var rpc = new RpcClient(new ScriptedDuplexStream([], stallReads: true), NfsClientOptions.Default);

        await rpc.StopAndCloseActiveConnectionAsync();

        await Assert.ThrowsAsync<NfsException>(
            () => rpc.CallAsync(100003, 3, 1, [], CancellationToken.None));
    }

    [Theory]
    [InlineData(100003u, 3u, 1u, true)]
    [InlineData(100003u, 3u, 7u, false)]
    [InlineData(100003u, 3u, 8u, false)]
    [InlineData(100005u, 3u, 3u, false)]
    public void RetryPolicy_OwnsSafeProcedureClassification(
        uint program, uint version, uint procedure, bool expected) =>
        Assert.Equal(expected, NfsRetryPolicy.CanRetry(program, version, procedure));

    // Records the last CALL envelope fields so tests can assert program/version/procedure and argument layout.
    private sealed class RecordingRpcClient(byte[] response) : IRpcCallClient
    {
        internal int Calls { get; private set; }
        internal uint Program { get; private set; }
        internal uint Version { get; private set; }
        internal uint Procedure { get; private set; }
        internal byte[] Arguments { get; private set; } = [];

        public Task<XdrReader> CallAsync(
            uint program,
            uint version,
            uint procedure,
            byte[] arguments,
            CancellationToken ct)
        {
            Calls++;
            Program = program;
            Version = version;
            Procedure = procedure;
            Arguments = arguments;
            return Task.FromResult(new XdrReader(response));
        }
    }

    // Wraps a message as a single last-fragment RPC record (high bit set on the length marker).
    private static byte[] Frame(byte[] message)
    {
        var result = new byte[message.Length + 4];
        BinaryPrimitives.WriteUInt32BigEndian(result, 0x8000_0000u | (uint)message.Length);
        message.CopyTo(result, 4);
        return result;
    }

    private static byte[] UIntArgument(uint value)
    {
        var writer = new XdrWriter();
        writer.UInt(value);
        return writer.ToArray();
    }

    // Injects faults at chosen write numbers and can fail reads on demand, simulating stalled or broken TCP peers.
    private sealed class FaultingRpcStream(int blockedWriteNumber) : Stream
    {
        // Signaled when the scripted write is reached, when the receive loop starts reading, and when the read should fail.
        private readonly TaskCompletionSource<bool> _blockedWrite = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<bool> _readStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<bool> _failRead = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _writeCount;
        private int _disposed;

        internal bool IsDisposed => Volatile.Read(ref _disposed) != 0;

        internal Task WaitForBlockedWriteAsync() => _blockedWrite.Task.WaitAsync(TimeSpan.FromSeconds(2));
        internal Task WaitForReadAsync() => _readStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));
        internal void FailRead() => _failRead.TrySetResult(true);

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        // Reads block until FailRead() is called, then throw so the receive loop reports "receive failed".
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            _readStarted.TrySetResult(true);
            await _failRead.Task.WaitAsync(cancellationToken);
            throw new IOException("Injected receive failure.");
        }

        // The blockedWriteNumber-th write parks forever until its cancellation token fires (command timeout).
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (Interlocked.Increment(ref _writeCount) == blockedWriteNumber)
            {
                _blockedWrite.TrySetResult(true);
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            }
        }

        protected override void Dispose(bool disposing)
        {
            Interlocked.Exchange(ref _disposed, 1);
            base.Dispose(disposing);
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    // Multiplexed RPC stream: tracks request XIDs/tags and lets tests reply out of order, duplicate, or with unknown XIDs.
    private sealed class MultiplexingTestStream(bool autoReplyAfterTwoRequests) : Stream
    {
        private readonly Lock _writeSync = new();
        private readonly MemoryStream _writeBuffer = new();
        // Outbound reply queue consumed by ReadAsync; each item is already record-marked.
        private readonly Channel<byte[]> _replies = Channel.CreateUnbounded<byte[]>();
        private readonly List<(uint Xid, uint Tag)> _requests = [];
        private readonly List<uint> _replyTags = [];
        private readonly SemaphoreSlim _requestChanged = new(0);
        private byte[]? _currentReply;
        private int _replyOffset;

        internal int RequestCount { get { lock (_writeSync) return _requests.Count; } }
        internal uint[] RequestXids { get { lock (_writeSync) return _requests.Select(item => item.Xid).ToArray(); } }
        internal bool RepliesWereSentInReverseOrder { get { lock (_writeSync) return _replyTags.SequenceEqual([202u, 101u]); } }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        // Wait/retry loop: release once per decoded request until the caller's count is reached.
        internal async Task WaitForRequestsAsync(int count)
        {
            while (RequestCount < count)
                await _requestChanged.WaitAsync(TimeSpan.FromSeconds(2));
        }

        // Reply to a previously recorded request identified by its test-supplied tag (not the wire XID).
        internal Task ReplyToAsync(uint tag)
        {
            (uint Xid, uint Tag) request;
            lock (_writeSync)
                request = _requests.Single(item => item.Tag == tag);
            return QueueReplyAsync(request.Xid, request.Tag);
        }

        // Craft a reply for an arbitrary XID so tests can simulate unknown or misrouted responses.
        internal Task ReplyForXidAsync(uint xid, uint tag) => QueueReplyAsync(xid, tag);

        internal Task SendRawReplyAsync(byte[] reply) => _replies.Writer.WriteAsync(Frame(reply)).AsTask();

        // Dispatch side: pull queued reply frames and serve them in bounded chunks like a real TCP stream.
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            while (_currentReply is null || _replyOffset == _currentReply.Length)
            {
                _currentReply = await _replies.Reader.ReadAsync(cancellationToken);
                _replyOffset = 0;
            }

            var count = Math.Min(buffer.Length, _currentReply.Length - _replyOffset);
            _currentReply.AsMemory(_replyOffset, count).CopyTo(buffer);
            _replyOffset += count;
            return count;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            lock (_writeSync)
            {
                _writeBuffer.Position = _writeBuffer.Length;
                _writeBuffer.Write(buffer.Span);
                ProcessCompleteRequests();
            }

            return ValueTask.CompletedTask;
        }

        // Accumulates written bytes until a complete RPC record arrives, then records its XID and argument tag.
        private void ProcessCompleteRequests()
        {
            var bytes = _writeBuffer.ToArray();
            var offset = 0;
            while (bytes.Length - offset >= 4)
            {
                var marker = BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(offset, 4));
                var length = (int)(marker & 0x7fff_ffff);
                // Stop on a non-final fragment or an incomplete body; the rest stays buffered for the next write.
                if ((marker & 0x8000_0000u) == 0 || bytes.Length - offset - 4 < length)
                    break;

                // Skip the CALL envelope (xid, msg_type, rpcvers, prog/vers/proc, credential, verifier);
                // the procedure argument's first uint doubles as the test's reply tag.
                var message = bytes.AsSpan(offset + 4, length);
                var reader = new XdrReader(message.ToArray());
                var xid = reader.UInt();
                _ = reader.UInt();
                _ = reader.UInt();
                _ = reader.UInt();
                _ = reader.UInt();
                _ = reader.UInt();
                _ = reader.UInt();
                _ = reader.Opaque();
                _ = reader.UInt();
                _ = reader.Opaque();
                var tag = reader.UInt();
                _requests.Add((xid, tag));
                _requestChanged.Release();
                offset += 4 + length;

                // Auto mode replies to both pending calls in reverse order to prove XID-based dispatch.
                if (autoReplyAfterTwoRequests && _requests.Count == 2)
                {
                    foreach (var request in _requests.AsEnumerable().Reverse())
                        _ = QueueReplyAsync(request.Xid, request.Tag);
                }
            }

            var remaining = bytes.AsSpan(offset).ToArray();
            _writeBuffer.SetLength(0);
            _writeBuffer.Write(remaining);
        }

        // Builds a MSG_ACCEPTED reply whose procedure payload echoes the test tag, then queues it for ReadAsync.
        private Task QueueReplyAsync(uint xid, uint tag)
        {
            var writer = new XdrWriter();
            writer.UInt(xid);
            writer.UInt(1);
            writer.UInt(0);
            writer.UInt(0);
            writer.Opaque([]);
            writer.UInt(0);
            writer.UInt(tag);
            lock (_writeSync)
                _replyTags.Add(tag);
            return _replies.Writer.WriteAsync(Frame(writer.ToArray())).AsTask();
        }

        protected override void Dispose(bool disposing)
        {
            _replies.Writer.TryComplete();
            base.Dispose(disposing);
        }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).GetAwaiter().GetResult();
    }

    // Scriptable duplex stream: feeds a fixed reply buffer (optionally stalling) and captures written frames.
    private sealed class ScriptedDuplexStream(
        byte[] input,
        int maxReadSize = int.MaxValue,
        bool stallReads = false) : Stream
    {
        private readonly MemoryStream _writes = new();
        private int _readOffset;

        internal byte[] Written => _writes.ToArray();
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        // Serves the scripted bytes incrementally; maxReadSize simulates short TCP reads.
        // Once the buffer is exhausted, stallReads keeps the receive loop waiting instead of returning EOF.
        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            if (_readOffset >= input.Length && stallReads)
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                return 0;
            }

            var count = Math.Min(Math.Min(buffer.Length, maxReadSize), input.Length - _readOffset);
            if (count <= 0)
                return 0;
            input.AsMemory(_readOffset, count).CopyTo(buffer);
            _readOffset += count;
            return count;
        }

        // Every client write is appended verbatim so tests can decode the outbound CALL frame.
        public override ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken = default) =>
            _writes.WriteAsync(buffer, cancellationToken);

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => _writes.Write(buffer, offset, count);
    }
}
