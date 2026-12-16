using System.Net;
using System.Net.Sockets;
using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed partial class NfsV42PrivateBackchannelTests
{
    private static readonly byte[] SourceHandle = [0x11, 0x12];
    private static readonly byte[] DestinationHandle = [0x21, 0x22];
    private static readonly byte[] SourceOpen = Convert.FromHexString("00000001010101010101010101010101");
    private static readonly byte[] DestinationOpen = Convert.FromHexString("00000001020202020202020202020202");
    private static readonly byte[] Offload = Convert.FromHexString("00000001030303030303030303030303");
    private static readonly byte[] WriteVerifier = Convert.FromHexString("0123456789aabbcc");

    [Theory]
    [InlineData("early-commit")]
    [InlineData("late-stable")]
    [InlineData("commit-mismatch")]
    [InlineData("unsupported")]
    [InlineData("canceled")]
    public async Task PrivateAsyncCopyHandlesTerminalOutcomesWithoutReplay(string scenario)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        var ct = deadline.Token;
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var localClient = new TcpClient();
        await localClient.ConnectAsync((IPEndPoint)listener.LocalEndpoint, ct);
        using var localServer = await listener.AcceptTcpClientAsync(ct);
        var stream = localServer.GetStream();
        var options = NfsClientOptions.Default with { MaxRetries = 0, MaxOutstandingRpcCallsPerConnection = 1 };
        await using var rpc = new RpcClient(localClient.GetStream(), options);
        var opening = NfsV41Session.OpenWithBackchannelAsync(rpc, User, Group, ct);
        await EstablishPrivateSessionAsync(stream, ct);
        var session = await opening;
        var client = NfsV4Client.BorrowAuthenticatedV42(options, rpc, session);

        var copy = client.CopyWithOffloadAsync("/source", 4, "/destination", 9, 128, cancel.Token);
        await HandleOpenAsync(stream, 1, "source", 1, SourceHandle, SourceOpen, ct);
        await HandleOpenAsync(stream, 2, "destination", 2, DestinationHandle, DestinationOpen, ct);
        var request = await ReadForechannelAsync(stream, "private-async-copy", 5, 3, ct);
        var args = request.Arguments;
        CheckPut(args, SourceHandle);
        Assert.Equal(32u, args.UInt()); // SAVEFH
        CheckPut(args, DestinationHandle);
        Assert.Equal(60u, args.UInt()); // COPY
        Assert.Equal(SourceOpen, args.FixedBytes(16));
        Assert.Equal(DestinationOpen, args.FixedBytes(16));
        Assert.Equal(4ul, args.ULong());
        Assert.Equal(9ul, args.ULong());
        Assert.Equal(128ul, args.ULong());
        Assert.True(args.Bool()); // consecutive
        Assert.False(args.Bool()); // synchronous not required
        Assert.Equal(0u, args.UInt()); // no external source servers
        Assert.Equal(0, args.Remaining);
        await Assert.ThrowsAsync<NfsException>(() => session.CopyWithOffloadAsync(SourceHandle, DestinationHandle,
            new(new(SourceOpen), new(DestinationOpen), 0, 0, 1), ct));

        var early = scenario is "early-commit" or "commit-mismatch";
        if (early)
        {
            await SendCallbackAsync(stream, 31, 1, BuildOffloadCallback(1, referredSequence: 3, stability: 0), ct);
            AssertOffloadAck(ReadAccepted(await RpcTransport.ReceiveRecordAsync(stream, ct), 31), 1);
            Assert.False(copy.IsCompleted);
        }

        var copyStatus = scenario == "unsupported" ? 10004u : 0;
        await ReplyForechannelAsync(stream, request, 3, 5, copyStatus, w =>
        {
            Result(w, 22); Result(w, 32); Result(w, 22); Result(w, 60, copyStatus);
            if (copyStatus == 0)
            {
                w.UInt(1); // one callback stateid
                w.FixedBytes(Offload);
                w.ULong(0); w.UInt(0); w.FixedBytes(new byte[8]);
                w.Bool(true); w.Bool(false);
            }
        }, ct);

        uint next = 4;
        if (scenario == "late-stable")
        {
            // The callback-generated control COMPOUND cannot pass the lifetime
            // lock until the verified COPY response has bound the intent.
            await SendCallbackAsync(stream, 32, 1, EncodeSequenceCallback(1, recall: true, replyCache: true), ct);
            var records = new[] { await RpcTransport.ReceiveRecordAsync(stream, ct), await RpcTransport.ReceiveRecordAsync(stream, ct) };
            AssertCallbackReply(ReadAccepted(Assert.Single(records, r => r[7] == 1), 32), 1, recall: true);
            var recall = ParseForechannel(Assert.Single(records, r => r[7] == 0), "recall-slot", 1, next);
            await ReplyForechannelAsync(stream, recall, next++, 1, 0, _ => { }, ct);
            await SendCallbackAsync(stream, 33, 1, BuildOffloadCallback(2, referredSequence: null, stability: 2), ct);
            // The async continuation can send CLOSE before the callback ACK.
            records = [await RpcTransport.ReceiveRecordAsync(stream, ct), await RpcTransport.ReceiveRecordAsync(stream, ct)];
            AssertOffloadAck(ReadAccepted(Assert.Single(records, r => r[7] == 1), 33), 2);
            var close = ParseForechannel(Assert.Single(records, r => r[7] == 0), "close", 3, next);
            await HandleCloseAsync(stream, close, next++, DestinationHandle, DestinationOpen, ct);
        }
        else if (early)
        {
            var commit = await ReadForechannelAsync(stream, "private-async-copy-commit", 3, next, ct);
            CheckPut(commit.Arguments, DestinationHandle);
            Assert.Equal(5u, commit.Arguments.UInt()); // COMMIT
            Assert.Equal(9ul, commit.Arguments.ULong());
            Assert.Equal(120u, commit.Arguments.UInt());
            Assert.Equal(0, commit.Arguments.Remaining);
            await ReplyForechannelAsync(stream, commit, next++, 3, 0, w =>
            {
                Result(w, 22); Result(w, 5);
                w.FixedBytes(scenario == "commit-mismatch" ? new byte[8] : WriteVerifier);
            }, ct);
        }
        else if (scenario == "canceled")
        {
            cancel.Cancel();
            var error = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => copy);
            Assert.Contains("completion is unknown", error.Message);
            Assert.True(session.IsRetired);
            // Teardown is connection closure, not another COPY or an early CLOSE.
            Assert.Equal(0, await stream.ReadAsync(new byte[1], ct));
            return;
        }

        if (scenario != "late-stable")
            await HandleCloseAsync(stream, await ReadForechannelAsync(stream, "close", 3, next, ct),
                next++, DestinationHandle, DestinationOpen, ct);
        await HandleCloseAsync(stream, await ReadForechannelAsync(stream, "close", 3, next, ct),
            next++, SourceHandle, SourceOpen, ct);

        if (scenario == "unsupported")
            Assert.Equal(NfsV4Status.NotSupp, (await Assert.ThrowsAsync<NfsException>(() => copy)).Status);
        else if (scenario == "commit-mismatch")
            Assert.Contains("durability is unknown", (await Assert.ThrowsAsync<NfsException>(() => copy)).Message);
        else
            Assert.Equal(120ul, await copy);
    }

    private static async Task EstablishPrivateSessionAsync(Stream stream, CancellationToken ct)
    {
        var exchange = await ReadCompoundCallAsync(stream, 42, ct);
        await SendCompoundReplyAsync(stream, exchange, w =>
        {
            w.ULong(ClientId); w.UInt(ClientSequence); w.UInt(0x10000); w.UInt(0);
            w.ULong(0); w.Opaque([1]); w.Opaque([2]); w.UInt(0);
        }, ct);
        var create = await ReadCompoundCallAsync(stream, 43, ct);
        await SendCompoundReplyAsync(stream, create, w =>
        {
            w.FixedBytes(SessionId); w.UInt(ClientSequence); w.UInt(2);
            foreach (var maxOps in new[] { 16u, 2u })
            {
                w.UInt(0); w.UInt(65536); w.UInt(65536); w.UInt(4096);
                w.UInt(maxOps); w.UInt(1); w.UInt(0);
            }
        }, ct);
    }

    private static async Task HandleOpenAsync(Stream stream, uint seq, string name, uint access,
        byte[] handle, byte[] state, CancellationToken ct)
    {
        var open = await ReadForechannelAsync(stream, "open", 4, seq, ct);
        var args = open.Arguments;
        Assert.Equal(24u, args.UInt()); // PUTROOTFH
        Assert.Equal(18u, args.UInt()); // OPEN
        Assert.Equal(0u, args.UInt());
        Assert.Equal(access, args.UInt() & 3);
        Assert.Equal(0u, args.UInt()); // share deny
        Assert.Equal(ClientId, args.ULong()); args.SkipOpaque(1024);
        Assert.Equal(0u, args.UInt()); // NOCREATE
        Assert.Equal(0u, args.UInt()); // CLAIM_NULL
        Assert.Equal(name, args.Str());
        Assert.Equal(10u, args.UInt()); // GETFH
        Assert.Equal(0, args.Remaining);

        await ReplyForechannelAsync(stream, open, seq, 4, 0, w =>
        {
            Result(w, 24); Result(w, 18);
            w.FixedBytes(state);
            w.Bool(true); w.ULong(1); w.ULong(1);
            w.UInt(0); w.UInt(0); w.UInt(0);
            Result(w, 10); w.Opaque(handle);
        }, ct);
    }

    private static async Task HandleCloseAsync(Stream stream, CompoundCall close, uint seq,
        byte[] handle, byte[] state, CancellationToken ct)
    {
        CheckPut(close.Arguments, handle);
        Assert.Equal(4u, close.Arguments.UInt()); // CLOSE
        Assert.Equal(0u, close.Arguments.UInt());
        Assert.Equal(state, close.Arguments.FixedBytes(16));
        Assert.Equal(0, close.Arguments.Remaining);
        await ReplyForechannelAsync(stream, close, seq, 3, 0, w =>
        {
            Result(w, 22); Result(w, 4); w.FixedBytes(state);
        }, ct);
    }

    private static void CheckPut(XdrReader reader, byte[] handle)
    {
        Assert.Equal(22u, reader.UInt());
        Assert.Equal(handle, reader.Opaque());
    }

    private static async Task<CompoundCall> ReadForechannelAsync(Stream stream, string tag, uint count, uint seq,
        CancellationToken ct, bool? cache = null) =>
        ParseForechannel(await RpcTransport.ReceiveRecordAsync(stream, ct), tag, count, seq, cache);

    private static CompoundCall ParseForechannel(byte[] bytes, string tag, uint count, uint seq, bool? cache = null)
    {
        var r = new XdrReader(bytes);
        var xid = r.UInt();
        Assert.Equal(0u, r.UInt()); Assert.Equal(2u, r.UInt());
        Assert.Equal(100003u, r.UInt()); Assert.Equal(4u, r.UInt()); Assert.Equal(1u, r.UInt());
        Assert.Equal(1u, r.UInt()); r.SkipOpaque(400);
        Assert.Equal(0u, r.UInt()); Assert.Empty(r.Opaque());
        var tagBytes = r.Opaque();
        Assert.Equal(tag, System.Text.Encoding.UTF8.GetString(tagBytes).TrimEnd());
        Assert.Equal(2u, r.UInt()); Assert.Equal(count, r.UInt());
        Assert.Equal(53u, r.UInt()); Assert.Equal(SessionId, r.FixedBytes(16));
        Assert.Equal(seq, r.UInt()); Assert.Equal(0u, r.UInt()); Assert.Equal(0u, r.UInt());
        Assert.Equal(cache ?? count > 1, r.Bool());
        return new(xid, tagBytes, 53, r);
    }

    private static Task ReplyForechannelAsync(Stream stream, CompoundCall call, uint seq, uint count, uint status,
        Action<XdrWriter> encode, CancellationToken ct)
    {
        var w = new XdrWriter();
        w.UInt(call.Xid); w.UInt(1); w.UInt(0); w.UInt(0); w.Opaque([]); w.UInt(0);
        w.UInt(status); w.Opaque(call.Tag); w.UInt(count);
        Result(w, 53); w.FixedBytes(SessionId); w.UInt(seq);
        w.UInt(0); w.UInt(0); w.UInt(0); w.UInt(0);
        encode(w);
        return RpcTransport.SendRecordAsync(stream, w.ToArray(), ct);
    }

    private static void Result(XdrWriter w, uint op, uint status = 0)
    {
        w.UInt(op); w.UInt(status);
    }

    private static byte[] BuildOffloadCallback(uint cbSeq, uint? referredSequence, uint stability, byte[]? state = null, ulong count = 120)
    {
        var w = new XdrWriter();
        w.Opaque([0x63]); w.UInt(2); w.UInt(0); w.UInt(2);
        w.UInt(11); w.FixedBytes(SessionId); w.UInt(cbSeq); w.UInt(0); w.UInt(0); w.Bool(true);
        w.UInt(referredSequence is null ? 0u : 1u);
        if (referredSequence is uint referred)
        {
            w.FixedBytes(SessionId); w.UInt(1); w.UInt(referred); w.UInt(0);
        }
        w.UInt(15); w.Opaque(DestinationHandle); w.FixedBytes(state ?? Offload);
        w.UInt(0); // NFS4_OK
        w.UInt(0); // no callback ID in terminal write response
        w.ULong(count); w.UInt(stability); w.FixedBytes(WriteVerifier);
        return w.ToArray();
    }

    private static void AssertOffloadAck(XdrReader r, uint cbSeq)
    {
        Assert.Equal(0u, r.UInt()); Assert.Equal(new byte[] { 0x63 }, r.Opaque());
        Assert.Equal(2u, r.UInt());
        Assert.Equal(11u, r.UInt()); Assert.Equal(0u, r.UInt());
        Assert.Equal(SessionId, r.FixedBytes(16)); Assert.Equal(cbSeq, r.UInt());
        Assert.Equal(0u, r.UInt()); Assert.Equal(0u, r.UInt()); Assert.Equal(0u, r.UInt());
        Assert.Equal(15u, r.UInt()); Assert.Equal(0u, r.UInt()); Assert.Equal(0, r.Remaining);
    }
}
