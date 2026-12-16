using System.Net;
using System.Net.Sockets;
using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed partial class NfsV42PrivateBackchannelTests
{
    [Theory]
    [InlineData("sync-stable")]
    [InlineData("sync-commit")]
    [InlineData("early-commit")]
    [InlineData("late-stable")]
    [InlineData("commit-verifier-mismatch")]
    [InlineData("unsupported")]
    [InlineData("short-write")]
    [InlineData("wrong-reply-state")]
    [InlineData("canceled")]
    public async Task PrivateWriteSameRetainsOpenThroughTerminalReplyAndCommit(string scenario)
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

        var block = new NfsV42ApplicationDataBlock(7, 16, 3, 0, 9, 5, new byte[] { 0xAA, 0xBB });
        var writing = client.WriteSameV42Async("/destination", block, NfsWriteStableHow.FileSync, cancel.Token);
        await HandleOpenAsync(stream, 1, "destination", 2, DestinationHandle, DestinationOpen, ct);
        var write = await ReadForechannelAsync(stream, "private-write-same", 3, 2, ct);
        CheckPut(write.Arguments, DestinationHandle);
        var args = write.Arguments;
        Assert.Equal(70u, args.UInt());
        Assert.Equal(DestinationOpen, args.FixedBytes(16));
        Assert.Equal(2u, args.UInt());
        Assert.Equal(7UL, args.ULong()); Assert.Equal(16UL, args.ULong()); Assert.Equal(3UL, args.ULong());
        Assert.Equal(0UL, args.ULong()); Assert.Equal(9u, args.UInt());
        Assert.Equal(5UL, args.ULong()); Assert.Equal(new byte[] { 0xAA, 0xBB }, args.Opaque());
        Assert.Equal(0, args.Remaining);

        // COPY and WRITE_SAME cannot reserve the same negotiated offload session.
        await Assert.ThrowsAsync<NfsException>(() => session.CopyWithOffloadAsync(SourceHandle, DestinationHandle,
            new(new(SourceOpen), new(DestinationOpen), 0, 0, 1), ct));

        if (scenario == "early-commit")
        {
            await SendCallbackAsync(stream, 41, 1, BuildOffloadCallback(1, 2, 0, DestinationOpen, 48), ct);
            AssertOffloadAck(ReadAccepted(await RpcTransport.ReceiveRecordAsync(stream, ct), 41), 1);
            Assert.False(writing.IsCompleted);
        }

        var asyncReply = scenario is "early-commit" or "late-stable" or "wrong-reply-state" or "canceled";
        var needsCommit = scenario is "sync-commit" or "early-commit" or "commit-verifier-mismatch";
        var status = scenario == "unsupported" ? NfsV4Status.NotSupp : NfsV4Status.Ok;
        await ReplyForechannelAsync(stream, write, 2, 3, status, w =>
        {
            Result(w, 22); Result(w, 70, status);
            if (status == NfsV4Status.Ok)
            {
                w.UInt(asyncReply ? 1u : 0u);
                if (asyncReply)
                    w.FixedBytes(scenario == "wrong-reply-state" ? Offload : DestinationOpen);
                w.ULong(asyncReply ? 0UL : scenario == "short-write" ? 16UL : 48UL);
                w.UInt(needsCommit || asyncReply ? 0u : 2u);
                w.FixedBytes(WriteVerifier);
            }
        }, ct);

        uint next = 3;
        if (scenario == "late-stable")
        {
            await SendCallbackAsync(stream, 42, 1, EncodeSequenceCallback(1, recall: true, replyCache: true), ct);
            var records = new[] { await RpcTransport.ReceiveRecordAsync(stream, ct), await RpcTransport.ReceiveRecordAsync(stream, ct) };
            AssertCallbackReply(ReadAccepted(Assert.Single(records, r => r[7] == 1), 42), 1, recall: true);
            var recall = ParseForechannel(Assert.Single(records, r => r[7] == 0), "recall-slot", 1, next);
            await ReplyForechannelAsync(stream, recall, next++, 1, 0, _ => { }, ct);
            await SendCallbackAsync(stream, 43, 1, BuildOffloadCallback(2, null, 2, DestinationOpen, 48), ct);
            records = [await RpcTransport.ReceiveRecordAsync(stream, ct), await RpcTransport.ReceiveRecordAsync(stream, ct)];
            AssertOffloadAck(ReadAccepted(Assert.Single(records, r => r[7] == 1), 43), 2);
            var close = ParseForechannel(Assert.Single(records, r => r[7] == 0), "close", 3, next);
            await HandleCloseAsync(stream, close, next, DestinationHandle, DestinationOpen, ct);
        }
        else if (scenario is "wrong-reply-state" or "canceled")
        {
            if (scenario == "canceled")
            {
                cancel.Cancel();
                Assert.Contains("completion is unknown",
                    (await Assert.ThrowsAnyAsync<OperationCanceledException>(() => writing)).Message);
            }
            else
                Assert.Contains("initiating open stateid", (await Assert.ThrowsAsync<NfsException>(() => writing)).Message);
            Assert.True(session.IsRetired);
            Assert.Equal(0, await stream.ReadAsync(new byte[1], ct)); // no replay, COMMIT, or premature CLOSE
            return;
        }
        else
        {
            if (needsCommit)
            {
                var commit = await ReadForechannelAsync(stream, "private-write-same-commit", 3, next, ct);
                CheckPut(commit.Arguments, DestinationHandle);
                Assert.Equal(5u, commit.Arguments.UInt());
                Assert.Equal(7UL, commit.Arguments.ULong());
                Assert.Equal(48u, commit.Arguments.UInt());
                Assert.Equal(0, commit.Arguments.Remaining);
                await ReplyForechannelAsync(stream, commit, next++, 3, 0, w =>
                {
                    Result(w, 22); Result(w, 5);
                    w.FixedBytes(scenario == "commit-verifier-mismatch" ? new byte[8] : WriteVerifier);
                }, ct);
            }
            await HandleCloseAsync(stream, await ReadForechannelAsync(stream, "close", 3, next, ct),
                next, DestinationHandle, DestinationOpen, ct);
        }

        if (scenario == "unsupported")
            Assert.Equal(NfsV4Status.NotSupp, (await Assert.ThrowsAsync<NfsException>(() => writing)).Status);
        else if (scenario == "commit-verifier-mismatch")
            Assert.Contains("durability is unknown", (await Assert.ThrowsAsync<NfsException>(() => writing)).Message);
        else if (scenario == "short-write")
            Assert.Contains("exact requested byte range", (await Assert.ThrowsAsync<NfsException>(() => writing)).Message);
        else
            Assert.Equal(48UL, await writing);
    }
}
