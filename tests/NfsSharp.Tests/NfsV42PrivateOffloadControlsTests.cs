using System.Net;
using System.Net.Sockets;
using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed partial class NfsV42PrivateBackchannelTests
{
    [Theory]
    [InlineData("status")]
    [InlineData("cancel-accepted")]
    [InlineData("cancel-refused")]
    [InlineData("callback-wins")]
    public async Task ControlsOnlyTheOwnedTransferAndPreservesTheTerminalCallback(string scenario)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        var ct = deadline.Token;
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

        var transfer = client.StartPrivateControlledCopy("/source", 4, "/destination", 9, 128, ct);
        await HandleOpenAsync(stream, 1, "source", 1, SourceHandle, SourceOpen, ct);
        await HandleOpenAsync(stream, 2, "destination", 2, DestinationHandle, DestinationOpen, ct);
        var request = await ReadForechannelAsync(stream, "private-async-copy", 5, 3, ct);
        Assert.False(transfer.Controls.IsCompleted);
        await ReplyForechannelAsync(stream, request, 3, 5, 0, w =>
        {
            Result(w, 22); Result(w, 32); Result(w, 22); Result(w, 60);
            w.UInt(1); w.FixedBytes(Offload);
            w.ULong(0); w.UInt(0); w.FixedBytes(new byte[8]); w.Bool(true); w.Bool(false);
        }, ct);
        var control = Assert.IsType<NfsV42OffloadControls>(await transfer.Controls.WaitAsync(ct));
        uint next = 4;
        if (scenario == "status")
        {
            foreach (var (status, count, terminal) in new (uint Status, ulong Count, uint? Terminal)[]
            {
                (0, 64, null),
                (10004, 0, null), // A query refusal is not the COPY outcome.
                (0, 120, 0)
            })
            {
                var polling = control.StatusAsync(ct);
                var poll = await ReadControlAsync(stream, 67, next, ct);
                await ReplyForechannelAsync(stream, poll, next++, 3, status, w =>
                {
                    Result(w, 22); Result(w, 67, status);
                    if (status == 0)
                    {
                        w.ULong(count);
                        w.UInt(terminal is null ? 0u : 1u);
                        if (terminal is uint value) w.UInt(value);
                    }
                }, ct);
                if (status == 0)
                    Assert.Equal(new NfsV42OffloadProgress(count, terminal), await polling);
                else
                    Assert.Equal(status, (await Assert.ThrowsAsync<NfsException>(() => polling)).Status);
                Assert.False(transfer.Completion.IsCompleted);
            }
            Assert.Equal(NfsV42OffloadCancelOutcome.NoLongerEligible, await control.CancelAsync(ct));
        }
        else
        {
            var cancel = control.CancelAsync(ct);
            var call = await ReadControlAsync(stream, 66, next, ct);
            if (scenario == "callback-wins")
            {
                // Completion can arrive while the explicitly requested cancel
                // is still due its reply. Preserve the earlier verified outcome.
                await SendCallbackAsync(stream, 31, 1, BuildOffloadCallback(1, null, 2), ct);
                AssertOffloadAck(ReadAccepted(await RpcTransport.ReceiveRecordAsync(stream, ct), 31), 1);
            }
            var cancelStatus = scenario switch
            {
                "cancel-refused" => NfsV4Status.NotSupp,
                "callback-wins" => NfsV4Status.BadStateId,
                _ => NfsV4Status.Ok
            };
            await ReplyForechannelAsync(stream, call, next++, 3, cancelStatus, w =>
            {
                Result(w, 22); Result(w, 66, cancelStatus);
            }, ct);
            if (scenario == "cancel-refused")
            {
                Assert.Equal(cancelStatus, (await Assert.ThrowsAsync<NfsException>(() => cancel)).Status);
                Assert.False(transfer.Completion.IsCompleted);
            }
            else
                Assert.Equal(scenario == "cancel-accepted" ? NfsV42OffloadCancelOutcome.Accepted :
                    NfsV42OffloadCancelOutcome.NoLongerEligible, await cancel);
            Assert.Equal(NfsV42OffloadCancelOutcome.NoLongerEligible, await control.CancelAsync(ct));
        }

        CompoundCall close;
        if (scenario is "status" or "cancel-refused")
        {
            await SendCallbackAsync(stream, 32, 1, BuildOffloadCallback(1, null, 2), ct);
            var records = new[] { await RpcTransport.ReceiveRecordAsync(stream, ct), await RpcTransport.ReceiveRecordAsync(stream, ct) };
            AssertOffloadAck(ReadAccepted(Assert.Single(records, record => record[7] == 1), 32), 1);
            close = ParseForechannel(Assert.Single(records, record => record[7] == 0), "close", 3, next);
        }
        else
            close = await ReadForechannelAsync(stream, "close", 3, next, ct);

        await HandleCloseAsync(stream, close, next++, DestinationHandle, DestinationOpen, ct);
        await HandleCloseAsync(stream, await ReadForechannelAsync(stream, "close", 3, next, ct),
            next, SourceHandle, SourceOpen, ct);
        if (scenario == "cancel-accepted")
            Assert.Contains("may contain partial data", (await Assert.ThrowsAsync<NfsException>(() => transfer.Completion)).Message);
        else
            Assert.Equal(120ul, await transfer.Completion);
        Assert.False(session.IsRetired);
        await Assert.ThrowsAsync<NfsException>(() => control.StatusAsync(ct));
    }

    private static async Task<CompoundCall> ReadControlAsync(Stream stream, uint op, uint seq, CancellationToken ct)
    {
        var cancel = op == 66;
        var call = await ReadForechannelAsync(stream, cancel ? "private-offload-cancel" : "private-offload-status",
            3, seq, ct, cache: cancel);
        CheckPut(call.Arguments, DestinationHandle);
        Assert.Equal(op, call.Arguments.UInt());
        Assert.Equal(Offload, call.Arguments.FixedBytes(16));
        Assert.Equal(0, call.Arguments.Remaining);
        return call;
    }
}
