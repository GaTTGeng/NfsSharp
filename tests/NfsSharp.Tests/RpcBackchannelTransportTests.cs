using System.Net;
using System.Net.Sockets;
using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class RpcBackchannelTransportTests
{
    private const uint ForwardProgram = 100003;
    private const uint CallbackProgram = 0x4000_0101;
    private const uint Xid = 21;

    [Fact]
    public async Task CallbackUsesEstablishedConnectionWithoutConsumingForwardWaiter()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var ct = deadline.Token;
        var (connection, server) = await CreateConnectionAsync(ct);
        await using var ownedConnection = connection;
        await using var peer = server;
        var callback = EncodeCall(Xid, CallbackProgram, 44);
        connection.EnableCallbackHandler(record =>
        {
            Assert.Equal(callback, record.ToArray());
            return EncodeReply(Xid, 45);
        }, maxCallRecordBytes: 1024, maxReplyRecordBytes: 1024);

        var forward = EncodeCall(Xid, ForwardProgram, 55);
        Assert.True(connection.TryRegister(Xid, out var pending));
        var forwardCall = connection.SendAndReceiveAsync(Xid, pending, forward, ct);
        Assert.Equal(forward, await RpcTransport.ReceiveRecordAsync(peer, ct));

        await RpcTransport.SendRecordAsync(peer, callback, ct);
        Assert.Equal(EncodeReply(Xid, 45), await RpcTransport.ReceiveRecordAsync(peer, ct));
        Assert.False(forwardCall.IsCompleted);
        Assert.Equal(1, connection.PendingCallCount);

        var reply = EncodeReply(Xid, 56);
        await RpcTransport.SendRecordAsync(peer, reply, ct);
        Assert.Equal(reply, await forwardCall);
        Assert.Equal(0, connection.PendingCallCount);
    }

    [Fact]
    public async Task CallbackBeyondConfiguredLimitDoesNotEnterHandler()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var ct = deadline.Token;
        var (connection, server) = await CreateConnectionAsync(ct);
        await using var ownedConnection = connection;
        await using var peer = server;
        var dispatched = false;
        connection.EnableCallbackHandler(_ =>
        {
            dispatched = true;
            return EncodeReply(Xid, 45);
        }, maxCallRecordBytes: 40, maxReplyRecordBytes: 1024);
        var forward = EncodeCall(Xid, ForwardProgram, 55);
        Assert.True(connection.TryRegister(Xid, out var pending));
        var forwardCall = connection.SendAndReceiveAsync(Xid, pending, forward, ct);
        Assert.Equal(forward, await RpcTransport.ReceiveRecordAsync(peer, ct));

        await RpcTransport.SendRecordAsync(peer, EncodeCall(Xid, CallbackProgram, 44), ct);

        var failure = await Assert.ThrowsAsync<NfsException>(() => forwardCall);
        Assert.Contains("outside its record bounds", failure.InnerException?.Message);
        Assert.False(dispatched);
        Assert.False(connection.IsHealthy);
        Assert.Equal(0, connection.PendingCallCount);
    }

    [Fact]
    public async Task ConnectionWithoutCallbackHandlerRetainsReplyValidation()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var ct = deadline.Token;
        var (connection, server) = await CreateConnectionAsync(ct);
        await using var ownedConnection = connection;
        await using var peer = server;
        var forward = EncodeCall(Xid, ForwardProgram, 55);
        Assert.True(connection.TryRegister(Xid, out var pending));
        var forwardCall = connection.SendAndReceiveAsync(Xid, pending, forward, ct);
        Assert.Equal(forward, await RpcTransport.ReceiveRecordAsync(peer, ct));

        await RpcTransport.SendRecordAsync(peer, EncodeCall(Xid, CallbackProgram, 44), ct);

        var record = await forwardCall;
        var failure = Assert.Throws<NfsException>(() => RpcReplyParser.Decode(record, Xid));
        Assert.Contains("Unexpected RPC message type", failure.Message);
        Assert.Equal(0, connection.PendingCallCount);
    }

    private static async Task<(RpcConnection Connection, NetworkStream Server)> CreateConnectionAsync(CancellationToken ct)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await client.ConnectAsync(listener.LocalEndpoint, ct);
            var server = await listener.AcceptSocketAsync(ct);
            return (new RpcConnection(client, generation: 1, maxOutstandingCalls: 2,
                recordCompletionTimeout: TimeSpan.FromSeconds(5)), new NetworkStream(server, ownsSocket: true));
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private static byte[] EncodeCall(uint xid, uint program, uint argument)
    {
        var writer = new XdrWriter();
        writer.UInt(xid);
        writer.UInt(0); // CALL
        writer.UInt(2); // RPC message protocol
        writer.UInt(program);
        writer.UInt(1); // fixture program version
        writer.UInt(1); // fixture procedure
        writer.UInt(0); // AUTH_NONE credentials
        writer.Opaque([]);
        writer.UInt(0); // AUTH_NONE verifier
        writer.Opaque([]);
        writer.UInt(argument);
        return writer.ToArray();
    }

    private static byte[] EncodeReply(uint xid, uint result)
    {
        var writer = new XdrWriter();
        writer.UInt(xid);
        writer.UInt(1); // REPLY
        writer.UInt(0); // accepted
        writer.UInt(0); // AUTH_NONE verifier
        writer.Opaque([]);
        writer.UInt(0); // success
        writer.UInt(result);
        return writer.ToArray();
    }
}
