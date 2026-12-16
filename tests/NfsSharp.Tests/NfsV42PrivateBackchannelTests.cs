using System.Net;
using System.Net.Sockets;
using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed partial class NfsV42PrivateBackchannelTests
{
    private const uint Program = 0x4000_0000;
    private const uint User = 2001;
    private const uint Group = 2002;
    private const uint ClientSequence = 3;
    private const ulong ClientId = 101;
    private static readonly byte[] SessionId = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task NegotiatesOneSlotAndProcessesNullSequenceAndRecallOnTheEstablishedStream(bool replyCache)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        var ct = deadline.Token;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var localClient = new TcpClient();
        await localClient.ConnectAsync((IPEndPoint)listener.LocalEndpoint, ct);
        using var localServer = await listener.AcceptTcpClientAsync(ct);
        var stream = localServer.GetStream();
        await using var rpc = new RpcClient(localClient.GetStream(),
            NfsClientOptions.Default with { MaxRetries = 0, MaxOutstandingRpcCallsPerConnection = 1 });
        var opening = NfsV41Session.OpenWithBackchannelAsync(rpc, User, Group, ct);

        var exchange = await ReadCompoundCallAsync(stream, (uint)NfsV4Op.ExchangeId, ct);
        await SendCompoundReplyAsync(stream, exchange, writer =>
        {
            writer.ULong(ClientId);
            writer.UInt(ClientSequence);
            writer.UInt(0x10000);
            writer.UInt(0);
            writer.ULong(0);
            writer.Opaque([1]);
            writer.Opaque([2]);
            writer.UInt(0);
        }, ct);

        var create = await ReadCompoundCallAsync(stream, (uint)NfsV4Op.CreateSession, ct);
        Assert.Equal(ClientId, create.Arguments.ULong());
        Assert.Equal(ClientSequence, create.Arguments.UInt());
        Assert.Equal(2u, create.Arguments.UInt()); // associate this connection with the backchannel
        var fore = ReadChannelOffer(create.Arguments, 16);
        var back = ReadChannelOffer(create.Arguments, 2);
        Assert.Equal(Program, create.Arguments.UInt());
        Assert.Equal(1u, create.Arguments.UInt()); // one credential
        Assert.Equal(1u, create.Arguments.UInt()); // AUTH_SYS
        Assert.Equal(0u, create.Arguments.UInt());
        Assert.Equal("nfssharp", create.Arguments.Str());
        Assert.Equal(User, create.Arguments.UInt());
        Assert.Equal(Group, create.Arguments.UInt());
        Assert.Equal(0u, create.Arguments.UInt());
        Assert.Equal(0, create.Arguments.Remaining);

        await SendCallbackAsync(stream, 41, procedure: 0, body: null, ct);
        Assert.Equal(0, ReadAccepted(await RpcTransport.ReceiveRecordAsync(stream, ct), 41).Remaining);
        await SendCompoundReplyAsync(stream, create, writer =>
        {
            writer.FixedBytes(SessionId);
            writer.UInt(ClientSequence);
            writer.UInt(2);
            fore.Encode(writer);
            (replyCache ? back : back with { MaxResponseSizeCached = 0 }).Encode(writer);
        }, ct);
        var session = await opening;
        Assert.True(session.ObservedCallbackNull);

        var firstCallback = EncodeSequenceCallback(1, recall: false, replyCache);
        await SendCallbackAsync(stream, 42, procedure: 1, firstCallback, ct);
        AssertCallbackReply(ReadAccepted(await RpcTransport.ReceiveRecordAsync(stream, ct), 42),
            sequence: 1, recall: false);

        if (replyCache)
        {
            // A normal replay of the same slot request can use a different RPC XID.
            await SendCallbackAsync(stream, 43, procedure: 1, firstCallback, ct);
            AssertCallbackReply(ReadAccepted(await RpcTransport.ReceiveRecordAsync(stream, ct), 43),
                sequence: 1, recall: false);
        }

        await SendCallbackAsync(stream, 44, procedure: 1, EncodeSequenceCallback(2, recall: true, replyCache), ct);
        var messages = new[] { await RpcTransport.ReceiveRecordAsync(stream, ct), await RpcTransport.ReceiveRecordAsync(stream, ct) };
        static bool IsCall(byte[] message) => message[7] == 0;
        AssertCallbackReply(ReadAccepted(Assert.Single(messages, message => !IsCall(message)), 44), sequence: 2, recall: true);
        var limit = ParseCompoundCall(Assert.Single(messages, IsCall), (uint)NfsV4Op.Sequence);
        Assert.Equal(SessionId, limit.Arguments.FixedBytes(16));
        Assert.Equal(1u, limit.Arguments.UInt()); // first forechannel slot request
        Assert.Equal(0u, limit.Arguments.UInt());
        Assert.Equal(0u, limit.Arguments.UInt()); // advertised forechannel highest slot
        Assert.False(limit.Arguments.Bool());
        Assert.Equal(0, limit.Arguments.Remaining);
        await SendCompoundReplyAsync(stream, limit, writer =>
        {
            writer.FixedBytes(SessionId);
            writer.UInt(1); // forechannel sequence
            writer.UInt(0); // slot
            writer.UInt(0); // highest slot
            writer.UInt(0); // target highest slot
            writer.UInt(0); // status flags
        }, ct);

        var close = session.CloseAsync(ct);
        var destroySession = await ReadCompoundCallAsync(stream, (uint)NfsV4Op.DestroySession, ct);
        Assert.Equal(SessionId, destroySession.Arguments.FixedBytes(16));
        await SendCompoundReplyAsync(stream, destroySession, null, ct);
        var destroyClient = await ReadCompoundCallAsync(stream, (uint)NfsV4Op.DestroyClientId, ct);
        Assert.Equal(ClientId, destroyClient.Arguments.ULong());
        await SendCompoundReplyAsync(stream, destroyClient, null, ct);
        await close;
    }

    private static NfsV41ChannelAttributes ReadChannelOffer(XdrReader reader, uint maxOperations)
    {
        var parsed = NfsV41ChannelAttributes.Decode(reader);
        Assert.Equal(65536u, parsed.MaxRequestSize);
        Assert.Equal(65536u, parsed.MaxResponseSize);
        Assert.Equal(4096u, parsed.MaxResponseSizeCached);
        Assert.Equal(maxOperations, parsed.MaxOperations);
        Assert.Equal(1u, parsed.MaxRequests);
        Assert.Null(parsed.RdmaIrd);
        return parsed;
    }

    private static byte[] EncodeSequenceCallback(uint sequence, bool recall, bool replyCache)
    {
        var writer = new XdrWriter();
        writer.Opaque([0x63]);
        writer.UInt(2);
        writer.UInt(0);
        writer.UInt(recall ? 2u : 1u);
        writer.UInt(11); // CB_SEQUENCE
        writer.FixedBytes(SessionId);
        writer.UInt(sequence);
        writer.UInt(0); // slot
        writer.UInt(0); // highest slot
        writer.Bool(replyCache);
        writer.UInt(0); // referring calls
        if (recall)
        {
            writer.UInt(10); // CB_RECALL_SLOT
            writer.UInt(0); // target highest forechannel slot
        }
        return writer.ToArray();
    }

    private static void AssertCallbackReply(XdrReader result, uint sequence, bool recall)
    {
        Assert.Equal(0u, result.UInt()); // NFS4_OK
        Assert.Equal(new byte[] { 0x63 }, result.Opaque());
        Assert.Equal(recall ? 2u : 1u, result.UInt());
        Assert.Equal(11u, result.UInt());
        Assert.Equal(0u, result.UInt());
        Assert.Equal(SessionId, result.FixedBytes(16));
        Assert.Equal(sequence, result.UInt());
        Assert.Equal(0u, result.UInt());
        Assert.Equal(0u, result.UInt());
        Assert.Equal(0u, result.UInt());
        if (recall)
        {
            Assert.Equal(10u, result.UInt());
            Assert.Equal(0u, result.UInt());
        }
        Assert.Equal(0, result.Remaining);
    }

    private static Task SendCallbackAsync(Stream stream, uint xid, uint procedure, byte[]? body, CancellationToken ct)
    {
        var writer = new XdrWriter();
        writer.UInt(xid);
        writer.UInt(0); // CALL
        writer.UInt(2); // RPC protocol
        writer.UInt(Program);
        writer.UInt(1); // RFC 7863 NFS_CB program version
        writer.UInt(procedure);
        writer.UInt(1); // AUTH_SYS
        writer.Opaque(RpcAuthSys.Encode(12, "fixture-peer", User, Group, []));
        writer.UInt(0); // AUTH_NONE verifier
        writer.Opaque([]);
        if (body is not null)
            writer.Raw(body);
        return RpcTransport.SendRecordAsync(stream, writer.ToArray(), ct);
    }

    private sealed record CompoundCall(uint Xid, byte[] Tag, uint Operation, XdrReader Arguments);

    private static async Task<CompoundCall> ReadCompoundCallAsync(Stream stream, uint operation, CancellationToken ct) =>
        ParseCompoundCall(await RpcTransport.ReceiveRecordAsync(stream, ct), operation);

    private static CompoundCall ParseCompoundCall(byte[] record, uint operation, uint operationCount = 1)
    {
        var reader = new XdrReader(record);
        var xid = reader.UInt();
        Assert.Equal(0u, reader.UInt());
        Assert.Equal(2u, reader.UInt());
        Assert.Equal(100003u, reader.UInt());
        Assert.Equal(4u, reader.UInt());
        Assert.Equal(1u, reader.UInt());
        Assert.Equal(1u, reader.UInt());
        reader.SkipOpaque(400);
        Assert.Equal(0u, reader.UInt());
        Assert.Empty(reader.Opaque());
        var tag = reader.Opaque();
        Assert.Equal(2u, reader.UInt());
        Assert.Equal(operationCount, reader.UInt());
        Assert.Equal(operation, reader.UInt());
        return new(xid, tag, operation, reader);
    }

    private static Task SendCompoundReplyAsync(Stream stream, CompoundCall call, Action<XdrWriter>? encode, CancellationToken ct)
    {
        var writer = new XdrWriter();
        writer.UInt(call.Xid);
        writer.UInt(1); // REPLY
        writer.UInt(0); // accepted
        writer.UInt(0);
        writer.Opaque([]);
        writer.UInt(0); // RPC success
        writer.UInt(0); // NFS4_OK
        writer.Opaque(call.Tag);
        writer.UInt(1);
        writer.UInt(call.Operation);
        writer.UInt(0); // operation success
        encode?.Invoke(writer);
        return RpcTransport.SendRecordAsync(stream, writer.ToArray(), ct);
    }

    private static XdrReader ReadAccepted(byte[] record, uint xid) => RpcReplyParser.Decode(record, xid).Body;
}
