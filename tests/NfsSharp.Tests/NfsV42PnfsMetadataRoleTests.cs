using System.Net;
using System.Net.Sockets;
using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed partial class NfsV42PrivateBackchannelTests
{
    [Theory]
    [InlineData(0x20000u)]
    [InlineData(0x60000u)]
    public async Task PrivatePnfsRoleRequiresMdsAndSameConnectionCallbackAndAllowsOnlyMetadata(uint role)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        var ct = deadline.Token;
        var (client, peer) = await ConnectMetadataFixtureAsync(ct);
        using var localClient = client;
        using var localPeer = peer;
        await using var rpc = MakeMetadataFixtureRpc(client);
        var stream = peer.GetStream();
        var opening = NfsV41Session.OpenPnfsMetadataOnlyAsync(rpc, User, Group, ct);

        await AdvertiseMetadataRoleAsync(stream, role, ct);
        await AcceptMetadataBackchannelAsync(stream, accept: true, ct);
        var session = await opening;

        // An accepted MDS role is not permission to acquire a layout or send file data.
        await Assert.ThrowsAsync<NfsException>(() => session.CompoundAsync("layout", ct, (NfsV4Op.LayoutGet, null)));
        await Assert.ThrowsAsync<NfsException>(() => session.CompoundAsync("write", ct, (NfsV4Op.Write, null)));
        var metadata = session.CompoundAsync("pnfs-meta", ct,
            (NfsV4Op.PutRootFh, null),
            (NfsV4Op.GetAttr, writer => NfsV4Bitmap.Of(NfsV4Attr.Type).Encode(writer)));
        var request = ParseCompoundCall(await RpcTransport.ReceiveRecordAsync(stream, ct), (uint)NfsV4Op.Sequence, 3);
        Assert.Equal(SessionId, request.Arguments.FixedBytes(16));
        Assert.Equal(1u, request.Arguments.UInt());
        Assert.Equal(0u, request.Arguments.UInt());
        Assert.Equal(0u, request.Arguments.UInt());
        Assert.False(request.Arguments.Bool());
        Assert.Equal((uint)NfsV4Op.PutRootFh, request.Arguments.UInt());
        Assert.Equal((uint)NfsV4Op.GetAttr, request.Arguments.UInt());
        Assert.Equal(new uint[] { 2 }, NfsV4Bitmap.Decode(request.Arguments).Masks);
        Assert.Equal(0, request.Arguments.Remaining);
        await SendMetadataReplyAsync(stream, request, ct);
        var reply = await metadata;
        Assert.Equal(0u, reply.Status);
        Assert.Equal(2, reply.Results.Count);
        var data = reply.Results[1].Data!;
        Assert.Equal(new uint[] { 2 }, NfsV4Bitmap.Decode(data).Masks);
        Assert.Equal((uint)NfsV4FType.Dir, new XdrReader(data.Opaque(4)).UInt());
        Assert.False(session.ReportedCallbackPathDown);

        var closing = session.CloseAsync(ct);
        await AcknowledgeMetadataCleanupAsync(stream, ct);
        await closing;
    }

    [Theory]
    [InlineData(0x10000u)]
    [InlineData(0x40000u)]
    [InlineData(0x30000u)]
    public async Task PrivatePnfsRoleRefusesNonMdsDsOnlyAndContradictoryRoleBeforeCreateSession(uint role)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var ct = deadline.Token;
        var (client, peer) = await ConnectMetadataFixtureAsync(ct);
        using var localClient = client;
        using var localPeer = peer;
        await using var rpc = MakeMetadataFixtureRpc(client);
        var opening = NfsV41Session.OpenPnfsMetadataOnlyAsync(rpc, User, Group, ct);
        var stream = peer.GetStream();

        await AdvertiseMetadataRoleAsync(stream, role, ct);
        var failure = await Assert.ThrowsAsync<NfsException>(() => opening);
        Assert.Contains("pNFS metadata server", failure.Message);
        var inbound = new byte[1];
        Assert.Equal(0, await stream.ReadAsync(inbound, ct));
    }

    [Fact]
    public async Task PrivatePnfsRoleDestroysSessionWhenTheServerDeclinesTheCallbackFlag()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var ct = deadline.Token;
        var (client, peer) = await ConnectMetadataFixtureAsync(ct);
        using var localClient = client;
        using var localPeer = peer;
        await using var rpc = MakeMetadataFixtureRpc(client);
        var opening = NfsV41Session.OpenPnfsMetadataOnlyAsync(rpc, User, Group, ct);
        var stream = peer.GetStream();

        await AdvertiseMetadataRoleAsync(stream, 0x20000, ct);
        await AcceptMetadataBackchannelAsync(stream, accept: false, ct);
        await AcknowledgeMetadataCleanupAsync(stream, ct);
        var failure = await Assert.ThrowsAsync<NfsException>(() => opening);
        Assert.Contains("did not accept the requested backchannel", failure.Message);
    }

    private static RpcClient MakeMetadataFixtureRpc(TcpClient client) =>
        new(client.GetStream(), NfsClientOptions.Default with
        {
            MaxRetries = 0,
            MaxOutstandingRpcCallsPerConnection = 1
        });

    private static async Task<(TcpClient Client, TcpClient Peer)> ConnectMetadataFixtureAsync(CancellationToken ct)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var client = new TcpClient();
        try
        {
            await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint, ct);
            return (client, await listener.AcceptTcpClientAsync(ct));
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private static async Task AdvertiseMetadataRoleAsync(Stream stream, uint mdsRole, CancellationToken ct)
    {
        var exchange = await ReadCompoundCallAsync(stream, (uint)NfsV4Op.ExchangeId, ct);
        Assert.Equal(8, exchange.Arguments.FixedBytes(8).Length);
        Assert.Equal(16, exchange.Arguments.Opaque().Length);
        Assert.Equal(0x20004u, exchange.Arguments.UInt()); // MDS and optional fencing; never DS or NON_PNFS
        Assert.Equal(0u, exchange.Arguments.UInt()); // SP4_NONE
        Assert.Equal(0u, exchange.Arguments.UInt());
        Assert.Equal(0, exchange.Arguments.Remaining);
        await SendCompoundReplyAsync(stream, exchange, writer =>
        {
            writer.ULong(ClientId);
            writer.UInt(ClientSequence);
            writer.UInt(mdsRole);
            writer.UInt(0);
            writer.ULong(0);
            writer.Opaque([1]);
            writer.Opaque([2]);
            writer.UInt(0);
        }, ct);
    }

    private static async Task AcceptMetadataBackchannelAsync(Stream stream, bool accept, CancellationToken ct)
    {
        var create = await ReadCompoundCallAsync(stream, (uint)NfsV4Op.CreateSession, ct);
        Assert.Equal(ClientId, create.Arguments.ULong());
        Assert.Equal(ClientSequence, create.Arguments.UInt());
        Assert.Equal(2u, create.Arguments.UInt());
        var fore = ReadChannelOffer(create.Arguments, 16);
        var back = ReadChannelOffer(create.Arguments, 2);
        Assert.Equal(Program, create.Arguments.UInt());
        Assert.Equal(1u, create.Arguments.UInt());
        Assert.Equal(1u, create.Arguments.UInt());
        Assert.Equal(0u, create.Arguments.UInt());
        Assert.Equal("nfssharp", create.Arguments.Str());
        Assert.Equal(User, create.Arguments.UInt());
        Assert.Equal(Group, create.Arguments.UInt());
        Assert.Equal(0u, create.Arguments.UInt());
        Assert.Equal(0, create.Arguments.Remaining);

        if (accept)
        {
            await SendCallbackAsync(stream, 95, procedure: 0, body: null, ct);
            Assert.Equal(0, ReadAccepted(await RpcTransport.ReceiveRecordAsync(stream, ct), 95).Remaining);
        }
        await SendCompoundReplyAsync(stream, create, writer =>
        {
            writer.FixedBytes(SessionId);
            writer.UInt(ClientSequence);
            writer.UInt(accept ? 2u : 0u);
            fore.Encode(writer);
            back.Encode(writer);
        }, ct);
    }

    private static async Task AcknowledgeMetadataCleanupAsync(Stream stream, CancellationToken ct)
    {
        var destroySession = await ReadCompoundCallAsync(stream, (uint)NfsV4Op.DestroySession, ct);
        Assert.Equal(SessionId, destroySession.Arguments.FixedBytes(16));
        await SendCompoundReplyAsync(stream, destroySession, null, ct);
        var destroyClient = await ReadCompoundCallAsync(stream, (uint)NfsV4Op.DestroyClientId, ct);
        Assert.Equal(ClientId, destroyClient.Arguments.ULong());
        await SendCompoundReplyAsync(stream, destroyClient, null, ct);
    }

    private static Task SendMetadataReplyAsync(Stream stream, CompoundCall call, CancellationToken ct)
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
        writer.UInt(3);
        writer.UInt(call.Operation);
        writer.UInt(0);
        writer.FixedBytes(SessionId);
        writer.UInt(1);
        writer.UInt(0);
        writer.UInt(0);
        writer.UInt(0);
        writer.UInt(0);
        writer.UInt((uint)NfsV4Op.PutRootFh);
        writer.UInt(0);
        writer.UInt((uint)NfsV4Op.GetAttr);
        writer.UInt(0);
        new NfsV4Bitmap(2).Encode(writer);
        writer.Opaque([0, 0, 0, (byte)NfsV4FType.Dir]);
        return RpcTransport.SendRecordAsync(stream, writer.ToArray(), ct);
    }
}
