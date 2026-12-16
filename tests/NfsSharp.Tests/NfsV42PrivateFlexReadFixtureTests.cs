using System.Net;
using System.Net.Sockets;
using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed partial class NfsV42PrivateBackchannelTests
{
    private static readonly byte[] FlexFile = Convert.FromHexString("223344556677889900aabbccddeeff11");
    private static readonly byte[] FlexDevice = Convert.FromHexString("331144556677889900aabbccddeeff11");
    private static readonly byte[] FlexLayoutState = Convert.FromHexString("000000015577889900aabbccddeeff11");
    private static readonly byte[] FlexExpected = [.."NfsSharp Flex Files read-only seed v1\n"u8, 0, 1, 127, 128, 255, 10];

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ReadsOnlyTheFixedFileThroughTheApprovedV3DataChannelBeforeReturningItsLayout(bool linuxOpaqueSuffix)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        var ct = deadline.Token;
        using var metadataListener = new TcpListener(IPAddress.Loopback, 0);
        using var dataListener = new TcpListener(IPAddress.Loopback, 0);
        metadataListener.Start();
        dataListener.Start();
        using var metadataSocket = new TcpClient();
        using var dataSocket = new TcpClient();
        await metadataSocket.ConnectAsync((IPEndPoint)metadataListener.LocalEndpoint, ct);
        using var server = await metadataListener.AcceptTcpClientAsync(ct);
        var stream = server.GetStream();
        var options = NfsClientOptions.Default with
        {
            UserId = 2001, GroupId = 2001, MaxRetries = 0, MaxOutstandingRpcCallsPerConnection = 1
        };
        await using var rpc = new RpcClient(metadataSocket.GetStream(), options);
        var opening = NfsV41Session.OpenPnfsMetadataOnlyAsync(rpc, 2001, 2001, ct);

        var exchange = await ReadCompoundCallAsync(stream, 42, ct);
        exchange.Arguments.FixedBytes(8);
        exchange.Arguments.SkipOpaque(64);
        Assert.Equal(0x00020004u, exchange.Arguments.UInt());
        Assert.Equal(0u, exchange.Arguments.UInt());
        Assert.Equal(0u, exchange.Arguments.UInt());
        Assert.Equal(0, exchange.Arguments.Remaining);
        await SendCompoundReplyAsync(stream, exchange, w =>
        {
            w.ULong(ClientId); w.UInt(ClientSequence); w.UInt(0x20000); w.UInt(0);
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
        var session = await opening;
        // The general session API remains metadata-only.
        await Assert.ThrowsAsync<NfsException>(() => session.CompoundAsync("no-layout", ct, (NfsV4Op.LayoutGet, null)));
        var seeded = session.ReadLinuxFlexFixtureSeedAsync(new(IPAddress.Loopback, 2049), async (approved, token) =>
        {
            Assert.Equal(new IPEndPoint(IPAddress.Loopback, 2049), approved);
            await dataSocket.ConnectAsync((IPEndPoint)dataListener.LocalEndpoint, token);
            return new RpcClient(dataSocket.GetStream(), options with { UserId = 2002 });
        }, ct);

        var fresh = await ReadForechannelAsync(stream, "flex-fresh", 2, 1, ct);
        Assert.Equal(58u, fresh.Arguments.UInt());
        Assert.False(fresh.Arguments.Bool());
        Assert.Equal(0, fresh.Arguments.Remaining);
        await ReplyForechannelAsync(stream, fresh, 1, 2, 0, w => Result(w, 58), ct);

        var fileOpen = await ReadForechannelAsync(stream, "flex-open", 5, 2, ct);
        Assert.Equal(24u, fileOpen.Arguments.UInt());
        Assert.Equal(15u, fileOpen.Arguments.UInt());
        Assert.Equal("export", fileOpen.Arguments.Str());
        Assert.Equal(18u, fileOpen.Arguments.UInt());
        Assert.Equal(0u, fileOpen.Arguments.UInt());
        Assert.Equal(0x401u, fileOpen.Arguments.UInt());
        Assert.Equal(0u, fileOpen.Arguments.UInt());
        Assert.Equal(ClientId, fileOpen.Arguments.ULong());
        fileOpen.Arguments.SkipOpaque(64);
        Assert.Equal(0u, fileOpen.Arguments.UInt());
        Assert.Equal(0u, fileOpen.Arguments.UInt());
        Assert.Equal("flex-read.seed", fileOpen.Arguments.Str());
        Assert.Equal(10u, fileOpen.Arguments.UInt());
        Assert.Equal(0, fileOpen.Arguments.Remaining);
        await ReplyForechannelAsync(stream, fileOpen, 2, 5, 0, w =>
        {
            Result(w, 24); Result(w, 15); Result(w, 18);
            w.FixedBytes(SourceOpen); w.Bool(true); w.ULong(2); w.ULong(2);
            w.UInt(0); w.UInt(0); w.UInt(0);
            Result(w, 10); w.Opaque(FlexFile);
        }, ct);

        var layout = await ReadForechannelAsync(stream, "flex-acquire", 3, 3, ct);
        CheckPut(layout.Arguments, FlexFile);
        Assert.Equal(50u, layout.Arguments.UInt());
        Assert.False(layout.Arguments.Bool());
        Assert.Equal(4u, layout.Arguments.UInt());
        Assert.Equal(1u, layout.Arguments.UInt());
        Assert.Equal(0ul, layout.Arguments.ULong());
        Assert.Equal(ulong.MaxValue, layout.Arguments.ULong());
        Assert.Equal((ulong)FlexExpected.Length, layout.Arguments.ULong());
        Assert.Equal(SourceOpen, layout.Arguments.FixedBytes(16));
        Assert.Equal(2048u, layout.Arguments.UInt());
        Assert.Equal(0, layout.Arguments.Remaining);
        await ReplyForechannelAsync(stream, layout, 3, 3, 0, w =>
        {
            Result(w, 22); Result(w, 50);
            w.Bool(false); w.FixedBytes(FlexLayoutState);
            w.UInt(1);
            w.ULong(0); w.ULong(ulong.MaxValue); w.UInt(1); w.UInt(4);
            var flex = new XdrWriter();
            flex.ULong(0); flex.UInt(1); flex.UInt(1); flex.FixedBytes(FlexDevice); flex.UInt(1);
            flex.FixedBytes(new byte[16]); flex.UInt(1); flex.Opaque(FlexFile);
            flex.Str("2002"); flex.Str("2001"); flex.UInt(7); flex.UInt(0);
            if (linuxOpaqueSuffix) flex.Raw(new byte[8]);
            w.Opaque(flex.ToArray());
        }, ct);

        var device = await ReadForechannelAsync(stream, "flex-device", 2, 4, ct, cache: false);
        Assert.Equal(47u, device.Arguments.UInt());
        Assert.Equal(FlexDevice, device.Arguments.FixedBytes(16));
        Assert.Equal(4u, device.Arguments.UInt());
        Assert.Equal(2048u, device.Arguments.UInt());
        Assert.Equal(0u, device.Arguments.UInt());
        Assert.Equal(0, device.Arguments.Remaining);
        Assert.False(dataListener.Pending());
        await ReplyForechannelAsync(stream, device, 4, 2, 0, w =>
        {
            Result(w, 47); w.UInt(4);
            var address = new XdrWriter();
            address.UInt(1); address.Str("tcp"); address.Str("127.0.0.1.8.1");
            address.UInt(1); address.UInt(3); address.UInt(0); address.UInt(32768); address.UInt(32768);
            address.Bool(false);
            if (linuxOpaqueSuffix) address.Raw(new byte[4]);
            w.Opaque(address.ToArray());
            w.UInt(0);
        }, ct);

        using var dataServer = await dataListener.AcceptTcpClientAsync(ct);
        await HandleFlexDataReadAsync(dataServer.GetStream(), ct);

        var returned = await ReadForechannelAsync(stream, "flex-return", 3, 5, ct);
        CheckPut(returned.Arguments, FlexFile);
        Assert.Equal(51u, returned.Arguments.UInt());
        Assert.False(returned.Arguments.Bool()); Assert.Equal(4u, returned.Arguments.UInt());
        Assert.Equal(1u, returned.Arguments.UInt()); Assert.Equal(1u, returned.Arguments.UInt());
        Assert.Equal(0ul, returned.Arguments.ULong()); Assert.Equal(ulong.MaxValue, returned.Arguments.ULong());
        Assert.Equal(FlexLayoutState, returned.Arguments.FixedBytes(16));
        Assert.Equal(new byte[8], returned.Arguments.Opaque()); Assert.Equal(0, returned.Arguments.Remaining);
        Assert.False(seeded.IsCompleted);
        await ReplyForechannelAsync(stream, returned, 5, 3, 0, w => { Result(w, 22); Result(w, 51); w.Bool(false); }, ct);

        var close = await ReadForechannelAsync(stream, "flex-close", 3, 6, ct);
        await HandleCloseAsync(stream, close, 6, FlexFile, SourceOpen, ct);
        Assert.Equal(FlexExpected, await seeded);
        Assert.False(session.IsRetired);
    }

    private static async Task HandleFlexDataReadAsync(Stream stream, CancellationToken ct)
    {
        var r = new XdrReader(await RpcTransport.ReceiveRecordAsync(stream, ct));
        var xid = r.UInt();
        Assert.Equal(0u, r.UInt()); Assert.Equal(2u, r.UInt()); Assert.Equal(100003u, r.UInt());
        Assert.Equal(3u, r.UInt()); Assert.Equal(6u, r.UInt()); Assert.Equal(1u, r.UInt());
        var claims = new XdrReader(r.Opaque(400));
        claims.UInt(); claims.SkipOpaque(255);
        Assert.Equal(2002u, claims.UInt()); Assert.Equal(2001u, claims.UInt());
        Assert.Equal(0u, claims.UInt()); Assert.Equal(0, claims.Remaining);
        Assert.Equal(0u, r.UInt()); Assert.Empty(r.Opaque());
        Assert.Equal(FlexFile, r.Opaque()); Assert.Equal(0ul, r.ULong());
        Assert.Equal((uint)FlexExpected.Length, r.UInt()); Assert.Equal(0, r.Remaining);
        var response = new XdrWriter();
        response.UInt(xid); response.UInt(1); response.UInt(0); response.UInt(0); response.Opaque([]);
        response.UInt(0); response.UInt(0); response.Bool(false);
        response.UInt((uint)FlexExpected.Length); response.Bool(true); response.Opaque(FlexExpected);
        await RpcTransport.SendRecordAsync(stream, response.ToArray(), ct);
    }
}
