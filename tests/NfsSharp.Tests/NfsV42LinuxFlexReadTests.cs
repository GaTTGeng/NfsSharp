using System.Net;
using System.Net.Sockets;
using NfsSharp.Client;
using NfsSharp.Protocol;
using Xunit.Abstractions;

namespace NfsSharp.Tests;

public sealed class NfsV42LinuxFlexReadFactAttribute : FactAttribute
{
    public NfsV42LinuxFlexReadFactAttribute()
    {
        if (!OperatingSystem.IsLinux() ||
            Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true" ||
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") != "github-hosted" ||
            Environment.GetEnvironmentVariable("NFSSHARP_NFSV42_BACKEND") != "linux-flex-read" ||
            Environment.GetEnvironmentVariable("NFSSHARP_RUN_NFSV42_LINUX_FLEX_READ") != "1")
            Skip = "Requires the isolated read-only Linux Flex Files fixture on a disposable GitHub-hosted runner.";
    }
}

public sealed class NfsV42LinuxFlexReadTests(ITestOutputHelper output)
{
    [NfsV42LinuxFlexReadFact]
    public async Task ReadsKnownSeedThroughV3DataServerAndReturnsLayout()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        var ct = deadline.Token;
        var endpoint = new IPEndPoint(IPAddress.Loopback, NfsV42FlexLoopbackReadContract.ApprovedPort);
        var metadataOptions = NfsClientOptions.Default with
        {
            UserId = NfsV42FlexLoopbackReadContract.MetadataUser,
            GroupId = NfsV42FlexLoopbackReadContract.DataGroup,
            EnableExperimentalNfsV42 = true,
            UsePrivilegedSourcePort = false, PortmapPort = 0, MaxRetries = 0,
            MaxOutstandingRpcCallsPerConnection = 1, CommandTimeout = TimeSpan.FromSeconds(5)
        };
        using var metadataSocket = new TcpClient(AddressFamily.InterNetwork);
        await metadataSocket.ConnectAsync(endpoint, ct);
        var established = Assert.IsType<IPEndPoint>(metadataSocket.Client.RemoteEndPoint);
        Assert.Equal(endpoint, established);

        await using var rpc = new RpcClient(metadataSocket.GetStream(), metadataOptions);
        var session = await NfsV41Session.OpenPnfsMetadataOnlyAsync(rpc,
            metadataOptions.UserId, metadataOptions.GroupId, ct);
        var verified = false;
        try
        {
            var received = await session.ReadLinuxFlexFixtureSeedAsync(established, ConnectDataAsync, ct);
            byte[] expected = [.."NfsSharp Flex Files read-only seed v1\n"u8, 0, 1, 127, 128, 255, 10];
            Assert.Equal(expected, received);
            verified = true;
        }
        finally
        {
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            try { if (!session.IsRetired) await session.CloseAsync(cleanup.Token); }
            catch when (!verified) { /* Preserve the primary test result. */ }
        }
        output.WriteLine("Verified a Flex READ layout, exact NFSv3 seed bytes and EOF, LAYOUTRETURN, and CLOSE.");
        output.WriteLine("The Linux fixture does not exercise live layout recall or write layouts.");

        async Task<RpcClient> ConnectDataAsync(IPEndPoint approved, CancellationToken token)
        {
            Assert.Equal(endpoint, approved);
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                await socket.ConnectAsync(endpoint, token);
                Assert.Equal(endpoint, socket.RemoteEndPoint);
                return new RpcClient(new NetworkStream(socket, ownsSocket: true),
                    metadataOptions with { UserId = NfsV42FlexLoopbackReadContract.DataUser });
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }
    }
}
