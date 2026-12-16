using System.Net;
using System.Net.Sockets;
using NfsSharp.Client;
using NfsSharp.Protocol;
using Xunit.Abstractions;

namespace NfsSharp.Tests;

public sealed class NfsV42LinuxBackchannelFactAttribute : FactAttribute
{
    public NfsV42LinuxBackchannelFactAttribute()
    {
        if (!OperatingSystem.IsLinux() ||
            Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true" ||
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") != "github-hosted" ||
            Environment.GetEnvironmentVariable("NFSSHARP_NFSV42_BACKEND") != "linux-kernel" ||
            Environment.GetEnvironmentVariable("NFSSHARP_RUN_NFSV42_LINUX_BACKCHANNEL") != "1")
            Skip = "Opt in only on the disposable GitHub-hosted Linux kernel NFSv4.2 fixture.";
    }
}

public sealed class NfsV42LinuxBackchannelTests(ITestOutputHelper output)
{
    [NfsV42LinuxBackchannelFact]
    public async Task ObtainsBackchannelFlagAndReadsMetadataWithoutPathDown()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var ct = deadline.Token;
        using var client = new TcpClient(AddressFamily.InterNetwork);
        await client.ConnectAsync(IPAddress.Loopback, 2049, ct);
        var options = NfsClientOptions.Default with
        {
            UserId = 2001, GroupId = 2001, UsePrivilegedSourcePort = false,
            CommandTimeout = TimeSpan.FromSeconds(5), MaxRetries = 0, MaxOutstandingRpcCallsPerConnection = 1
        };
        await using var rpc = new RpcClient(client.GetStream(), options);
        // Opening fails if the reply does not explicitly acknowledge the connection's backchannel.
        var session = await NfsV41Session.OpenWithBackchannelAsync(rpc, options.UserId, options.GroupId, ct);
        var verified = false;
        try
        {
            var reply = await session.CompoundAsync("linux-back-metadata", ct,
                (NfsV4Op.PutRootFh, null),
                (NfsV4Op.Lookup, writer => writer.Str("export")),
                (NfsV4Op.GetAttr, writer => NfsV4Bitmap.Of(NfsV4Attr.Type).Encode(writer)));
            Assert.Equal(NfsV4Status.Ok, reply.Status);
            Assert.Equal(3, reply.Results.Count);
            Assert.All(reply.Results, result => Assert.Equal(NfsV4Status.Ok, result.Status));
            var attributes = reply.Results[^1].Data!;
            var masks = NfsV4Bitmap.Decode(attributes).Masks;
            Assert.NotEmpty(masks);
            Assert.Equal(1u << (int)NfsV4Attr.Type, masks[0]);
            Assert.All(masks.Skip(1), word => Assert.Equal(0u, word));
            Assert.Equal((uint)NfsV4FType.Dir, new XdrReader(attributes.Opaque(4)).UInt());
            Assert.Equal(0, attributes.Remaining);
            Assert.False(session.ReportedCallbackPathDown);
            output.WriteLine("Exact CREATE_SESSION flag accepted; metadata returned a directory; path-down flag absent.");
            output.WriteLine("Authenticated CB_NULL observed: {0}. This signal is not required for Linux negotiation evidence.",
                session.ObservedCallbackNull);
            verified = true;
        }
        finally
        {
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            try { await session.CloseAsync(cleanup.Token); }
            catch when (!verified)
            {
                // Preserve the primary failure. The runner's export is disposable.
            }
        }
        output.WriteLine("DESTROY_SESSION and DESTROY_CLIENTID completed on the established stream.");
    }
}
