using System.Net;
using System.Net.Sockets;
using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV41IntegrationFactAttribute : FactAttribute
{
    public NfsV41IntegrationFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("NFSSHARP_RUN_NFSV41_INTEGRATION") != "1")
            Skip = "Opt in only with the disposable read-only NFSv4.1 Ganesha MEM fixture.";
    }
}

[Trait("Category", "NfsV41Integration")]
public sealed class NfsV41IntegrationTests
{
    [NfsV41IntegrationFact]
    public async Task GaneshaMem_ReadsMetadataAcrossMissingNameThenReleasesSessionAndClient()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        using var connection = new TcpClient(AddressFamily.InterNetwork);
        await connection.ConnectAsync(IPAddress.Loopback, 20491, timeout.Token);
        // Wrapping one existing stream disables reconnection. No public client
        // configuration or implicit minor version fallback is involved.
        await using var rpc = new RpcClient(connection.GetStream(), new NfsClientOptions
        {
            UserId = 65534, GroupId = 65534, UsePrivilegedSourcePort = false,
            CommandTimeout = TimeSpan.FromSeconds(5), MaxRetries = 0,
            MaxOutstandingRpcCallsPerConnection = 1
        });

        var result = await NfsV41MetadataSession.ReadTypesAsync(
            rpc, ["export", "absent", "export"], timeout.Token);
        var directory = new NfsV41MetadataSession.Entry(0, NfsV4FType.Dir);
        Assert.Equal([directory, new(NfsV4Status.NoEnt, null), directory], result);
    }
}
