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
            Skip = "Opt in only with the disposable read-only NFSv4.1 server fixture.";
    }
}

[Trait("Category", "NfsV41Integration")]
public sealed class NfsV41IntegrationTests
{
    [NfsV41IntegrationFact]
    public async Task ReadsMetadataAcrossMissingNameThenReleasesSessionAndClient()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        using var connection = new TcpClient(AddressFamily.InterNetwork);
        await connection.ConnectAsync(IPAddress.Loopback, 2049, timeout.Token);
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

    [NfsV41IntegrationFact]
    public async Task PublicExperimentalSessionReadsAttributesAndDirectoryWithoutFallingBack()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = deadline.Token;
        var options = new NfsClientOptions
        {
            UserId = 65534, GroupId = 65534, UsePrivilegedSourcePort = false,
            PortmapPort = 0, CommandTimeout = TimeSpan.FromSeconds(5)
        };
        await using var client = await NfsV4Client.ConnectAsync("127.0.0.1", 1, options, ct);
        var attributes = await client.GetAttributesAsync("/export", ct);
        Assert.True(attributes.HasAttribute(NfsV4Attr.Type));
        Assert.Equal(NfsV4FType.Dir, attributes.Type);
        var missing = await Assert.ThrowsAsync<NfsException>(() => client.GetAttributesAsync("/absent", ct));
        Assert.True(missing.IsNotFound);

        var gated = await Assert.ThrowsAsync<NfsException>(() =>
            client.CreateAsync("/export", "not-created", NfsV4FType.Reg, null, ct));
        Assert.Contains("Only GETATTR and READDIR helpers", gated.Message);
        Assert.Null(gated.Status);
        Assert.Empty(await client.ReadDirAsync("/export", ct));
    }
}
