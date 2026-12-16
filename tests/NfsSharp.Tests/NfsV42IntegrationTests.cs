using System.Net;
using System.Net.Sockets;
using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV42IntegrationFactAttribute : FactAttribute
{
    public NfsV42IntegrationFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("NFSSHARP_RUN_NFSV42_INTEGRATION") != "1")
            Skip = "Opt in only on the isolated NFSv4.2 loopback fixture.";
    }
}

[Trait("Category", "NfsV42Integration")]
public sealed class NfsV42IntegrationTests
{
    private static readonly NfsClientOptions Options = new()
    {
        UserId = 65534, GroupId = 65534, UsePrivilegedSourcePort = false,
        CommandTimeout = TimeSpan.FromSeconds(5), MaxRetries = 0,
        MaxOutstandingRpcCallsPerConnection = 1
    };

    [NfsV42IntegrationFact]
    public async Task ReadsMetadataOnMinorTwoAndReleasesTheSession()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        using var connection = new TcpClient(AddressFamily.InterNetwork);
        await connection.ConnectAsync(IPAddress.Loopback, 2049, timeout.Token);
        await using var rpc = new RpcClient(connection.GetStream(), Options);

        var result = await NfsV41MetadataSession.ReadTypesAsync(
            rpc, ["export", "absent", "export"], timeout.Token, minorVersion: 2);
        var directory = new NfsV41MetadataSession.Entry(NfsV4Status.Ok, NfsV4FType.Dir);
        Assert.Equal([directory, new(NfsV4Status.NoEnt, null), directory], result);
    }

    [NfsV42IntegrationFact]
    public async Task TheIsolatedFixtureRejectsMinorOne()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var connection = new TcpClient(AddressFamily.InterNetwork);
        await connection.ConnectAsync(IPAddress.Loopback, 2049, timeout.Token);
        await using var rpc = new RpcClient(connection.GetStream(), Options);

        // A zero-operation COMPOUND probes only minor-version availability.
        // Use an empty tag so servers that omit the echo on mismatch are also observable.
        var request = new XdrWriter();
        request.Str("");
        request.UInt(1);
        request.UInt(0);
        var reader = await rpc.CallAsync(100003, 4, 1, request.ToArray(), timeout.Token);
        var response = NfsV4CompoundResponse.Decode(reader, "", []);
        Assert.Equal(NfsV4Status.MinorVersMismatch, response.Status);
        Assert.Empty(response.Results);
    }
}
