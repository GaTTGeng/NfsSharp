using System.Net;
using System.Net.Sockets;
using NfsSharp.Client;
using NfsSharp.Protocol;
using Xunit.Abstractions;

namespace NfsSharp.Tests;

public sealed class NfsV42KerberosFactAttribute : FactAttribute
{
    public NfsV42KerberosFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("NFSSHARP_RUN_NFSV42_KERBEROS") != "1" ||
            Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true" ||
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") != "github-hosted")
            Skip = "Requires the isolated NFSv4.2 Kerberos runner.";
    }
}

[Trait("Category", "NfsV42Kerberos")]
public sealed class NfsV42KerberosIntegrationTests(ITestOutputHelper output)
{
    [NfsV42KerberosFact]
    public Task Krb5WritesCommitsAndReads() =>
        VerifyRoundTripAsync(RpcSecGssService.None, "/krb5.bin");

    [NfsV42KerberosFact]
    public Task Krb5iConfirmsSecInfoAndReadsCommittedBytes() =>
        VerifyRoundTripAsync(RpcSecGssService.Integrity, "/krb5i.bin", requireProtectedSecInfo: true);

    [NfsV42KerberosFact]
    public async Task AuthSysCannotReadKerberosExport()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var tcp = new TcpClient(AddressFamily.InterNetwork);
        await tcp.ConnectAsync(IPAddress.Loopback, 2049, timeout.Token);
        await using var rpc = new RpcClient(tcp.GetStream(), Options);
        var result = Assert.Single(await NfsV41MetadataSession.ReadTypesAsync(
            rpc, ["krb5.bin"], timeout.Token, minorVersion: 2));
        Assert.True(result.Status is NfsV4Status.WrongSec or NfsV4Status.Access,
            $"Expected access rejection, got NFS status {result.Status}.");
    }

    private static readonly NfsClientOptions Options = new()
    {
        EnableExperimentalNfsV42 = true,
        PortmapPort = 0,
        MaxRetries = 0,
        UsePrivilegedSourcePort = false,
        UserId = 2001,
        GroupId = 2001,
        CommandTimeout = TimeSpan.FromSeconds(8)
    };

    private async Task VerifyRoundTripAsync(RpcSecGssService service, string file, bool requireProtectedSecInfo = false)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var payload = "NFSv4.2 Kerberos committed fixture bytes"u8.ToArray();
        payload[0] = (byte)service;
        using (var tcp = new TcpClient(AddressFamily.InterNetwork))
        {
            await tcp.ConnectAsync(IPAddress.Loopback, 2049, timeout.Token);
            using var mechanism = new KerberosGssMechanism();
            await using var session = await OpenAsync(tcp, mechanism, service, timeout.Token);
            Assert.Equal(payload.Length, await session.WriteAndCommitAsync(file, payload, timeout.Token));
        }

        using var reader = new TcpClient(AddressFamily.InterNetwork);
        await reader.ConnectAsync(IPAddress.Loopback, 2049, timeout.Token);
        using var readerMechanism = new KerberosGssMechanism();
        await using var reopened = await OpenAsync(reader, readerMechanism, service, timeout.Token);
        if (requireProtectedSecInfo)
        {
            Assert.Equal(RpcSecGssService.Integrity, service);
            Assert.Equal("/krb5i.bin", file);
            await reopened.RequireKerberosSecInfoForRootFileAsync("krb5i.bin", timeout.Token);
            output.WriteLine("SECINFO_NO_NAME confirmed Kerberos V5 integrity with QOP 0 on the krb5i readback file.");
        }
        Assert.Equal(payload, await reopened.ReadAsync(file, (uint)payload.Length, timeout.Token));
    }

    private static Task<NfsV42AuthenticatedSession> OpenAsync(TcpClient tcp, KerberosGssMechanism mechanism,
        RpcSecGssService service, CancellationToken ct) =>
        NfsV42AuthenticatedSession.OpenAsync("nfs.test.local", tcp.GetStream(), Options with
        {
            GssMechanism = mechanism,
            GssTargetName = "nfs/nfs.test.local@TEST.LOCAL",
            GssService = service
        }, ct);
}
