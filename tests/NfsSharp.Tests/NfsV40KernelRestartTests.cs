using System.Diagnostics;
using System.Net.Sockets;
using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV40KernelRestartFactAttribute : FactAttribute
{
    public NfsV40KernelRestartFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("NFSSHARP_RUN_NFSV40_KERNEL_RESTART") != "1" ||
            Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true" ||
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") != "github-hosted")
            Skip = "Opt in only on the disposable GitHub-hosted Linux kernel NFSv4.0 fixture.";
    }
}

[Trait("Category", "NfsV40KernelRestart")]
public sealed class NfsV40KernelRestartTests
{
    [NfsV40KernelRestartFact]
    public async Task FreshClientReadsCommittedDataAfterTheServerRestarts()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        var ct = timeout.Token;
        var options = new NfsClientOptions { PortmapPort = 0, CommandTimeout = TimeSpan.FromSeconds(10) };
        await using var before = await NfsV4Client.ConnectAsync("127.0.0.1", 0, options, ct);
        var name = $"restart-{Guid.NewGuid():N}";
        var dir = "/export/" + name;
        var payload = "committed before restart"u8.ToArray();
        await before.CreateAsync("/export", name, NfsV4FType.Dir, null, ct);
        try
        {
            await before.CreateAsync(dir, "data", NfsV4FType.Reg, null, ct);
            Assert.Equal(payload.Length, await before.OpenWriteCloseAsync(dir + "/data", 0, payload,
                NfsWriteStableHow.FileSync, ct));
            var fileId = await FileIdAsync(before);

            await RestartFixtureAsync(ct);

            var failure = await Record.ExceptionAsync(() =>
                before.ReadAsync(dir + "/data", 0, (uint)payload.Length, ct));
            Assert.True(failure is NfsException { Status: null } or IOException or SocketException,
                $"The old NFS connection must fail instead of reconnecting automatically: {failure}");
            var retired = await Assert.ThrowsAsync<NfsException>(() => before.GetAttributesAsync(dir + "/data", ct));
            Assert.Contains("not established", retired.Message);

            await using var after = await NfsV4Client.ConnectAsync("127.0.0.1", 0, options, ct);
            Assert.Equal(fileId, await FileIdAsync(after));
            Assert.Equal(payload, await after.ReadAsync(dir + "/data", 0, (uint)payload.Length, ct));
        }
        finally
        {
            // This fixture is disposable, but remove only the test's private directory if the server is available.
            if (!ct.IsCancellationRequested)
            {
                try
                {
                    await using var cleanup = await NfsV4Client.ConnectAsync("127.0.0.1", 0, options, ct);
                    try { await cleanup.RemoveAsync(dir, "data", ct); }
                    catch (NfsException e) when (e.IsNotFound) { }
                    await cleanup.RemoveAsync("/export", name, ct);
                }
                catch (Exception e) when (e is NfsException or SocketException or IOException)
                {
                    // A failed restart can leave the disposable server unreachable.
                }
            }
        }

        async Task<ulong> FileIdAsync(NfsV4Client client)
        {
            var entry = Assert.Single(await client.ReadDirAsync(dir, ct));
            Assert.Equal("data", entry.Name);
            var attributes = Assert.IsType<NfsV4Fattr>(entry.Attributes);
            Assert.True(attributes.HasAttribute(NfsV4Attr.Fileid));
            return attributes.Fileid;
        }
    }

    private static async Task RestartFixtureAsync(CancellationToken ct)
    {
        var root = Environment.GetEnvironmentVariable("GITHUB_WORKSPACE")
            ?? throw new InvalidOperationException("The disposable runner workspace was not set.");
        var script = Path.Combine(root, "tests", "integration", "nfs-v40", "restart-kernel.sh");
        var start = new ProcessStartInfo("sudo")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (var arg in new[] { "--preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT", "bash", script })
            start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Unable to restart the test fixture.");
        var stdout = process.StandardOutput.ReadToEndAsync(ct);
        var stderr = process.StandardError.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct);
        Assert.True(process.ExitCode == 0, $"Fixture restart failed.\n{await stdout}\n{await stderr}");
    }
}
