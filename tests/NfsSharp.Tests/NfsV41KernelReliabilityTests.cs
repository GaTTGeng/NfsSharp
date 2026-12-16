using System.Diagnostics;
using System.Net.Sockets;
using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV41KernelReliabilityFactAttribute : FactAttribute
{
    public NfsV41KernelReliabilityFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("NFSSHARP_RUN_NFSV41_KERNEL_RELIABILITY") != "1" ||
            Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true" ||
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") != "github-hosted")
            Skip = "Opt in only on the disposable GitHub-hosted Linux kernel NFSv4.1 fixture.";
    }
}

[Trait("Category", "NfsV41KernelReliability")]
public sealed class NfsV41KernelReliabilityTests
{
    private const string Export = "/writable";
    private static readonly NfsClientOptions Owner = new()
    {
        UserId = 2001, GroupId = 2001, PortmapPort = 0, UsePrivilegedSourcePort = false,
        CommandTimeout = TimeSpan.FromSeconds(10)
    };

    [NfsV41KernelReliabilityFact]
    public async Task FileModeDeniesAnotherUnprivilegedIdentity()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        var ct = timeout.Token;
        var directoryName = $"permissions-{Guid.NewGuid():N}";
        var directory = $"{Export}/{directoryName}";
        var file = $"{directory}/private";
        var data = "ordinary file-access check"u8.ToArray();

        await using var owner = await NfsV4Client.ConnectAsync("127.0.0.1", 1, Owner, ct);
        await owner.CreateAsync(Export, directoryName, NfsV4FType.Dir, NfsSetAttributes.DirectoryDefault, ct);
        try
        {
            await owner.CreateAsync(directory, "private", NfsV4FType.Reg, new NfsSetAttributes { Mode = 0x180 }, ct);
            Assert.Equal(data.Length, await owner.OpenWriteCloseAsync(file, 0, data, NfsWriteStableHow.FileSync, ct));
            Assert.Equal(data, await owner.ReadAsync(file, 0, (uint)data.Length, ct));

            await using var other = await NfsV4Client.ConnectAsync("127.0.0.1", 1,
                Owner with { UserId = 2002, GroupId = 2002 }, ct);
            var attributes = await other.GetAttributesAsync(file, ct);
            Assert.True(attributes.HasAttribute(NfsV4Attr.Type));
            Assert.Equal(NfsV4FType.Reg, attributes.Type);
            var denied = await Assert.ThrowsAsync<NfsException>(() => other.ReadAsync(file, 0, (uint)data.Length, ct));
            Assert.Equal(NfsV4Status.Access, denied.Status);
            Assert.Equal(NfsV4FType.Dir, (await other.GetAttributesAsync(directory, ct)).Type);
        }
        finally
        {
            await RemoveIfPresentAsync(owner, directory, "private", ct);
            await RemoveIfPresentAsync(owner, Export, directoryName, ct);
        }
    }

    [NfsV41KernelReliabilityFact]
    public async Task NewSessionReadsCommittedDataAfterRestartWithoutReusingTheOldSession()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(100));
        var ct = timeout.Token;
        var directoryName = $"restart-{Guid.NewGuid():N}";
        var directory = $"{Export}/{directoryName}";
        var file = $"{directory}/data";
        var data = "committed through the first session"u8.ToArray();

        await using var before = await NfsV4Client.ConnectAsync("127.0.0.1", 1, Owner, ct);
        // An omitted mode is server-defined; use a private directory owned by the non-root test user.
        await before.CreateAsync(Export, directoryName, NfsV4FType.Dir, new NfsSetAttributes { Mode = 0x1C0 }, ct);
        try
        {
            await before.CreateAsync(directory, "data", NfsV4FType.Reg, null, ct);
            Assert.Equal(data.Length, await before.OpenWriteCloseAsync(file, 0, data, NfsWriteStableHow.FileSync, ct));
            var fileId = await FileIdAsync(before);
            await RestartFixtureAsync(ct);

            var error = await Record.ExceptionAsync(() => before.ReadAsync(file, 0, (uint)data.Length, ct));
            Assert.True(error is NfsException { Status: null or 10052 or 10078 } or IOException or SocketException,
                $"An old session must not silently reconnect or replay a command: {error}");
            var closed = await Assert.ThrowsAsync<NfsException>(() => before.GetAttributesAsync(file, ct));
            Assert.Contains("session is not established", closed.Message);

            await using var after = await NfsV4Client.ConnectAsync("127.0.0.1", 1, Owner, ct);
            Assert.Equal(fileId, await FileIdAsync(after));
            Assert.Equal(data, await after.ReadAsync(file, 0, (uint)data.Length, ct));
        }
        finally
        {
            if (!ct.IsCancellationRequested)
            {
                try
                {
                    await using var cleanup = await NfsV4Client.ConnectAsync("127.0.0.1", 1, Owner, ct);
                    await RemoveIfPresentAsync(cleanup, directory, "data", ct);
                    await RemoveIfPresentAsync(cleanup, Export, directoryName, ct);
                }
                catch (Exception e) when (e is NfsException or SocketException or IOException)
                {
                    // The runner discards the fixture even if the service did not come back.
                }
            }
        }

        async Task<ulong> FileIdAsync(NfsV4Client client)
        {
            var entry = Assert.Single(await client.ReadDirAsync(directory, ct));
            Assert.Equal("data", entry.Name);
            var attributes = Assert.IsType<NfsV4Fattr>(entry.Attributes);
            Assert.True(attributes.HasAttribute(NfsV4Attr.Fileid));
            return attributes.Fileid;
        }
    }

    private static async Task RemoveIfPresentAsync(NfsV4Client client, string parent, string name, CancellationToken ct)
    {
        try { await client.RemoveAsync(parent, name, ct); }
        catch (NfsException e) when (e.IsNotFound) { }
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
        foreach (var arg in new[] { "--preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT", "bash", script, "v41-metadata" })
            start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Unable to restart the test fixture.");
        var stdout = process.StandardOutput.ReadToEndAsync(ct);
        var stderr = process.StandardError.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct);
        Assert.True(process.ExitCode == 0, $"Fixture restart failed.\n{await stdout}\n{await stderr}");
    }
}
