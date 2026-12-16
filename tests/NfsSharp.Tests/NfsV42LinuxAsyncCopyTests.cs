using System.Net;
using System.Net.Sockets;
using NfsSharp.Client;
using NfsSharp.Protocol;
using Xunit.Abstractions;

namespace NfsSharp.Tests;

public sealed class NfsV42LinuxAsyncCopyFactAttribute : FactAttribute
{
    public NfsV42LinuxAsyncCopyFactAttribute()
    {
        if (!OperatingSystem.IsLinux() ||
            Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true" ||
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") != "github-hosted" ||
            Environment.GetEnvironmentVariable("NFSSHARP_NFSV42_BACKEND") != "linux-kernel" ||
            Environment.GetEnvironmentVariable("NFSSHARP_RUN_NFSV42_LINUX_ASYNC_COPY") != "1")
            Skip = "Opt in only on the disposable GitHub-hosted Linux kernel NFSv4.2 ext4 fixture.";
    }
}

public sealed class NfsV42LinuxAsyncCopyTests(ITestOutputHelper output)
{
    [NfsV42LinuxAsyncCopyFact]
    public async Task CopiesAndPersistsExactRangeThroughSameConnectionCallback()
    {
        const int length = 16384, sourceOffset = 1011, destinationOffset = 4087, count = 8192;
        var sourceBytes = Enumerable.Range(0, length).Select(n => (byte)((n * 7 + n / 17) % 251)).ToArray();
        var destinationBytes = Enumerable.Repeat((byte)0xbc, length).ToArray();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(85));
        var ct = deadline.Token;
        var options = NfsClientOptions.Default with
        {
            UserId = 2001, GroupId = 2001, UsePrivilegedSourcePort = false, PortmapPort = 0,
            EnableExperimentalNfsV42 = true, CommandTimeout = TimeSpan.FromSeconds(8),
            MaxRetries = 0, MaxOutstandingRpcCallsPerConnection = 1
        };
        await using var ordinary = await NfsV4Client.ConnectAsync("127.0.0.1", 2, options, ct);
        var directory = $"async-copy-{Guid.NewGuid():N}";
        var parent = $"/writable/{directory}";
        var source = $"{parent}/source.bin";
        var destination = $"{parent}/destination.bin";
        var sourceCreated = false;
        var destinationCreated = false;
        var verified = false;

        await ordinary.CreateAsync("/writable", directory, NfsV4FType.Dir, NfsSetAttributes.DirectoryDefault, ct);
        try
        {
            await ordinary.CreateAsync(parent, "source.bin", NfsV4FType.Reg, NfsSetAttributes.FileDefault, ct);
            sourceCreated = true;
            await ordinary.CreateAsync(parent, "destination.bin", NfsV4FType.Reg, NfsSetAttributes.FileDefault, ct);
            destinationCreated = true;
            Assert.Equal(length, await ordinary.OpenWriteCloseAsync(source, 0, sourceBytes, NfsWriteStableHow.FileSync, ct));
            Assert.Equal(length, await ordinary.OpenWriteCloseAsync(destination, 0, destinationBytes, NfsWriteStableHow.FileSync, ct));

            using (var connection = new TcpClient(AddressFamily.InterNetwork))
            {
                await connection.ConnectAsync(IPAddress.Loopback, 2049, ct);
                await using var rpc = new RpcClient(connection.GetStream(), options);
                var session = await NfsV41Session.OpenWithBackchannelAsync(rpc, options.UserId, options.GroupId, ct);
                var offloadVerified = false;
                try
                {
                    var fresh = await session.CompoundAsync("async-fresh-client", ct,
                        (NfsV4Op.ReclaimComplete, w => w.Bool(false)));
                    Assert.Equal(NfsV4Status.Ok, fresh.Status);
                    var copy = NfsV4Client.BorrowAuthenticatedV42(options, rpc, session);
                    Assert.Equal((ulong)count, await copy.CopyWithOffloadAsync(
                        source, sourceOffset, destination, destinationOffset, count, ct));
                    offloadVerified = true;
                }
                finally
                {
                    using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(8));
                    try { if (!session.IsRetired) await session.CloseAsync(cleanup.Token); }
                    catch when (!offloadVerified) { /* Preserve the test failure. */ }
                }
            }

            sourceBytes.AsSpan(sourceOffset, count).CopyTo(destinationBytes.AsSpan(destinationOffset));
            await using var verifier = await NfsV4Client.ConnectAsync("127.0.0.1", 2, options, ct);
            Assert.Equal(destinationBytes, await verifier.ReadAsync(destination, 0, length, ct));
            Assert.Equal(sourceBytes, await verifier.ReadAsync(source, 0, length, ct));
            output.WriteLine("A distinct NFSv4.2 connection read every expected byte after the offload session closed.");
            verified = true;
        }
        finally
        {
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            try
            {
                if (destinationCreated) await ordinary.RemoveAsync(parent, "destination.bin", cleanup.Token);
                if (sourceCreated) await ordinary.RemoveAsync(parent, "source.bin", cleanup.Token);
                await ordinary.RemoveAsync("/writable", directory, cleanup.Token);
            }
            catch when (!verified) { /* Preserve the test failure; the fixture is disposable. */ }
        }
    }
}
