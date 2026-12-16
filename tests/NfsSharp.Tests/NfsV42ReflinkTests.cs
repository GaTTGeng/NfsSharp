using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV42ReflinkFactAttribute : FactAttribute
{
    public NfsV42ReflinkFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("NFSSHARP_RUN_NFSV42_REFLINK") != "1")
            Skip = "Requires the isolated loopback NFSv4.2 XFS reflink fixture.";
    }
}

[Trait("Category", "NfsV42ReflinkIntegration")]
public sealed class NfsV42ReflinkTests
{
    [NfsV42ReflinkFact]
    public async Task ClonesAnAlignedRangeAndKeepsSourceAndDestinationIndependent()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(50));
        var ct = timeout.Token;
        await using var client = await NfsV4Client.ConnectAsync("127.0.0.1", 2, new NfsClientOptions
        {
            UserId = 2001, GroupId = 2001, PortmapPort = 0, UsePrivilegedSourcePort = false,
            EnableExperimentalNfsV42 = true, CommandTimeout = TimeSpan.FromSeconds(5), MaxRetries = 0
        }, ct);
        var directory = $"clone-{Guid.NewGuid():N}";
        var parent = $"/writable/{directory}";
        var source = $"{parent}/source.bin";
        var destination = $"{parent}/destination.bin";
        var sourceCreated = false;
        var destinationCreated = false;
        var passed = false;
        await client.CreateAsync("/writable", directory, NfsV4FType.Dir, NfsSetAttributes.DirectoryDefault, ct);
        try
        {
            await client.CreateAsync(parent, "source.bin", NfsV4FType.Reg, NfsSetAttributes.FileDefault, ct);
            sourceCreated = true;
            await client.CreateAsync(parent, "destination.bin", NfsV4FType.Reg, NfsSetAttributes.FileDefault, ct);
            destinationCreated = true;
            var reported = await client.GetCloneBlockSizeAsync(source, ct);
            Assert.Equal(4096u, reported);
            const int block = 4096;
            var contents = Enumerable.Range(0, 3 * block).Select(i => (byte)(i % 251)).ToArray();
            var expected = Enumerable.Repeat((byte)0x55, 3 * block).ToArray();
            Assert.Equal(contents.Length, await client.OpenWriteCloseAsync(source, 0, contents, NfsWriteStableHow.FileSync, ct));
            Assert.Equal(expected.Length, await client.OpenWriteCloseAsync(destination, 0, expected, NfsWriteStableHow.FileSync, ct));

            await client.CloneRangeAsync(source, block, destination, 2 * block, block, ct);
            contents.AsSpan(block, block).CopyTo(expected.AsSpan(2 * block));
            Assert.Equal(expected, await client.ReadAsync(destination, 0, (uint)expected.Length, ct));

            byte[] edit = [0x43, 0x4f, 0x57];
            Assert.Equal(edit.Length, await client.OpenWriteCloseAsync(destination, 2 * block, edit, NfsWriteStableHow.FileSync, ct));
            edit.AsSpan().CopyTo(expected.AsSpan(2 * block));
            Assert.Equal(expected, await client.ReadAsync(destination, 0, (uint)expected.Length, ct));
            Assert.Equal(contents, await client.ReadAsync(source, 0, (uint)contents.Length, ct));
            passed = true;
        }
        finally
        {
            try
            {
                if (destinationCreated) await client.RemoveAsync(parent, "destination.bin", ct);
                if (sourceCreated) await client.RemoveAsync(parent, "source.bin", ct);
                await client.RemoveAsync("/writable", directory, ct);
            }
            catch when (!passed)
            {
                // Preserve the primary test failure; the fixture is disposable.
            }
        }
    }
}
