using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV40IntegrationFactAttribute : FactAttribute
{
    public NfsV40IntegrationFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("NFSSHARP_RUN_NFSV40_INTEGRATION") != "1")
            Skip = "Opt in only with the disposable NFSv4.0 Ganesha MEM fixture.";
    }
}

[Trait("Category", "NfsV40Integration")]
public sealed class NfsV40IntegrationTests
{
    [NfsV40IntegrationFact]
    public async Task GaneshaMem_AuthSys_ExercisesV40ThroughThePublicClient()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = timeout.Token;
        await using var client = await NfsV4Client.ConnectAsync("127.0.0.1", 0,
            new NfsClientOptions { PortmapPort = 0, UsePrivilegedSourcePort = false }, ct);

        var name = $"run-{Guid.NewGuid():N}";
        var dir = "/export/" + name;
        var path = dir + "/data";
        Assert.Contains(1u, await client.SecInfoAsync("/export", ct));
        await client.CreateAsync("/export", name, NfsV4FType.Dir, NfsSetAttributes.DirectoryDefault, ct);
        try
        {
            await client.CreateAsync(dir, "data", NfsV4FType.Reg, NfsSetAttributes.FileDefault, ct);
            var exists = await Assert.ThrowsAsync<NfsException>(() =>
                client.CreateAsync(dir, "data", NfsV4FType.Reg, null, ct));
            Assert.Equal(NfsV4Status.Exist, exists.Status);
            var entry = Assert.Single(await client.ReadDirAsync(dir, ct));
            Assert.Equal("data", entry.Name);
            Assert.Equal(NfsV4FType.Reg, entry.Attributes!.Type);
            Assert.NotEqual(0UL, entry.Attributes.Fileid);

            Assert.Equal(4, await client.OpenWriteCloseAsync(path, 0, "test"u8.ToArray(), NfsWriteStableHow.FileSync, ct));
            Assert.Equal(2, await client.WriteAsync(path, 2, "xt"u8.ToArray(), NfsWriteStableHow.FileSync, ct));
            Assert.Equal("text"u8.ToArray(), await client.ReadAsync(path, 0, 10, ct));
            var attr = await client.GetAttributesAsync(path, ct);
            Assert.Equal(4UL, attr.Size);
            Assert.Equal(0x1a4u, attr.Mode & 0xfff);
            Assert.NotNull(attr.TimeAccess);
            Assert.NotNull(attr.TimeModify);

            await client.RenameAsync(dir, "data", dir, "renamed", ct);
            var missing = await Assert.ThrowsAsync<NfsException>(() => client.GetAttributesAsync(path + "/child", ct));
            Assert.True(missing.IsNotFound);
            await client.RemoveAsync(dir, "renamed", ct);
            Assert.Empty(await client.ReadDirAsync(dir, ct));
        }
        finally
        {
            // Only clean up known names under the private directory created by this run.
            foreach (var leaf in new[] { "data", "renamed" })
            {
                try { await client.RemoveAsync(dir, leaf, ct); }
                catch (NfsException e) when (e.IsNotFound) { }
            }
            await client.RemoveAsync("/export", name, ct);
        }
    }
}
