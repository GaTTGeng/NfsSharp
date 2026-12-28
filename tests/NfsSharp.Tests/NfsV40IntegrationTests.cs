using NfsSharp.Client;
using NfsSharp.Protocol;
using Xunit.Abstractions;

namespace NfsSharp.Tests;

public sealed class NfsV40IntegrationFactAttribute : FactAttribute
{
    public NfsV40IntegrationFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("NFSSHARP_RUN_NFSV40_INTEGRATION") != "1")
            Skip = "Opt in only with a disposable NFSv4.0 integration fixture.";
    }
}

[Trait("Category", "NfsV40Integration")]
public sealed class NfsV40IntegrationTests(ITestOutputHelper testOutput)
{
    [NfsV40IntegrationFact]
    public async Task AuthSysExercisesNamespaceMetadataAndIo()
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
            Assert.True(entry.Attributes.HasAttribute(NfsV4Attr.Fileid));
            Assert.False(entry.Attributes.HasAttribute(NfsV4Attr.Size));

            const string literal = @"a\b";
            await LiteralDirectoryAsync(client, name, literal, NfsV4Op.Create, ct);
            try
            {
                var listing = await client.ReadDirAsync(dir, ct);
                Assert.Contains(listing, item => item.Name == literal && item.Attributes?.Type == NfsV4FType.Dir);
                Assert.Contains(listing, item => item.Name == "data");
            }
            finally
            {
                await LiteralDirectoryAsync(client, name, literal, NfsV4Op.Remove, ct);
            }

            Assert.Equal(4, await client.OpenWriteCloseAsync(path, 0, "test"u8.ToArray(), NfsWriteStableHow.FileSync, ct));
            Assert.Equal(2, await client.WriteAsync(path, 2, "xt"u8.ToArray(), NfsWriteStableHow.FileSync, ct));
            Assert.Equal("text"u8.ToArray(), await client.ReadAsync(path, 0, 10, ct));
            Assert.Equal("ext"u8.ToArray(), await client.ReadBoundedAsync(path, 1, 8, 2, ct));
            var limits = await client.GetFileSystemIoLimitsAsync(path, ct);
            Assert.True(limits.MaxRead is > 0, "Expected the fixture to advertise MAXREAD.");
            Assert.True(limits.MaxWrite is > 0, "Expected the fixture to advertise MAXWRITE.");
            var attr = await client.GetAttributesAsync(path, ct);
            Assert.Equal(4UL, attr.Size);
            Assert.True(attr.HasAttribute(NfsV4Attr.Size));
            Assert.True(attr.HasAttribute(NfsV4Attr.Mode));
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

    [NfsV40IntegrationFact]
    public async Task ContinuesByHandleAndMovesBetweenDirectories()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = timeout.Token;
        const int maxCount = 1024;
        await using var client = await NfsV4Client.ConnectAsync("127.0.0.1", 0,
            new NfsClientOptions { PortmapPort = 0, UsePrivilegedSourcePort = false, ReaddirCount = maxCount }, ct);

        var name = $"move-{Guid.NewGuid():N}";
        var dir = "/export/" + name;
        // The ASCII names alone exceed maxcount, forcing at least one continuation.
        var children = Enumerable.Range(0, 7).Select(i => $"{i}-{new string('x', 150)}").ToArray();
        Assert.True(children.Sum(child => child.Length) > maxCount);
        var target = dir + "/" + children[0];

        await client.CreateAsync("/export", name, NfsV4FType.Dir, NfsSetAttributes.DirectoryDefault, ct);
        try
        {
            foreach (var child in children)
                await client.CreateAsync(dir, child, NfsV4FType.Dir, NfsSetAttributes.DirectoryDefault, ct);
            await client.CreateAsync(dir, "data", NfsV4FType.Reg, null, ct);
            Assert.Equal(4, await client.OpenWriteCloseAsync(dir + "/data", 0, "move"u8.ToArray(),
                NfsWriteStableHow.FileSync, ct));

            var before = await client.ReadDirAsync(dir, ct);
            var expected = children.Append("data").Order().ToArray();
            var actual = before.Select(item => item.Name).Order().ToArray();
            if (!expected.SequenceEqual(actual))
            {
                testOutput.WriteLine("READDIR entry order (name prefix, cookie, file ID):");
                foreach (var entry in before)
                    testOutput.WriteLine($"{entry.Name[..Math.Min(4, entry.Name.Length)]}: {entry.Cookie}, {entry.Attributes?.Fileid}");
            }
            Assert.Equal(expected, actual);
            var fileId = Assert.Single(before, item => item.Name == "data").Attributes!.Fileid;
            Assert.NotEqual(0UL, fileId);

            await client.RenameAsync(dir, "data", target, "moved", ct);
            var after = await client.ReadDirAsync(dir, ct);
            Assert.Equal(children.Order(), after.Select(item => item.Name).Order());
            var moved = Assert.Single(await client.ReadDirAsync(target, ct));
            Assert.Equal("moved", moved.Name);
            Assert.Equal(fileId, moved.Attributes!.Fileid);
            Assert.Equal("move"u8.ToArray(), await client.ReadAsync(target + "/moved", 0, 4, ct));
        }
        finally
        {
            // Only the known leaves under the private directory this run created.
            await RemoveIfPresent(target, "moved");
            await RemoveIfPresent(dir, "data");
            foreach (var child in children)
                await RemoveIfPresent(dir, child);
            await client.RemoveAsync("/export", name, ct);
        }

        async Task RemoveIfPresent(string parent, string leaf)
        {
            try { await client.RemoveAsync(parent, leaf, ct); }
            catch (NfsException e) when (e.IsNotFound) { }
        }
    }

    [NfsV40IntegrationFact]
    public async Task NonRootAuthSysHonorsReadAndWritePermissions()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = timeout.Token;
        var options = new NfsClientOptions { PortmapPort = 0, UsePrivilegedSourcePort = false };
        await using var owner = await NfsV4Client.ConnectAsync("127.0.0.1", 0, options, ct);
        await using var reader = await NfsV4Client.ConnectAsync("127.0.0.1", 0,
            options with { UserId = 65534, GroupId = 65534 }, ct);
        var name = $"permissions-{Guid.NewGuid():N}";
        var dir = "/export/" + name;
        var payload = "owner payload"u8.ToArray();

        await owner.CreateAsync("/export", name, NfsV4FType.Dir, NfsSetAttributes.DirectoryDefault, ct);
        try
        {
            await owner.CreateAsync(dir, "public", NfsV4FType.Reg, NfsSetAttributes.FileDefault, ct);
            await owner.CreateAsync(dir, "private", NfsV4FType.Reg, null, ct);
            foreach (var leaf in new[] { "public", "private" })
                Assert.Equal(payload.Length, await owner.OpenWriteCloseAsync(dir + "/" + leaf, 0, payload,
                    NfsWriteStableHow.FileSync, ct));

            Assert.Equal(["private", "public"], (await reader.ReadDirAsync(dir, ct)).Select(e => e.Name).Order());
            Assert.Equal(payload, await reader.ReadAsync(dir + "/public", 0, (uint)payload.Length, ct));
            var deniedRead = await Assert.ThrowsAsync<NfsException>(() => reader.ReadAsync(dir + "/private", 0, 1, ct));
            Assert.Equal(NfsV4Status.Access, deniedRead.Status);
            var deniedWrite = await Assert.ThrowsAsync<NfsException>(() =>
                reader.WriteAsync(dir + "/public", 0, "denied"u8.ToArray(), NfsWriteStableHow.FileSync, ct));
            Assert.Equal(NfsV4Status.Access, deniedWrite.Status);
            Assert.Equal(payload, await owner.ReadAsync(dir + "/public", 0, (uint)payload.Length, ct));
            Assert.Equal(["private", "public"], (await owner.ReadDirAsync(dir, ct)).Select(e => e.Name).Order());
        }
        finally
        {
            foreach (var leaf in new[] { "public", "private" })
            {
                try { await owner.RemoveAsync(dir, leaf, ct); }
                catch (NfsException e) when (e.IsNotFound) { }
            }
            await owner.RemoveAsync("/export", name, ct);
        }
    }

    // Seed and remove the exact wire component in this run's private directory.
    // High-level mutation APIs intentionally reject backslashes in input names.
    private static async Task LiteralDirectoryAsync(NfsV4Client client, string parent, string leaf,
        NfsV4Op op, CancellationToken ct)
    {
        static NfsV4Operation Lookup(string component)
        {
            var args = new XdrWriter();
            args.Str(component);
            return new() { Op = NfsV4Op.Lookup, Args = args.ToArray() };
        }

        var args = new XdrWriter();
        if (op == NfsV4Op.Create) args.UInt((uint)NfsV4FType.Dir);
        args.Str(leaf);
        if (op == NfsV4Op.Create)
        {
            NfsV4Bitmap.Of().Encode(args);
            args.UInt(0);
        }
        var response = await client.CompoundAsync(new()
        {
            Tag = "literal-entry",
            Operations = [new() { Op = NfsV4Op.PutRootFh }, Lookup("export"), Lookup(parent),
                new() { Op = op, Args = args.ToArray() }]
        }, ct);
        Assert.Equal(0u, response.Status);
    }
}

public sealed class NfsV40KernelPermissionFactAttribute : FactAttribute
{
    public NfsV40KernelPermissionFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("NFSSHARP_RUN_NFSV40_KERNEL_PERMISSIONS") != "1" ||
            Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true" ||
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") != "github-hosted")
            Skip = "Opt in only with the disposable GitHub-hosted Linux kernel NFSv4.0 fixture.";
    }
}

[Trait("Category", "NfsV40KernelPermissions")]
public sealed class NfsV40KernelPermissionTests
{
    [NfsV40KernelPermissionFact]
    public async Task NonRootCannotCreateInAnOwnerWritableDirectory()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = timeout.Token;
        var options = new NfsClientOptions { PortmapPort = 0, UsePrivilegedSourcePort = false };
        await using var owner = await NfsV4Client.ConnectAsync("127.0.0.1", 0, options, ct);
        await using var reader = await NfsV4Client.ConnectAsync("127.0.0.1", 0,
            options with { UserId = 65534, GroupId = 65534 }, ct);
        var name = $"permissions-{Guid.NewGuid():N}";
        var dir = "/export/" + name;
        await owner.CreateAsync("/export", name, NfsV4FType.Dir, NfsSetAttributes.DirectoryDefault, ct);
        try
        {
            var denied = await Assert.ThrowsAsync<NfsException>(() =>
                reader.CreateAsync(dir, "unexpected", NfsV4FType.Reg, null, ct));
            Assert.Equal(NfsV4Status.Access, denied.Status);
            Assert.Empty(await owner.ReadDirAsync(dir, ct));
        }
        finally
        {
            try { await owner.RemoveAsync(dir, "unexpected", ct); }
            catch (NfsException e) when (e.IsNotFound) { }
            await owner.RemoveAsync("/export", name, ct);
        }
    }
}
