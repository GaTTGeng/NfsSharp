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
            Skip = "Opt in only with the disposable NFSv4.1 server fixture.";
    }
}

[Trait("Category", "NfsV41Integration")]
public sealed class NfsV41IntegrationTests
{
    [NfsV41IntegrationFact]
    [Trait("Backend", "Shared")]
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
    [Trait("Backend", "Shared")]
    public async Task PublicDirectSessionReadsAttributesAndDirectoryWithoutFallingBack()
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

        var gated = await Assert.ThrowsAsync<NfsException>(() => client.CompoundAsync(
            new NfsV4CompoundRequest { MinorVersion = 1, Operations = [new() { Op = NfsV4Op.PutRootFh }] },
            ct));
        Assert.Contains("Raw COMPOUND is not available", gated.Message);
        Assert.Null(gated.Status);
        Assert.Empty(await client.ReadDirAsync("/export", ct));
        var parallel = await Task.WhenAll(Enumerable.Range(0, 8).Select(
            _ => client.GetAttributesAsync("/export", ct)));
        Assert.All(parallel, attributes => Assert.Equal(NfsV4FType.Dir, attributes.Type));
    }

    [NfsV41IntegrationFact]
    [Trait("Backend", "LinuxKernel")]
    public Task LinuxFilesystemReadsWrittenBytesBeforeAndAfterRename() =>
        ExerciseFileOperationsAsync(2001, storesData: true);

    [NfsV41IntegrationFact]
    [Trait("Backend", "GaneshaMem")]
    public Task GaneshaMemExercisesWriteAndNamespaceProtocol() =>
        ExerciseFileOperationsAsync(0, storesData: false);

    [NfsV41IntegrationFact]
    [Trait("Backend", "GaneshaVfs")]
    public Task GaneshaVfsFilesystemReadsWrittenBytesBeforeAndAfterRename() =>
        ExerciseFileOperationsAsync(2001, storesData: true);

    [NfsV41IntegrationFact]
    [Trait("Backend", "LinuxKernel")]
    public Task LinuxKernelReadsLiteralSymlinkBytesAcrossRename() =>
        ExerciseReadLinkAsync(10083u); // Linux returns NFS4ERR_WRONG_TYPE (RFC 8881 §15.1.2.9).

    [NfsV41IntegrationFact]
    [Trait("Backend", "GaneshaVfs")]
    public Task GaneshaVfsReadsLiteralSymlinkBytesAcrossRename() =>
        ExerciseReadLinkAsync(NfsV4Status.Inval);

    private static async Task ExerciseReadLinkAsync(uint expectedNotLinkStatus)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = timeout.Token;
        var options = new NfsClientOptions
        {
            PortmapPort = 0, UsePrivilegedSourcePort = false, UserId = 2001, GroupId = 2001,
            CommandTimeout = TimeSpan.FromSeconds(8)
        };
        await using var client = await NfsV4Client.ConnectAsync("127.0.0.1", 1, options, ct);
        const string dir = "/writable/readlink-fixture";
        const string link = dir + "/alias";
        var expected = "../absent/./literal.txt"u8.ToArray();
        Assert.Equal(expected, await client.ReadLinkAsync(link, ct));
        var notLink = await Assert.ThrowsAsync<NfsException>(() => client.ReadLinkAsync(dir + "/regular", ct));
        Assert.Equal(expectedNotLinkStatus, notLink.Status);
        var id = await LinkIdAsync("alias");

        var moved = $"moved-{Guid.NewGuid():N}";
        await client.RenameAsync(dir, "alias", dir, moved, ct);
        try
        {
            var missing = await Assert.ThrowsAsync<NfsException>(() => client.ReadLinkAsync(link, ct));
            Assert.Equal(NfsV4Status.NoEnt, missing.Status);
            Assert.Equal(id, await LinkIdAsync(moved));
            Assert.Equal(expected, await client.ReadLinkAsync(dir + "/" + moved, ct));
        }
        finally
        {
            await client.RenameAsync(dir, moved, dir, "alias", ct);
        }

        async Task<ulong> LinkIdAsync(string name)
        {
            var entry = Assert.Single(await client.ReadDirAsync(dir, ct), entry => entry.Name == name);
            var attr = Assert.IsType<NfsV4Fattr>(entry.Attributes);
            Assert.True(attr.HasAttribute(NfsV4Attr.Type));
            Assert.Equal(NfsV4FType.Lnk, attr.Type);
            Assert.True(attr.HasAttribute(NfsV4Attr.Fileid));
            return attr.Fileid;
        }
    }

    private static async Task ExerciseFileOperationsAsync(uint fixtureUid, bool storesData)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        var ct = deadline.Token;
        const int pageBudget = 1024;
        var options = new NfsClientOptions
        {
            PortmapPort = 0, UsePrivilegedSourcePort = false,
            UserId = fixtureUid, GroupId = fixtureUid,
            ReaddirCount = pageBudget,
            CommandTimeout = TimeSpan.FromSeconds(8)
        };
        await using var client = await NfsV4Client.ConnectAsync("127.0.0.1", 1, options, ct);
        var name = $"run-{Guid.NewGuid():N}";
        var dir = "/writable/" + name;
        var child = dir + "/child";
        // The names alone exceed a READDIR reply budget, so a complete listing requires continuation.
        var entries = Enumerable.Range(0, 7).Select(i => $"{i}-{new string('x', 150)}").ToArray();
        Assert.True(entries.Sum(entry => entry.Length) > pageBudget);
        var payload = "written through the v4.1 session"u8.ToArray();
        var expectedRead = storesData ? payload : Enumerable.Repeat((byte)'a', payload.Length).ToArray();
        await client.CreateAsync("/writable", name, NfsV4FType.Dir, NfsSetAttributes.DirectoryDefault, ct);
        try
        {
            await client.CreateAsync(dir, "child", NfsV4FType.Dir, NfsSetAttributes.DirectoryDefault, ct);
            foreach (var entry in entries)
                await client.CreateAsync(dir, entry, NfsV4FType.Dir, NfsSetAttributes.DirectoryDefault, ct);
            await client.CreateAsync(dir, "data", NfsV4FType.Reg, NfsSetAttributes.FileDefault, ct);
            var exists = await Assert.ThrowsAsync<NfsException>(() =>
                client.CreateAsync(dir, "data", NfsV4FType.Reg, null, ct));
            Assert.Equal(NfsV4Status.Exist, exists.Status);

            Assert.Equal(payload.Length, await client.OpenWriteCloseAsync(dir + "/data", 0, payload,
                NfsWriteStableHow.FileSync, ct));
            Assert.Equal(expectedRead, await client.ReadAsync(dir + "/data", 0, (uint)payload.Length, ct));
            Assert.Equal(expectedRead, await client.ReadBoundedAsync(dir + "/data", 0, (uint)payload.Length, 7, ct));
            var limits = await client.GetFileSystemIoLimitsAsync(dir + "/data", ct);
            Assert.True(limits.MaxRead is > 0, "Expected the fixture to advertise MAXREAD.");
            Assert.True(limits.MaxWrite is > 0, "Expected the fixture to advertise MAXWRITE.");
            var listing = await client.ReadDirAsync(dir, ct);
            Assert.Equal(entries.Append("child").Append("data").Order(), listing.Select(entry => entry.Name).Order());
            var before = Assert.Single(listing, entry => entry.Name == "data");
            Assert.True(before.Attributes!.HasAttribute(NfsV4Attr.Fileid));
            var fileId = before.Attributes.Fileid;
            Assert.Contains(1u, await client.SecInfoAsync(dir + "/data", ct));

            await client.RenameAsync(dir, "data", child, "moved", ct);
            var moved = Assert.Single(await client.ReadDirAsync(child, ct));
            Assert.Equal("moved", moved.Name);
            Assert.True(moved.Attributes!.HasAttribute(NfsV4Attr.Fileid));
            Assert.Equal(fileId, moved.Attributes.Fileid);
            Assert.Equal(expectedRead, await client.ReadAsync(child + "/moved", 0, (uint)payload.Length, ct));
            var missing = await Assert.ThrowsAsync<NfsException>(() => client.GetAttributesAsync(dir + "/data", ct));
            Assert.True(missing.IsNotFound);
            await client.RemoveAsync(child, "moved", ct);
            Assert.Empty(await client.ReadDirAsync(child, ct));
        }
        finally
        {
            await RemoveIfPresentAsync(child, "moved");
            await RemoveIfPresentAsync(dir, "data");
            await RemoveIfPresentAsync(dir, "child");
            foreach (var entry in entries)
                await RemoveIfPresentAsync(dir, entry);
            await client.RemoveAsync("/writable", name, ct);
        }

        async Task RemoveIfPresentAsync(string parent, string leaf)
        {
            try { await client.RemoveAsync(parent, leaf, ct); }
            catch (NfsException error) when (error.IsNotFound) { }
        }
    }
}
