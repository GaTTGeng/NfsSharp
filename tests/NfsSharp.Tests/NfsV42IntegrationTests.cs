using System.Net;
using System.Net.Sockets;
using NfsSharp.Client;
using NfsSharp.Protocol;
using Xunit.Abstractions;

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
public sealed class NfsV42IntegrationTests(ITestOutputHelper output)
{
    private static readonly NfsClientOptions Options = new()
    {
        UserId = 65534, GroupId = 65534, UsePrivilegedSourcePort = false,
        CommandTimeout = TimeSpan.FromSeconds(5), MaxRetries = 0,
        MaxOutstandingRpcCallsPerConnection = 1
    };

    [NfsV42IntegrationFact]
    public async Task PublicV42ListsRenamesAndReadsWithoutLegacyOptIn()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        var ct = timeout.Token;
        await using var client = await NfsV4Client.ConnectAsync("127.0.0.1", 2, Options with
        {
            UserId = 2001, GroupId = 2001, PortmapPort = 0
        }, ct);
        const string root = "/writable";
        const string before = "before.bin";
        const string after = "after.bin";
        var name = $"public-{Guid.NewGuid():N}";
        var directory = $"{root}/{name}";
        byte[] expected = [0, 0x3a, 0x68, 0x92, 0xff];

        await client.CreateAsync(root, name, NfsV4FType.Dir, NfsSetAttributes.DirectoryDefault, ct);
        await client.CreateAsync(directory, before, NfsV4FType.Reg, NfsSetAttributes.FileDefault, ct);
        Assert.Equal(expected.Length, await client.OpenWriteCloseAsync($"{directory}/{before}", 0, expected,
            NfsWriteStableHow.FileSync, ct));
        Assert.Equal(before, Assert.Single(await client.ReadDirAsync(directory, ct)).Name);
        Assert.Contains(1u, await client.SecInfoAsync($"{directory}/{before}", ct)); // AUTH_SYS

        await client.RenameAsync(directory, before, directory, after, ct);
        Assert.Equal(after, Assert.Single(await client.ReadDirAsync(directory, ct)).Name);
        Assert.Equal(expected, await client.ReadAsync($"{directory}/{after}", 0, (uint)expected.Length + 1, ct));
            Assert.Equal(expected, await client.ReadBoundedAsync($"{directory}/{after}", 0, 8, 2, ct));

        var limits = await client.GetFileSystemIoLimitsAsync($"{directory}/{after}", ct);
        Assert.True(limits.MaxRead is > 0, "Expected the fixture to advertise MAXREAD.");
        Assert.True(limits.MaxWrite is > 0, "Expected the fixture to advertise MAXWRITE.");
        await client.RemoveAsync(directory, after, ct);
        Assert.Empty(await client.ReadDirAsync(directory, ct));
        await client.RemoveAsync(root, name, ct);
        output.WriteLine("Public direct NFSv4.2 file and directory helpers passed without a legacy opt-in.");
        // On failure the disposable fixture owns cleanup; do not retry mutations.
    }

    [NfsV42IntegrationFact]
    public async Task PreservesFileIdentityAndBytesAfterRemovingHardLinkAlias()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        var ct = timeout.Token;
        await using var client = await NfsV4Client.ConnectAsync("127.0.0.1", 2, Options with
        {
            UserId = 2001, GroupId = 2001, PortmapPort = 0
        }, ct);
        const string directory = "/writable";
        var source = $"link-{Guid.NewGuid():N}.bin";
        var alias = source + ".alias";
        var sourcePath = $"{directory}/{source}";
        var aliasPath = $"{directory}/{alias}";
        byte[] bytes = [0, 1, 0x7f, 0x80, 0xff, 0x42];
        await client.CreateAsync(directory, source, NfsV4FType.Reg, NfsSetAttributes.FileDefault, ct);
        Assert.Equal(bytes.Length, await client.OpenWriteCloseAsync(sourcePath, 0, bytes, NfsWriteStableHow.FileSync, ct));
        var originalHandle = await client.GetV42FileHandleAsync(sourcePath, ct);

        await client.LinkWithinV42DirectoryAsync(directory, source, alias, ct);
        Assert.Equal(originalHandle, await client.GetV42FileHandleAsync(aliasPath, ct));
        Assert.Equal(bytes, await client.ReadAsync(aliasPath, 0, (uint)bytes.Length + 1, ct));

        await client.RemoveAsync(directory, alias, ct);
        var missing = await Assert.ThrowsAsync<NfsException>(() => client.GetV42FileHandleAsync(aliasPath, ct));
        Assert.Equal(NfsV4Status.NoEnt, missing.Status);
        Assert.Equal(originalHandle, await client.GetV42FileHandleAsync(sourcePath, ct));
        Assert.Equal(bytes, await client.ReadAsync(sourcePath, 0, (uint)bytes.Length + 1, ct));
        await client.RemoveAsync(directory, source, ct);
        output.WriteLine("LINK names shared one filehandle and exact bytes; removing the alias preserved the original.");
        // On any failure the disposable fixture owns cleanup; do not retry LINK.
    }

    [NfsV42IntegrationFact]
    public async Task SetsFileSizeAndReadsTruncatedAndZeroExtendedData()
    {
        const int truncated = 37;
        const int extended = 101;
        var written = Enumerable.Range(1, 76).Select(value => (byte)value).ToArray();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        var ct = timeout.Token;
        await using var client = await NfsV4Client.ConnectAsync("127.0.0.1", 2, Options with
        {
            UserId = 2001, GroupId = 2001, PortmapPort = 0
        }, ct);
        var name = $"set-size-{Guid.NewGuid():N}.bin";
        var path = $"/writable/{name}";
        await client.CreateAsync("/writable", name, NfsV4FType.Reg, NfsSetAttributes.FileDefault, ct);
        Assert.Equal(written.Length, await client.OpenWriteCloseAsync(path, 0, written, NfsWriteStableHow.FileSync, ct));

        await client.SetV42FileSizeAsync(path, truncated, ct);
        var shrunk = await client.GetAttributesAsync(path, ct);
        Assert.True(shrunk.HasAttribute(NfsV4Attr.Size));
        Assert.Equal((ulong)truncated, shrunk.Size);
        Assert.Equal(written[..truncated], await client.ReadAsync(path, 0, extended + 1, ct));

        await client.SetV42FileSizeAsync(path, extended, ct);
        var grown = await client.GetAttributesAsync(path, ct);
        Assert.True(grown.HasAttribute(NfsV4Attr.Size));
        Assert.Equal((ulong)extended, grown.Size);
        byte[] expected = [.. written[..truncated], .. new byte[extended - truncated]];
        Assert.Equal(expected, await client.ReadAsync(path, 0, extended + 1, ct));

        await client.RemoveAsync("/writable", name, ct);
        // On failure the disposable fixture owns cleanup.
    }

    [NfsV42IntegrationFact]
    public async Task ObservesCompetingLockDenialAndVerifiedRelease()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        var ct = timeout.Token;
        var options = Options with
        {
            UserId = 2001, GroupId = 2001, PortmapPort = 0
        };
        await using var first = await NfsV4Client.ConnectAsync("127.0.0.1", 2, options, ct);
        await using var second = await NfsV4Client.ConnectAsync("127.0.0.1", 2, options, ct);
        var name = $"lock-{Guid.NewGuid():N}.bin";
        var path = $"/writable/{name}";
        await first.CreateAsync("/writable", name, NfsV4FType.Reg, NfsSetAttributes.FileDefault, ct);
        var range = new NfsV41LockRange(0, 16);

        Assert.Null(await first.WithV42WriteLockAsync(path, range, async held =>
        {
            Assert.NotNull(await second.TestV42WriteLockAsync(path, range, held));
            Assert.NotNull(await second.WithV42WriteLockAsync(path, range,
                _ => throw new InvalidOperationException("A competing lock was unexpectedly granted."), held));
        }, ct));

        Assert.Null(await second.TestV42WriteLockAsync(path, range, ct));
        Assert.Null(await second.WithV42WriteLockAsync(path, range, _ => Task.CompletedTask, ct));
        await first.RemoveAsync("/writable", name, ct);
        // On failure the disposable fixture owns cleanup; don't touch an uncertain lock.
    }

    [NfsV42IntegrationFact]
    public async Task CreatesLiteralDanglingSymlinkAndRemovesOnlyItsName()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        var ct = timeout.Token;
        await using var client = await NfsV4Client.ConnectAsync("127.0.0.1", 2, Options with
        {
            UserId = 2001, GroupId = 2001, PortmapPort = 0
        }, ct);
        var directory = $"symlink-{Guid.NewGuid():N}";
        var parent = $"/writable/{directory}";
        const string name = "alias";
        var path = $"{parent}/{name}";
        byte[] target = "absent.literal"u8.ToArray();
        await client.CreateAsync("/writable", directory, NfsV4FType.Dir, NfsSetAttributes.DirectoryDefault, ct);
        Assert.NotEmpty(await client.CreateV42SymbolicLinkAsync(parent, name, target, ct));

        var info = await client.GetAttributesAsync(path, ct);
        Assert.True(info.HasAttribute(NfsV4Attr.Type));
        Assert.Equal(NfsV4FType.Lnk, info.Type);
        Assert.Equal(target, await client.ReadLinkAsync(path, ct));

        await client.RemoveAsync(parent, name, ct);
        var missing = await Assert.ThrowsAsync<NfsException>(() => client.ReadLinkAsync(path, ct));
        Assert.Equal(NfsV4Status.NoEnt, missing.Status);
        await client.RemoveAsync("/writable", directory, ct);
    }

    [NfsV42IntegrationFact]
    public async Task QueriesReadOnlyAccessAndReadsLiteralDanglingSymlink()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var ct = timeout.Token;
        await using var client = await NfsV4Client.ConnectAsync("127.0.0.1", 2, Options with
        {
            UserId = 2001, GroupId = 2001, PortmapPort = 0
        }, ct);
        var query = NfsAccessMode.Read | NfsAccessMode.Modify;
        var result = await client.AccessAsync("/export/readonly-access.txt", query, ct);
        Assert.Equal(NfsAccessMode.Read, result.Supported & NfsAccessMode.Read);
        Assert.Equal(NfsAccessMode.Read, result.Granted);
        var target = await client.ReadLinkAsync("/export/literal-target", ct);
        Assert.Equal("../absent/literal.txt"u8.ToArray(), target);
    }

    [NfsV42IntegrationFact]
    public async Task ReadsOptionalAttributePresenceWithoutRequestingSecurityLabels()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var ct = timeout.Token;
        await using var client = await NfsV4Client.ConnectAsync("127.0.0.1", 2, Options with
        {
            PortmapPort = 0
        }, ct);
        switch (Environment.GetEnvironmentVariable("NFSSHARP_NFSV42_BACKEND"))
        {
            case "linux-kernel":
                var result = await client.GetRecommendedV42AttributesAsync("/export", ct);
                Assert.Null(result.SecurityLabel);
                output.WriteLine($"Requested recommendations returned: SPACE_FREED={result.SpaceFreed.HasValue}, " +
                    $"CHANGE_ATTR_TYPE={result.ChangeAttrType.HasValue}.");
                // Both attributes are optional. Omission is not a capability statement.
                break;
            case "ganesha-vfs":
                var rejected = await Assert.ThrowsAsync<NfsException>(() =>
                    client.GetRecommendedV42AttributesAsync("/export", ct));
                Assert.Equal(NfsV4Status.Inval, rejected.Status);
                output.WriteLine("The packaged Ganesha VFS rejected this optional attribute query with INVAL.");
                break;
            default:
                throw new InvalidOperationException("The NFSv4.2 fixture must name its backend.");
        }
    }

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

    [NfsV42IntegrationFact]
    public async Task VerifiesSpaceReservationAndSparseExtentReadback()
    {
        const int block = 4096;
        var data = Enumerable.Repeat((byte)0x53, 4 * block).ToArray();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(50));
        var ct = timeout.Token;
        await using var client = await NfsV4Client.ConnectAsync("127.0.0.1", 2, Options with
        {
            UserId = 2001, GroupId = 2001, PortmapPort = 0
        }, ct);

        var directory = $"run-{Guid.NewGuid():N}";
        var parent = $"/writable/{directory}";
        var file = $"{parent}/ranges.bin";
        var created = false;
        var passed = false;
        await client.CreateAsync("/writable", directory, NfsV4FType.Dir, NfsSetAttributes.DirectoryDefault, ct);
        try
        {
            await client.CreateAsync(parent, "ranges.bin", NfsV4FType.Reg, NfsSetAttributes.FileDefault, ct);
            created = true;
            var written = await client.OpenWriteCloseAsync(file, 0, data, NfsWriteStableHow.FileSync, ct);
            Assert.Equal(data.Length, written);

            await client.AllocateAsync(file, (ulong)data.Length, block, ct);
            var allocated = await client.GetAttributesAsync(file, ct);
            Assert.True(allocated.HasAttribute(NfsV4Attr.Size));
            Assert.Equal(5UL * block, allocated.Size);
            Assert.Equal(new byte[block], await client.ReadAsync(file, (ulong)data.Length, block, ct));

            await client.DeallocateAsync(file, block, block, ct);
            var punched = await client.GetAttributesAsync(file, ct);
            Assert.Equal(allocated.Size, punched.Size);
            Assert.Equal(data[..block], await client.ReadAsync(file, 0, block, ct));
            Assert.Equal(new byte[block], await client.ReadAsync(file, block, block, ct));
            Assert.Equal(data[(2 * block)..(3 * block)], await client.ReadAsync(file, 2 * block, block, ct));

            Assert.Equal(((ulong)block, true), await client.SeekAsync(file, 0, seekHole: true, ct));
            Assert.Equal((2UL * block, false), await client.SeekExtentAsync(file, block, seekHole: false, ct));
            var beyondEof = await Assert.ThrowsAsync<NfsException>(() =>
                client.SeekExtentAsync(file, allocated.Size + 1, seekHole: false, ct));
            Assert.Equal(NfsV4Status.Nxio, beyondEof.Status);
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => client.AllocateAsync(file, ulong.MaxValue, 2, ct));
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => client.DeallocateAsync(file, 0, 0, ct));
            Assert.Equal(allocated.Size, (await client.GetAttributesAsync(file, ct)).Size);
            passed = true;
        }
        finally
        {
            try
            {
                if (created) await client.RemoveAsync(parent, "ranges.bin", ct);
                await client.RemoveAsync("/writable", directory, ct);
            }
            catch when (!passed)
            {
                // Preserve the primary test failure; the fixture is disposable.
            }
        }
    }

    [NfsV42IntegrationFact]
    public async Task CopiesExactRangeOnLinuxAndPreservesUnavailableStatusOnGanesha()
    {
        const int length = 8192;
        const int sourceOffset = 511;
        const int destinationOffset = 2049;
        const int count = 3072;
        var sourceBytes = Enumerable.Range(0, length).Select(i => (byte)(i % 251)).ToArray();
        var destinationBytes = Enumerable.Repeat((byte)0x79, length).ToArray();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(50));
        var ct = timeout.Token;
        await using var client = await NfsV4Client.ConnectAsync("127.0.0.1", 2, Options with
        {
            UserId = 2001, GroupId = 2001, PortmapPort = 0
        }, ct);
        var directory = $"copy-{Guid.NewGuid():N}";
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
            Assert.Equal(length, await client.OpenWriteCloseAsync(source, 0, sourceBytes, NfsWriteStableHow.FileSync, ct));
            Assert.Equal(length, await client.OpenWriteCloseAsync(destination, 0, destinationBytes, NfsWriteStableHow.FileSync, ct));
            switch (Environment.GetEnvironmentVariable("NFSSHARP_NFSV42_BACKEND"))
            {
                case "linux-kernel":
                    Assert.Equal((ulong)count, await client.CopyAsync(source, sourceOffset, destination, destinationOffset, count, ct));
                    sourceBytes.AsSpan(sourceOffset, count).CopyTo(destinationBytes.AsSpan(destinationOffset));
                    break;
                case "ganesha-vfs":
                    var unsupported = await Assert.ThrowsAsync<NfsException>(() =>
                        client.CopyAsync(source, sourceOffset, destination, destinationOffset, count, ct));
                    Assert.Equal(NfsV4Status.NotSupp, unsupported.Status);
                    var cloneUnsupported = await Assert.ThrowsAsync<NfsException>(() => client.CloneAsync(source, destination, ct));
                    Assert.Equal(NfsV4Status.NotSupp, cloneUnsupported.Status);
                    break;
                default:
                    throw new InvalidOperationException("The NFSv4.2 fixture must name its backend.");
            }
            Assert.Equal(destinationBytes, await client.ReadAsync(destination, 0, length, ct));
            Assert.Equal(sourceBytes, await client.ReadAsync(source, 0, length, ct));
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

    [NfsV42IntegrationFact]
    public async Task ReportsReadPlusAndIoAdviceResultsOnTheNamedBackend()
    {
        const int block = 4096;
        var data = Enumerable.Repeat((byte)0x61, block).ToArray();
        var tail = Enumerable.Repeat((byte)0x62, block).ToArray();
        var expected = data.Concat(new byte[block]).Concat(tail).ToArray();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var ct = timeout.Token;
        await using var client = await NfsV4Client.ConnectAsync("127.0.0.1", 2, Options with
        {
            UserId = 2001, GroupId = 2001, PortmapPort = 0
        }, ct);
        var directory = $"read-formats-{Guid.NewGuid():N}";
        var parent = $"/writable/{directory}";
        var file = $"{parent}/sample.bin";
        var created = false;
        var passed = false;
        await client.CreateAsync("/writable", directory, NfsV4FType.Dir, NfsSetAttributes.DirectoryDefault, ct);
        try
        {
            await client.CreateAsync(parent, "sample.bin", NfsV4FType.Reg, NfsSetAttributes.FileDefault, ct);
            created = true;
            Assert.Equal(block, await client.OpenWriteCloseAsync(file, 0, data, NfsWriteStableHow.FileSync, ct));
            Assert.Equal(block, await client.OpenWriteCloseAsync(file, 2 * block, tail, NfsWriteStableHow.FileSync, ct));
            NfsV42IoAdviceHint[] hints = [NfsV42IoAdviceHint.Sequential, NfsV42IoAdviceHint.Read];
            var backend = Environment.GetEnvironmentVariable("NFSSHARP_NFSV42_BACKEND");
            var ordinaryRead = await client.ReadAsync(file, 0, (uint)expected.Length, ct);
            Assert.Equal(expected, ordinaryRead);
            var contents = await client.ReadPlusAsync(file, 0, (uint)expected.Length, ct);
            var decoded = new byte[expected.Length];
            foreach (var extent in contents.Extents.OfType<NfsV42ReadData>())
                extent.Bytes.AsSpan().CopyTo(decoded.AsSpan(checked((int)extent.Offset)));
            Assert.True(contents.EndOfFile);
            output.WriteLine("{0}: READ_PLUS {1} data and {2} hole extents",
                backend, contents.Extents.OfType<NfsV42ReadData>().Count(),
                contents.Extents.OfType<NfsV42ReadHole>().Count());
            switch (backend)
            {
                case "linux-kernel":
                    Assert.Equal(ordinaryRead, decoded);
                    Assert.True((await client.ReadPlusAsync(file, (ulong)expected.Length, block, ct)).EndOfFile);
                    var advice = await Assert.ThrowsAsync<NfsException>(() =>
                        client.ReadWithAdviceAsync(file, 0, block, hints, ct));
                    Assert.Equal(NfsV4Status.NotSupp, advice.Status);
                    break;
                case "ganesha-vfs":
                    // The packaged peer reports EOF but does not reconstruct the written prefix.
                    // Reassess the internal-only restriction if this fixture starts returning correct bytes.
                    Assert.Equal(0, decoded[0]);
                    Assert.NotEqual(ordinaryRead[0], decoded[0]);
                    // No advisory request is sent to a fixture without verified safe support.
                    break;
                default:
                    throw new InvalidOperationException("The NFSv4.2 fixture must name its backend.");
            }
            Assert.Equal(expected, await client.ReadAsync(file, 0, (uint)expected.Length, ct));
            passed = true;
        }
        finally
        {
            try
            {
                if (created) await client.RemoveAsync(parent, "sample.bin", ct);
                await client.RemoveAsync("/writable", directory, ct);
            }
            catch when (!passed)
            {
                // Preserve the primary test failure; the fixture is disposable.
            }
        }
    }
}
