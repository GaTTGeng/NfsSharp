# Getting Started

NfsSharp provides managed .NET APIs for NFSv3 export discovery, mounting, directory traversal, file I/O, metadata, and file-system capability queries without invoking native NFS command-line tools. The next release also covers selected direct NFSv4.0, NFSv4.1, and NFSv4.2 operations on .NET 10.

## Install

Both packages target `net10.0`. If your project still targets .NET 8 or 9, add `--version 1.5.0` to the install command until you can retarget it to .NET 10.

```powershell
dotnet add package NfsSharp.Client
```

Use the protocol package directly when you only need XDR, ONC RPC, NFS model types, status codes, or RPCSEC_GSS abstractions:

```powershell
dotnet add package NfsSharp.Protocol
```

## Connect and list exports

```csharp
using NfsSharp.Client;

await using var client = new NfsClientBuilder()
    .WithCredentials(userId: 1000, groupId: 1000)
    .WithPrivilegedSourcePort(false)
    .Build();

await client.ConnectAsync("nfs.example.internal");

var exports = await client.GetExportedDevicesAsync();
foreach (var export in exports)
{
    Console.WriteLine(export.Path);
}
```

`WithPrivilegedSourcePort(false)` is useful for development environments and containerized test servers. Some production NFS servers require privileged source ports, which may require elevated process permissions.

## Mount an export and read a file

```csharp
using NfsSharp.Client;

await using var client = new NfsClientBuilder()
    .WithCredentials(userId: 1000, groupId: 1000)
    .WithPrivilegedSourcePort(false)
    .Build();

await client.ConnectAsync("nfs.example.internal");
await client.MountDeviceAsync("/srv/data");

var entries = await client.GetItemListAsync(".");
foreach (var entry in entries)
{
    Console.WriteLine(entry.Name);
}

await using var destination = File.Create("download.bin");
await client.ReadAsync("backups/latest.bin", destination);

await client.UnMountDeviceAsync();
```

## Use the direct NFSv3 client

Applications that need direct mounted-client APIs can use `NfsV3Client`:

```csharp
using NfsSharp.Client;
using NfsSharp.Protocol;

var options = new NfsClientOptions
{
    UserId = 1000,
    GroupId = 1000,
    UsePrivilegedSourcePort = false,
    CommandTimeout = TimeSpan.FromSeconds(30)
};

await using var client = await NfsV3Client.ConnectAsync(
    "nfs.example.internal",
    "/srv/data",
    options,
    CancellationToken.None);

var attributes = await client.GetAttributesAsync("documents/report.pdf", CancellationToken.None);
Console.WriteLine($"{attributes.Size} bytes");
```

## Use the direct NFSv4.0 client

This example uses the next release's [supported v4.0 profile](nfs-compatibility.md#supported-nfsv40-profile). Connect to TCP 2049 without a portmapper or MOUNT exchange. Paths resolve from the server's v4 pseudo-root, not from a separate v3 mount. Use a trusted network: AUTH_SYS supplies numeric IDs and does not provide cryptographic authentication or encryption.

```csharp
using NfsSharp.Client;
using NfsSharp.Protocol;

using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
var options = new NfsClientOptions
{
    PortmapPort = 0,
    UserId = 1000,
    GroupId = 1000,
    UsePrivilegedSourcePort = false,
    CommandTimeout = TimeSpan.FromSeconds(10)
};

await using var client = await NfsV4Client.ConnectAsync(
    "nfs.example.internal", minorVersion: 0, options, timeout.Token);

var file = await client.GetAttributesAsync("/export/report.txt", timeout.Token);
if (file.HasAttribute(NfsV4Attr.Size))
    Console.WriteLine($"{file.Size} bytes");
```

After a transport failure, explicitly create a new client. If a mutation lost its reply, check the remote file or directory before deciding how to proceed. Neither the client nor this example replays a failed mutation.

## Use the direct NFSv4.1 client

This example uses the next release's [supported v4.1 profile](nfs-compatibility.md#supported-nfsv41-profile), which is not available in the published 1.5.0 packages. Connect with explicit minor version 1 and `PortmapPort = 0`. The client opens a direct TCP 2049 AUTH_SYS session with one slot, without mountd or rpcbind. Match the numeric identity to a permitted export user, and use a trusted network.

```csharp
using NfsSharp.Client;
using NfsSharp.Protocol;

using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
var options = new NfsClientOptions
{
    PortmapPort = 0,
    UserId = 1000,
    GroupId = 1000,
    UsePrivilegedSourcePort = false,
    CommandTimeout = TimeSpan.FromSeconds(10)
};

await using var client = await NfsV4Client.ConnectAsync(
    "nfs.example.internal", minorVersion: 1, options, timeout.Token);

var file = await client.GetAttributesAsync("/export/report.txt", timeout.Token);
if (file.HasAttribute(NfsV4Attr.Size))
    Console.WriteLine($"{file.Size} bytes");

var firstBytes = await client.ReadAsync("/export/report.txt", offset: 0, count: 4096, timeout.Token);
Console.WriteLine($"Read {firstBytes.Length} bytes.");
```

For an existing regular file, use `OpenWriteCloseAsync` with `NfsWriteStableHow.FileSync` and inspect the returned count. The anonymous `WriteAsync` helper is not available on v4.1. After connection loss create a new client; if a mutation might have succeeded, inspect the destination before deciding to retry. A new client does not reclaim the old state.

## Use the direct NFSv4.2 client

The next release's [limited v4.2 profile](nfs-compatibility.md#supported-nfsv42-profile) uses the same .NET 10, TCP 2049 and AUTH_SYS settings as the v4.1 example above. Select minor version 2 explicitly. The legacy opt-in is not needed.

```csharp
await using var client = await NfsV4Client.ConnectAsync(
    "nfs.example.internal", minorVersion: 2, options, timeout.Token);

var file = await client.GetAttributesAsync("/export/report.txt", timeout.Token);
if (file.HasAttribute(NfsV4Attr.Size))
    Console.WriteLine($"{file.Size} bytes");

var firstBytes = await client.ReadAsync("/export/report.txt", offset: 0, count: 4096, timeout.Token);
Console.WriteLine($"Read {firstBytes.Length} bytes.");
```

The profile includes the documented file and directory helpers plus ACCESS, READLINK, SEEK, ALLOCATE and DEALLOCATE. COPY and CLONE remain experimental. Do not assume automatic reconnect, mutation replay or session reclaim after a disconnect.

## Inspect write and commit results

Use result-returning APIs when your application needs NFSv3 persistence details such as the committed stability mode or write verifier:

```csharp
using NfsSharp.Client;
using NfsSharp.Protocol;

var options = new NfsClientOptions
{
    UserId = 1000,
    GroupId = 1000,
    UsePrivilegedSourcePort = false,
    StableHow = NfsWriteStableHow.FileSync
};

await using var client = await NfsV3Client.ConnectAsync(
    "nfs.example.internal",
    "/srv/data",
    options,
    CancellationToken.None);

var file = await client.CreateAndOpenFileAsync(
    "uploads/report.bin",
    null,
    CancellationToken.None);

var write = await client.WriteAtWithResultAsync(
    file.Handle,
    offset: 0,
    "hello"u8.ToArray(),
    CancellationToken.None);

Console.WriteLine($"Wrote {write.Count} bytes with {write.Committed} stability.");

var commit = await client.CommitWithResultAsync(
    file.Handle,
    offset: 0,
    count: (uint)write.Count,
    CancellationToken.None);

Console.WriteLine(Convert.ToHexString(commit.WriteVerifier));
```

## Guard attribute updates

For optimistic metadata updates, read the current `CtimeTimestamp` and pass it to `SetAttributesGuardedAsync`. The server rejects the update with `NOT_SYNC` if the file changed after the attributes were read. `CtimeTimestamp` preserves the raw NFS nanosecond precision required by the guard.

```csharp
using NfsSharp.Client;
using NfsSharp.Protocol;

var attributes = await client.GetAttributesAsync("uploads/report.bin", CancellationToken.None);
if (attributes.CtimeTimestamp is not null)
{
    await client.SetAttributesGuardedAsync(
        "uploads/report.bin",
        new NfsSetAttributes { Mode = 0x180 },
        attributes.CtimeTimestamp.Value,
        CancellationToken.None);
}
```

## Verify compatibility

NFS behavior depends on the server implementation, export policy, identity mapping, firewall, rpcbind, and mountd configuration. Review the [NFS compatibility matrix](nfs-compatibility.md) before relying on a behavior in production.
