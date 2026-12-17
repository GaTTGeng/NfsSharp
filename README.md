# NfsSharp

[![CI](https://github.com/GaTTGeng/NfsSharp/actions/workflows/ci.yml/badge.svg)](https://github.com/GaTTGeng/NfsSharp/actions/workflows/ci.yml)
[![NuGet](https://img.shields.io/nuget/v/NfsSharp.Client.svg)](https://www.nuget.org/packages/NfsSharp.Client)
[![NuGet Downloads](https://img.shields.io/nuget/dt/NfsSharp.Client.svg)](https://www.nuget.org/packages/NfsSharp.Client)
[![License](https://img.shields.io/github/license/GaTTGeng/NfsSharp.svg)](LICENSE)

[简体中文](README.zh-CN.md)

NfsSharp is a managed NFS client SDK for .NET. It provides asynchronous APIs for discovering exports, mounting an export, browsing directories, reading and writing files, managing links and attributes, and querying file-system capabilities without invoking native NFS command-line tools.

The high-level `NfsClient` facade supports [NFSv3 over TCP](https://github.com/GaTTGeng/NfsSharp/blob/HEAD/docs/nfs-compatibility.md#supported-nfsv3-profile). The next release has separate [NFSv4.0](https://github.com/GaTTGeng/NfsSharp/blob/HEAD/docs/nfs-compatibility.md#supported-nfsv40-profile) and [NFSv4.1](https://github.com/GaTTGeng/NfsSharp/blob/HEAD/docs/nfs-compatibility.md#supported-nfsv41-profile) support profiles for specified `NfsV4Client` helpers over TCP with AUTH_SYS. The published 1.5.0 packages still designate v4.0 experimental and do not enable public v4.1 or v4.2. The next release also includes a [supported NFSv4.2 profile](https://github.com/GaTTGeng/NfsSharp/blob/HEAD/docs/nfs-compatibility.md#supported-nfsv42-profile) for a limited set of helpers. Select minor version 2 explicitly on .NET 10 with TCP, AUTH_SYS and `PortmapPort = 0`; the old opt-in is no longer needed.

## Packages

| Package | Purpose |
| --- | --- |
| [`NfsSharp.Client`](https://www.nuget.org/packages/NfsSharp.Client) | High-level NFSv3 client and direct helper APIs for the documented NFSv4.0, NFSv4.1 and limited NFSv4.2 TCP/AUTH_SYS profiles. |
| [`NfsSharp.Protocol`](https://www.nuget.org/packages/NfsSharp.Protocol) | XDR primitives, NFSv3/NFSv4 models, status codes, and RPCSEC_GSS abstractions. |

Most applications should install `NfsSharp.Client`; it brings in `NfsSharp.Protocol` transitively.

Version 1.5.0 fixes NFSv4.0 client registration, file creation, stateful writes and directory pagination. Recompile applications that inlined `NfsV4Attr` constants for file IDs, file counts or timestamps. See the [compatibility matrix](https://github.com/GaTTGeng/NfsSharp/blob/HEAD/docs/nfs-compatibility.md) and [changelog](https://github.com/GaTTGeng/NfsSharp/blob/HEAD/CHANGELOG.md) for the verified scope and release details.

## Requirements

- .NET 10 (`net10.0`) for both packages. If your application still targets .NET 8 or 9, use version 1.5.0 until you can retarget it.
- NFSv3 uses the NFS service, portmapper/rpcbind, and mountd over TCP. The supported NFSv4 profiles instead connect directly to TCP 2049 on the server's v4 pseudo-root; they do not require mountd or rpcbind.
- Server permissions matching the configured AUTH_SYS identity.
- Some NFSv3 servers require a privileged source port. The v4.0 profile is tested with an unprivileged source port and an export allowing it.

.NET Framework is not supported because the packages do not currently target .NET Standard.

## Installation

```powershell
dotnet add package NfsSharp.Client
```

For protocol-only scenarios:

```powershell
dotnet add package NfsSharp.Protocol
```

## Quick Start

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

## Direct NFSv3 Client

Applications that prefer a direct mounted client can use `NfsV3Client`:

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

## Supported Operations

This list describes the NFSv3 surface. For direct NFSv4, see the [v4.0](https://github.com/GaTTGeng/NfsSharp/blob/HEAD/docs/getting-started.md#use-the-direct-nfsv40-client), [v4.1](https://github.com/GaTTGeng/NfsSharp/blob/HEAD/docs/getting-started.md#use-the-direct-nfsv41-client), and [v4.2](https://github.com/GaTTGeng/NfsSharp/blob/HEAD/docs/getting-started.md#use-the-direct-nfsv42-client) examples and the [minor-version operation matrix](https://github.com/GaTTGeng/NfsSharp/blob/HEAD/docs/nfs-compatibility.md#nfsv4-boundary).

- Export discovery and mount/unmount.
- Path lookup and attribute queries.
- Directory listing through READDIR and READDIRPLUS.
- Streaming and offset-based file reads and writes, including staged streamed file replacement and result-returning write and commit APIs for stability and verifier inspection.
- File and directory creation and deletion.
- Rename, symbolic links, and hard links.
- Permission, ownership, timestamp, file-size, and guarded attribute updates.
- ACCESS, READLINK, COMMIT, FSSTAT, FSINFO, and PATHCONF.
- Configurable retries, timeouts, socket options, directory caching, logging, and AUTH_SYS identity.
- RPCSEC_GSS negotiation/extension hooks, fail-closed context/data reply-verifier checks, and protected-body validation for integrity/privacy services. `WithKerberos` creates and disposes an independent mechanism for each mounted session and currently uses the Linux MIT GSSAPI mechanism (`libgssapi_krb5.so.2`) with the process credential cache; explicit credentials and other platforms are not supported. `NoOpGssMechanism` is restricted to protocol fixtures and rejected in client configuration. The [Kerberos fixtures](tests/integration/README.md#kerberos-integration-fixture) verify both NFS-Ganesha 4.3 and Ubuntu 24.04 Linux kernel NFS (`nfs-kernel-server` + `gssproxy`) on Linux for context lifecycle, concurrent calls, data I/O, authorization, verifier/body tampering, expiry rollover, service keytab rekey, credential-cache destruction, and server restart/context reset; non-Linux platforms, explicit credentials, and transparent context refresh remain unsupported/unverified.

## Current Scope

- NFSv3 over TCP is the primary supported protocol and the only protocol exposed by the high-level facade.
- NFSv2 is not implemented.
- NFSv4.0 and v4.1 support only the documented direct TCP/AUTH_SYS helpers. The server, operation and recovery evidence is listed separately for each version. Raw COMPOUND is v4.0-only and experimental. The supported v4.2 profile also covers ACCESS, READLINK, SEEK, ALLOCATE and DEALLOCATE. COPY and CLONE remain experimental. No client switches protocol versions automatically.
- The supported v4 profiles do not offer automatic reconnect or replay, lease renewal or state reclaim, locks, delegations, callbacks, or RPCSEC_GSS. Connect a new client after transport loss and check any possibly applied write before retrying it.
- End-to-end behavior depends on the server's export policy, identity mapping, firewall, rpcbind, and mountd configuration.
- CI runs real-server integration suites with the fixture boundaries in the compatibility matrix.

## Documentation

- [Documentation index](https://github.com/GaTTGeng/NfsSharp/blob/HEAD/docs/README.md)
- [NFSv3 integration tests](https://github.com/GaTTGeng/NfsSharp/blob/HEAD/tests/integration/README.md)

## Build

```powershell
dotnet restore NfsSharp.sln
dotnet build NfsSharp.sln --configuration Release --no-restore
dotnet test NfsSharp.sln --configuration Release --no-build --no-restore
```

## Pack

```powershell
dotnet pack NfsSharp.sln --configuration Release --no-build --output artifacts/packages
```

NuGet metadata is defined in `src/Directory.Build.props`. Package artifacts include this README, SourceLink information, and symbol packages.

## Continuous Integration and Release

- `.github/workflows/ci.yml` restores, builds, tests, packs, and uploads package artifacts for pushes and pull requests.
- `.github/workflows/release-nuget.yml` builds versioned packages and publishes them to NuGet.org using Trusted Publishing.
- A tag such as `<version>` or `v<version>` resolves to the corresponding NuGet package version.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Support

See [SUPPORT.md](SUPPORT.md) for usage questions and bug reports.

## License

NfsSharp is licensed under the [MIT License](LICENSE).
