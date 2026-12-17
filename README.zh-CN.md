# NfsSharp

[![CI](https://github.com/GaTTGeng/NfsSharp/actions/workflows/ci.yml/badge.svg)](https://github.com/GaTTGeng/NfsSharp/actions/workflows/ci.yml)
[![NuGet](https://img.shields.io/nuget/v/NfsSharp.Client.svg)](https://www.nuget.org/packages/NfsSharp.Client)
[![License](https://img.shields.io/github/license/GaTTGeng/NfsSharp.svg)](LICENSE)

[English](README.md)

NfsSharp 是一个面向 .NET 的托管 NFS 客户端 SDK。它提供异步 API，可用于发现导出目录、挂载导出、浏览目录、读写文件、管理链接和属性，以及查询文件系统能力，无需调用本机 NFS 命令行工具。

高层 `NfsClient` 支持[基于 TCP 的 NFSv3](docs/nfs-compatibility.md#supported-nfsv3-profile)。下一版本将分别正式支持 `NfsV4Client` 的 [NFSv4.0](docs/nfs-compatibility.md#supported-nfsv40-profile) 和 [NFSv4.1](docs/nfs-compatibility.md#supported-nfsv41-profile) 指定直连操作，连接限定为 TCP 和 AUTH_SYS。已发布的 1.5.0 包中 v4.0 仍是实验功能，公开 v4.1 和 v4.2 尚未启用。下一版本也将正式支持[限定范围的 NFSv4.2 直连操作](docs/nfs-compatibility.md#supported-nfsv42-profile)。在 .NET 10 上使用 TCP、AUTH_SYS 和 `PortmapPort = 0`，显式选择小版本 2，无需再开启旧的实验选项。

## NuGet 包

| 包 | 用途 |
| --- | --- |
| [`NfsSharp.Client`](https://www.nuget.org/packages/NfsSharp.Client) | 高层 NFSv3 客户端，以及文档所列的 NFSv4.0、NFSv4.1 和限定范围的 NFSv4.2 TCP/AUTH_SYS 直连 API。 |
| [`NfsSharp.Protocol`](https://www.nuget.org/packages/NfsSharp.Protocol) | XDR 基础类型、NFSv3/NFSv4 模型、状态码和 RPCSEC_GSS 抽象。 |

大多数应用只需要安装 `NfsSharp.Client`，它会传递引用 `NfsSharp.Protocol`。

1.5.0 修复了 NFSv4.0 客户端注册、文件创建、有状态写入和目录分页问题。如果应用内联了 `NfsV4Attr` 中的文件 ID、文件计数或时间戳常量，请重新编译。验证范围和版本详情请参阅[兼容性矩阵](https://github.com/GaTTGeng/NfsSharp/blob/HEAD/docs/nfs-compatibility.md)和[更新日志](https://github.com/GaTTGeng/NfsSharp/blob/HEAD/CHANGELOG.md)。

## 环境要求

- 两个包均仅面向 .NET 10（`net10.0`）。仍以 .NET 8 或 9 为目标的应用可继续使用 1.5.0，迁移到 .NET 10 后再升级。
- NFSv3 需要通过 TCP 访问 NFS、portmapper/rpcbind 和 mountd。各 v4 支持范围均直连服务端的 TCP 2049，从 v4 逻辑根目录访问文件，不需要 mountd 或 rpcbind。
- 服务端允许配置的 AUTH_SYS 用户身份访问。
- 部分 NFSv3 服务端要求客户端使用特权源端口。v4.0 的验证范围是非特权源端口及允许该方式访问的导出。

当前包不面向 .NET Standard，因此不支持 .NET Framework。

## 安装

```powershell
dotnet add package NfsSharp.Client
```

只使用协议层时：

```powershell
dotnet add package NfsSharp.Protocol
```

## 快速开始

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

## 已支持能力

下列能力属于 NFSv3。使用 NFSv4 请参阅 [v4.0](docs/getting-started.md#use-the-direct-nfsv40-client)、[v4.1](docs/getting-started.md#use-the-direct-nfsv41-client) 和 [v4.2](docs/getting-started.md#use-the-direct-nfsv42-client) 直连示例及[逐小版本支持表](docs/nfs-compatibility.md#nfsv4-boundary)。

- 导出目录发现、挂载和卸载。
- 路径查询和属性查询。
- READDIR 和 READDIRPLUS 目录读取。
- 流式与偏移量文件读写，包括暂存式流文件替换，以及可返回写入稳定性和 verifier 的写入与提交 API。
- 文件和目录创建、删除与重命名。
- 符号链接和硬链接。
- 权限、所有者、时间戳、文件大小和 guarded 属性更新。
- ACCESS、READLINK、COMMIT、FSSTAT、FSINFO 和 PATHCONF。
- 重试、超时、Socket 参数、目录缓存、日志和 AUTH_SYS 身份配置。
- RPCSEC_GSS 协商/扩展钩子、上下文与数据回复 verifier 的 fail-closed 校验，以及完整性/隐私服务的受保护正文校验。`WithKerberos` 为每个已挂载会话创建并释放独立机制；当前使用 Linux MIT GSSAPI 机制（`libgssapi_krb5.so.2`）和进程凭据缓存，暂不支持显式凭据及其他平台。`NoOpGssMechanism` 仅用于协议测试夹具，且客户端配置会拒绝它。[Kerberos 测试夹具](tests/integration/README.md#kerberos-integration-fixture)已在 Linux 上同时针对 NFS-Ganesha 4.3 和 Ubuntu 24.04 Linux 内核 NFS（`nfs-kernel-server` + `gssproxy`）验证了上下文生命周期、并发调用、数据读写、权限隔离与导出策略、verifier/正文篡改检测、票据过期切换、服务 keytab 重新密钥协商、凭据缓存销毁及服务端重启/上下文重置；非 Linux 平台、显式凭据及透明上下文刷新仍不支持/未验证。

## 当前范围

- 基于 TCP 的 NFSv3 是当前主要支持的协议，也是高层 facade 唯一暴露的协议。
- 尚未实现 NFSv2。
- v4.0 和 v4.1 仅正式支持文档列出的 TCP/AUTH_SYS 直连操作。服务端、操作和恢复证据按小版本分别列出。原始 COMPOUND 仅在 v4.0 提供且仍属实验功能。v4.2 正式范围还包括 ACCESS、READLINK、SEEK、ALLOCATE 和 DEALLOCATE。COPY 和 CLONE 仍为实验功能。客户端不会自动切换协议版本。
- 各 v4 支持范围均不含自动重连、写入重放、租约续期或状态恢复，也不含锁、委托、回调和 RPCSEC_GSS。断连后须新建客户端，重试前先核实可能已经写入的数据。
- 端到端行为取决于服务端导出策略、身份映射、防火墙、rpcbind 和 mountd 配置。
- CI 在实际服务端跑集成测试；具体夹具、环境和范围见兼容性矩阵。

## 文档

- [文档导航](https://github.com/GaTTGeng/NfsSharp/blob/HEAD/docs/README.md)
- [NFSv3 集成测试](https://github.com/GaTTGeng/NfsSharp/blob/HEAD/tests/integration/README.md)

## 构建与测试

```powershell
dotnet restore NfsSharp.sln
dotnet build NfsSharp.sln --configuration Release --no-restore
dotnet test NfsSharp.sln --configuration Release --no-build --no-restore
```

## 持续集成与发布

- `.github/workflows/ci.yml` 在 push 和 pull request 时执行 restore、build、test、pack，并上传包产物。
- `.github/workflows/release-nuget.yml` 使用 NuGet Trusted Publishing 发布包。
- `<version>` 或 `v<version>` 这样的 Git tag 会生成对应版本的 NuGet 包。

## 参与贡献

请阅读 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 安全问题

请按照 [SECURITY.md](SECURITY.md) 私下报告安全漏洞。

## 许可证

NfsSharp 使用 [MIT License](LICENSE)。
