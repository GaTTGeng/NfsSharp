# NfsSharp

[![CI](https://github.com/GaTTGeng/NfsSharp/actions/workflows/ci.yml/badge.svg)](https://github.com/GaTTGeng/NfsSharp/actions/workflows/ci.yml)
[![NuGet](https://img.shields.io/nuget/v/NfsSharp.Client.svg)](https://www.nuget.org/packages/NfsSharp.Client)
[![License](https://img.shields.io/github/license/GaTTGeng/NfsSharp.svg)](LICENSE)

[English](README.md)

NfsSharp 是一个面向 .NET 的托管 NFS 客户端 SDK。它提供异步 API，可用于发现导出目录、挂载导出、浏览目录、读写文件、管理链接和属性，以及查询文件系统能力，无需调用本机 NFS 命令行工具。

高层 `NfsClient` 当前支持基于 TCP 的 NFSv3。`NfsV4Client` 仅提供实验性的 NFSv4.0 COMPOUND 操作。指定 NFSv4.1 或 NFSv4.2 时，客户端会在连接前报错，不会自动降级到 v4.0。

## NuGet 包

| 包 | 用途 |
| --- | --- |
| [`NfsSharp.Client`](https://www.nuget.org/packages/NfsSharp.Client) | 高层 NFSv3 客户端，以及实验性的直接 NFSv4.0 COMPOUND API。 |
| [`NfsSharp.Protocol`](https://www.nuget.org/packages/NfsSharp.Protocol) | XDR 基础类型、NFSv3/NFSv4 模型、状态码和 RPCSEC_GSS 抽象。 |

大多数应用只需要安装 `NfsSharp.Client`，它会传递引用 `NfsSharp.Protocol`。

1.5.0 修复了 NFSv4.0 客户端注册、文件创建、有状态写入和目录分页问题。如果应用内联了 `NfsV4Attr` 中的文件 ID、文件计数或时间戳常量，请重新编译。验证范围和版本详情请参阅[兼容性矩阵](https://github.com/GaTTGeng/NfsSharp/blob/HEAD/docs/nfs-compatibility.md)和[更新日志](https://github.com/GaTTGeng/NfsSharp/blob/HEAD/CHANGELOG.md)。

## 环境要求

- 两个包均仅面向 .NET 10（`net10.0`）。仍以 .NET 8 或 9 为目标的应用可继续使用 1.5.0，迁移到 .NET 10 后再升级。
- 可通过 TCP 访问的 NFSv3 服务端。
- 能访问 portmapper/rpcbind、mountd 和 NFS 服务。
- 服务端允许配置的 AUTH_SYS 用户身份访问。
- 部分服务端要求客户端使用特权源端口。该选项默认开启，进程可能需要更高权限。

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
- 通过 `NfsV4Client` 提供实验性的 NFSv4.0 COMPOUND 操作（次版本号为 `0`）。

## 当前范围

- 基于 TCP 的 NFSv3 是当前主要支持的协议，也是高层 facade 唯一暴露的协议。
- 尚未实现 NFSv2。
- [NFSv4 次版本支持矩阵](docs/nfs-compatibility.md#nfsv4-boundary)列出了实验性 v4.0 在 NFS-Ganesha 4.3 和 6.5 MEM（TCP/AUTH_SYS）上的实测结果。v4.1 仅在 Ganesha 4.3 上验证了内部只读元数据查询。公共客户端仍禁用 v4.1 和 v4.2。客户端不支持锁、回调和租约恢复。`CompoundAsync` 在发送请求前会拒绝非零次版本号及无法解码结果的 v4.0 操作。
- 端到端行为取决于服务端导出策略、身份映射、防火墙、rpcbind 和 mountd 配置。
- 自动化测试覆盖协议编码和本地行为；CI 会针对 NFS-Ganesha 和 Ubuntu Linux 内核 NFS 服务端运行 NFSv3 集成测试。更广泛的服务端互操作矩阵仍属于后续路线图。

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
