#!/usr/bin/env bash
set -euo pipefail
[[ "$#" == 1 ]] || { echo "Usage: $0 <package-directory>" >&2; exit 2; }
readonly package_dir="$(realpath "$1")"
readonly temp="$(mktemp -d)"
trap 'rm -rf -- "$temp"' EXIT
mkdir -p "$temp/feed" "$temp/consumer"

# Reuse restored third-party packages offline, but stage NfsSharp exclusively
# from this run's Pack artifacts and restore into a separate package cache.
readonly cache_info="$(dotnet nuget locals global-packages --list)"
readonly cache="${cache_info#global-packages: }"
[[ "$cache" != "$cache_info" && -d "$cache" ]]
find "$cache" -type f -iname '*.nupkg' ! -iname 'nfssharp.*.nupkg' -exec cp -n -t "$temp/feed" -- {} +
for package in NfsSharp.Client NfsSharp.Protocol; do
    candidates=("$package_dir/$package".*.nupkg)
    [[ "${#candidates[@]}" == 1 && -f "${candidates[0]}" ]]
    cp -- "${candidates[0]}" "$temp/feed/"
    file="${candidates[0]##*/}"
    version="${file#"$package".}"
    version="${version%.nupkg}"
    python3 -c 'import sys; from xml.etree import ElementTree as E; from zipfile import ZipFile
with ZipFile(sys.argv[1]) as archive:
    spec = E.fromstring(archive.read(sys.argv[2] + ".nuspec"))
    assert spec.find(".//{*}id").text == sys.argv[2]
    assert spec.find(".//{*}version").text == sys.argv[3]' "${candidates[0]}" "$package" "$version"
    if [[ "$package" == NfsSharp.Client ]]; then client_version="$version"; else protocol_version="$version"; fi
done
[[ "$client_version" == "$protocol_version" ]]
cat > "$temp/consumer/Consumer.csproj" <<XML
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <NuGetAudit>false</NuGetAudit>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="NfsSharp.Client" Version="[$client_version]" />
    <PackageReference Include="NfsSharp.Protocol" Version="[$protocol_version]" />
  </ItemGroup>
</Project>
XML
cat > "$temp/consumer/Program.cs" <<'CS'
using NfsSharp.Client;
using NfsSharp.Protocol;

var runtime = Environment.Version;
if (runtime.Major != 10 || runtime.Minor != 0 || runtime.Build < 16)
    throw new InvalidOperationException($"Expected a serviced .NET 10 runtime (10.0.16+); running {runtime}.");
Console.WriteLine($"Packed consumer runtime: {runtime}.");

NfsClientOptions supported = new() { PortmapPort = 0 };
NfsClientOptions legacy = new() { PortmapPort = 0, EnableExperimentalNfsV42 = true };
foreach (var options in new[] { supported, legacy })
{
    // Policy is validated before resolving the host or opening a socket.
    try
    {
        await NfsV4Client.ConnectAsync("offline.invalid", 2, options with { PortmapPort = 111 },
            CancellationToken.None);
        throw new InvalidOperationException("V4.2 unexpectedly accepted port discovery.");
    }
    catch (NfsException error) when (error.Message ==
        "NFSv4.2 requires a direct connection: set PortmapPort to zero.")
    {
    }
}
Console.WriteLine("Packed net10.0 v4.2 consumer: current and legacy options passed.");
CS
export NUGET_PACKAGES="$temp/packages"
dotnet restore "$temp/consumer/Consumer.csproj" --source "$temp/feed"
dotnet run --project "$temp/consumer/Consumer.csproj" --configuration Release --no-restore
