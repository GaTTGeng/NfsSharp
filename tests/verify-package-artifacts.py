"""Verify the expected NfsSharp package pairs produced by this build."""

from pathlib import Path
import sys
from xml.etree import ElementTree
from zipfile import ZipFile

if not 2 <= len(sys.argv) <= 3:
    raise SystemExit(f"Usage: {sys.argv[0]} <package-directory> [expected-version]")

package_dir = Path(sys.argv[1])
expected_version = sys.argv[2] if len(sys.argv) == 3 else None
packages = ("NfsSharp.Client", "NfsSharp.Protocol")
versions = {}

for name in packages:
    for extension, asset_extension in (("nupkg", "dll"), ("snupkg", "pdb")):
        artifacts = list(package_dir.glob(f"{name}.*.{extension}"))
        if len(artifacts) != 1:
            raise SystemExit(f"{package_dir}: expected exactly one {name} {extension}, found {len(artifacts)}.")
        path = artifacts[0]
        with ZipFile(path) as archive:
            spec = ElementTree.fromstring(archive.read(f"{name}.nuspec"))
            version = spec.findtext(".//{*}version")
            if spec.findtext(".//{*}id") != name or not version or path.name != f"{name}.{version}.{extension}":
                raise SystemExit(f"{path}: package identifier/version does not match its file name.")
            if (expected_version and version != expected_version) or (name in versions and versions[name] != version):
                raise SystemExit(f"{path}: inconsistent package version {version}.")
            versions[name] = version
            assets = {
                entry for entry in archive.namelist()
                if entry.startswith("lib/") and entry.endswith(f".{asset_extension}")
            }
            if assets != {f"lib/net10.0/{name}.{asset_extension}"}:
                raise SystemExit(f"{path}: unexpected library assets {sorted(assets)}.")
            if extension == "nupkg":
                groups = spec.findall(".//{*}dependencies/{*}group")
                if len(groups) != 1 or groups[0].get("targetFramework") != "net10.0":
                    raise SystemExit(f"{path}: expected precisely one net10.0 dependency group.")
                if name == "NfsSharp.Client":
                    references = [
                        dep.get("version") for dep in groups[0].findall("{*}dependency")
                        if dep.get("id") == "NfsSharp.Protocol"
                    ]
                    if references not in ([version], [f"[{version}]"]):
                        raise SystemExit(f"{path}: expected a dependency on NfsSharp.Protocol {version}.")

if len(set(versions.values())) != 1:
    raise SystemExit(f"Client and Protocol package versions differ: {versions}.")

print(f"Verified Client and Protocol net10.0 packages and symbols ({versions[packages[0]]}).")
