#!/usr/bin/env bash
set -euo pipefail

# This is the repository's servicing baseline, not a package target or API requirement.
readonly minimum_runtime_patch=16
sdk="$(dotnet --version)"
[[ "$sdk" =~ ^10\.0\.[0-9]+$ ]] || {
    echo "Expected a stable .NET 10 SDK; selected $sdk." >&2
    exit 1
}

runtimes="$(dotnet --list-runtimes)"
while IFS= read -r line; do
    if [[ "$line" =~ ^Microsoft\.NETCore\.App[[:space:]]+10\.0\.([0-9]+)[[:space:]] ]] &&
        (( 10#${BASH_REMATCH[1]} >= minimum_runtime_patch )); then
        printf 'Selected SDK: %s; available serviced runtime: Microsoft.NETCore.App 10.0.%s\n' "$sdk" "${BASH_REMATCH[1]}"
        exit 0
    fi
done <<< "$runtimes"

echo "Expected a stable Microsoft.NETCore.App 10.0.$minimum_runtime_patch or later .NET 10 patch." >&2
printf '%s\n' "$runtimes" >&2
exit 1
