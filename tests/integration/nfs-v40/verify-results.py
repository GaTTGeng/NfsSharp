"""Require the public-client scenarios, even when the test runner exits zero."""

import sys
from xml.etree import ElementTree

expected = {
    "NfsSharp.Tests.NfsV40IntegrationTests.AuthSysExercisesNamespaceMetadataAndIo",
    "NfsSharp.Tests.NfsV40IntegrationTests.ContinuesByHandleAndMovesBetweenDirectories",
    "NfsSharp.Tests.NfsV40IntegrationTests.NonRootAuthSysHonorsReadAndWritePermissions",
}
suite = sys.argv[2] if len(sys.argv) > 2 else "integration"
if suite == "kernel-integration":
    expected.add("NfsSharp.Tests.NfsV40KernelPermissionTests.NonRootCannotCreateInAnOwnerWritableDirectory")
elif suite == "kernel-restart":
    expected = {"NfsSharp.Tests.NfsV40KernelRestartTests.FreshClientReadsCommittedDataAfterTheServerRestarts"}
elif suite != "integration":
    sys.exit(f"Unknown NFSv4.0 suite: {suite}")
root = ElementTree.parse(sys.argv[1]).getroot()
results = root.findall("./{*}Results/{*}UnitTestResult")
counters = root.find("./{*}ResultSummary/{*}Counters")
if counters is None:
    sys.exit("Missing TRX counters")

print("NFSv4.0:", " ".join(f"{k}={counters.get(k)}" for k in ("total", "executed", "passed", "failed")))
for result in results:
    print(result.get("outcome"), result.get("testName"))

if not expected.issubset({result.get("testName") for result in results}):
    sys.exit("Missing required NFSv4.0 scenario(s)")
if any(result.get("outcome") != "Passed" for result in results):
    sys.exit("Not all NFSv4.0 scenarios passed")
if any(counters.get(k) != str(len(results)) for k in ("total", "executed", "passed")):
    sys.exit("TRX counters do not match the number of passing scenarios")
