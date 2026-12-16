"""Require each selected interoperability test to execute and pass."""

import sys
from xml.etree import ElementTree

label, path, *expected = sys.argv[1:]
root = ElementTree.parse(path).getroot()
results = root.findall("./{*}Results/{*}UnitTestResult")
counters = root.find("./{*}ResultSummary/{*}Counters")
if counters is None or not expected:
    sys.exit("Missing TRX counters or required test names")

print(label + ":", " ".join(f"{name}={counters.get(name)}" for name in ("total", "executed", "passed", "failed")))
for result in results:
    print(result.get("outcome"), result.get("testName"))

if sorted(result.get("testName", "") for result in results) != sorted(expected):
    sys.exit(f"Missing, duplicated, or unexpected {label} scenario")
if any(result.get("outcome") != "Passed" for result in results):
    sys.exit(f"Not all {label} scenarios passed")
if any(counters.get(name) != str(len(expected)) for name in ("total", "executed", "passed")):
    sys.exit("TRX counters do not match the number of passing scenarios")
if counters.get("failed") != "0":
    sys.exit("TRX counters report failures")
