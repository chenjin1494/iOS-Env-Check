"""Static integration checks complementing the Swift fixture tests."""
import collections
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1]
src = root / "iOSEnvCheck"
files = {
    "JB": ("Jailbreak", 12), "HW": ("Hardware", 34), "RT": ("Runtime", 17),
    "TS": ("TrollStore", 7), "OS": ("OSIntegrity", 20), "NET": ("NetworkProxy", 12),
    "VM": ("Virtualization", 13), "AUTO": ("Automation", 11), "DEV": ("DeviceHistory", 10), "SELF": ("SelfIntegrity", 10)
}
native = "\n".join(p.read_text() for p in (src / "Native").glob("*.c"))
worker = (src / "Core/ScanWorker.swift").read_text()
all_ids = []
registered_titles = {}
for prefix, (name, count) in files.items():
    detector = name + "Detector"
    code = (src / "Detectors" / (detector + ".swift")).read_text()
    entry = code.split("func runAll(", 1)[1].split("\n    }", 1)[0]
    ids = re.findall(r'\.(?:run|note)\("([A-Z]+-\d+)"', entry)
    if prefix == "RT":
        assert worker.count("RuntimeDetector.externalManifest(") == 1
        assert worker.index("TrollStoreDetector.runAll(") < worker.index("RuntimeDetector.externalManifest(")
        ids += re.findall(r'\.run\("(RT-\d+)"', code.split("func externalManifest(", 1)[1].split("\n    }", 1)[0])
    if prefix == "DEV":
        ids = re.findall(r'\.run\("(DEV-\d+)"', entry)
    if prefix == "SELF":
        # SELF-07 returns a note from its measured body. SELF-03 is finalized by the exporter.
        ids = re.findall(r'\.run\("([A-Z]+-\d+)"|\.note\("(SELF-03)"', entry)
        ids = [a or b for a, b in ids]
    expected = ["%s-%02d" % (prefix, i) for i in range(1, count + 1)]
    assert ids == expected, (detector, ids)
    assert worker.count(detector + ".runAll(") == 1, detector
    assert "NativeJSON.measure" not in code and "durationUs: 0" not in code
    all_ids.extend(ids)
    for check_id, title in re.findall(r'\.(?:run|note)\("([A-Z]+-\d+)", "([^"]+)"', code):
        registered_titles.setdefault(check_id, title)

assert len(all_ids) == len(set(all_ids)) == 146, collections.Counter(all_ids)
guide = (root / "DETECTION_GUIDE.md").read_text()
documented = re.findall(r"^\| ([A-Z]+-\d+) \| ([^|]+) \| (.+) \|$", guide, re.M)
assert [code for code, _, _ in documented] == all_ids, "Guide IDs or order differ from the scan catalog"
required = (src / "Core/CheckExecution.swift").read_text().split("static let required:")[1].split("]")[0]
assert {code for code, _, note in documented if note.startswith("**必选**")} == set(re.findall(r'"([A-Z]+-\d+)"', required))
for code, title, _ in documented:
    assert registered_titles[code] == title, (code, title)

for file in src.rglob("*.swift"):
    code = file.read_text()
    for probe, contract in re.findall(r'(env_\w+_json)\([^;{}]*?requiring: \[(.*?)\]', code, re.S):
        body = native.split("char *" + probe + "(", 1)[1].split("\n}\n", 1)[0]
        for key in re.findall(r'"(\w+)"', contract):
            assert r'\"' + key + r'\"' in body, (file, probe, key)
    assert "identifierForVendor" not in code and "enableDenyAttach" not in code
assert "sigaction(SIGILL" not in native
assert "env_apply_deny_attach_json" not in native
assert "SerialNumber" not in native and "UniqueChipID" not in native
print("PASS all 146 registered detector IDs, guide titles and required flags, native contracts, timers and data minimization")
