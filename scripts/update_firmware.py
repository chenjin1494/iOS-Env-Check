#!/usr/bin/env python3
"""Regenerate the offline matrix from reviewed Apple and AppleDB exports. No network at build time."""
import argparse
import datetime
import hashlib
import json
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESOURCES = ROOT / "iOSEnvCheck/Resources"


def generate(apple_file, history_file, revision):
    device_ids = {r["machine"] for r in json.loads((RESOURCES / "DeviceCatalog.json").read_text())["devices"]}
    sources = [{"url": url, "sha256": hashlib.sha256(f.read_bytes()).hexdigest()} for url, f in [
        ("https://gdmf.apple.com/v2/pmv", apple_file),
        ("https://api.appledb.dev/ios/iOS/main.json", history_file),
    ]]
    today = datetime.datetime.strptime(revision, "%Y.%m.%d").date().isoformat()
    groups = defaultdict(set)
    covered = set()

    def record(version, build, kind, date, machines, origin, expires=None):
        match = re.match(r"^(\d+\.\d+(?:\.\d+)?)(?:\s|$)", version)
        if not match or int(match[1].split(".")[0]) < 15 or not date or date > today:
            return
        ids = {x for x in machines if re.fullmatch(r"i(?:Phone|Pod|Pad)\d+,\d+", x)}
        if not ids:
            return
        if ids - device_ids:
            raise ValueError(f"Hardware catalogue needs review for {sorted(ids - device_ids)}")
        if not re.fullmatch(r"\d+[A-Z]\d+[a-z]?", build):
            raise ValueError(build)
        if origin == "applePublic":
            covered.update(ids)
        groups[build, match[1], kind, date, origin, expires or ""].update(ids)

    for row in json.loads(history_file.read_bytes()):
        if row.get("internal") or row["osStr"] not in {"iOS", "iPadOS"}:
            continue
        kind = "rc" if row.get("rc") else "beta" if row.get("beta") else "release"
        if row.get("rsr") or row.get("bsi"):
            kind = "security" if kind == "release" else kind
        record(row["version"], row.get("build", ""), kind, row.get("released"),
               row.get("deviceMap", []), "appleDB")

    # PublicAssetSets is the public update reference. The broader AssetSets
    # may include alternate builds or expired releases, never a current recommendation.
    apple = json.loads(apple_file.read_bytes())
    for block, origin in (("AssetSets", "apple"), ("PublicAssetSets", "applePublic"),
                          ("PublicBackgroundSecurityImprovements", "appleSecurity")):
        for row in apple.get(block, {}).get("iOS", []):
            record(row["ProductVersion"], row["Build"], "security" if origin == "appleSecurity" else "release",
                   row["PostingDate"], row["SupportedDevices"], origin, row.get("ExpirationDate"))
    if device_ids != covered:
        raise ValueError(f"Missing public update coverage for {sorted(device_ids - covered)}")
    machine_sets = sorted({tuple(sorted(s)) for s in groups.values()})
    indices = {group: i for i, group in enumerate(machine_sets)}
    releases = []
    for (b, version, channel, date, origin, expires), models in sorted(groups.items()):
        release = dict(build=b, version=version, channel=channel, date=date, source=origin,
                       group=indices[tuple(sorted(models))])
        if expires:
            release["expires"] = expires
        releases.append(release)
    return dict(schema=1, revision=revision, sources=sources, groups=machine_sets, releases=releases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apple", type=Path, help="Apple Software Lookup JSON")
    parser.add_argument("history", type=Path, help="AppleDB iOS/main.json including iPadOS")
    parser.add_argument("revision", help="YYYY.MM.DD")
    args = parser.parse_args()
    data = generate(args.apple, args.history, args.revision)
    (RESOURCES / "FirmwareCatalog.json").write_text(json.dumps(data, indent=2) + "\n")
    print(f"Recorded {len(set(x['build'] for x in data['releases']))} builds across {len(data['groups'])} sets")
