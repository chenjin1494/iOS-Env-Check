#!/usr/bin/env python3
"""Validate this project's unsigned iPhoneOS package before publishing it."""
import hashlib
import json
import plistlib
import stat
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

from generate_golden_manifest import build_manifest
from check_devices import validate


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_app(app):
    info = plistlib.loads((app / "Info.plist").read_bytes())
    require(info["CFBundlePackageType"] == "APPL", "Wrong bundle type")
    require(info["CFBundleExecutable"] == "iOSEnvCheck", "Unexpected executable")
    require(info["CFBundleIdentifier"] == "com.unixnu.iOSEnvCheck", "Unexpected bundle ID")
    require(info["MinimumOSVersion"] == "15.0", "Unexpected deployment target")
    require(info["CFBundleSupportedPlatforms"] == ["iPhoneOS"], "Expected iPhoneOS, not simulator")
    require(set(info["UIDeviceFamily"]) == {1, 2}, "Must support iPhone and iPad")
    require((info["CFBundleShortVersionString"], info["CFBundleVersion"]) == ("1.1.0", "2"), "Wrong release version")
    for suffix in ("", "~ipad"):
        primary = info.get("CFBundleIcons" + suffix, {}).get("CFBundlePrimaryIcon", {})
        files = primary.get("CFBundleIconFiles", [])
        require(files and all(any(app.glob(name + "*.png")) for name in files), "Missing primary icon")
    if not (app / "Assets.car").is_file():
        require((app / "EnvMark.png").is_file(), "Missing in-app mark")
        for size, scale in ((60, 2), (60, 3), (76, 2), (83.5, 2)):
            icon = app / f"AppIcon{size}x{size}@{scale}x.png"
            header = icon.read_bytes()[:26]
            require(header.startswith(b"\x89PNG\r\n\x1a\n") and header[25] == 2 and
                    struct.unpack_from(">II", header, 16) == (int(size * scale),) * 2, "Invalid home icon")
    validate(app)
    binary = app / info["CFBundleExecutable"]
    require(binary.stat().st_mode & stat.S_IXUSR, "Missing execute bit")
    header = struct.unpack_from("<8I", binary.read_bytes())
    require(header[0] == 0xFEEDFACF and header[1] == 0x0100000C and header[3] == 2,
            "Executable must be a thin arm64 Mach-O")
    load_commands = subprocess.check_output(["xcrun", "otool", "-l", str(binary)], text=True)
    require("LC_CODE_SIGNATURE" not in load_commands, "Executable is signed")
    require(subprocess.run(["/usr/bin/codesign", "-d", str(app)], capture_output=True).returncode != 0,
            "Bundle appears signed")
    expected = build_manifest(str(app))
    actual = json.loads((app / "GoldenManifest.json").read_text(encoding="utf-8"))
    require(bool(actual.pop("generatedAt", "")), "Missing build timestamp")
    expected.pop("generatedAt")
    require(actual == expected, "GoldenManifest differs from the packaged executable, plist or resources")
    print("[+] iPhoneOS arm64 unsigned, minimum iOS", info["MinimumOSVersion"],
          "libraries", len(actual["loadDylibs"]), "text SHA-256", actual["textSectionSHA256"])


def verify_ipa(path):
    with tempfile.TemporaryDirectory(prefix="envcheck_verify_") as tmp, zipfile.ZipFile(path) as archive:
        names = set()
        for entry in archive.infolist():
            relative = PurePosixPath(entry.filename)
            require(not relative.is_absolute() and ".." not in relative.parts and
                    (relative.parts[:2] == ("Payload", "iOSEnvCheck.app") or
                     (entry.is_dir() and relative.parts == ("Payload",))), "Unexpected IPA layout")
            require(relative not in names, "Duplicate IPA entry")
            names.add(relative)
            require(not any(part in {"_CodeSignature", "CodeResources", "embedded.mobileprovision", "SC_Info"}
                            for part in relative.parts), "IPA contains provision or signature artifacts")
            mode = entry.external_attr >> 16
            require(not stat.S_ISLNK(mode), "Unexpected symlink")
            if entry.is_dir():
                continue
            target = Path(tmp) / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(archive.read(entry))  # Also validates the member CRC.
            target.chmod(0o700 if (mode & stat.S_IXUSR) else 0o600)
        verify_app(Path(tmp) / "Payload" / "iOSEnvCheck.app")
    print("[+] IPA SHA-256", hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: verify_ipa.py path/to/unsigned.ipa")
    verify_ipa(Path(sys.argv[1]))
