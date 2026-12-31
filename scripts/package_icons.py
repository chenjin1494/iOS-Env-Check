"""Package standard iOS PNG icons on build hosts without an iOS simulator runtime."""

import plistlib
import shutil
import subprocess
import sys
from pathlib import Path

ASSETS = Path(__file__).resolve().parents[1] / "iOSEnvCheck/Assets.xcassets"
PHONE = ("AppIcon60x60", "AppIcon40x40", "AppIcon29x29", "AppIcon20x20")
PAD = ("AppIcon76x76", "AppIcon83.5x83.5", *PHONE[1:])


def package(app):
    icon = ASSETS / "AppIcon.appiconset/AppIcon.png"
    for name in dict.fromkeys(PHONE + PAD):
        points = float(name.removeprefix("AppIcon").split("x")[0])
        for scale in ((2, 3) if name in PHONE else (2,)):
            side = str(int(points * scale))
            subprocess.run(["sips", "-z", side, side, icon, "--out", app / f"{name}@{scale}x.png"],
                           check=True, stdout=subprocess.DEVNULL)
    shutil.copyfile(ASSETS / "EnvMark.imageset/EnvMark.png", app / "EnvMark.png")
    path = app / "Info.plist"
    info = plistlib.loads(path.read_bytes())
    for suffix, icons in (("", PHONE), ("~ipad", PAD)):
        info["CFBundleIcons" + suffix] = {"CFBundlePrimaryIcon": {"CFBundleIconFiles": list(icons)}}
    path.write_bytes(plistlib.dumps(info, fmt=plistlib.FMT_BINARY))


if __name__ == "__main__":
    package(Path(sys.argv[1]))
