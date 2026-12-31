#!/usr/bin/env python3
"""Generate GoldenManifest.json for an unsigned iOS .app bundle."""

import datetime
import hashlib
import json
import os
import plistlib
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_LOAD_UPWARD_DYLIB = 0x80000023
LC_RPATH = 0x8000001C

DYLIB_CMDS = {LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB}


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_macho_64(data: bytes):
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic in (FAT_MAGIC, FAT_CIGAM):
        endian = ">" if magic == FAT_CIGAM else "<"
        nfat = struct.unpack_from(endian + "I", data, 4)[0]
        for i in range(nfat):
            cputype, _cpusub, offset, size, _align = struct.unpack_from(endian + "IIIII", data, 8 + i * 20)
            if cputype == 0x0100000C:  # CPU_TYPE_ARM64
                data = data[offset : offset + size]
                break
        magic = struct.unpack_from("<I", data, 0)[0]

    if magic != MH_MAGIC_64:
        raise ValueError(f"Unsupported Mach-O magic: 0x{magic:08x}")

    _magic, _cputype, _cpusub, _filetype, ncmds, _sizeofcmds, _flags, _reserved = struct.unpack_from("<IIIIIIII", data, 0)
    pos = 32
    text_hash = ""
    load_dylibs = []
    rpaths = []

    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmd == LC_SEGMENT_64:
            segname = data[pos + 8 : pos + 24].split(b"\x00", 1)[0].decode("utf-8", "ignore")
            nsects = struct.unpack_from("<I", data, pos + 64)[0]
            if segname == "__TEXT":
                sect_pos = pos + 72
                for _s in range(nsects):
                    sectname = data[sect_pos : sect_pos + 16].split(b"\x00", 1)[0].decode("utf-8", "ignore")
                    _s_seg = data[sect_pos + 16 : sect_pos + 32].split(b"\x00", 1)[0].decode("utf-8", "ignore")
                    _addr, size, offset = struct.unpack_from("<QQI", data, sect_pos + 32)
                    if sectname == "__text":
                        text_hash = sha256_bytes(data[offset : offset + size])
                    sect_pos += 80
        elif cmd in DYLIB_CMDS:
            str_off = struct.unpack_from("<I", data, pos + 8)[0]
            name = data[pos + str_off : pos + cmdsize].split(b"\x00", 1)[0].decode("utf-8", "ignore")
            load_dylibs.append(name)
        elif cmd == LC_RPATH:
            str_off = struct.unpack_from("<I", data, pos + 8)[0]
            name = data[pos + str_off : pos + cmdsize].split(b"\x00", 1)[0].decode("utf-8", "ignore")
            rpaths.append(name)
        pos += cmdsize

    if not text_hash or not load_dylibs or any(not name for name in load_dylibs):
        raise ValueError("Main executable lacks a valid __text section or linked libraries")
    return text_hash, load_dylibs, rpaths


def build_manifest(app_dir):
    info_path = os.path.join(app_dir, "Info.plist")
    with open(info_path, "rb") as f:
        info = plistlib.load(f)

    exec_name = info["CFBundleExecutable"]
    exec_path = os.path.join(app_dir, exec_name)
    with open(exec_path, "rb") as f:
        exec_bytes = f.read()

    text_hash, load_dylibs, rpaths = parse_macho_64(exec_bytes)

    frameworks = {}
    for sub in ("Frameworks", "PlugIns", ""):
        base = os.path.join(app_dir, sub) if sub else app_dir
        if not os.path.isdir(base):
            continue
        for entry in sorted(os.listdir(base)):
            full = os.path.join(base, entry)
            if entry.endswith(".dylib") and os.path.isfile(full):
                rel = f"{sub}/{entry}" if sub else entry
                frameworks[rel] = sha256_file(full)
            elif entry.endswith(".framework") and os.path.isdir(full):
                fw_name = entry[:-10]
                fw_bin = os.path.join(full, fw_name)
                if os.path.isfile(fw_bin):
                    rel = f"{sub}/{entry}/{fw_name}" if sub else f"{entry}/{fw_name}"
                    frameworks[rel] = sha256_file(fw_bin)

    resources = {}
    for name in ("Assets.car", "DeviceCatalog.json", "FirmwareCatalog.json", "AppleDB-LICENSE.txt"):
        p = os.path.join(app_dir, name)
        if os.path.isfile(p):
            resources[name] = sha256_file(p)

    if "Assets.car" not in resources:
        for name in sorted(os.listdir(app_dir)):
            if name == "EnvMark.png" or (name.startswith("AppIcon") and name.endswith(".png")):
                resources[name] = sha256_file(os.path.join(app_dir, name))

    info_pin = {}
    for key in ("CFBundleExecutable", "CFBundleShortVersionString", "CFBundleVersion", "MinimumOSVersion"):
        if key in info:
            info_pin[key] = str(info[key])

    manifest = {
        "schemaVersion": 1,
        "generatedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "executableName": exec_name,
        "textSectionSHA256": text_hash,
        "loadDylibs": load_dylibs,
        "rpaths": rpaths,
        "frameworksSHA256": frameworks,
        "resourcesSHA256": resources,
        "infoPlistPin": info_pin,
    }

    return manifest


def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: generate_golden_manifest.py <path/to/App.app>")
    app_dir = os.path.abspath(sys.argv[1])
    manifest = build_manifest(app_dir)
    out_path = os.path.join(app_dir, "GoldenManifest.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
        f.write("\n")

    print(f"[+] Wrote {out_path}")
    print("    __TEXT,__text SHA-256:", manifest["textSectionSHA256"])
    print("    loadDylibs:", len(manifest["loadDylibs"]), "frameworks:", len(manifest["frameworksSHA256"]), "resources:", len(manifest["resourcesSHA256"]))


if __name__ == "__main__":
    main()
