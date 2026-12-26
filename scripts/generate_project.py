#!/usr/bin/env python3
"""Generate a clean classic Xcode project (iOSEnvCheck.xcodeproj/project.pbxproj)."""

import hashlib
import json
import os
import sys
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROJ_DIR = os.path.join(ROOT, "iOSEnvCheck.xcodeproj")
os.makedirs(PROJ_DIR, exist_ok=True)


def uid(tag: str) -> str:
    return hashlib.sha1(f"iOSEnvCheck::{tag}".encode("utf-8")).hexdigest()[:24].upper()


SWIFT_FILES = [
    "iOSEnvCheck/App/iOSEnvCheckApp.swift",
    "iOSEnvCheck/App/TelemetryWindow.swift",
    "iOSEnvCheck/Core/Models.swift",
    "iOSEnvCheck/Core/CheckExecution.swift",
    "iOSEnvCheck/Core/ProbeValidation.swift",
    "iOSEnvCheck/Core/NetworkChecks.swift",
    "iOSEnvCheck/Core/ScanState.swift",
    "iOSEnvCheck/Core/ScanWorker.swift",
    "iOSEnvCheck/Core/Obfuscation.swift",
    "iOSEnvCheck/Core/GoldenManifest.swift",
    "iOSEnvCheck/Core/DeviceSpecs.swift",
    "iOSEnvCheck/Core/CatalogPins.swift",
    "iOSEnvCheck/Core/DeviceHistory.swift",
    "iOSEnvCheck/Core/AppAttestation.swift",
    "iOSEnvCheck/Core/TrustEvidence.swift",
    "iOSEnvCheck/Core/ScoringEngine.swift",
    "iOSEnvCheck/Core/InteractionMonitor.swift",
    "iOSEnvCheck/Core/ReportExporter.swift",
    "iOSEnvCheck/Core/ScanCoordinator.swift",
    "iOSEnvCheck/Detectors/JailbreakDetector.swift",
    "iOSEnvCheck/Detectors/HardwareDetector.swift",
    "iOSEnvCheck/Detectors/FactoryChecks.swift",
    "iOSEnvCheck/Detectors/FirmwareChecks.swift",
    "iOSEnvCheck/Detectors/DeviceHistoryDetector.swift",
    "iOSEnvCheck/Detectors/RuntimeDetector.swift",
    "iOSEnvCheck/Detectors/TrollStoreDetector.swift",
    "iOSEnvCheck/Detectors/OSIntegrityDetector.swift",
    "iOSEnvCheck/Detectors/NetworkProxyDetector.swift",
    "iOSEnvCheck/Detectors/VirtualizationDetector.swift",
    "iOSEnvCheck/Detectors/AutomationDetector.swift",
    "iOSEnvCheck/Detectors/SelfIntegrityDetector.swift",
    "iOSEnvCheck/UI/Theme.swift",
    "iOSEnvCheck/UI/iPadShellView.swift",
    "iOSEnvCheck/UI/ContentView.swift",
    "iOSEnvCheck/UI/OverviewView.swift",
    "iOSEnvCheck/UI/ChecksListView.swift",
    "iOSEnvCheck/UI/CarrierView.swift",
    "iOSEnvCheck/UI/HardwareMatrixView.swift",
    "iOSEnvCheck/UI/DeviceCatalogView.swift",
    "iOSEnvCheck/UI/ToolsView.swift",
]

C_FILES = [
    "iOSEnvCheck/Native/NativeSyscalls.c",
    "iOSEnvCheck/Native/NativeMachO.c",
    "iOSEnvCheck/Native/NativeRuntime.c",
    "iOSEnvCheck/Native/NativeHardware.c",
    "iOSEnvCheck/Native/NativeNetwork.c",
]

HEADER_FILES = [
    "iOSEnvCheck/Native/NativeProbes.h",
    "iOSEnvCheck/Native/NativeJSONBuffer.h",
    "iOSEnvCheck/Native/iOSEnvCheck-Bridging-Header.h",
]

RESOURCE_FILES = [
    ("iOSEnvCheck/Assets.xcassets", "folder.assetcatalog"),
    ("iOSEnvCheck/Resources/DeviceCatalog.json", "text.json"),
    ("iOSEnvCheck/Resources/FirmwareCatalog.json", "text.json"),
    ("iOSEnvCheck/Resources/AppleDB-LICENSE.txt", "text"),
]

INFO_FILES = [
    ("iOSEnvCheck/Info.plist", "text.plist.xml"),
    ("iOSEnvCheck/iOSEnvCheck.entitlements", "text.plist.entitlements"),
]

SOURCE_FILES = SWIFT_FILES + C_FILES

# Verify files exist
for f in SOURCE_FILES + HEADER_FILES + [r[0] for r in RESOURCE_FILES] + [i[0] for i in INFO_FILES]:
    full = os.path.join(ROOT, f)
    if not os.path.exists(full):
        raise FileNotFoundError(f"Missing expected file: {full}")


def file_type(path: str) -> str:
    if path.endswith(".swift"):
        return "sourcecode.swift"
    if path.endswith(".c"):
        return "sourcecode.c.c"
    if path.endswith(".h"):
        return "sourcecode.c.h"
    return "text"


build_file_lines = []
file_ref_lines = []
sources_phase_refs = []
resources_phase_refs = []

for f in SOURCE_FILES:
    bf = uid("bf:" + f)
    fr = uid("fr:" + f)
    name = os.path.basename(f)
    build_file_lines.append(f"\t\t{bf} /* {name} in Sources */ = {{isa = PBXBuildFile; fileRef = {fr} /* {name} */; }};")
    file_ref_lines.append(f"\t\t{fr} /* {name} */ = {{isa = PBXFileReference; lastKnownFileType = {file_type(f)}; path = {name}; sourceTree = \"<group>\"; }};")
    sources_phase_refs.append(f"\t\t\t\t{bf} /* {name} in Sources */,")

for f in HEADER_FILES:
    fr = uid("fr:" + f)
    name = os.path.basename(f)
    file_ref_lines.append(f"\t\t{fr} /* {name} */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.c.h; path = {name}; sourceTree = \"<group>\"; }};")

for f, ftype in RESOURCE_FILES:
    bf = uid("bf:" + f)
    fr = uid("fr:" + f)
    name = os.path.basename(f)
    build_file_lines.append(f"\t\t{bf} /* {name} in Resources */ = {{isa = PBXBuildFile; fileRef = {fr} /* {name} */; }};")
    file_ref_lines.append(f"\t\t{fr} /* {name} */ = {{isa = PBXFileReference; lastKnownFileType = {ftype}; path = {name}; sourceTree = \"<group>\"; }};")
    resources_phase_refs.append(f"\t\t\t\t{bf} /* {name} in Resources */,")

for f, ftype in INFO_FILES:
    fr = uid("fr:" + f)
    name = os.path.basename(f)
    file_ref_lines.append(f"\t\t{fr} /* {name} */ = {{isa = PBXFileReference; lastKnownFileType = {ftype}; path = {name}; sourceTree = \"<group>\"; }};")

product_ref = uid("product:iOSEnvCheck.app")
file_ref_lines.append(f"\t\t{product_ref} /* iOSEnvCheck.app */ = {{isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = iOSEnvCheck.app; sourceTree = BUILT_PRODUCTS_DIR; }};")


def group_children(paths):
    return "\n".join(f"\t\t\t\t{uid('fr:' + p)} /* {os.path.basename(p)} */," for p in paths)


subgroups = {
    "Resources": [p for p, _ in RESOURCE_FILES if p.startswith("iOSEnvCheck/Resources/")],
    "App": [p for p in SOURCE_FILES if p.startswith("iOSEnvCheck/App/")],
    "Core": [p for p in SOURCE_FILES if p.startswith("iOSEnvCheck/Core/")],
    "Detectors": [p for p in SOURCE_FILES if p.startswith("iOSEnvCheck/Detectors/")],
    "Native": [p for p in (C_FILES + HEADER_FILES) if p.startswith("iOSEnvCheck/Native/")],
    "UI": [p for p in SOURCE_FILES if p.startswith("iOSEnvCheck/UI/")],
}

group_blocks = []
for gname, gpaths in subgroups.items():
    gid = uid("grp:" + gname)
    group_blocks.append(f"""\t\t{gid} /* {gname} */ = {{
\t\t\tisa = PBXGroup;
\t\t\tchildren = (
{group_children(gpaths)}
\t\t\t);
\t\t\tpath = {gname};
\t\t\tsourceTree = "<group>";
\t\t}};""")

app_root_grp = uid("grp:iOSEnvCheck")
group_blocks.append(f"""\t\t{app_root_grp} /* iOSEnvCheck */ = {{
\t\t\tisa = PBXGroup;
\t\t\tchildren = (
\t\t\t\t{uid('grp:App')} /* App */,
\t\t\t\t{uid('grp:Core')} /* Core */,
\t\t\t\t{uid('grp:Detectors')} /* Detectors */,
\t\t\t\t{uid('grp:Native')} /* Native */,
\t\t\t\t{uid('grp:UI')} /* UI */,
\t\t\t\t{uid('grp:Resources')} /* Resources */,
\t\t\t\t{uid('fr:iOSEnvCheck/Assets.xcassets')} /* Assets.xcassets */,
\t\t\t\t{uid('fr:iOSEnvCheck/Info.plist')} /* Info.plist */,
\t\t\t\t{uid('fr:iOSEnvCheck/iOSEnvCheck.entitlements')} /* iOSEnvCheck.entitlements */,
\t\t\t);
\t\t\tpath = iOSEnvCheck;
\t\t\tsourceTree = "<group>";
\t\t}};""")

products_grp = uid("grp:Products")
group_blocks.append(f"""\t\t{products_grp} /* Products */ = {{
\t\t\tisa = PBXGroup;
\t\t\tchildren = (
\t\t\t\t{product_ref} /* iOSEnvCheck.app */,
\t\t\t);
\t\t\tname = Products;
\t\t\tsourceTree = "<group>";
\t\t}};""")

main_grp = uid("grp:main")
group_blocks.append(f"""\t\t{main_grp} = {{
\t\t\tisa = PBXGroup;
\t\t\tchildren = (
\t\t\t\t{app_root_grp} /* iOSEnvCheck */,
\t\t\t\t{products_grp} /* Products */,
\t\t\t);
\t\t\tsourceTree = "<group>";
\t\t}};""")

pbx_proj = uid("project")
target_id = uid("target:iOSEnvCheck")
sources_phase = uid("phase:sources")
frameworks_phase = uid("phase:frameworks")
resources_phase = uid("phase:resources")
manifest_phase = uid("phase:manifest")
manifest_command = json.dumps('set -eu\n/usr/bin/python3 "$SRCROOT/scripts/generate_golden_manifest.py" "$TARGET_BUILD_DIR/$WRAPPER_NAME"\n')
proj_cfg_list = uid("cfglist:project")
tgt_cfg_list = uid("cfglist:target")
proj_dbg = uid("cfg:proj:Debug")
proj_rel = uid("cfg:proj:Release")
tgt_dbg = uid("cfg:tgt:Debug")
tgt_rel = uid("cfg:tgt:Release")

pbxproj = f"""// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{
	}};
	objectVersion = 56;
	objects = {{

/* Begin PBXBuildFile section */
{chr(10).join(build_file_lines)}
/* End PBXBuildFile section */

/* Begin PBXFileReference section */
{chr(10).join(file_ref_lines)}
/* End PBXFileReference section */

/* Begin PBXFrameworksBuildPhase section */
		{frameworks_phase} /* Frameworks */ = {{
			isa = PBXFrameworksBuildPhase;
			buildActionMask = 2147483647;
			files = (
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
/* End PBXFrameworksBuildPhase section */

/* Begin PBXGroup section */
{chr(10).join(group_blocks)}
/* End PBXGroup section */

/* Begin PBXNativeTarget section */
		{target_id} /* iOSEnvCheck */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = {tgt_cfg_list} /* Build configuration list for PBXNativeTarget "iOSEnvCheck" */;
			buildPhases = (
				{sources_phase} /* Sources */,
				{frameworks_phase} /* Frameworks */,
				{resources_phase} /* Resources */,
				{manifest_phase} /* Generate GoldenManifest */,
			);
			buildRules = (
			);
			dependencies = (
			);
			name = iOSEnvCheck;
			productName = iOSEnvCheck;
			productReference = {product_ref} /* iOSEnvCheck.app */;
			productType = "com.apple.product-type.application";
		}};
/* End PBXNativeTarget section */

/* Begin PBXProject section */
		{pbx_proj} /* Project object */ = {{
			isa = PBXProject;
			attributes = {{
				BuildIndependentTargetsInParallel = 1;
				LastSwiftUpdateCheck = 2600;
				LastUpgradeCheck = 2600;
			}};
			buildConfigurationList = {proj_cfg_list} /* Build configuration list for PBXProject "iOSEnvCheck" */;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = zh_CN;
			hasScannedForEncodings = 0;
			knownRegions = (
				zh_CN,
				en,
				Base,
			);
			mainGroup = {main_grp};
			productRefGroup = {products_grp} /* Products */;
			projectDirPath = "";
			projectRoot = "";
			targets = (
				{target_id} /* iOSEnvCheck */,
			);
		}};
/* End PBXProject section */

/* Begin PBXResourcesBuildPhase section */
		{resources_phase} /* Resources */ = {{
			isa = PBXResourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
{chr(10).join(resources_phase_refs)}
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
/* End PBXResourcesBuildPhase section */

/* Begin PBXShellScriptBuildPhase section */
		{manifest_phase} /* Generate GoldenManifest */ = {{
			isa = PBXShellScriptBuildPhase;
			buildActionMask = 2147483647;
			files = ();
			inputPaths = (
				"$(SRCROOT)/scripts/generate_golden_manifest.py",
				"$(TARGET_BUILD_DIR)/$(EXECUTABLE_PATH)",
				"$(TARGET_BUILD_DIR)/$(INFOPLIST_PATH)",
				"$(SRCROOT)/iOSEnvCheck/Assets.xcassets",
				"$(TARGET_BUILD_DIR)/$(UNLOCALIZED_RESOURCES_FOLDER_PATH)/DeviceCatalog.json",
				"$(TARGET_BUILD_DIR)/$(UNLOCALIZED_RESOURCES_FOLDER_PATH)/FirmwareCatalog.json",
				"$(TARGET_BUILD_DIR)/$(UNLOCALIZED_RESOURCES_FOLDER_PATH)/AppleDB-LICENSE.txt",
			);
			name = "Generate GoldenManifest";
			outputPaths = ("$(TARGET_BUILD_DIR)/$(UNLOCALIZED_RESOURCES_FOLDER_PATH)/GoldenManifest.json",);
			runOnlyForDeploymentPostprocessing = 0;
			shellPath = /bin/sh;
			shellScript = {manifest_command};
		}};
/* End PBXShellScriptBuildPhase section */

/* Begin PBXSourcesBuildPhase section */
		{sources_phase} /* Sources */ = {{
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
{chr(10).join(sources_phase_refs)}
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
/* End PBXSourcesBuildPhase section */

/* Begin XCBuildConfiguration section */
		{proj_dbg} /* Debug */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				ALWAYS_SEARCH_USER_PATHS = NO;
				CLANG_ENABLE_MODULES = YES;
				CLANG_ENABLE_OBJC_ARC = YES;
				ENABLE_STRICT_OBJC_MSGSEND = YES;
				GCC_C_LANGUAGE_STANDARD = gnu11;
				GCC_OPTIMIZATION_LEVEL = 0;
				IPHONEOS_DEPLOYMENT_TARGET = 15.0;
				MTL_ENABLE_DEBUG_INFO = NO;
				ONLY_ACTIVE_ARCH = YES;
				SDKROOT = iphoneos;
				SWIFT_OPTIMIZATION_LEVEL = "-Onone";
				SWIFT_VERSION = 6.0;
			}};
			name = Debug;
		}};
		{proj_rel} /* Release */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				ALWAYS_SEARCH_USER_PATHS = NO;
				CLANG_ENABLE_MODULES = YES;
				CLANG_ENABLE_OBJC_ARC = YES;
				COPY_PHASE_STRIP = NO;
				DEBUG_INFORMATION_FORMAT = dwarf;
				ENABLE_STRICT_OBJC_MSGSEND = YES;
				GCC_C_LANGUAGE_STANDARD = gnu11;
				IPHONEOS_DEPLOYMENT_TARGET = 15.0;
				SDKROOT = iphoneos;
				SWIFT_COMPILATION_MODE = wholemodule;
				SWIFT_OPTIMIZATION_LEVEL = "-O";
				SWIFT_VERSION = 6.0;
				VALIDATE_PRODUCT = YES;
			}};
			name = Release;
		}};
		{tgt_dbg} /* Debug */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				ASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;
				CODE_SIGNING_ALLOWED = NO;
				CODE_SIGNING_REQUIRED = NO;
				CODE_SIGN_IDENTITY = "";
				CODE_SIGN_STYLE = Manual;
				GENERATE_INFOPLIST_FILE = NO;
				ENABLE_DEBUG_DYLIB = NO;
				ENABLE_USER_SCRIPT_SANDBOXING = NO;
				SWIFT_STRICT_CONCURRENCY = complete;
				INFOPLIST_FILE = iOSEnvCheck/Info.plist;
				LD_RUNPATH_SEARCH_PATHS = (
					"$(inherited)",
					"@executable_path/Frameworks",
				);
				OTHER_LDFLAGS = (
					"$(inherited)",
					"-Wl,-sectcreate,__RESTRICT,__restrict,/dev/null",
				);
				PRODUCT_BUNDLE_IDENTIFIER = com.unixnu.iOSEnvCheck;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SUPPORTED_PLATFORMS = "iphoneos iphonesimulator";
				SWIFT_OBJC_BRIDGING_HEADER = "iOSEnvCheck/Native/iOSEnvCheck-Bridging-Header.h";
				TARGETED_DEVICE_FAMILY = "1,2";
			}};
			name = Debug;
		}};
		{tgt_rel} /* Release */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				ASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;
				CODE_SIGNING_ALLOWED = NO;
				CODE_SIGNING_REQUIRED = NO;
				CODE_SIGN_IDENTITY = "";
				CODE_SIGN_STYLE = Manual;
				GENERATE_INFOPLIST_FILE = NO;
				ENABLE_DEBUG_DYLIB = NO;
				ENABLE_USER_SCRIPT_SANDBOXING = NO;
				SWIFT_STRICT_CONCURRENCY = complete;
				INFOPLIST_FILE = iOSEnvCheck/Info.plist;
				LD_RUNPATH_SEARCH_PATHS = (
					"$(inherited)",
					"@executable_path/Frameworks",
				);
				OTHER_LDFLAGS = (
					"$(inherited)",
					"-Wl,-sectcreate,__RESTRICT,__restrict,/dev/null",
				);
				PRODUCT_BUNDLE_IDENTIFIER = com.unixnu.iOSEnvCheck;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SUPPORTED_PLATFORMS = "iphoneos iphonesimulator";
				SWIFT_OBJC_BRIDGING_HEADER = "iOSEnvCheck/Native/iOSEnvCheck-Bridging-Header.h";
				TARGETED_DEVICE_FAMILY = "1,2";
			}};
			name = Release;
		}};
/* End XCBuildConfiguration section */

/* Begin XCConfigurationList section */
		{proj_cfg_list} /* Build configuration list for PBXProject "iOSEnvCheck" */ = {{
			isa = XCConfigurationList;
			buildConfigurations = (
				{proj_dbg} /* Debug */,
				{proj_rel} /* Release */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		}};
		{tgt_cfg_list} /* Build configuration list for PBXNativeTarget "iOSEnvCheck" */ = {{
			isa = XCConfigurationList;
			buildConfigurations = (
				{tgt_dbg} /* Debug */,
				{tgt_rel} /* Release */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		}};
/* End XCConfigurationList section */
	}};
	rootObject = {pbx_proj} /* Project object */;
}}
"""

out = Path(PROJ_DIR) / "project.pbxproj"
if sys.argv[1:] == ["--check"]:
    if not out.is_file() or out.read_text(encoding="utf-8") != pbxproj:
        sys.exit("Project differs from generator. Review local project changes, then run python3 scripts/generate_project.py")
    print("[+] Xcode project matches generator")
elif sys.argv[1:]:
    sys.exit("Usage: generate_project.py [--check]")
else:
    if not out.is_file() or out.read_text(encoding="utf-8") != pbxproj:
        out.write_text(pbxproj, encoding="utf-8")
    print(f"[+] Generated {out} ({len(SWIFT_FILES)} Swift, {len(C_FILES)} C, {len(HEADER_FILES)} H)")
