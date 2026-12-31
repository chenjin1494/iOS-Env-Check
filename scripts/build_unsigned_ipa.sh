#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="$ROOT_DIR/build"
SCHEME="iOSEnvCheck"
OUT_IPA="$BUILD_DIR/iOSEnvCheck-unsigned.ipa"
export PYTHONDONTWRITEBYTECODE=1
mkdir -p "$BUILD_DIR"
python3 "$ROOT_DIR/scripts/check_devices.py"
python3 "$ROOT_DIR/scripts/generate_project.py" --check
STAGE="$(mktemp -d "$BUILD_DIR/.unsigned.XXXXXXXX")"
trap 'rm -rf -- "$STAGE"' EXIT

# Xcode 26 actool needs a simulator runtime even for the iPhoneOS SDK.
EXCLUDED_ASSETS=""
if ! xcrun simctl list runtimes available | grep -q '^iOS '; then
  echo "[+] No iOS simulator runtime. Packaging standalone iPhone and iPad icons."
  EXCLUDED_ASSETS="Assets.xcassets"
fi
xcodebuild -jobs 2 EXCLUDED_SOURCE_FILE_NAMES="$EXCLUDED_ASSETS" \
  -project "$ROOT_DIR/iOSEnvCheck.xcodeproj" \
  -target "$SCHEME" -configuration Release -sdk iphoneos \
  SYMROOT="$STAGE/Products" OBJROOT="$STAGE/Intermediates" \
  ARCHS=arm64 ONLY_ACTIVE_ARCH=NO \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" \
  SWIFT_STRICT_CONCURRENCY=complete SWIFT_TREAT_WARNINGS_AS_ERRORS=YES \
  build

APP="$STAGE/Products/Release-iphoneos/$SCHEME.app"
test -s "$APP/GoldenManifest.json"
if [[ -n "$EXCLUDED_ASSETS" ]]; then
  python3 "$ROOT_DIR/scripts/package_icons.py" "$APP"
  python3 "$ROOT_DIR/scripts/generate_golden_manifest.py" "$APP"
fi
mkdir "$STAGE/Payload"
/usr/bin/ditto --norsrc --noextattr "$APP" "$STAGE/Payload/$SCHEME.app"
(cd "$STAGE" && /usr/bin/zip -q -r -X -y candidate.ipa Payload)
python3 "$ROOT_DIR/scripts/verify_ipa.py" "$STAGE/candidate.ipa"
if [[ -f "$OUT_IPA" ]] && ! cmp -s "$OUT_IPA" "$STAGE/candidate.ipa"; then
  mkdir -p "$BUILD_DIR/previous"
  prior="$(shasum -a 256 "$OUT_IPA" | cut -d ' ' -f1)"
  cp -n "$OUT_IPA" "$BUILD_DIR/previous/$prior.ipa"
fi
mv -f "$STAGE/candidate.ipa" "$OUT_IPA"
(cd "$BUILD_DIR" && shasum -a 256 iOSEnvCheck-unsigned.ipa > "$STAGE/checksum")
mv -f "$STAGE/checksum" "$OUT_IPA.sha256"
printf '[+] Verified unsigned IPA at %s\n' "$OUT_IPA"
ls -lh "$OUT_IPA"
