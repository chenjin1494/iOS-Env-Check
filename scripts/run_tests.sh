#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
IPA="$ROOT/build/iOSEnvCheck-unsigned.ipa"
if [[ $# -gt 0 ]]; then IPA="$1"; fi
export PYTHONDONTWRITEBYTECODE=1
WORK="$(mktemp -d -t envcheck_tests)"
trap 'rm -rf -- "$WORK"' EXIT
python3 scripts/generate_project.py --check
python3 scripts/check_devices.py
python3 tests/check_catalog.py
python3 scripts/verify_ipa.py "$IPA"
unzip -p "$IPA" Payload/iOSEnvCheck.app/iOSEnvCheck > "$WORK/unsigned"
unzip -p "$IPA" Payload/iOSEnvCheck.app/GoldenManifest.json > "$WORK/manifest.json"
cp "$WORK/unsigned" "$WORK/signed"
chmod +x "$WORK/signed"
/usr/bin/codesign --force --sign - --timestamp=none "$WORK/signed"
/usr/bin/codesign --verify "$WORK/signed"
xcrun clang -Wall -Wextra -Werror -Wno-deprecated-declarations -I iOSEnvCheck/Native \
  tests/macho_probe.c iOSEnvCheck/Native/NativeMachO.c -o "$WORK/probe"
"$WORK/probe" "$WORK/unsigned" > "$WORK/unsigned.json"
"$WORK/probe" "$WORK/signed" > "$WORK/signed.json"
xcrun clang -Wall -Wextra -Werror -Wno-deprecated-declarations -I iOSEnvCheck/Native \
  tests/native_smoke.c iOSEnvCheck/Native/Native{MachO,Hardware,Network,Syscalls}.c \
  -framework CoreFoundation -lobjc -o "$WORK/native_smoke"
"$WORK/native_smoke" > "$WORK/smoke.jsonl"
xcrun swiftc -swift-version 6 -strict-concurrency=complete -warnings-as-errors -j 2 \
  iOSEnvCheck/Core/{CheckExecution,ProbeValidation,Models,DeviceSpecs,DeviceHistory,CatalogPins,TrustEvidence,GoldenManifest,NetworkChecks,ScanState,ReportExporter,ScoringEngine}.swift \
  iOSEnvCheck/Detectors/{SelfIntegrityDetector,NetworkProxyDetector,DeviceHistoryDetector,FirmwareChecks}.swift \
  tests/HostStubs.swift tests/Regression.swift -o "$WORK/regression"
"$WORK/regression" "$WORK"
xcrun swiftc -swift-version 6 -warnings-as-errors scripts/verify_report.swift -o "$WORK/verify"
"$WORK/verify" "$WORK/valid.json"
for name in altered no-proof; do
  code=0
  "$WORK/verify" "$WORK/$name.json" > "$WORK/check.log" 2>&1 || code=$?
  if [[ "$name" == altered ]]; then
    test "$code" -eq 1 && grep -q 'Invalid signature' "$WORK/check.log" || exit 1
  else
    test "$code" -eq 2 && grep -q 'Unsigned report' "$WORK/check.log" || exit 1
  fi
done
echo "[+] Independent verification rejected altered and unsigned fixtures"
echo "[+] All host regression checks passed"
