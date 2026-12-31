# iOS-Env-Check (v1.1.0)

运行在 **iOS/iPadOS 15.0+ 用户态（无 Root、无越狱、用户态全权限）** 的环境异常检测工具，交付产物为**未签名 `.ipa`**（无需考虑 App Store 审核限制，默认启用底层 `svc #0x80`、`csops`、`fork`、`IOKit`、`MobileGestalt`、`LSApplicationWorkspace`/`LSApplicationProxy`、`vm_region_recurse_64`、`ARM_DEBUG_STATE64` 等全部无 Root 用户态探测能力）。

现行[检测规范](DETECTION_GUIDE.md)列出 146 项的触发条件、判读范围和 16 项必选检查。早期 101 项方案保存在[历史设计稿](docs/detection-design-101.md)。

## 目录结构

- `iOSEnvCheck/App/`：应用入口（启动早期捕获异常端口、前后台生命周期控制）、`TelemetryWindow`（无侵入触控与微震采样）。
- `iOSEnvCheck/Native/`：C 与 ARM64 底层探针（裸 `svc #0x80`、统一失败即作废的 `NativeJSONBuffer.h`、Mach-O/CodeSignature 解析、dyld 双枚举、匿名可执行页、Inline Hook/GOT、硬件断点、异常端口、`CNTFRQ_EL0`、`IOKit`、`MGCopyAnswer`、`getfsstat`、`KERN_PROC_ALL`、`bootstrap_look_up`、只读被动握手回环端口检查、`getifaddrs`、可取消 DNS 查询）。
- `iOSEnvCheck/Resources/`：离线设备与固件参考库（`DeviceCatalog.json`、`FirmwareCatalog.json`、`AppleDB-LICENSE.txt`），覆盖 **137 款机型、142 块主板、303 个 A 型号、422 种容量组合、462 个系统构建**（含 81 个 Xcode 模拟器机型标识），编译时由 `CatalogPins.swift` 固定 SHA-256 摘要。
- `iOSEnvCheck/Core/`：
  - `Models.swift`、`CheckExecution.swift`、`ProbeValidation.swift`：统一结果模型、显式状态（`clean` / `hit` / `carrierNote` / `sandboxBlocked` / `skipped*` / `insufficientData` / `unavailable` / `notApplicable` / `observation` / `errorAPI`）、严格 JSON 字段类型校验与错误防吞没。
  - `ScanState.swift`、`ScanWorker.swift`、`ScanCoordinator.swift`：扫描排队（保留最新重扫请求，丢弃过期批次）、前后台隔离、60 秒有效期的按需主动探测结果。
  - `DeviceSpecs.swift`、`CatalogPins.swift`、`DeviceHistory.swift`、`GoldenManifest.swift`、`ScoringEngine.swift`、`NetworkChecks.swift`、`AppAttestation.swift`、`TrustEvidence.swift`、`Obfuscation.swift`、`InteractionMonitor.swift`。
  - `ReportExporter.swift`：白名单脱敏 JSON 导出（schema v3，不含自由文本证据、设备/载体敏感属性、路径或自定义端点），使用一次性非持久化 Secure Enclave P-256 密钥对原始 `payloadJSON` UTF-8 字节签名并在本地验签通过后发布，验签失败或 SEP 不可用时显式生成未签名报告。
- `iOSEnvCheck/Detectors/`：10 大类共 **146 项**检测器（`JB-01~12`, `HW-01~34`, `RT-01~17`, `TS-01~07`, `OS-01~20`, `NET-01~12`, `VM-01~13`, `AUTO-01~11`, `DEV-01~10`, `SELF-01~10`）。
- [AppIcon](iOSEnvCheck/Assets.xcassets/AppIcon.appiconset/AppIcon.png) 为 1024 × 1024 的不透明 PNG。应用内使用同一图案的 `EnvMark`。总览用仪表盘显示风险分，进度条表示已完成项目的占比。浅色与深色模式均保留文字状态。
- `iOSEnvCheck/UI/`：iPhone 与 iPad 分离式 SwiftUI 界面（iPhone 底部 5 Tab 单栏流，iPad 固定侧边栏 + 双栏总览 + Master-Detail 检测项真分栏），新增 `DeviceCatalogView.swift` 支持查阅设备规格库与确认/清除本机基线；分享前展示导出字段并在扫描中/批次变更时阻止分享旧报告。
- `server/`：可选的离线/WSGI 证明核验服务示例（`apple_evidence.py`、`service.py`、`test_service.py`、`anchors/`、`requirements.txt`），用于校验 App Attest 证书链、一次性挑战、断言计数器及企业托管设备 `DeviceInformation` 回执。
- `scripts/`：
  - `generate_project.py`：生成/校验 `iOSEnvCheck.xcodeproj/project.pbxproj`（支持 `--check`）。
  - `check_devices.py` / `update_firmware.py`：校验设备与固件离线库完整性及 `CatalogPins.swift` 摘要（支持 `--update-pins`）。
  - `generate_golden_manifest.py`：构建时计算 `__TEXT,__text` SHA-256、`LC_LOAD_DYLIB`、`Frameworks`、资源文件（含 `DeviceCatalog.json`、`FirmwareCatalog.json`、`AppleDB-LICENSE.txt`、`Assets.car`）与稳定 `Info.plist` 键值清单写入 `GoldenManifest.json`。
  - `build_unsigned_ipa.sh`：校验离线库与工程文件后，在临时目录中以 Swift 6 严格并发和 `warnings-as-errors` 编译 Release arm64 未签名产物，经 `verify_ipa.py` 校验通过后原子替换输出（并按 SHA-256 备份上一版）。
  - `package_icons.py` 在没有 iOS 模拟器运行时的构建机上生成独立的 iPhone 和 iPad 图标、应用内标识及 Info.plist 声明。打包脚本会重新生成包含这些 PNG 摘要的构建清单。
  - `verify_ipa.py`：校验 `.ipa` 布局、CRC、版本号（`1.1.0` / Build `2`）、无符号链接、无签名/描述文件残留、薄 `arm64` Mach-O、无 `LC_CODE_SIGNATURE`、离线库完整性及 `GoldenManifest.json` 一致性。
  - `verify_report.swift`：独立脱敏报告验签器（零共享序列化代码），兼容 v1.0（101 项）与 v1.1（146 项）报告，并支持时效、重放和公钥摘要核验。
  - `run_tests.sh`：一键执行工程校验、离线库校验、146 项目录、文档与必选项一致性校验、IPA 校验、C 原生解析/缓冲/DNS 取消回归、Swift 6 严格并发主机回归以及独立报告验签测试。
- `tests/`：`check_catalog.py`、`macho_probe.c`、`native_smoke.c`、`HostStubs.swift`、`Regression.swift`。

## 构建与验证

本机 Xcode 若提示 `No available simulator runtimes`，可直接使用下方打包脚本。安装了可用 iOS 模拟器运行时的主机会走标准资源目录编译流程。

```bash
# 构建未签名 .ipa（输出 build/iOSEnvCheck-unsigned.ipa 与 .sha256）
./scripts/build_unsigned_ipa.sh

# 运行全套静态校验、IPA 校验与主机回归测试
./scripts/run_tests.sh

# 独立验证从 App 导出的脱敏报告签名
swift scripts/verify_report.swift path/to/report.json
```

## 安装与隐私说明

- 使用任意外部工具重签或安装（个人免费签、开发者签、企业签、Ad-Hoc 或 TrollStore）。若重签证书支持 `App Attest` 或 `Access WiFi Information`，可参考 `iOSEnvCheck/iOSEnvCheck.entitlements` 模板保留相应权限。
- `Info.plist` 仅保留当前实际使用的隐私权限声明（`NSLocationWhenInUseUsageDescription`、`NSLocalNetworkUsageDescription`、`NSMotionUsageDescription`、`NSFaceIDUsageDescription`）；交互采样在应用进入后台时停止，本机基线需用户主动确认且不包含 IDFV，导出报告不含原始证据与硬件标识。
- 当前默认离线运行；可选的 `App Attest` 与企业托管证明仅在用户显式启用并手动触发时使用。
- 当前已完成主机侧编译、打包、回归与离线服务单元测试；SEP 真实签名、各 iOS 大版本路径/沙盒表现、真机 UI 分屏及后端协同项（`Opt-Server`）仍需在真实 iPhone/iPad 上验证。
