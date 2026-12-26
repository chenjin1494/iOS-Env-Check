# iOS-Env-Check

运行在 **iOS/iPadOS 用户态（无 Root、无越狱、用户态全权限）** 的环境异常检测工具，交付产物为**未签名 `.ipa`**（无需考虑 App Store 审核限制，默认启用底层 `svc #0x80`、`csops`、`fork`、`IOKit`、`MobileGestalt`、`LSApplicationWorkspace`/`LSApplicationProxy`、`vm_region_recurse_64`、`ARM_DEBUG_STATE64` 等全部无 Root 用户态探测能力）。

完整检测规范见 [DETECTION_GUIDE.md](DETECTION_GUIDE.md)。

## 目录结构

- `iOSEnvCheck/App/`：应用入口（启动早期捕获异常端口、前后台生命周期控制）、`TelemetryWindow`（无侵入触控与微震采样）。
- `iOSEnvCheck/Native/`：C 与 ARM64 底层探针（裸 `svc #0x80`、统一失败即作废的 `NativeJSONBuffer.h`、Mach-O/CodeSignature 解析、dyld 双枚举、匿名可执行页、Inline Hook/GOT、硬件断点、异常端口、`CNTFRQ_EL0` / `MIDR_EL1`、`IOKit`、`MGCopyAnswer`、`getfsstat`、`KERN_PROC_ALL`、`bootstrap_look_up`、只读被动握手回环端口检查、`getifaddrs`、可取消 DNS 查询）。
- `iOSEnvCheck/Core/`：
  - `Models.swift`、`CheckExecution.swift`、`ProbeValidation.swift`：统一结果模型、显式状态（`clean` / `hit` / `carrierNote` / `sandboxBlocked` / `skipped*` / `insufficientData` / `unavailable` / `notApplicable` / `observation` / `errorAPI`）、严格 JSON 字段类型校验与错误防吞没。
  - `ScanState.swift`、`ScanWorker.swift`、`ScanCoordinator.swift`：扫描排队（保留最新重扫请求，丢弃过期批次）、前后台隔离、60 秒有效期的按需主动探测结果。
  - `DeviceSpecs.swift`、`GoldenManifest.swift`、`ScoringEngine.swift`、`NetworkChecks.swift`、`Obfuscation.swift`、`InteractionMonitor.swift`。
  - `ReportExporter.swift`：白名单脱敏 JSON 导出（不含自由文本证据、设备/载体敏感属性、路径或自定义端点），使用一次性非持久化 Secure Enclave P-256 密钥对原始 `payloadJSON` UTF-8 字节签名并在本地验签通过后发布，验签失败或 SEP 不可用时显式生成未签名报告。
- `iOSEnvCheck/Detectors/`：9 大类共 **101 项**检测器（`JB-01~12`, `HW-01~14`, `RT-01~16`, `TS-01~07`, `OS-01~11`, `NET-01~10`, `VM-01~13`, `AUTO-01~11`, `SELF-01~07`）。
- `iOSEnvCheck/UI/`：SwiftUI 5 个 Tab（总览、检测项明细、载体信息、硬件矩阵、主动探测与配置）；分享前展示导出字段并在扫描中/批次变更时阻止分享旧报告。
- `scripts/`：
  - `generate_project.py`：生成/校验 `iOSEnvCheck.xcodeproj/project.pbxproj`（支持 `--check`）。
  - `generate_golden_manifest.py`：构建时计算 `__TEXT,__text` SHA-256、`LC_LOAD_DYLIB`、`Frameworks`、`Assets.car` 与稳定 `Info.plist` 键值清单写入 `GoldenManifest.json`。
  - `build_unsigned_ipa.sh`：在临时目录中以 Swift 6 严格并发和 `warnings-as-errors` 编译 Release arm64 未签名产物，经 `verify_ipa.py` 校验通过后原子替换输出（并按 SHA-256 备份上一版）。
  - `verify_ipa.py`：校验 `.ipa` 布局、CRC、无符号链接、无签名/描述文件残留、薄 `arm64` Mach-O、无 `LC_CODE_SIGNATURE`、且 `GoldenManifest.json` 与实际产物逐项一致。
  - `verify_report.swift`：独立脱敏报告验签器（零共享序列化代码），用于验证导出的 JSON 报告完整性与签名。
  - `run_tests.sh`：一键执行工程校验、101 项目录静态校验、IPA 校验、C 原生解析/缓冲/DNS 取消回归、Swift 6 严格并发主机回归以及独立报告验签测试。
- `tests/`：`check_catalog.py`、`macho_probe.c`、`native_smoke.c`、`HostStubs.swift`、`Regression.swift`。

## 构建与验证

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
- `Info.plist` 仅保留当前实际使用的隐私权限声明（`NSLocationWhenInUseUsageDescription`、`NSLocalNetworkUsageDescription`、`NSMotionUsageDescription`、`NSFaceIDUsageDescription`）；交互采样在应用进入后台时停止，历史快照不保存 IDFV。
- 当前已完成主机侧编译、打包与回归测试；SEP 真实签名、各 iOS 大版本路径/沙盒表现与后端协同项（`Opt-Server`）仍需在真实 iPhone/iPad 上验证。
