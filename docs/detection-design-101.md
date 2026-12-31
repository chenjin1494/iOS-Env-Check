> **历史设计稿** · 保留早期方案与研究背景。本文中的接口、分值、示例和规划不代表当前版本。现行说明见 [检测规范](../DETECTION_GUIDE.md)。

# iOS/iPadOS 用户态环境异常检测工程规范（未签名 IPA 全能力版）

本文档面向运行在 **iOS/iPadOS 用户态（无 Root、无越狱权限，用户态权限可全量授予）** 的环境检测程序。

**目标产物与约束基线**：
- 交付产物为**未签名 `.ipa`**，由使用方在外部自行重签安装（如个人免费签、开发者签、企业签、Ad-Hoc 或 TrollStore）。
- **无需考虑 App Store 审核限制**：可直接默认启用无 Root 用户态可达的全部底层能力（C/Mach 底层接口、裸 ARM64 `svc #0x80` 系统调用、`csops`、`fork()`/`posix_spawn()`、`ptrace`、`task_get_exception_ports`、`ARM_DEBUG_STATE64`、`vm_region_recurse_64`、动态加载 `IOKit` / `libMobileGestalt.dylib` / `LSApplicationWorkspace` / `LSApplicationProxy` 等私有框架）。
- **唯一硬约束是 iOS 用户态无 Root / 无内核权限**：凡是受 Seatbelt 沙盒、EL0/EL1 架构隔离或缺乏内核访问权而确实无法直接读取的项目，文档继续诚实标注 `NonRoot-Limit` 并给出用户态侧信道/补偿方案。
- **支持纯单机离线运行 + 可选服务端增强**：核心环境检测可在无后台服务器时独立产出完整报告；服务端协同项（App Attest 验签、NTP、JA3/JA4、TCP 指纹、IP 画像、跨设备图谱）标注为 `Opt-Server`。

> 适用范围：iOS / iPadOS 15+（旧版差异在对应条目注明），arm64 / arm64e。

---

## 0. 前置说明：权限标签、运行载体与未签名 IPA 打包规范

### 0.1 能力与权限层级标签

不再区分“App Store 审核风险”，改按**技术依赖与运行条件**分类：

| 标签 | 含义 | 说明 |
| :--- | :--- | :--- |
| `Public` | 纯公开 SDK API，无需隐私弹窗 | 基础能力，全场景可用 |
| `Public+Perm` | 公开 API，需用户在系统隐私弹窗授权 | 定位/精确位置、运动与健身、相机、麦克风、本地网络、蓝牙、Face ID/Touch ID |
| `LowLevel` | 无 Root 用户态底层/私有能力 | 包括 `svc #0x80`、`csops`、`fork`、`ptrace`、Mach API、`IOKit`、`MobileGestalt`、`LSApplicationProxy`/`LSApplicationWorkspace` 等；**默认全开** |
| `Opt-Ent` | 依赖重签证书提供的官方 Entitlement | 若外部重签 `.ipa` 时保留/授予则自动启用，缺失时优雅降级为 `skipped_entitlement`（如 App Attest、Access WiFi Info） |
| `Opt-Server` | 可选服务端协同能力 | 有后端时启用高置信防伪与网络协议栈指纹；离线单机模式记为 `skipped_offline` |
| `NonRoot-Limit` | 受无 Root / Seatbelt 沙盒限制，无法直接读取 | 文档逐项说明为何受限、被拒是否为预期正常、以及可用的替代探测手段 |

### 0.2 关键设计调整：分离「App 自身安装载体」与「设备底层环境」

未签名 `.ipa` 在测试时可能被使用者通过多种方式签名安装（开发者签、免费个人签、企业签、Ad-Hoc，甚至**直接用 TrollStore 安装到待测机上检查设备环境**）。因此报告必须拆分为两个独立板块，避免混淆：

1. **App 自身安装载体信息（Carrier Profile）**：
   - 如实报告当前检测 App 自身的签名方式（`dev` / `adhoc` / `in-house` / `personal` / `trollstore` / `appstore`）、`TeamID`、`embedded.mobileprovision` 概要、是否带 `_TrollStore` 标记、是否启用 `CS_DEBUGGED`、是否具有私有 Entitlements。
   - 默认不因“测试者自己用个人签或 TrollStore 安装了检测 App”就把整台设备误判成恶意环境，但会**单独清晰展示自身载体风险与是否发生二次注入/篡改**。
2. **设备与运行环境异常（Device & Runtime Anomalies）**：
   - 聚焦：越狱、非官方硬件/引导链（UniXNU / Hackios 等）、运行时注入/Hook/调试、主二进制/资源篡改、TrollStore/巨魔插件注入、系统完整性、网络代理、虚拟化伪造、自动化行为、检测器自身自校验。
3. **可选「严格绑定模式」（Strict Baseline Config）**：
   - 若产物交付后由固定证书签名分发，可通过构建期/配置项填入 `expectedTeamID`、`expectedCDHash`、`expectedBundleID`、`strictBlockTrollStoreSelf = true`、`requireAppAttest = true`，即切换为严格防篡改模式。

### 0.3 未签名 `.ipa` 编译打包与资源配置

#### 1) 未签名 `.ipa` 标准构建流程

```bash
# 1. 无签名编译 Release 真机产物（关闭 Xcode 签名）
xcodebuild \
  -project iOSEnvCheck.xcodeproj \
  -scheme iOSEnvCheck \
  -configuration Release \
  -sdk iphoneos \
  -destination 'generic/platform=iOS' \
  -derivedDataPath ./build \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  ENABLE_BITCODE=NO \
  build

# 2. 封装为未签名 .ipa（-y 参数保留 Frameworks 内符号链接，避免损坏动态库）
rm -rf ./build/Payload ./build/iOSEnvCheck-unsigned.ipa
mkdir -p ./build/Payload
cp -R ./build/Build/Products/Release-iphoneos/iOSEnvCheck.app ./build/Payload/
(cd ./build && zip -r -y iOSEnvCheck-unsigned.ipa Payload)
```

> **重要特性**：未签名 `.ipa` 中的主二进制磁盘 `LC_ENCRYPTION_INFO_64.cryptid == 0`（无 FairPlay 加密），且打包时**不要依赖** App Store 加密前提。正因如此，**内存 `__TEXT,__text` 与磁盘 `__TEXT,__text` 字节在未 Hook 状态下应严格 1:1 一致**，`RT-04` 校验可以直接做到极高精度！

#### 2) 构建期固化「黄金基线清单（Golden Manifest）」

由于外部重签会修改 `embedded.mobileprovision`、`LC_CODE_SIGNATURE` 和（可能）`CFBundleIdentifier` / `TeamID`，建议构建未签名 `.ipa` 后、打成 `zip` 前，由 CI 脚本生成一份**与签名无关的内容哈希清单**写入包内（或内置到独立校验数据段/可选服务端）：
- 主二进制 `__TEXT,__text` SHA-256（arm64 / arm64e 分架构）。
- 主二进制 `LC_LOAD_DYLIB` / `LC_LOAD_WEAK_DYLIB` / `LC_RPATH` 白名单。
- `Frameworks/`、`PlugIns/` 下全部 `.dylib` / `.framework` 文件名与二进制 SHA-256 清单。
- 关键静态资源哈希清单（`Assets.car`、`Info.plist` 关键键值等）。
- 若使用方用 `ldid` 或证书重签时赋予了自定义 Entitlements（如 `com.apple.developer.devicecheck.appattest-environment`、`com.apple.networking.wifi-info`），检测器运行时自动感知并启用对应 `Opt-Ent` 模块。

#### 3) `Info.plist` 隐私权限与 Scheme 配置

- `NSLocationWhenInUseUsageDescription`（及可选 Always + 精确位置）：支撑 `CLLocationSourceInformation`、Wi-Fi BSSID、多源定位校验。
- `NSLocalNetworkUsageDescription`：支撑本地端口/局域网异常探测（22、27042、8100 等）。
- `NSMotionUsageDescription`：支撑 `CMPedometer`/`CMMotionActivityManager` 与 `CoreMotion` 联动。
- `NSCameraUsageDescription` / `NSMicrophoneUsageDescription`：支撑虚拟摄像头、深度一致性、静音/合成音频检测。
- `NSFaceIDUsageDescription`：支撑 `LAContext` + Secure Enclave 生物识别联动防 Hook。
- `NSBluetoothAlwaysUsageDescription`：支撑外置 GPS、HID 自动化外设辅助排查。
- `LSApplicationQueriesSchemes`：**注意 iOS 系统 `lsd` 在运行时自身对 `canOpenURL` 的白名单仍有 50 条硬上限**（与是否上 App Store 无关，仅前 50 条生效！），因此仍须精选最高信号的 50 个以内 Scheme，同时叠加私有 `LSApplicationWorkspace` 探测（见 `JB-09`）。
- 未签名 `.ipa` 编译产物默认无生效签名 Entitlements；若重签环境支持，建议重签时保留 `com.apple.developer.devicecheck.appattest-environment` 与 `com.apple.networking.wifi-info`。

---

## 1. 架构设计与评分模型

### 1.1 五链一致性验证模型

单一黑名单极易被 RootHide、Choicy、改机工具和 `UniXNU`/`Hackios` 伪装绕过。推荐将全部检测项归并到五条独立证据链做交叉对账：

1. **身份链**：Mach-O 内容基线、Load Commands、动态库白名单、`LC_CODE_SIGNATURE`、`csops`、Provisioning、Carrier 状态、可选 App Attest。
2. **硬件物理链**：`hw.machine` ↔ `MGCopyAnswer` ↔ 屏幕几何/刷新率 ↔ RAM/核数/缓存行/16KB 页/`24 MHz` 时钟 ↔ `hw.optional.*` ↔ `IOKit` ↔ Metal GPU 能力 ↔ 传感器噪声/SEP。
3. **运行时执行链**：`dyld` 双枚举 ↔ `vm_region_recurse_64` 匿名可执行页 ↔ `dladdr` 归属 ↔ `__TEXT` 内存 vs 磁盘哈希 ↔ libc vs `svc #0x80` ↔ 调试/异常端口/硬件断点。
4. **网络出口链**：端侧代理/网卡/DNS/`hosts` ↔ 连接 `metrics` ↔ （可选）服务端 TCP/TLS(JA3/JA4)/HTTP2 指纹与 IP 画像 ↔ 时区/语言/SIM/GPS。
5. **交互生理链**：`UITouch` 面积/压力/轨迹熵 ↔ `CoreMotion` 微震耦合 ↔ 响应时间/打字节奏 ↔ 会话路径。

### 1.2 统一数据结构（Swift 参考）

```swift
public enum AnomalyCategory: String, Codable {
    case jailbreak = "JB"
    case unofficialHardware = "HW"
    case runtimeTamper = "RT"
    case trollStore = "TS"
    case osIntegrity = "OS"
    case networkProxy = "NET"
    case virtualizationSpoof = "VM"
    case automationBehavior = "AUTO"
    case selfIntegrity = "SELF"
}

public enum CheckStatus: String, Codable {
    case clean                // 正常未命中
    case hit                  // 命中异常
    case carrierNote          // 仅属于当前 App 自身重签/安装载体特征
    case skippedPermission    // 用户未授予对应隐私权限
    case skippedEntitlement   // 重签证书不含该 Entitlement
    case skippedOffline       // 离线单机模式跳过服务端项
    case sandboxBlocked       // 被 Seatbelt 沙盒正常拦截（非异常）
    case errorAPI             // API 异常/调用失败（不可默许当 clean）
}

public enum SignalStrength: Int, Codable {
    case info = 0
    case weak = 1      // 强误报源，严禁单独判异常
    case medium = 2    // 需与其他信号叠加
    case strong = 3    // 高置信异常
    case critical = 4  // 确凿篡改/破坏
}

public struct CheckResult: Codable {
    public let id: String                  // 如 "JB-01"
    public let category: AnomalyCategory
    public let status: CheckStatus
    public let strength: SignalStrength
    public let score: Int                  // 0 ~ 100
    public let confidence: Double          // 0.0 ~ 1.0
    public let layer: String               // "Public" / "LowLevel" / "Opt-Server" 等
    public let evidence: [String: String]
    public let durationUs: UInt64          // 执行耗时，防跳过/篡改
    public let timestampMs: Int64
}
```

### 1.3 风险分级与处置原则

- **单点 `critical` 或累计总分 >= 80**：高风险（异常环境），单机报告标红并高亮证据链；若接业务后端，阻断敏感动作或强制复核。
- **累计总分 40 ~ 79**：中风险（可疑环境），标黄提示人工或二次校验。
- **累计总分 15 ~ 39**：低风险（关注），记录明细供参考。
- **误报红线**：所有 `weak` 项合并计分封顶（例如上限 15 分）；`sandboxBlocked`、`skippedPermission`、`skippedEntitlement`、`skippedOffline` 不直接加异常分，但显式呈现在报告中以防静默丢失。

---

## 2. 类别一：越狱环境检测（JB-01 ~ JB-12）

覆盖形态：Rootful（有根）、Rootless（无根）、RootHide（随机化根目录）、半越狱（Bootstrap/Serotonin）、越狱残留/备份污染、越狱隐藏插件对抗。

### JB-01 越狱特征文件路径探测（Rootful / Rootless）
- **权限层级**：`LowLevel`（`stat`/`lstat`/`access`/`open` + 裸 `svc #0x80` 全量交叉）
- **检测原理**：同时探测传统有根越狱与现代无根越狱的高置信路径。
- **目标路径**：
  - **Rootful**：`/Applications/Cydia.app`、`/Applications/Sileo.app`、`/Applications/Zebra.app`、`/Applications/Installer.app`、`/Applications/Filza.app`、`/Applications/blackra1n.app`、`/Applications/FakeCarrier.app`、`/Applications/Icy.app`、`/Applications/IntelliScreen.app`、`/Applications/MxTube.app`、`/Applications/RockApp.app`、`/Applications/SBSettings.app`、`/Applications/WinterBoard.app`、`/Library/MobileSubstrate/MobileSubstrate.dylib`、`/Library/MobileSubstrate/DynamicLibraries`、`/bin/bash`、`/bin/sh`、`/usr/sbin/sshd`、`/usr/bin/ssh`、`/usr/libexec/ssh-keysign`、`/etc/apt`、`/var/lib/apt`、`/var/lib/dpkg`、`/var/lib/cydia`、`/private/var/stash`、`/private/var/lib/apt`、`/usr/libexec/sftp-server`、`/etc/ssh/sshd_config`。
  - **Rootless**：`/var/jb`、`/var/jb/usr/bin/su`、`/var/jb/usr/bin/bash`、`/var/jb/usr/sbin/sshd`、`/var/jb/Applications/Sileo.app`、`/var/jb/Applications/Zebra.app`、`/var/jb/Library/MobileSubstrate`、`/var/jb/Library/TweakInject`、`/var/jb/basebin`、`/var/jb/.installed_dopamine`、`/var/jb/.procursus_strapped`、`/var/Liy`、`/var/ulb`、`/var/LIB`、`/var/binpack`。
- **关键细节**：
  - 同时执行 `FileManager.fileExists`、`access`、`stat`、`lstat` 及直接 `svc #0x80`（`SYS_access`/`SYS_stat64`/`SYS_lstat64`）。
  - **精确记录 `errno`**：区分 `ENOENT`（不存在）与 `EPERM`（被沙盒拒绝）；若不同调用返回的 `errno` 或结果不一致（例如 `access` 说 `ENOENT` 而 `svc` 说成功或 `EPERM`），立即触发 `RT-08` / `SELF-02`。
  - `/bin/sh` 在某些版本可能受系统布局差异影响，需按目标 iOS 版本维护预期基线。
- **判定条件**：命中任意高置信越狱路径即异常。
- **误报与绕过**：旧越狱备份残留（偏好设置 plist）可能随备份迁入新机，需与挂载/进程/写入/dyld 证据组合；RootHide/Choicy 隐藏路径时依赖 `JB-02`/`JB-05`/`JB-07`/`RT-01`/`RT-08`。
- **等级**：`strong`（多路径或 `svc` 确认升 `critical`）。

### JB-02 RootHide 随机化根目录探测（`jbroot-*` / `.jbroot`）
- **权限层级**：`LowLevel` + `NonRoot-Limit`
- **检测原理**：RootHide 使用随机化目录 `jbroot-<hex>` 并隐藏 `/var/jb`。无 Root 下无法遍历 `/var/containers/Bundle/Application/`，但可直接审计自身进程全部可见面：
  1. 遍历 `environ` 与 `getenv("JB_ROOT_PATH")` / `"JBROOT"` / `"ROOTHIDE"` 是否含 `jbroot-` / `.jbroot`。
  2. 检查自身 `Bundle.main.bundlePath`、`realpath()`、`_dyld_get_image_name`、`TASK_DYLD_INFO` 是否含 `jbroot-`、`.jbroot`、`libellekit`、`libroothide`。
  3. 检查 `PATH`、`HOME`、`TMPDIR`、`CFFIXED_USER_HOME` 是否被重定向到非标准容器。
  4. 探测 `/private/preboot/` 可见性与自身周边 `.jbroot` 软链接。
- **判定条件**：任意环境变量、路径或镜像命中 `jbroot` / `roothide`。
- **误报与绕过**：黑名单隔离模式下进程视图被净化，此时靠设备侧行为、硬件一致性与历史基线补充。
- **等级**：`critical`。

### JB-03 符号链接异常探测
- **权限层级**：`LowLevel`（`lstat` / `readlink` + `svc #0x80`）
- **检测原理**：检查本应为真实目录的系统路径是否被替换为软链接：`/Applications`、`/usr/libexec`、`/usr/include`、`/usr/share`、`/Library/Ringtones`、`/Library/Wallpaper`、`/var/stash`；同时核对系统原本即为软链接的 `/var`（`private/var`）、`/etc`（`private/etc`）、`/tmp`（`private/var/tmp`）的 `readlink` 目标是否被劫持改向。
- **判定条件**：非预期软链接或系统默认软链接目标被篡改。
- **等级**：`strong`。

### JB-04 沙盒逃逸写入测试
- **权限层级**：`LowLevel`（`open(O_CREAT|O_WRONLY)` + `svc` 交叉）
- **检测原理**：向自身容器外部路径写入随机 UUID 文件名，**若写入成功立刻 `unlink` 删除**：
  - `/private/jb_test_<uuid>`
  - `/var/mobile/jb_test_<uuid>`
  - `/jb_test_<uuid>`
  - `/var/jb/tmp/jb_test_<uuid>`
  - `/private/var/tmp/jb_test_<uuid>`
- **判定条件**：正常沙盒应全部失败（`EPERM`、`EROFS`、`ENOENT`）；任意一次写入成功即确认沙盒失效或文件系统可写。
- **误报与绕过**：严禁测试路径落入自身 `NSTemporaryDirectory()`；注意若当前检测 `.ipa` 被使用者通过 TrollStore 主动赋予了 `no-sandbox`（见 `TS-04`），须在报告中标注 `carrierNote` 关联说明，避免误认为是系统级越狱导致全局无沙盒。
- **等级**：`critical`。

### JB-05 挂载表与 APFS 快照完整性检测
- **权限层级**：`LowLevel`（`getfsstat` / `getmntinfo` / `statfs`）
- **检测原理**：读取挂载点列表与 `f_flags`：
  ```c
  #include <sys/mount.h>
  #include <string.h>

  int count = getfsstat(NULL, 0, MNT_NOWAIT);
  if (count > 0) {
      struct statfs *buf = calloc((size_t)count, sizeof(struct statfs));
      if (buf && getfsstat(buf, count * (int)sizeof(struct statfs), MNT_NOWAIT) > 0) {
          for (int i = 0; i < count; i++) {
              const char *mnt = buf[i].f_mntonname;
              const char *from = buf[i].f_mntfromname;
              uint32_t flags = buf[i].f_flags;
              if (strcmp(mnt, "/") == 0) {
                  bool isReadOnly = (flags & MNT_RDONLY) != 0;
                  bool isSnapshot = strstr(from, "com.apple.os.update-") != NULL;
                  // !isReadOnly 或 (iOS 15+ && !isSnapshot) -> 高危异常
              }
              // 检查 f_fstypename / f_mntonname / f_mntfromname 是否含:
              // bindfs, unionfs, tmpfs, ramdisk, overlay, fakefs, jbroot, /var/jb
          }
      }
      free(buf);
  }
  ```
- **判定条件**：`/` 可写；iOS 15+ 上 `/` 非 `com.apple.os.update-*` 快照（排除 Simulator/Mac）；出现 `bindfs`/`unionfs`/`fakefs`/`jbroot`/`ramdisk`/`overlay` 等异常挂载。
- **等级**：`critical`。

### JB-06 异常环境变量检测
- **权限层级**：`LowLevel`（直接遍历 `extern char **environ`）
- **检测原理**：全量检查所有环境变量键值对：
  - `DYLD_INSERT_LIBRARIES`、`DYLD_LIBRARY_PATH`、`DYLD_FRAMEWORK_PATH`、`DYLD_FALLBACK_LIBRARY_PATH`、`DYLD_PRINT_LIBRARIES`
  - `JB_ROOT_PATH`、`JBROOT`、`_MSSafeMode`、`_SafeMode`、`THEOS`、`OPT`、`PROCURSUS`
  - `PATH` 含 `/var/jb`、`/opt/procursus`、`/usr/local/bin`、`/sbin`、`jbroot-`
  - `SSH_CLIENT`、`SSH_CONNECTION`、`TERM`、`SHELL`
- **判定条件**：`DYLD_INSERT_LIBRARIES` 非空（非调试模式）或命中越狱/异常 Shell 变量。
- **误报与绕过**：Xcode 附加调试时会注入 `DYLD_*` 或 `OS_ACTIVITY_DT_MODE`，按运行基线区分。
- **等级**：`critical`（`DYLD_INSERT_LIBRARIES`）/ `strong`（其他）。

### JB-07 沙盒进程创建能力探测（`fork` / `posix_spawn`）
- **权限层级**：`LowLevel`（默认直接启用，无需规避审核扫描）
- **检测原理**：正常用户态 App 受 Seatbelt 限制，派生子进程必被拒绝。
- **实现要点**：
  ```c
  #include <unistd.h>
  #include <sys/wait.h>
  #include <errno.h>

  errno = 0;
  pid_t pid = fork();
  if (pid == 0) {
      _exit(0); // 子进程立刻退出
  } else if (pid > 0) {
      int status = 0;
      waitpid(pid, &status, 0);
      // 异常: 沙盒允许 fork() 成功
  } else {
      // 正常: pid == -1, errno 通常为 EPERM (1) 或 ENOSYS
  }
  ```
  - 同时可补充无害 `posix_spawn` 测试（尝试拉起 `/usr/bin/true` 或 `/bin/sh` 检查返回错误码是否被放松；若成功需立即 `waitpid` 回收）。
  - 进阶交叉：使用直接 ARM64 `svc #0x80` 调用 `SYS_fork (2)` 核对（**注意 XNU ARM64 `SYS_fork` 返回约定：`x1 != 0` 表示子进程，`x1 == 0` 表示父进程且 `x0` 为子 PID，务必正确处理 `x1` 分支并让子进程立刻 `SYS_exit (1)`，避免栈损坏或双进程执行！**）。
- **判定条件**：真机沙盒下 `fork() >= 0` 或 `posix_spawn() == 0`（排除 Simulator、Mac 以及重签赋予 `no-sandbox` 的自测载体）。
- **等级**：`critical`。

### JB-08 本地监听端口探测（SSH / Frida / 调试 / 自动化 / VNC）
- **权限层级**：`Public+Perm`（`127.0.0.1` 无需本地网络弹窗，访问局域网段需本地网络权限）
- **检测原理**：对 `127.0.0.1` 发起短超时（100~200ms）非阻塞 TCP `connect()`，成功后再做轻量协议 Banner/握手确认：
  - SSH：`22`、`44`、`2222`（特征 `SSH-2.0-`）
  - Frida：`27042`、`27043`（D-Bus/AUTH 响应特征）
  - Cycript / 调试：`6666`、`1234`、`4444`、`2345`
  - 自动化：`8100`、`8200`、`9100`（WDA / Appium `/status` JSON 或 MJPEG）
  - VNC：`5900`、`5901`（`RFB 003.`）
- **判定条件**：协议握手确认命中高危服务（`critical`）；仅端口开放未确认协议（`medium`）。
- **绕过说明**：若工具更换默认端口则漏检，依赖 `RT-01`/`RT-02`/`RT-12` 兜底。
- **等级**：`medium`~`critical`。

### JB-09 URL Scheme 探测 + 私有 `LSApplicationWorkspace` 生态枚举
- **权限层级**：`Public`（`canOpenURL`） + `LowLevel`（`LSApplicationWorkspace` 私有 API，默认启用）
- **检测原理**（双路径）：
  1. **`UIApplication.shared.canOpenURL`**：精选不超过 50 个高信号 Scheme（**原因：iOS `lsd` 运行时对 `LSApplicationQueriesSchemes` 有 50 条硬限制，不是审核限制**），包括：`cydia://`、`sileo://`、`zbra://`、`filza://`、`undecimus://`、`santander://`、`dopamine://`、`activator://`、`installer://`、`trollstore://`、`trollinstaller://`、`misaka://`、`dirtycow://`、`ssh://`（弱）等。
  2. **私有 `LSApplicationWorkspace` 尝试**（无需怕审，直接通过 `NSClassFromString("LSApplicationWorkspace")` 调用 `defaultWorkspace`）：
     - 尝试 `applicationIsInstalled:` 逐个探测越狱/巨魔/抓包/远控/自动化 Bundle ID（如 `org.coolstar.SileoStore`、`xyz.willy.Zebra`、`com.saurik.Cydia`、`com.tigisoftware.Filza`、`com.opa334.TrollStore`、`com.opa334.Dopamine`、`com.opa334.TrollFools`、`com.nssurge.inc.surge-ios`、`com.liguangming.Shadowrocket`、`com.crossutility.quantumult-x`、`com.proxyman.NSProxy`、`com.charlesproxy.ios`、`com.facebook.WebDriverAgentRunner.xctrunner` 等）。
     - 尝试 `allInstalledApplications`（以及 `allApplications`）获取已安装应用列表。
     - **沙盒现实说明**：现代 iOS 严格沙盒下 `allInstalledApplications` 通常返回空数组/`nil`（`sandboxBlocked`，**属预期正常**）；但在**沙盒不完整的非官方系统（如部分早期 `UniXNU` / `Hackios` 构建）、放松沙盒的半越狱环境或带特权重签环境下**，它会直接返回完整列表并成为压倒性铁证！
- **判定条件**：命中越狱/巨魔专属 Scheme 或 Bundle ID；或 `allInstalledApplications` 意外返回非空他方 App 列表且含高危工具。
- **等级**：`medium`~`critical`（`ssh://` 或普通代理工具仅 `weak`）。

### JB-10 越狱注入库与框架符号探测
- **权限层级**：`LowLevel`
- **检测原理**：结合 `RT-01` 枚举已加载镜像关键字，并用 `dlsym(RTLD_DEFAULT, sym)` 检测导出符号：
  - 镜像关键字：`MobileSubstrate`、`CydiaSubstrate`、`SubstrateLoader`、`SubstrateInserter`、`SubstrateBootstrap`、`Substitute`、`libhooker`、`ElleKit`、`TweakInject`、`RocketBootstrap`、`PreferenceLoader`、`libSandy`、`Choicy`、`Shadow`、`Liberty`、`FlyJB`、`A-Bypass`、`Hestia`、`vnodebypass`、`libroothide`、`libjailbreak`、`systemhook.dylib`、`bfdecrypt`、`SSLKillSwitch`。
  - 导出符号：`MSHookFunction`、`MSHookMessageEx`、`MSFindSymbol`、`SubHookFunction`、`LHHookFunctions`、`EKHookFunction`、`JB_RootPath`、`jbclient_`。
- **判定条件**：命中任意镜像关键字或 Hook 框架符号。
- **等级**：`critical`。

### JB-11 系统关键文件完整性与 `/etc/hosts` 检查
- **权限层级**：`LowLevel`（`open`/`read` + `svc #0x80` 交叉）
- **检测原理**：
  - 读取 `/etc/hosts`（若沙盒返回 `EPERM` 记 `sandboxBlocked`，正常）：若可读且除默认 `localhost`/`broadcasthost`/`::1`/`127.0.0.1` 外存在可疑域名重定向，标记异常。
  - 探测 `/etc/ssh/sshd_config`、`/private/var/root` 等受保护文件是否意外可读（可读本身说明沙盒/权限异常）。
- **等级**：`strong`~`critical`。

### JB-12 `sysctl(KERN_PROC_ALL)` 与私有 `bootstrap_look_up` Mach 服务探测
- **权限层级**：`LowLevel` + `NonRoot-Limit`（默认启用）
- **检测原理**：
  1. `sysctl(CTL_KERN, KERN_PROC, KERN_PROC_ALL)`：正常 iOS 严格沙盒会拒绝或仅返回自身进程。若意外返回多个外部进程，直接扫描 `kp_proc.p_comm` 是否含 `sshd`、`frida-server`、`cycript`、`cydia`、`sileo`、`dropbear`、`bootstrapd`、`jailbreakd`、`trollstore`、`debugserver`、`testmanagerd` 等（且“能够枚举他方进程”本身即标记沙盒松动！）。
  2. 通过 `dlsym` 动态解析 `bootstrap_look_up`（私有 Mach IPC 接口），尝试连接高危服务名：`cy:`、`lh:`、`com.saurik.`*、`org.coolstar.`*、`com.opa334.`*、`com.ex.substitute.`*、`ch.xxtou.`*。记录具体 `kern_return_t` 返回值（`KERN_SUCCESS` 或区别于普通不存在服务的权限错误码差异）。
- **判定条件**：异常枚举到外部进程或高危 Mach 服务 lookup 成功。被沙盒正常拒绝记 `sandboxBlocked`，不误报。
- **等级**：`strong`~`critical`。

---

## 3. 类别二：非官方设备刷 iOS/iPadOS 与非原厂硬件/引导环境检测（HW-01 ~ HW-14）

重点覆盖：`UniXNU`、`Hackios`、跨 SoC 移植 XNU、自定义 Bootloader（PongoOS/OpeniBoot/m1n1/U-Boot/EDK2）引导环境，以及工程机、魔改改码与混刷。

> **针对 `UniXNU` / `Hackios` 的关键优势**：未签名 `.ipa` 无审核限制，直接全开 `IOKit`、`MGCopyAnswer`、`CNTFRQ_EL0`、`MIDR_EL1`（带 `SIGILL` 保护）、`kern.bootargs`、`KERN_PROC_ALL` 与 `sysctl hw.optional.*`。非官方移植环境若沙盒、AMFI、驱动节点或硬件寄存器仿真不完整，往往会直接暴露压倒性铁证！

### HW-01 Apple App Attest 硬件信任根校验（可选增强）
- **权限层级**：`Opt-Ent` + `Opt-Server`
- **检测原理**：`DCAppAttestService` 由真实 Apple Secure Enclave 硬件私钥签发并链回 Apple Root CA；非官方移植设备（无合法 SEP 与出厂密钥）与模拟器无法伪造合法证明。
- **实现注意点（适配未签名 `.ipa`）**：
  - 只有当外部重签证书包含 `com.apple.developer.devicecheck.appattest-environment` 且具备合法 Apple Team ID 签名时，该接口才可用。
  - 若 `isSupported == false` 或返回 entitlement 相关错误（且当前载体本身是无该 Capability 的免费个人签/TrollStore 重签），应标记 `skippedEntitlement` 而**不要误判成假设备**！
  - 若具备有效重签 Entitlement 且已接入后端，执行完整 `challenge -> generateKey -> attestKey -> 服务端 CBOR 验签 x5c / nonce / rpIdHash / aaguid -> 后续 generateAssertion + signCount 递增核验`。
- **等级**：`critical`（具备有效签名与后端条件却验签失败时）。

### HW-02 Secure Enclave 硬件密钥能力验证
- **权限层级**：`Public`
- **检测原理**：在 `UIApplication.shared.isProtectedDataAvailable == true` 且前台时，使用 `SecKeyCreateRandomKey` + `kSecAttrTokenIDSecureEnclave` 生成 P-256 密钥并执行多次 `SecKeyCreateSignature`，记录成功状态与耗时分布（真实 SEP 存在 IPC 通信耗时与自然抖动；软件回退/假实现往往直接报错或耗时异常短且方差近零）。
- **判定条件**：支持 SEP 的真机机型创建/签名失败或报错 `errSecUnimplemented`/`errSecInternalComponent`。
- **等级**：`strong`~`critical`。

### HW-03 硬件型号 ↔ 物理规格矩阵一致性校验
- **权限层级**：`Public` + `LowLevel`（`sysctlbyname`）
- **检测原理**：内置官方 Apple 机型规格表（建议支持 JSON 热更），将 `hw.machine`、`hw.model` 与实测物理参数全量对账：
  - `hw.machine`（如 `iPhone16,2`）↔ `hw.model`（如 `D84AP`）官方映射。
  - `hw.memsize` 物理内存总量（允许内核保留区间容差）。
  - `hw.ncpu`、`hw.physicalcpu`、`hw.logicalcpu`，以及 Apple A/M 大小核拓扑 `hw.perflevel0.physicalcpu` / `hw.perflevel1.physicalcpu`。
  - `hw.cachelinesize`（Apple A/M arm64 通常为 **128 字节**；大量非 Apple ARM64 芯片为 64 字节！）、`hw.l1icachesize`、`hw.l1dcachesize`、`hw.l2cachesize`。
  - `hw.pagesize` / `vm_page_size`（现代 arm64 iOS 应为 **16384 字节 = 16KB**；部分移植/模拟内核为 4096 字节 = 4KB）。
- **判定条件**：已知型号任意规格矛盾，或 `hw.pagesize != 16384`，或 `hw.cachelinesize` 与宣称 Apple SoC 不符，或 `hw.machine`/`hw.model` 为非官方未知代号（未知新款记 `info`/`medium` 并提示更新规格表，已知型号矛盾直接 `critical`）。
- **等级**：`critical`。

### HW-04 ARM64 系统寄存器（`CNTFRQ_EL0` / `MIDR_EL1` 反常可读探针）与指令集扩展
- **权限层级**：`LowLevel`（默认全开）
- **检测原理**：
  1. **时钟基准频率**：Apple A/M 系列 SoC 固定为 `24 MHz`（`24_000_000 Hz`），`mach_timebase_info` 为 `125 / 3`（≈ `41.6667 ns/tick`）。通用 ARM/高通/联发科/QEMU 常见 `19.2 MHz`、`25 MHz`、`62.5 MHz`、`100 MHz` 等。同时用 `sigsetjmp` + `SIGILL` 保护直接读 `CNTFRQ_EL0` 交叉验证：
     ```c
     #include <mach/mach_time.h>
     #include <stdint.h>
     #include <signal.h>
     #include <setjmp.h>

     static sigjmp_buf g_ill_jmp;
     static void handle_sigill(int sig) { siglongjmp(g_ill_jmp, 1); }

     static int safe_read_cntfrq(uint64_t *out) {
     #if defined(__arm64__)
         struct sigaction sa = {0}, old = {0};
         sa.sa_handler = handle_sigill;
         sigemptyset(&sa.sa_mask);
         sigaction(SIGILL, &sa, &old);
         int trapped = sigsetjmp(g_ill_jmp, 1);
         if (!trapped) {
             uint64_t v = 0;
             __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(v));
             *out = v;
         }
         sigaction(SIGILL, &old, NULL);
         return trapped ? -1 : 0;
     #else
         return -1;
     #endif
     }
     ```
  2. **`MIDR_EL1` 反常可读探针**（同上用 `sigsetjmp` + `SIGILL` 严格保护）：正常 Apple iOS EL0 读取 `MIDR_EL1` **必须触发 `SIGILL`**！如果某移植内核或虚拟化环境误放行了 EL0 读取（未 trap），不仅本身暴露异常，还可以直接检查 `Implementer = (midr >> 24) & 0xFF` 是否为 Apple `0x61`（如返回 ARM `0x41`、Qualcomm `0x51` 等直接铁证！）。
     *注意：调试器 LLDB 附加时拦截信号可能会先暂停在 `SIGILL`，因此在调试态应跳过或提前告知调试器放行 `SIGILL`！*
  3. **指令集扩展 `sysctlbyname("hw.optional.*")`**（确认返回 `0` 再读值）：核对 `FEAT_PAUTH`（A12+）、`FEAT_BTI`、`FEAT_AES`、`FEAT_SHA1`/`SHA256`/`SHA3`、`FEAT_FP16`、`FEAT_BF16`、`FEAT_DotProd`、`hw.optional.armv8_crc32` 及 `hw.cputype`/`hw.cpusubtype`（arm64e）与宣称代际是否吻合。
- **判定条件**：真机（非 Intel Simulator）频率偏离 `24 MHz`；`mach_timebase_info` 与 `CNTFRQ_EL0` 矛盾；`MIDR_EL1` 未 trap 且 Implementer != `0x61`；指令集与芯片代际矛盾。
- **等级**：`critical`。

### HW-05 `kern.bootargs` 与启动参数异常探测
- **权限层级**：`LowLevel` + `NonRoot-Limit`（默认启用）
- **检测原理**：调用 `sysctlbyname("kern.bootargs", ...)`。正常生产 iOS 严格沙盒会返回 `-1`/`EPERM` 或空（记 `sandboxBlocked`）。**一旦成功返回非空字符串**，不仅说明沙盒/内核策略异常，还直接检索高危参数：`amfi=`、`amfi_get_out_of_my_way`、`cs_enforcement_disable`、`kext-dev-mode`、`debug=`、`serial=`、`-v`、`-s`、`rootdev=`、`rd=`、`wdt=-1`、`ipc_control_port_options`、`pmap_cs`、`unixnu`、`hackios`。
- **判定条件**：成功读出含非生产/调试/降级/移植参数的 `bootargs`。
- **等级**：`critical`。

### HW-06 `IOKit` / `IORegistry` 平台节点与驱动全量探测
- **权限层级**：`LowLevel` + `NonRoot-Limit`（默认启用）
- **检测原理**：通过 `dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY)` + `dlsym` 解析 `IOServiceGetMatchingService`、`IOServiceMatching`、`IORegistryEntryCreateCFProperty`、`IORegistryEntryCreateCFProperties`、`IORegistryEntryGetParentEntry`、`IORegistryEntryGetChildIterator`、`IOIteratorNext`、`IOObjectRelease`、`IORegistryEntryFromPath`。
- **重点检查项**：
  1. 遍历 `IODeviceTree:/`、`IOPlatformExpertDevice`（`compatible`、`model`、`manufacturer`、`platform-name`）及 `IODeviceTree:/options`（`boot-args` 等）。
  2. 搜索非 Apple/移植/虚拟化关键字：`unixnu`、`hackios`、`generic-arm`、`simplefb`、`pl011`、`qcom`、`mtk`、`exynos`、`rockchip`、`android`、`uboot`、`edk2`、`uefi`、`qemu`、`virtio`、`corellium`、`paravirt`、`vma2`、`apple,virtualization`、`openiboot`、`pongo`、`m1n1`。
  3. 探测 Apple 专有节点是否存在（在允许查询的前提下）：`AppleSEPManager`、`AppleKeyStore`、`ApplePMGR`、`AppleSMC`、`AppleSPU`、`AppleNAND`/`ANS2`、`AppleMobileApNonce`。
- **沙盒语义**：被 Seatbelt 挡住返回 `0`/`NULL` 记 `sandboxBlocked`（正常）；**一旦读出非 Apple 平台节点、自定义驱动或 `boot-args`，即属极高置信铁证！**
- **等级**：`critical`（命中非 Apple 关键字/调试 `boot-args`）/ `strong`（同系统本应可读节点异常缺失）。

### HW-07 Metal / GPU 栈能力与 Compute 微指纹
- **权限层级**：`Public`（`Metal.framework`）
- **检测原理**：
  1. `MTLCreateSystemDefaultDevice()` 不可为 `nil`。
  2. 核对 `device.name`（符合 `Apple A<n> GPU` / `Apple M<n> GPU` / `Apple GPU` 且匹配 `hw.machine`）；命中 `SwiftShader`、`Virgl`、`llvmpipe`、`MoltenVK`、`Mesa`、`Adreno`、`Mali`、`Virtual`、`QEMU` 立即报警。
  3. 校验 `supportsFamily(.apple*)`、`maxThreadsPerThreadgroup`、`recommendedMaxWorkingSetSize`、`hasUnifiedMemory`、`supportsBarycentricCoordinates`、`supportsRaytracing` 与芯片代际查表一致。
  4. **Compute Shader 参考指纹**：运行固定输入的 FP16/FP32 超越函数/矩阵乘加 kernel，与同型号真机 GPU 参考输出误差范围比对，识别转译层/软件光栅/虚拟 GPU。
- **等级**：`critical`（`nil`/非 Apple GPU）/ `strong`（特性集或 Compute 偏差超限）。

### HW-08 显示屏、安全区、色域与刷新率匹配
- **权限层级**：`Public`
- **检测原理**：对照 `hw.machine` 查表校验 `nativeBounds`（覆盖标准 + Display Zoom 放大显示两档！）、`nativeScale` / `scale`、`maximumFramesPerSecond`（结合 `isLowPowerModeEnabled` 判断 60/120Hz）、`traitCollection.displayGamut`（`.P3`）、`safeAreaInsets` 几何（刘海/灵动岛/Home 键/iPad）。iPadOS 优先使用 `windowScene.screen`。
- **等级**：`medium`~`strong`。

### HW-09 硬件外设与专有传感器生态核验
- **权限层级**：`Public` / `Public+Perm`
- **检测原理**：核验与机型规格绑定的硬件存在性：`LAContext.biometryType`（`.faceID`/`.touchID`/`.opticID`）、`CHHapticEngine.capabilitiesForHardware().supportsHaptics`、`NFCNDEFReaderSession.readingAvailable`、`CMMotionManager` 各类 `is*Available`、`CMAltimeter.isRelativeAltitudeAvailable()`、`AVCaptureDevice.DiscoverySession` 镜头组合、`CTTelephonyNetworkInfo` 蜂窝射频制式（忽略 iOS 16+ 固定脱敏 `--` 运营商名，仅排查 Wi-Fi 版 iPad 异常出现蜂窝制式或 iPhone 缺失基带结构）。
- **等级**：`medium`~`strong`（多项同时缺失升 `critical`）。

### HW-10 系统版本、BuildVersion 与 Darwin/XNU 内核映射校验
- **权限层级**：`Public` + `LowLevel`
- **检测原理**：采集 `UIDevice.systemVersion`、`ProcessInfo.operatingSystemVersion`、`sysctlbyname("kern.osversion")`、`kern.osrelease`、`kern.version`、`uname(&uts)`（以及 `OS-03` 中 `MGCopyAnswer("BuildVersion"/"ProductVersion")`）做全量交叉：
  - `uts.sysname == "Darwin"`。
  - `kern.version` 应符合 Apple 官方 `RELEASE_ARM64_Txxxx` / `Sxxxx` / `Vxxxx` 构建格式；命中 `DEVELOPMENT`、`DEBUG`、`KASAN`、`CUSTOM`、`UNIXNU`、`HACKIOS`、非 Apple 构建路径或非官方日期直接报警。
  - `(iOS 版本, BuildVersion, Darwin 主版本)` 映射必须匹配官方发布表（同时支持服务端下发或更新 Beta 映射）。
  - 编译日期不得早于 `hw.machine` 硬件发售时间。
- **等级**：`critical`。

### HW-11 电池与热状态硬件驱动真实性
- **权限层级**：`Public`
- **检测原理**：开启 `isBatteryMonitoringEnabled = true`，观察 `batteryLevel == -1.0` / `batteryState == .unknown`（排除 Simulator）及长期负载下 `thermalState` 响应。注意单次 `batteryLevel == 1.0 && .full` 属于正常插电场景，绝不单判。
- **等级**：`weak`~`medium`。

### HW-12 Data Protection / Keychain 硬件语义探测
- **权限层级**：`Public`
- **检测原理**：在前台已解锁（`isProtectedDataAvailable == true`）下，验证 `.completeFileProtection` 文件属性设置与回读、以及 `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` Keychain 读写语义是否报错或异常。
- **等级**：`medium`~`strong`。

### HW-13 工程机 / 原型机 / 内部固件特征探测
- **权限层级**：`LowLevel`
- **检测原理**：检查 `/AppleInternal` 是否存在（`stat` + `svc`）、`kern.version` 含 `DEVELOPMENT`/`DEBUG`/`INTERNAL`/`NONUI`、`MGCopyAnswer("SigningFuse")`（若可读）、非量产 `hw.model` 或异常 `ReleaseType`。
- **等级**：`strong`~`critical`。

### HW-14 底层改码 / 部件更换 / 扩容 / 混刷（非 Root 补偿）
- **权限层级**：`NonRoot-Limit` + `Opt-Server`
- **检测原理**：无 Root 不可直接读 `Syscfg`、NAND 序列号或原装部件码。可行路线：对比设备实际磁盘总容量与官方 SKU 档位（64/128/256/512/1024/2048GB 合理区间）；结合 `MGCopyAnswer`（`OS-03`）可用返回值核对区域/型号一致性；有后端时记录硬件历史画像防止同设备参数突然跳变。
- **等级**：`medium`。

---

## 4. 类别三：运行时篡改、注入、调试与重打包检测（RT-01 ~ RT-16）

### RT-01 `dyld` 已加载镜像全量白名单审计（双枚举）
- **权限层级**：`LowLevel`
- **检测原理**：同时使用 `_dyld_image_count()`/`_dyld_get_image_name`/`_dyld_get_image_header` 与 `task_info(mach_task_self(), TASK_DYLD_INFO, ...)` 读取 `dyld_all_image_infos.infoArray`，对比两路数量与首地址集合防 Hook。
- **合法前缀白名单**：
  - `/System/Library/`
  - `/usr/lib/`
  - `/System/Cryptexes/`、`/private/preboot/Cryptexes/`（按目标 iOS 真机基线核对）
  - `Bundle.main.bundlePath`（且进一步对比 Golden Manifest 中的 `Frameworks/`、`PlugIns/` 动态库白名单！）
  - `/Developer/` 仅调试基线允许，生产检测包出现即报 DVT/调试异常。
- **黑名单关键字**：`frida`、`gadget`、`cycript`、`substrate`、`substitute`、`libhooker`、`ellekit`、`dobby`、`fishhook`、`sslkillswitch`、`flexloader`、`reveal`、`lookin`、`monkeydev`、`trollfools`、`inject`、`tweak`、`shadow`、`liberty`、`flyjb`、`abypass`、`objection`。
- **判定条件**：未白名单镜像、黑名单命中、两路枚举矛盾。
- **等级**：`critical`。

### RT-02 匿名可执行内存页与隐藏 Mach-O 扫描（反 Unlink）
- **权限层级**：`LowLevel`（`<mach/vm_map.h>` 的 `vm_region_recurse_64`）
- **检测原理**：即使动态库从 `dyld_all_image_infos` 摘链或直接 mmap 进内存，仍会在虚拟地址空间留下可执行页。
- **实现要点**：
  ```c
  #include <mach/mach.h>
  #include <mach/vm_map.h>
  #include <mach-o/loader.h>
  #include <dlfcn.h>

  vm_address_t addr = 0;
  vm_size_t size = 0;
  natural_t depth = 0;
  while (1) {
      vm_region_submap_info_data_64_t info;
      mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
      kern_return_t kr = vm_region_recurse_64(
          mach_task_self(), &addr, &size, &depth, (vm_region_recurse_info_t)&info, &count);
      if (kr != KERN_SUCCESS) break;
      if (info.is_submap) { depth++; continue; }

      bool isExec = (info.protection & VM_PROT_EXECUTE) != 0;
      bool isWrite = (info.protection & VM_PROT_WRITE) != 0;
      if (isExec && isWrite) {
          // 高危: 非预期 RWX 可执行可写页
      }
      if (isExec && !isInKnownDyldImageRange(addr, size)) {
          Dl_info dli;
          if (dladdr((void *)addr, &dli) == 0) {
              // 扫描页首是否为 MH_MAGIC_64 (0xfeedfacf)，结合 info.user_tag 排除 WebKit/JSC 合法 JIT
          }
      }
      addr += size;
  }
  ```
- **判定条件**：存在非法 `RWX` 页；或不在镜像列表内但含 `MH_MAGIC_64` 的 `RX` 映射。
- **误报与绕过**：排除内嵌 `WKWebView`/`JavaScriptCore`/`Hermes` 引擎的正常 JIT 页（核对 `info.user_tag`）。
- **等级**：`critical`。

### RT-03 关键系统函数 `dladdr` 归属与入口 trampoline 检测
- **权限层级**：`LowLevel`
- **检测原理**：取 `open`、`stat`、`lstat`、`access`、`dlopen`、`dlsym`、`sysctl`、`sysctlbyname`、`ptrace`、`csops`、`fork`、`objc_msgSend`、`SecTrustEvaluateWithError`、`CC_SHA256`、`getifaddrs`、`CFNetworkCopySystemProxySettings` 地址：
  1. `dladdr` 校验 `dli_fname` 落入 `/usr/lib/system/` 或预期系统框架目录。
  2. 检查函数入口前 16 字节是否出现 ARM64 inline hook trampoline（`LDR X16, #8; BR X16`、`LDR X17, #8; BR X17`、跳出镜像的 `B`、`ADRP+ADD+BR`），注意兼容 arm64e 合法的 `PACIBSP`/`BTI` 指令。
- **等级**：`critical`。

### RT-04 主二进制与关键框架 `__TEXT` 段完整性校验（无 FairPlay 干扰）
- **权限层级**：`LowLevel`
- **检测原理**：由于未签名 `.ipa` 产物本身**未经过 App Store FairPlay 加密（磁盘 `cryptid == 0`）**，本项检测精度达到最高：
  1. 定位内存镜像头 `_dyld_get_image_header(0)`，检查 `__TEXT` 段页权限不含 `VM_PROT_WRITE`。
  2. 分别计算**内存 `__TEXT,__text`** 与**磁盘 `Bundle.main.executablePath` 对应文件偏移 `__TEXT,__text`** 的 SHA-256——**正常未 Hook/未 Patch 时二者必须字节级完全相等！**
  3. 再将结果与构建期写入 Golden Manifest 的预期 SHA-256 比对（检测磁盘离线篡改或二次打包）。
  4. 同样覆盖 `Frameworks/` 内自有动态库与关键资源文件。
- **例外处理**：仅当某份镜像 `cryptid != 0`（异常情况：未签名检测 `.ipa` 竟变成加密态！）时单独标记并切至 `CodeDirectory` 校验。
- **等级**：`critical`。

### RT-05 PLT/GOT / 符号重绑定检测（反 fishhook）
- **权限层级**：`LowLevel`
- **检测原理**：解析主二进制及业务动态库中 `__DATA,__la_symbol_ptr`、`__DATA_CONST,__got`、`__AUTH_CONST,__got`（兼容 iOS 15+ chained fixups），在 arm64e 下先通过 `ptrauth_strip` 去 PAC 签名再比对地址，调用 `dladdr` 确认非 `dyld_stub_binder` 的指针均指向预期系统/白名单镜像。
- **等级**：`critical`。

### RT-06 Objective-C Runtime Swizzling 与动态类篡改检测
- **权限层级**：`LowLevel`（`<objc/runtime.h>`）
- **检测原理**：
  1. 校验敏感类（`NSFileManager`、`UIApplication`、`UIDevice`、`CLLocationManager`、`CLLocation`、`CLLocationSourceInformation`、`NSURLSession`、`LAContext`、`DCAppAttestService`、`NSBundle`、`NSProcessInfo`、`UIScreen`、`CMMotionManager` 及检测器自身类）关键 `SEL` 的 `IMP` 所属镜像必须为该类自身所在镜像（`dladdr`）。
  2. 核对 `object_getClass(obj)` 防止 `isa-swizzling`/`NSProxy` 劫持；检测 `forwardingTargetForSelector:` / `forwardInvocation:` 是否被异常覆写。
  3. 枚举 `objc_getClassList` 扫描可疑类名（`Frida*`、`Cycript*`、`FLEX*`、`SSLKill*`、`Tweak*`、`Reveal*`、`Lookin*`、`Shadow*`、`Liberty*`、`A_Bypass*`）。
- **误报控制**：白名单放行自身合法集成的 APM/崩溃 SDK 镜像与系统 `NSKVONotifying_*` 子类。
- **等级**：`strong`~`critical`。

### RT-07 Swift Runtime 篡改检测（Vtable / Witness Table）
- **权限层级**：`LowLevel`
- **检测原理**：核心检测函数优先采用 `static`/`final` 或 C 内联实现降低派发面；对关键 Swift 函数指针执行 `dladdr` 确认落在主二进制 `__TEXT` 范围内；由独立 C 模块核验关键回调执行计数与返回签名。
- **等级**：`critical`。

### RT-08 libc 包装层与直接 ARM64 `svc #0x80` 全量交叉校验
- **权限层级**：`LowLevel`（**无需顾虑审核静态扫描，默认必开**）
- **检测原理**：直连 ARM64 XNU BSD 系统调用（`x16` 存调用号，`x0`..`x5` 传参，`svc #0x80`，进位标志 `C=1` 表示错误且 `x0` 为 `errno`），与 libc 包装函数结果逐一对比。
  ```c
  // 调用号以目标 SDK <sys/syscall.h> / XNU bsd/kern/syscalls.master 为准并真机回归
  static inline int64_t raw_svc_access(const char *path, int mode, int *out_errno) {
      uint64_t is_err = 0;
      register const char *x0 __asm__("x0") = path;
      register int64_t x1 __asm__("x1") = mode;
      register int64_t x16 __asm__("x16") = 33; // SYS_access
      __asm__ volatile(
          "svc #0x80\n"
          "cset %1, cs\n"
          : "+r"(x0), "=r"(is_err)
          : "r"(x1), "r"(x16)
          : "memory", "cc"
      );
      if (is_err) {
          if (out_errno) *out_errno = (int)x0;
          return -1;
      }
      return (int64_t)x0;
  }
  ```
- **全量交叉对比组**：
  - `access` vs `SYS_access (33)`（含返回值与 `errno` 精确对比！）
  - `stat`/`lstat` vs `SYS_stat64 (338)` / `SYS_lstat64 (340)`
  - `open` vs `SYS_open (5)` / `openat` vs `SYS_openat (463)`
  - `getppid` vs `SYS_getppid (39)`
  - `sysctl` vs `SYS_sysctl (202)`
  - `csops` vs `SYS_csops (169)`
  - `fork` vs `SYS_fork (2)`（正确处理 `x1` 子进程标志）
- **判定条件**：任一对比组返回值、`errno` 或输出结构字段不一致，**直接确证用户态 Hook**。
- **等级**：`critical`。

### RT-09 调试器附加状态检测（`P_TRACED` / `ptrace` / `getppid` / `isatty`）
- **权限层级**：`LowLevel`
- **检测原理**：
  1. `sysctl(CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid())` 检查 `kp_proc.p_flag & P_TRACED`（并与 `SYS_sysctl` 直调交叉）。
  2. `ptrace(PT_DENY_ATTACH = 31, 0, 0, 0)`：**作为“检测报告型 App”，默认只做只读状态检测，不主动调 `PT_DENY_ATTACH` 自杀闪退**；可提供“严格防调试加固开关”供业务集成时按需开启 `SYS_ptrace (26)`。
  3. 检查 `getppid()`（正常从桌面/SpringBoard 启动应为 `1`，即 `launchd`）、`isatty(0/1/2)`（正常应为 `0`）、异常调试环境变量（`OS_ACTIVITY_DT_MODE`、`__XCODE_BUILT_PRODUCTS_DIR_PATHS`）。
- **判定条件**：非开发调试模式下 `P_TRACED != 0`、`ppid != 1` 或 `isatty != 0`。
- **等级**：`critical`（`P_TRACED`）/ `strong`（`ppid != 1`）。

### RT-10 Mach 异常端口接管检测
- **权限层级**：`LowLevel`（`task_get_exception_ports`）
- **检测原理**：检测 `EXC_MASK_BAD_ACCESS | EXC_MASK_BAD_INSTRUCTION | EXC_MASK_ARITHMETIC | EXC_MASK_SOFTWARE | EXC_MASK_BREAKPOINT` 是否被 LLDB/debugserver/Frida 接管。**务必在自身任何 CrashReporter/Sentry 初始化之前跑一次基线采样**，或记录自身合法端口集合进行排除。
- **等级**：`strong`~`critical`。

### RT-11 硬件/软件断点检测
- **权限层级**：`LowLevel`（`thread_get_state(ARM_DEBUG_STATE64)`）
- **检测原理**：
  1. 枚举 `task_threads`，检查每线程 `arm_debug_state64_t` 的 `__bvr[0..15]`、`__bcr[0..15]`、`__wvr[0..15]`、`__wcr[0..15]` 是否非零（几乎零误报！）。
  2. 对比 `RT-04` 内存与磁盘 `__TEXT`（直接抓到插入的软件断点 `BRK #0` `0xD4200000`，不会误杀 Swift 编译器合法生成的 `BRK #1` trap！）。
- **等级**：`critical`。

### RT-12 异常线程名、调用栈与打开文件描述符检测
- **权限层级**：`LowLevel`
- **检测原理**：
  1. `task_threads` + `pthread_from_mach_thread_np` + `pthread_getname_np`：扫描 `gum-js-loop`、`gmain`、`pool-frida`、`gdbus`、`linjector`、`frida-gadget`、`cycript`。
  2. 敏感路径调用栈 `backtrace()` + `dladdr()`，确保无帧落在白名单外或匿名内存。
  3. 遍历低范围 `fd` 执行 `fcntl(fd, F_GETPATH)` 检查是否打开 `/tmp/frida*`、`linjector`、`re.frida.server` 等异常路径。
- **等级**：`critical`。

### RT-13 指令执行耗时尖峰检测（反单步 / 反 Frida Stalker）
- **权限层级**：`LowLevel`
- **检测原理**：紧凑纯 CPU 微基准循环连续采样 5 次取**中位数**，对抗单步调试、Stalker 指令插桩或严重虚拟机退出导致的数数量级耗时尖峰。
- **等级**：`medium`。

### RT-14 Mach-O 结构、Load Commands 与 `LC_CODE_SIGNATURE` 完整解析
- **权限层级**：`LowLevel`（iOS 无公开 `SecCode`/`SecStaticCode` API，直接解析 Mach-O 文件）
- **检测原理**：解析 `Bundle.main.executablePath`（兼容 Fat/Universal 与 Thin arm64/arm64e）：
  1. 核对所有 `LC_LOAD_DYLIB` / `LC_LOAD_WEAK_DYLIB` / `LC_REEXPORT_DYLIB` / `LC_RPATH` 是否与 Golden Manifest 完全一致（精确抓出静态注入 dylib！）。
  2. 检查是否包含预期 `__RESTRICT,__restrict` 段（若构建时启用）未被抹除。
  3. 读取 `LC_ENCRYPTION_INFO_64.cryptid`：未签名 `.ipa` 编译与正常重签安装通常为 `0`（仅作信息记录，**不以 `cryptid == 0` 报警**）。
  4. 解析 `LC_CODE_SIGNATURE` SuperBlob（大端序）：
     - `CSMAGIC_EMBEDDED_SIGNATURE`（`0xfade0cc0`）
     - `CodeDirectory`（`0xfade0c02`）：提取 `TeamID`、`identifier`、`flags`、SHA-256 `CDHash`，并按 `pageSize` 复核主二进制磁盘页哈希。
     - `Entitlements`（`0xfade7171`）与 DER Entitlements（`0xfade7172`）：提取实际声明权限。
     - `CMS Signature`（`0xfade0b01`）：解析 SignerInfo 数量、证书链 Subject/Issuer、是否含异常双签名（供 `TS-03` 与 Carrier Profile 展示）。
- **判定条件**：存在未在 Golden Manifest 中的 `LC_LOAD_DYLIB`、`__RESTRICT` 被抹除、`CodeDirectory` 页哈希不符（磁盘篡改）；严格绑定模式下再校验 `TeamID` / `CDHash`。
- **等级**：`critical`（注入/页哈希篡改）/ `carrierNote`（展示当前重签证书信息）。

### RT-15 `csops` 内核签名状态、CDHash 与实际生效 Entitlements 审计
- **权限层级**：`LowLevel`（`dlsym("csops")` 与裸 `svc #0x80` `SYS_csops = 169` 交叉，默认启用）
- **检测原理**：
  - `CS_OPS_STATUS (0)`：检查 `CS_VALID`（`0x00000001`）是否存在（缺失即签名失效，直接 `critical`）；采集 `CS_ADHOC`（`0x00000002`）、`CS_GET_TASK_ALLOW`（`0x00000004`）、`CS_INSTALLER`（`0x00000008`）、`CS_INVALID_ALLOWED`（`0x00000020`）、`CS_PLATFORM_BINARY`（`0x04000000`）、`CS_DEBUGGED`（`0x10000000`）。
  - `CS_OPS_CDHASH (5)`：与 `RT-14` 磁盘解析 CDHash 交叉核对。
  - `CS_OPS_ENTITLEMENTS_BLOB (7)`：读取内核真实生效的 Entitlements XML（跳过 8 字节大端头），核对是否出现非预期高危私有权限（与 `TS-04` 联动）。
- **未签名 `.ipa` 载体适配说明**：
  - `CS_VALID` 缺失或内核 CDHash ≠ 磁盘 CDHash → 任何载体下都是 **`critical`**（被破坏或篡改）！
  - `CS_ADHOC` / `CS_GET_TASK_ALLOW` / `CS_DEBUGGED` / `CS_PLATFORM_BINARY` → 若在“严格生产模式”下为 `critical`；在“自测未签名重签模式”下先归入 **Carrier Profile** 明确标出（如“当前进程被赋予 `CS_DEBUGGED` / `get-task-allow`”），若并非测试者主动开启调试/JIT 则升级告警！
- **等级**：`critical`（`CS_VALID` 缺失/CDHash 矛盾）/ `carrierNote`~`critical`（视运行模式）。

### RT-16 重签载体识别、`embedded.mobileprovision`、资源完整性与可选 StoreKit 校验
- **权限层级**：`Public` + `Opt-Server`
- **检测原理**：
  1. **Bundle ID 与 `Info.plist`**：核对 `CFBundleExecutable`、`CFBundleURLTypes`、`UIFileSharingEnabled`、`MinimumOSVersion`、`CFBundleShortVersionString` 与 Golden Manifest 一致；`CFBundleIdentifier` 在严格模式下必须精确匹配（允许外部改 Bundle ID 重签时记录原值/现值差异到 Carrier Profile）。
  2. **`embedded.mobileprovision` 解析**：提取 CMS 包裹的 plist，识别当前安装载体属于：
     - `ProvisionsAllDevices == true` → 企业签（In-House）
     - 含 `ProvisionedDevices` 且 `get-task-allow == true` → 开发签 / 免费个人签（AltStore/SideStore/Sideloadly/Xcode 等）
     - 含 `ProvisionedDevices` 且 `get-task-allow == false` → Ad-Hoc
     - 不存在 `embedded.mobileprovision` → 结合 `RT-14`/`TS-01`/`TS-03` 判断是 TrollStore、App Store 还是异常伪签！
     记录 `TeamIdentifier`、`CreationDate`、`ExpirationDate`。
  3. **资源哈希校验**：逐一校验 Golden Manifest 中的 `Assets.car`、关键 `plist`、`JSBundle`、`flutter_assets`、`global-metadata.dat`、Lua/模型文件 SHA-256。
  4. **App Store Receipt / StoreKit 2 `AppTransaction.shared`（iOS 16+）**：未签名 `.ipa` 自行重签后通常不存在合法生产收据，因此仅在 Carrier Profile 记录，不再作为异常报警项（仅严格商店模式启用）。
- **等级**：`critical`（资源哈希被改/Info.plist 关键项被改）/ `carrierNote`（展示重签渠道）。

---

## 5. 类别四：巨魔商店（TrollStore）与签名绕过生态检测（TS-01 ~ TS-07）

本类同时检测两种事实：① **当前 `.ipa` 本身是否通过 TrollStore 安装/注入/赋权**（清晰写入 Carrier Profile，并识别是否被 TrollFools 二次注入）；② **设备侧是否存在 TrollStore 及关联篡改生态**。

### TS-01 `_TrollStore` / `_TrollStoreLite` 标记文件探测
- **权限层级**：`Public` + `LowLevel`（`svc #0x80` 交叉）
- **检测原理**：检查 `Bundle.main.bundleURL.deletingLastPathComponent()` 同级目录下是否存在 `_TrollStore` 或 `_TrollStoreLite` 标记文件。
- **判定条件**：存在即确认当前 App 由 TrollStore 安装（标记到 Carrier Profile；严格模式下判 `critical`）。
- **等级**：`carrierNote` / `critical`（严格模式）。

### TS-02 App 安装类型（`System` vs `User`）与容器路径（私有 API 默认启用）
- **权限层级**：`LowLevel` + `NonRoot-Limit`
- **检测原理**：
  1. 校验 `Bundle.main.bundlePath` 是否符合 `/private/var/containers/Bundle/Application/[A-F0-9-]{36}/.*\.app$`（排除 Simulator/Mac）。
  2. 直接通过私有 `LSApplicationProxy`（`NSClassFromString("LSApplicationProxy")`，方法 `applicationProxyForIdentifier:`）查询当前 Bundle ID 的 `applicationType`（正常 `"User"`，TrollStore 常注册为 `"System"`！）、`signerIdentity`、`sourceAppIdentifier`、`bundleURL`、`entitlements` 等字段。
  3. 沙盒若屏蔽部分字段则记 `sandboxBlocked`，读出 `applicationType == "System"` 即高置信实锤！
- **等级**：`carrierNote` / `critical`（严格模式）。

### TS-03 CoreTrust 绕过双签名 / 异常 CMS 证书链特征
- **权限层级**：`LowLevel`
- **检测原理**：解析 `RT-14` 的 `CSMAGIC_BLOBWRAPPER`（`0xfade0b01`）CMS 结构：
  - 检查是否存在多个 SignerInfo 或嵌套伪造证书链（TrollStore 1/2 利用 CVE-2022-26766 / CVE-2023-41991 的特征）。
  - 检查 `!hasMobileProvision && !hasValidStoreReceipt && cryptid == 0` 组合特征（区别于普通开发者/企业签/App Store）。
- **等级**：`carrierNote` / `critical`（严格模式）。

### TS-04 高危私有 Entitlements 检测
- **权限层级**：`LowLevel`（`RT-14` 磁盘解析 + `RT-15` `csops(CS_OPS_ENTITLEMENTS_BLOB)` 内核核对）
- **检测原理**：核查是否携带以下非正常权限：
  - `platform-application == true`
  - `com.apple.private.security.no-sandbox == true`
  - `com.apple.private.security.no-container == true`
  - `com.apple.private.security.container-required == false`
  - `com.apple.private.security.storage.AppDataContainers == true`
  - `com.apple.private.persona-mgmt == true`
  - `com.apple.private.tcc.allow`
  - `com.apple.private.MobileContainerManager.allowed`
  - `task_for_pid-allow == true`
  - `com.apple.springboard.launchapplications`
- **设计提醒**：若测试者是故意给未签名 `.ipa` 附加特权 Entitlements 以验证设备环境，可在配置文件中将对应权限加入 `expectedCustomEntitlements` 白名单；否则均应显著标红报警！
- **等级**：`critical`（非预期私有越权权限）。

### TS-05 TrollFools / 巨魔动态库插件注入检测
- **权限层级**：`LowLevel` + `Public`
- **检测原理**：将 `Frameworks/`、`PlugIns/`、根目录内所有 `.dylib`/`.framework` 文件及哈希、主二进制 `LC_LOAD_DYLIB`/`LC_LOAD_WEAK_DYLIB`、以及运行时 `RT-01` `dyld` 镜像列表全部与构建期 **Golden Manifest** 做精确差集比对。即使测试者自己用 TrollStore 安装本检测 App，只要没被 TrollFools 二次注入就**零误报**；一旦被塞入任意第三方插件 dylib，立刻实锤 `critical`！
- **等级**：`critical`。

### TS-06 JIT 激活态异常（`CS_DEBUGGED`）
- **权限层级**：`LowLevel`（`RT-15` `csops(CS_OPS_STATUS)`）
- **检测原理**：检测 `CS_DEBUGGED`（`0x10000000`）位（TrollStore/AltJIT/SideStore/StikDebug 开启 JIT 或调试器附加时置位）。
- **等级**：`strong`~`critical`（排除主动调试基线）。

### TS-07 设备侧 TrollStore 生态探测（URL Scheme + `LSApplicationWorkspace`）
- **权限层级**：`Public` + `LowLevel` + `NonRoot-Limit`
- **检测原理**：
  - 结合 `JB-09`：同时用 `canOpenURL`（精选 `trollstore://`、`trollinstaller://`、`misaka://`、`dirtycow://`、`filza://`）与私有 `LSApplicationWorkspace` 尝试探测 `com.opa334.TrollStore`、`com.opa334.TrollFools`、`com.opa334.TrollInstallerX`、`com.opa334.TrollRestore`、`com.tigisoftware.Filza`、`com.straight-tamago.misaka` 等 Bundle ID（若沙盒放行 `allInstalledApplications` 则全量扫描）。
  - **`apple-magnifier://` 误报红线**：几乎所有未越狱 iPhone/iPad 自带“放大器”均响应此 Scheme，**严禁**单独判异常！
- **无 Root 局限说明**：在严格沙盒下，普通 App 仍无法直接扫描其他 App 容器确认 PersistenceHelper 是否注入了系统 App；若 `LSApplicationWorkspace` 与 `KERN_PROC_ALL` 被拦截，诚实标 `sandboxBlocked`。
- **等级**：`medium`~`strong`（专属 Scheme/Bundle ID）；`info`（`apple-magnifier://` 单独严禁计分）。

---

## 6. 类别五：设备与系统完整性检测（OS-01 ~ OS-11）

### OS-01 SSV（签名系统卷）与挂载完整状态
- **权限层级**：`LowLevel`
- **检测原理**：复用 `JB-05` 核验 `/` 的 `MNT_RDONLY`、`MNT_NOSUID`、`MNT_ROOTFS` 及 APFS 快照名 `com.apple.os.update-*`。
- **等级**：`critical`。

### OS-02 开发者模式（Developer Mode）开启线索
- **权限层级**：`LowLevel` + `NonRoot-Limit`
- **检测原理**：无 Root 无公开开关读取 API；通过以下侧面推断：iOS 16+ 下若载体本身属于开发/Ad-Hoc/个人免费签却能正常运行，说明设备必然开启了 Developer Mode；以及是否伴随 DVT/DeveloperDiskImage 副作用（`isSimulatedBySoftware`、`/Developer/` 镜像、`AUTO-01`）。仅作弱/中上下文信号，不单独判恶。
- **等级**：`weak`~`medium`。

### OS-03 非越狱漏洞篡改与 `libMobileGestalt.dylib`（`MGCopyAnswer`）交叉探测
- **权限层级**：`LowLevel` + `NonRoot-Limit`（默认启用）
- **检测原理**：MacDirtyCow、kfd、SparseRestore、TrollRestore、MisakaX、Nugget 等工具会在非越狱下改写 `MobileGestalt` 缓存。除了硬件-UI 一致性校验外，可直接动态加载私有 `/usr/lib/libMobileGestalt.dylib` 并解析 `MGCopyAnswer`：
  ```c
  #include <dlfcn.h>
  #include <CoreFoundation/CoreFoundation.h>

  typedef CFPropertyListRef (*MGCopyAnswer_t)(CFStringRef question);
  void *h = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_LAZY);
  if (h) {
      MGCopyAnswer_t mg = (MGCopyAnswer_t)dlsym(h, "MGCopyAnswer");
      if (mg) {
          // 常见查询键（沙盒下部分敏感键如序列号/UniqueChipID 会返回 NULL，属正常）:
          // "ProductType", "HWModelStr", "BuildVersion", "ProductVersion",
          // "HardwarePlatform", "DeviceClass", "CPUArchitecture",
          // "HasBaseband", "ModelNumber", "RegionCode", "SigningFuse"
          CFPropertyListRef val = mg(CFSTR("ProductType"));
          if (val) {
              // 与 sysctlbyname("hw.machine") / uname() / 物理规格表交叉比对
              CFRelease(val);
          }
      }
  }
  ```
- **补充检查**：
  - 尝试 `open("/private/var/mobile/Library/Caches/com.apple.MobileGestalt.plist", O_RDONLY)`（正常沙盒应 `EPERM`/`ENOENT`，若意外可读则直接解析 `CacheExtra` 并报警！）。
  - 对比 `MGCopyAnswer` 返回值与 `hw.machine`、`safeAreaInsets`、Metal GPU、刷新率、Apple Intelligence/地区属性是否矛盾。
- **等级**：`medium`~`strong`（出现跨源矛盾或 `MobileGestalt.plist` 意外可读升 `critical`）。

### OS-04 沙盒边界松动探测
- **权限层级**：`LowLevel`
- **检测原理**：对严格沙盒下必返回 `EPERM` 的受保护资源执行**只开不读**探测（打开成功立即 `close`/`closedir`，绝不读取或保存隐私内容）：
  - `/private/var/mobile/Library/AddressBook/AddressBook.sqlitedb`
  - `/private/var/mobile/Library/SMS/sms.db`
  - `/private/var/mobile/Library/CallHistoryDB/CallHistory.storedata`
  - `/private/var/mobile/Library/Safari/Bookmarks.db`
  - `/private/var/root`
  - `/private/var/mobile/Containers/Data/Application/`（`opendir`）
- **注意点**：排除自身被测试者主动赋予 `no-sandbox` 私有权限的情形（由 `TS-04` 联动标注），否则任意一项打开成功即实锤沙盒失效！
- **等级**：`critical`。

### OS-05 自定义 Root CA 证书与 TLS 信任链异常检测
- **权限层级**：`Public`（可选配合 `Opt-Server` 受控测试端点）
- **检测原理**：
  1. 在 HTTPS 连接 `URLSessionDelegate` 中调用 `SecTrustEvaluateWithError`、`SecTrustCopyCertificateChain`（iOS 15+）：检查证书链 Issuer/Subject 是否含抓包工具 CA（`Charles`、`Proxyman`、`mitmproxy`、`Fiddler`、`PortSwigger`、`Burp`、`Reqable`、`Surge`、`Quantumult`、`Shadowrocket`、`Thor`、`Stream`、`AdGuard`）。
  2. 对自有服务端执行 SPKI 公钥 Pinning（保留主+备双 Pin），并用 `SecTrustSetAnchorCertificatesOnly(trust, true)` 区分系统锚点与用户信任 CA。
  3. **负向 TLS 自测（反 SSL Kill Switch）**：对故意无效/自签/过期的本地或受控测试证书执行 `SecTrustEvaluateWithError`，如果竟然返回 `true`，直接确证 TLS 校验被 Hook 绕过！
- **等级**：`critical`（SSL 校验失效）/ `strong`（非预期抓包 CA）。

### OS-06 MDM / 监督模式 / 全局描述文件线索
- **权限层级**：`Public` + `NonRoot-Limit`
- **检测原理**：读取 `UserDefaults.standard.dictionary(forKey: "com.apple.configuration.managed")`；结合企业签、全局代理（`NET-01`）、活跃 VPN（`NET-03`）、自定义 CA（`OS-05`）综合推断。企业配发机正常，仅作 `weak`~`medium` 上下文。
- **等级**：`weak`~`medium`。

### OS-07 系统时间与 `kern.boottime` / 单调时钟一致性检测
- **权限层级**：`Public` + `LowLevel`（可选 `Opt-Server` NTP/校时）
- **检测原理**：
  1. 若配置了服务端/NTP：计算扣除 RTT/2 后的 `|local - server|` 时间漂移。
  2. 离线也可完成的高精度校验：
     - 读取 `sysctl(CTL_KERN, KERN_BOOTTIME)` 得到 `boottime`。
     - 读取 `clock_gettime_nsec_np(CLOCK_UPTIME_RAW)`（对应 `mach_absolute_time()`，**休眠时不递增**）和 `clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)`（对应 `mach_continuous_time()`，**休眠时继续递增**；注意 Darwin 无 Linux 的 `CLOCK_BOOTTIME` 常量）。
     - 在**前台持续活跃、未触发 `willResignActive` 休眠**的窗口内周期采样 `Δwall` 与 `Δmono`：正常设备 `Δwall / Δmono ≈ 1.0`；若出现时间加速/减速挂或改机工具动态篡改时钟，比例明显偏离 `1.0`（如 `< 0.95` 或 `> 1.05`），或 `boottime` 无重启却突然跳变！
  3. 监听 `UIApplication.significantTimeChangeNotification` / `NSSystemClockDidChange`。
- **等级**：`strong`（时钟比例失衡）/ `medium`（时间大幅偏差）。

### OS-08 区域 / 语言 / 时区 / SIM / IP / GPS 多方一致性校验
- **权限层级**：`Public`（定位项 `Public+Perm`，IP 项 `Opt-Server`）
- **检测原理**：交叉对比 `TimeZone.current.identifier`、`Locale.current.region?.identifier`（iOS 15 用 `regionCode`）、`Locale.preferredLanguages`、蜂窝可用属性、可选出口 IP 归属地与 GPS 反向地理编码。跨境旅行/合法 VPN 均会触发，仅作 `weak`~`medium`。
- **等级**：`weak`~`medium`。

### OS-09 克隆机 / 备份迁移 / 设备指纹漂移检测
- **权限层级**：`Public` + `Opt-Server`
- **检测原理**：组合 `IDFV`、`Keychain ThisDeviceOnly` 自生成 UUID、硬件微特征及（可选）App Attest `keyId`/`signCount`：多设备高并发复用相同 `ThisDeviceOnly` 凭证或 `signCount` 回退表明克隆机；同物理机频繁变 `IDFV`/机型/分辨率但底层硬件特征不变表明改机工具。离线单机可保留本地历史快照对比重启前后的异常字段跳变！
- **等级**：`strong`~`critical`。

### OS-10 外部配件 / USB 连接与机房长期状态特征
- **权限层级**：`Public`
- **检测原理**：`EAAccessoryManager.shared().connectedAccessories` 排查可疑 MFi 采集/外置 GPS/自动化配件；配合长时间满电、恒温、恒定亮度与方向构建机房托管画像。
- **等级**：`weak`（明确匹配外置 GPS/采集器升 `medium`）。

### OS-11 自身崩溃模式与异常退出记录（MetricKit）
- **权限层级**：`Public` + `NonRoot-Limit`
- **检测原理**：无 Root 不可读系统 `panic-full` 或其他 App `JetsamEvent`；通过自身集成 `MXMetricManager` 监控检测流程中的异常 `SIGTRAP`/`SIGILL`/`SIGBUS` 与 watchdog 强杀频次。
- **等级**：`weak`~`medium`。

---

## 7. 类别六：网络与代理环境检测（NET-01 ~ NET-10）

### NET-01 系统 HTTP/HTTPS/SOCKS/PAC 代理与环境变量检测
- **权限层级**：`Public`
- **检测原理**：
  ```swift
  import CFNetwork

  func detectSystemProxy(for targetURL: URL) -> [String: Any]? {
      guard let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] else {
          return nil
      }
      // 1. 针对目标域名实测 PAC 分流与代理类型
      if let proxies = CFNetworkCopyProxiesForURL(targetURL as CFURL, settings as CFDictionary)
          .takeRetainedValue() as? [[String: Any]] {
          for p in proxies {
              if let type = p[kCFProxyTypeKey as String] as? String,
                 type != (kCFProxyTypeNone as String) {
                  return ["resolvedProxy": p]
              }
          }
      }
      // 2. 检查顶层及 __SCOPED__ 下 HTTPEnable/HTTPSEnable/ProxyAutoConfigEnable/SOCKSEnable
      let keys = ["HTTPEnable", "HTTPSEnable", "ProxyAutoConfigEnable", "SOCKSEnable"]
      for k in keys where (settings[k] as? Int) == 1 { return settings }
      if let scoped = settings["__SCOPED__"] as? [String: [String: Any]] {
          for (iface, s) in scoped {
              for k in keys where (s[k] as? Int) == 1 { return ["iface": iface, "settings": s] }
          }
      }
      return nil
  }
  ```
  同时检查环境变量 `http_proxy`、`https_proxy`、`HTTP_PROXY`、`HTTPS_PROXY`、`all_proxy`、`ALL_PROXY`。
- **等级**：`medium`（单独）/ `strong`（指向本地回环抓包端口或叠加 MITM）。

### NET-02 抓包 MITM 与连接指标校验
- **权限层级**：`Public` + `Opt-Server`
- **检测原理**：结合 `OS-05` 的 Pinning 与负向证书自测；采集 `URLSessionTaskTransactionMetrics` 检查 `negotiatedTLSProtocolVersion`（防 TLS 1.0/1.1 降级）、`isProxyConnection`、`networkProtocolName`（ALPN）与 `remoteAddress`（访问公网域名却连向 `127.0.0.1`、私有内网或 `198.18.0.0/15` FakeIP 段直接实锤本地/TUN 代理）。
- **等级**：`strong`~`critical`。

### NET-03 VPN 与虚拟网卡智能识别（防系统 `utun` 误报）
- **权限层级**：`Public` + `LowLevel`（`getifaddrs` + `__SCOPED__`）
- **检测原理**：遍历 `getifaddrs()` 中带 `IFF_UP | IFF_RUNNING` 且非 `IFF_LOOPBACK` 的 `tap`/`tun`/`ppp`/`ipsec`/`wg`/`utun` 接口。
  - **关键防误报**：正常 iOS 系统自身就创建多个 `utun0`/`utun1`/`utun2`（APNs、iCloud Private Relay、Wi-Fi Calling 等）。仅当该 `utun*` **同时出现在 `__SCOPED__` 且拥有可路由单播 IP（排除纯 `fe80::` 链路本地）**，或 `URLSessionTaskTransactionMetrics.localAddress` 实际从该隧道发包，或 `NWPathMonitor` 显示 `usesInterfaceType(.other)` 时才计分。
- **等级**：`weak`~`medium`（合法 VPN/Private Relay 存在，严禁单判封禁）。

### NET-04 DNS 解析、FakeIP 与 `/etc/hosts` 异常
- **权限层级**：`Public` + `LowLevel`（可选 `Opt-Server` DoH 对比）
- **检测原理**：`getaddrinfo` 解析公网探测域名，检查是否落入 `198.18.0.0/15`（FakeIP/TUN 代理特征）、`127.0.0.0/8`、`0.0.0.0`、`::1` 或非预期私有段；可选与 DoH（HTTPS DNS）解析结果对比识别本地 DNS 劫持；同步联动 `JB-11` `/etc/hosts`。
- **等级**：`medium`（FakeIP）/ `strong`（`127.0.0.1` 或劫持业务域名）。

### NET-05 出口 IP 风险画像（可选服务端）
- **权限层级**：`Opt-Server`
- **检测原理**：服务端解析真实源 IP（防 `X-Forwarded-For` 伪造），检查 IDC/VPS/云厂商 ASN、已知住宅/公共代理池、Tor、秒拨/跨洲瞬移。单独标记 iCloud Private Relay 出口池与蜂窝 CGNAT 降低误报。
- **等级**：`medium`~`strong`。

### NET-06 TCP/IP、TLS（JA3/JA4）与 HTTP/2 协议栈指纹（可选服务端）
- **权限层级**：`Opt-Server`
- **检测原理**：服务端被动核对 TTL/Window/MSS/TCP Options（OS 指纹）、JA3/JA4（识别原生 `URLSession`/`libboringssl` vs `mitmproxy`/Python/Go/curl）、HTTP/2 `SETTINGS`/伪头顺序以及请求头 `User-Agent` 自洽性。
- **等级**：`strong`~`critical`。

### NET-07 本地回环重定向、USB 共享网络接口
- **权限层级**：`Public` + `LowLevel`
- **检测原理**：检查 `getifaddrs()` 中活跃 `bridge*` / 异常 `en*`（排除 iPad 合法有线扩展坞误报），叠加 `metrics.remoteAddress` 将公网流量导向本地/局域网代理端口。
- **等级**：`weak`~`strong`。

### NET-08 对抗性屏蔽上报 / 离线欺骗 / 请求重放
- **权限层级**：`Public` + `Opt-Server`
- **检测原理**：有服务端时将风控状态摘要与业务 API 强绑定（防仅屏蔽风控域名），每次请求附带 `timestamp` + 一次性 `nonce` + 硬件私钥/App Attest 签名防重放；对比“业务通畅但校时/Attest 持续 reset”识别选择性屏蔽。
- **等级**：`strong`~`critical`。

### NET-09 网络类型状态与实际接口矛盾
- **权限层级**：`Public`
- **检测原理**：多次采样比对 `NWPathMonitor` 的 `usesInterfaceType` 与 `getifaddrs` 活跃接口及 `metrics.interfaceName` 是否矛盾（排除切换瞬间）。
- **等级**：`medium`。

### NET-10 脱机协议脚本绕过 App（可选服务端兜底）
- **权限层级**：`Opt-Server` + `Opt-Ent`
- **检测原理**：通过服务端强制校验 App Attest 请求体签名、`NET-06` 指纹与前序交互状态机凭证，阻断脱离真实 iOS App 的纯脚本请求。
- **等级**：`critical`。

---

## 8. 类别七：虚拟化与伪造环境检测（VM-01 ~ VM-13）

### VM-01 Xcode iOS Simulator 检测
- **权限层级**：`Public` + `LowLevel`
- **检测原理**：除 `targetEnvironment(simulator)` 编译宏外，运行时检查 `SIMULATOR_DEVICE_NAME`、`SIMULATOR_ROOT`、`SIMULATOR_RUNTIME_VERSION`、`SIMULATOR_UDID`、`SIMULATOR_HOST_HOME` 环境变量、`/CoreSimulator/` 路径、`x86_64`/`i386` 架构以及缺少真机 SEP/基带/传感器。
- **等级**：`critical`。

### VM-02 iOS App on Mac / Mac Catalyst 检测
- **权限层级**：`Public`
- **检测原理**：`ProcessInfo.processInfo.isiOSAppOnMac`、`isMacCatalystApp`，以及 `sysctlbyname("hw.model")` 出现 `Mac*` 型号。按测试策略决定作为标签（`info`）还是异常（`strong`）。
- **等级**：`info`~`strong`。

### VM-03 虚拟机 / Hypervisor 平台检测（Corellium / QEMU / UTM / Virtualization.framework）
- **权限层级**：`LowLevel` + `Public`
- **检测原理**：
  1. `sysctlbyname("kern.hv_vmm_present")`：存在且返回 `1` 直接实锤 Hypervisor。
  2. 联动 `HW-06`（`IOKit`）/`HW-10`（`uname`/`kern.version`）搜 `virtio`、`qemu`、`corellium`、`paravirt`、`hypervisor`、`vma2`、`apple,virtualization`；若沙盒未屏蔽网卡 MAC 读取到 QEMU 默认前缀 `52:54:00` 同样实锤。
  3. 计时抖动探测：多轮循环采集 `cntvct_el0`/`mach_absolute_time` P99/P50 尾延迟与跨核单调性（仅作 `medium` 叠加）。
  4. 联动 `HW-02`（SEP）、`HW-04`（`24 MHz` / `MIDR_EL1`）、`HW-07`（Metal）、`VM-10`（传感器零噪声）。
- **等级**：`critical`（`hv_vmm_present == 1` 或平台节点命中）/ `medium`（单独计时）。

### VM-04 云真机 / 真机矩阵农场画像
- **权限层级**：`Public+Perm` + `Opt-Server`
- **检测原理**：多维度联合：长期满电恒温恒姿态（`OS-10`）+ 固定坐标无移动 + 录屏/采集卡多屏（`AUTO-04`）+ WDA 端口（`AUTO-01`）+ 触控-运动传感器脱耦（`AUTO-08`）+ （可选）服务端机房 IP 与矩阵图谱。
- **等级**：`medium`~`strong`（多维并发升 `critical`）。

### VM-05 定位模拟官方标志检测（`CLLocationSourceInformation`）
- **权限层级**：`Public+Perm`（定位 + 精确位置）
- **检测原理**：iOS 15+ 检查 `location.sourceInformation?.isSimulatedBySoftware`（软件/GPX/DVT/libimobiledevice 模拟定位）与 `isProducedByAccessory`（外置蓝牙/Lightning GPS）。联动 `RT-06` 校验 `CLLocation`/`CLLocationManager` 未遭 swizzle。
- **等级**：`critical`（`isSimulatedBySoftware`）/ `medium`（`isProducedByAccessory`，排除车载合法场景）。

### VM-06 定位运动学与多源物理矛盾检测
- **权限层级**：`Public+Perm`（IP 交叉项 `Opt-Server`）
- **检测原理**：检测相邻点瞬移/超物理速度；`horizontalAccuracy`/`verticalAccuracy` 长期为固定整数值或异常负值；`altitude` 恒 `0.0`；完全静止零漂移或完美直线匀速移动；与 `CMAltimeter` 气压相对海拔变化、`CoreMotion` 运动状态、时区/IP 严重不符；`location.timestamp` 冻结或倒流。
- **等级**：`strong`（复合矛盾；避免因隧道/航班单点跳变误报）。

### VM-07 设备指纹伪造 / 改机工具多通道交叉对账
- **权限层级**：`Public` + `LowLevel`（历史漂移 `Opt-Server`）
- **检测原理**：横向对比 `UIDevice`、`sysctlbyname`、`uname()`、裸 `SYS_sysctl`、`MGCopyAnswer`（`OS-03`）、`WKWebView navigator.userAgent`、`HW-03` 物理规格、`HW-07` Metal GPU、`HW-08` 屏幕规格、`IDFV` 与本地持久化快照（检测每次重启机型/IDFV 跳变）。任意两层相互矛盾即确证改机！
- **等级**：`critical`。

### VM-08 虚拟摄像头、视频注入、翻拍与深度一致性检测
- **权限层级**：`Public+Perm`（相机权限）
- **检测原理**：检查 `AVCaptureDevice` 列表与机型匹配；监测 `CMSampleBuffer` 帧时间戳抖动、黑帧/静态帧/周期性循环视频哈希重复；检测自然曝光/对焦/感光噪点响应；TrueDepth/LiDAR 机型叠加 `AVCaptureDepthDataOutput` 核验 3D 曲面景深防平面翻拍；校验相机 delegate 未被 swizzle（`RT-06`）；有后端时可加屏幕彩光主动反射活体与 AI 伪造识别。
- **等级**：`strong`~`critical`。

### VM-09 麦克风音频注入、静音与重放检测
- **权限层级**：`Public+Perm`（麦克风权限）
- **检测原理**：核查 `AVAudioSession.currentRoute.inputs`（白名单放行蓝牙/AirPods/CarPlay 等合法外设）；检测数字绝对零底噪、频谱硬截断、相位/回声异常与多次采样哈希重复（重放）。
- **等级**：`medium`~`strong`。

### VM-10 `CoreMotion` 传感器伪造与 MEMS 热噪声校验
- **权限层级**：`Public`（原始加速度/陀螺仪/磁力计无需弹窗）
- **检测原理**：
  1. 静止时加速度模长应接近 `1.0 g`（约 `0.90 ~ 1.10 g`）；长期 `(0,0,0)` 或精确整数异常。
  2. 1~2 秒（50~100Hz）采样标准差 `σ`：真机 MEMS 即使静放也有极微小非零热噪声；绝对 `σ == 0`、连续多帧完全相同浮点数或完美正弦波形直接异常。
  3. 核对 `deviceMotion.gravity` 与 `UIDevice.current.orientation` 自洽。
  4. 核对磁场总强度（常规地球磁场约 `20 ~ 70 µT`，长期精确为 `0` 异常）。
- **等级**：`strong`（绝对零值/零噪声）/ `medium`（其他异常）。

### VM-11 生物识别（Face ID / Touch ID）与 SEP 强联动防 Hook
- **权限层级**：`Public+Perm`（`NSFaceIDUsageDescription`）
- **检测原理**：绝不单独信任 `LAContext.evaluatePolicy` 的布尔回调。创建绑定 `.privateKeyUsage` + `.biometryCurrentSet` 的 Secure Enclave 私钥，认证时直接用 `SecKeyCreateSignature` 对随机 nonce 签名并用对应公钥验签；布尔声称成功而硬件签名失败直接实锤 Hook！
- **等级**：`critical`。

### VM-12 时间、视口与归因参数伪造
- **权限层级**：`Public`（归因验签 `Opt-Server`）
- **检测原理**：复用 `OS-07`/`HW-08`；注意未授 ATT 权限时 `IDFA` 全零属于正常隐私保护，不得误判。
- **等级**：`medium`。

### VM-13 `WKWebView` / JS 环境与原生端一致性校验
- **权限层级**：`Public`
- **检测原理**：注入只读 JS 探针回传 `navigator.platform`、`userAgent`、`maxTouchPoints`、`screen`、`devicePixelRatio`、`WebGL UNMASKED_RENDERER_WEBGL`、`Intl.DateTimeFormat().resolvedOptions().timeZone`、`navigator.webdriver`，并校验 `fetch`/`XMLHttpRequest`/关键原型方法 `toString()` 是否仍含 `[native code]`（防脚本钩子）。注意兼容 iPadOS 桌面模式默认 Macintosh UA！
- **等级**：`strong`（JS 内建函数篡改或矛盾）/ `medium`（UA 差异）。

---

## 9. 类别八：自动化与行为异常检测（AUTO-01 ~ AUTO-11）

### AUTO-01 UI 自动化框架检测（XCUITest / WDA / Appium / DVT）
- **权限层级**：`Public` + `LowLevel`
- **检测原理**：环境变量（`_XCT_*`、`XCTestConfigurationFilePath`、`XCTestSessionIdentifier`、`USE_PORT`、`MJPEG_SERVER_PORT`）；镜像/类名（`XCTest.framework`、`XCTAutomationSupport`、`libXCTestBundleInject.dylib`、`WebDriverAgentLib`、`EarlGrey`、`Detox`）；`JB-08` 本地端口（`8100`/`8200`/`9100`）；`getppid()` 异常。
- **等级**：`critical`（注入自身进程）/ `strong`（确认外部 WDA 端口）。

### AUTO-02 辅助功能与快捷指令滥用（严格防误报）
- **权限层级**：`Public`
- **检测原理**：采集 `isSwitchControlRunning`、`isAssistiveTouchRunning`、`isVoiceOverRunning`、`isGuidedAccessEnabled`。**属于正常无障碍与日常便利功能，严禁单判异常**，仅作上下文叠加特征。
- **等级**：`info`~`weak`。

### AUTO-03 物理机械点击器 / 外部 HID 外设线索
- **权限层级**：`Public` + `Public+Perm`（蓝牙可选）
- **检测原理**：检查 `UITouch.type`（`.direct` vs `.indirectPointer` vs `.pencil`）、`GCMouse.mice()` / `GCKeyboard.coalesced` / `GCController.controllers()` 连接态，结合 `AUTO-06`/`AUTO-07`/`AUTO-08` 区分 iPad 正常外接键鼠与手机端 HID 自动化脚本/机械连点器。
- **等级**：`weak`（仅外设连接）/ `strong`（叠加低熵等周期与无微震）。

### AUTO-04 录屏、AirPlay 投屏、采集卡与外接显示器检测
- **权限层级**：`Public`
- **检测原理**：`UIScreen.main.isCaptured` + `windowScene.traitCollection.sceneCaptureState`（iOS 17+）、`UIScreen.screens.count > 1`、以及高频 `UIApplication.userDidTakeScreenshotNotification` 监听。正常共享/投屏也会触发，仅在叠加 CV 周期点击时升权重。
- **等级**：`weak`（单独）/ `strong`（叠加周期 CV 特征）。

### AUTO-05 远程控制与 VNC 特征（TrollVNC / Veency / 远控 App）
- **权限层级**：`LowLevel` + `Public`
- **检测原理**：叠加 `5900`/`5901` 端口确认、投屏态、`UITouch` 异常半径/时序及 `JB-09`（`LSApplicationWorkspace`/Scheme）生态特征。
- **等级**：`medium`~`strong`。

### AUTO-06 `UITouch` 触控物理特征异常检测
- **权限层级**：`Public`（在 `UIWindow.sendEvent(_:)` 脱敏采样，跳过密码键盘逐键坐标！）
- **检测原理**：采集 `majorRadius` / `majorRadiusTolerance`（正常约 `10~35 pt` 且按压有波动；恒定 `0.0` 或极低方差高度异常）、`force`（**先判 `maximumPossibleForce > 0` 再启用，避开现代 Haptic Touch 机型误报！**）、相位完整性（跳过 `began`、瞬移无 `moved`）、触摸持续时长（精确 `0ms` 或连续完全相等）、多指同步误差（精确 `0.000ms`）与 `type`。
- **等级**：`strong`。

### AUTO-07 点击坐标离散度与滑动轨迹熵分析
- **权限层级**：`Public`
- **检测原理**：积累足够样本窗口（如 `K >= 10`）后计算：同区域点击 `(Δx, Δy)` 方差（硬编码坐标近零）；滑动直线拟合残差、曲率熵、起停加减速/惯性/过冲特征；触控帧采样间隔 `Δt` 是否偏离 60Hz（16.67ms）/ 120Hz（8.33ms）自然抖动而呈精确程序周期。
- **等级**：`strong`。

### AUTO-08 触控与 `CoreMotion` 微震耦合检测
- **权限层级**：`Public`
- **检测原理**：前台开启 50~100Hz 加速度计/陀螺仪环形缓冲区，对每次 `UITouch.began` 比较 `[t0-100ms, t0-10ms]` 与 `[t0, t0+80ms]` 脉冲幅值/方差比 `R`，与随机非点击时刻对比。连续 ≥ 15 次有效点击完全脱耦说明无真实物理接触（软件注入/云真机远控），但须排除桌面支架轻触场景。
- **等级**：`medium`（单独）/ `critical`（叠加 `AUTO-06`/`AUTO-07`）。

### AUTO-09 操作时序与生理阈值异常
- **权限层级**：`Public`（作息/频次 `Opt-Server`）
- **检测原理**：相邻操作间隔变异系数 `CV = σ / μ` 与自相关熵、页面渲染到复杂确认 `< 120ms` 生理极限、抽象击键间隔（不记录文字内容！）、（可选服务端）7×24 小时无休止活跃与页面停留方差异常。
- **等级**：`strong`。

### AUTO-10 输入方式与业务路径异常
- **权限层级**：`Public` + `Opt-Server`
- **检测原理**：全程剪贴板批灌无键盘事件（需区分密码管理器自动填充）、后台/不可见/遮挡态仍触发 UI 事件、冷启动跳过前置引导直达核心接口、短时轮换大量账号。
- **等级**：`medium`~`strong`（后台触发 UI 或越过前置状态机升 `critical`）。

### AUTO-11 环境姿态与亮度长期死板特征
- **权限层级**：`Public` + `Opt-Server`
- **检测原理**：长周期内亮度、方向、重力矢量几乎恒定不变，辅助识别云手机/真机矩阵。
- **等级**：`weak`。

---

## 10. 类别九：检测器自身安全与反绕过（SELF-01 ~ SELF-07）

### SELF-01 检测核心函数自校验与金丝雀测试（Canary）
- **权限层级**：`LowLevel`
- **检测原理**：自身检测函数执行 `dladdr`、`RT-03` 入口指令核对、`RT-04` `__TEXT` 哈希；同时运行金丝雀正负样本：
  - 绝对不存在随机路径 `/tmp/__never_exists_<uuid>` 经 `access`/`stat`/`svc` 必须返回 `-1` 且 `errno == ENOENT`。
  - 负向无效证书经 `SecTrustEvaluateWithError` 必须返回失败。
  - `ObjC`、`C`、`raw svc #0x80` 三通道结果必须严格一致。
- **等级**：`critical`。

### SELF-02 多层交叉矛盾自动告警
- **权限层级**：`Public` + `LowLevel`（联网项 `Opt-Server`）
- **检测原理**：固化断言对（Assert Pairs）：
  - `FileManager` vs `stat` vs `raw_svc_access`
  - `sysctlbyname("hw.machine")` vs `uname().machine` vs `SYS_sysctl` vs `MGCopyAnswer("ProductType")`
  - `disk CodeDirectory CDHash` vs `csops(CS_OPS_CDHASH)`
  - `_dyld_*` vs `TASK_DYLD_INFO` vs `vm_region_recurse_64`
  - `UIDevice.systemVersion` vs `kern.osversion` vs `MGCopyAnswer("BuildVersion")` vs `WKWebView UA`
  - 内存 `__TEXT,__text` SHA-256 vs 磁盘 `__TEXT,__text` SHA-256 vs Golden Manifest
  - （可选）端侧“无代理/原生 iOS” vs 服务端 TCP/JA3/JA4/HTTP2 指纹
- **等级**：`critical`。

### SELF-03 报告完整性签名与服务端 Challenge-Response（可选增强）
- **权限层级**：`Public` + `Opt-Ent` + `Opt-Server`
- **检测原理**：接后端时用 `nonce + timestamp + payloadHash` 通过 App Attest `generateAssertion` 或 Secure Enclave 硬件私钥签名并加密传输；单机模式同样可对导出报告做 SEP 本地签名以防导出文件被手动修改。
- **等级**：`critical`。

### SELF-04 检测执行链位图完整性
- **权限层级**：`Public` + `LowLevel`
- **检测原理**：每个检测项分配唯一 ID 与完成位图，并记录 `durationUs`；缺失必选检测项或耗时反常为 `0`（疑似被 stub 跳过）直接标 `critical`。
- **等级**：`critical`。

### SELF-05 静态篡改与逆向抵抗工程规范
- **权限层级**：构建期工程实践
- **要点**：
  - 敏感路径、sysctl 键名、黑名单、私有类/方法名（如 `LSApplicationWorkspace`、`MGCopyAnswer`）全部做**编译期异或混淆**，运行时栈上解密并用后 `memset_s` 清零。
  - 核心检测函数用 `static inline` C 函数实现，避免暴露 `isJailbroken`、`checkTrollStore` 等直观 ObjC 选择子。
  - 覆盖冷启动、回前台、定时/手动触发及敏感操作前随机延迟多轮复检，防止启动后延迟附加 Frida。
  - 切勿用单个 `Bool isSafe` 函数汇总最终结果，输出带明细与签名的证据向量。

### SELF-06 禁止 Fail-Open 静默清零
- **权限层级**：`Public` + `LowLevel`
- **检测原理**：严禁在异常/权限拒绝/沙盒拦截/网络失败分支默许返回 `clean`；严格使用 `CheckStatus` 区分 `clean` / `hit` / `carrierNote` / `sandboxBlocked` / `skippedPermission` / `skippedEntitlement` / `skippedOffline` / `errorAPI`。
- **等级**：防护基线。

### SELF-07 规则基线热更新（可选服务端）
- **权限层级**：`Opt-Server`
- **检测原理**：新机型物理规格表、新 iOS/Darwin 映射、新越狱/TrollStore/`UniXNU`/`Hackios` 特征与 JA3/JA4 指纹库支持 Ed25519/ECDSA 签名规则包更新，降低重打 `.ipa` 频率。
- **等级**：防护基线。

---

## 11. 无 Root 用户态绝对盲区与替代补偿清单

即使完全不考虑 App Store 审核、用户态权限全给，以下能力仍受 **iOS 内核 / Seatbelt 沙盒 / ARM64 EL0 隔离** 硬限制而无法直接完成：

| 不可直接完成项 | 无 Root 硬限制原因 | 用户态替代/补偿方案 |
| :--- | :--- | :--- |
| 无条件列举 `/var/containers/Bundle/Application/` 全部 App | Seatbelt 禁止列目录 | `canOpenURL`（受 `lsd` 50 条硬限制）+ 私有 `LSApplicationWorkspace` 尝试（沙盒放行即全量收获） |
| 读内核内存 / 校验内核代码段 / PPL / SPTM / KTRR | EL0 隔离，无内核访问权 | `HW-01`（可选 App Attest）+ `HW-02`（SEP）+ `HW-03/04/05/06/07/10` 多维物理交叉 |
| 无保护执行 `mrs MIDR_EL1` 等 EL1 寄存器指令 | 正常真机触发 `SIGILL` | 用 `sigsetjmp`/`SIGILL` 保护反常可读探针 + `CNTFRQ_EL0`/`24MHz`/`hw.optional.*`/`Metal`/规格表 |
| 执行 `task_for_pid` 扫描其他进程内存 | 缺少内核与平台特权 | 聚焦自身进程内存、镜像、线程、异常端口、硬件断点全面审计（`RT-01`~`RT-15`） |
| 读取 `/private/var/root`、`panic-full`、系统 `MobileGestalt.plist`、`Syscfg` | 沙盒与属主权限隔离 | `OS-03`（`MGCopyAnswer` 可读项 + 硬件-UI 交叉）+ `OS-04` 反向探测沙盒是否意外松动 |
| 直接获取真实 Wi-Fi/BT MAC、IMEI、序列号、IMSI | 系统隐私隔离 | `IDFV` + `ThisDeviceOnly` Keychain + 硬件微指纹 +（可选）App Attest `keyId` |
| 直接读系统级 Developer Mode 开关或全部 MDM 描述文件 | 无公开且沙盒未暴露 API | `OS-02`/`OS-06` 通过载体签名类型、Managed App Config、DVT/CA/代理副作用推断 |
| 直接扫描系统 App 是否被注入 PersistenceHelper | 跨容器与系统分区隔离 | `TS-01`~`TS-06` 严格监控自身载体与 Golden Manifest + `TS-07` 生态探测 |
| 端侧直接识别路由器/旁路由级透明代理 | 流量出网卡后才被劫持 | `OS-05` SPKI Pinning + 负向证书自测 +（可选）`NET-06` 服务端 TCP/JA3/H2 指纹 |
| 识别完全不经 App 的脱机协议脚本 | 无 iOS 端侧执行过程 | `NET-10` 服务端 App Attest 请求签名 + 协议栈指纹 + 行为状态机 |

---

## 12. 全量检测项速查总表

| ID | 异常项 | 核心方法 | 层级 | 误报风险 | 建议等级 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| JB-01 | Rootful/Rootless 越狱路径 | `stat`/`lstat`/`access` + `svc #0x80` | LowLevel | 低（防残留 plist） | strong~critical |
| JB-02 | RootHide 随机 `jbroot` | 环境变量/镜像/`realpath` | LowLevel | 极低 | critical |
| JB-03 | 系统符号链接异常 | `lstat` + `readlink` + `svc` | LowLevel | 低 | strong |
| JB-04 | 沙盒逃逸写入 | 沙盒外创建并立即 `unlink` | LowLevel | 极低（排除自测 `no-sandbox`） | critical |
| JB-05 | 挂载表/快照异常 | `getfsstat`/`statfs` (`MNT_RDONLY`, snapshot) | LowLevel | 低（排除模拟器/Mac） | critical |
| JB-06 | 异常环境变量 | 遍历 `environ` | LowLevel | 低（排除调试态） | strong~critical |
| JB-07 | 沙盒进程创建能力 | `fork()` / `posix_spawn()` / `SYS_fork` | LowLevel | 极低（排除模拟器） | critical |
| JB-08 | 本地敏感端口 | `127.0.0.1` connect + Banner/握手 | Public+Perm | 中（需协议确认） | medium~critical |
| JB-09 | 越狱 Scheme + 私有应用枚举 | `canOpenURL`(≤50) + `LSApplicationWorkspace` | Public / LowLevel | 低（`ssh://` 弱） | medium~critical |
| JB-10 | 越狱框架镜像/符号 | dyld 关键字 + `dlsym` | LowLevel | 极低 | critical |
| JB-11 | `/etc/hosts` 与系统文件篡改 | 内容比对与异常可读检测 | LowLevel | 低 | strong~critical |
| JB-12 | 进程列表与 Mach 服务 | `KERN_PROC_ALL` + `bootstrap_look_up` | LowLevel / NonRoot-Limit | 低（被拒正常） | strong~critical |
| HW-01 | App Attest 硬件信任根 | `DCAppAttestService` + 服务端验签 | Opt-Ent+Opt-Server | 低（无 Ent 则跳过） | critical |
| HW-02 | Secure Enclave 密钥能力 | `kSecAttrTokenIDSecureEnclave` 签名与时延 | Public | 低（解锁前台） | strong~critical |
| HW-03 | 型号↔物理规格矩阵 | `hw.machine`/RAM/核数/128B cacheline/16KB 页 | Public / LowLevel | 低 | critical |
| HW-04 | `24MHz`、`MIDR_EL1` 与指令集 | `CNTFRQ_EL0`/`SIGILL` 探针/`hw.optional.*` | LowLevel | 极低（排除模拟器） | critical |
| HW-05 | `kern.bootargs` 异常暴露 | `sysctlbyname("kern.bootargs")` | LowLevel / NonRoot-Limit | 极低（被拒正常） | critical |
| HW-06 | `IOKit`/`IORegistry` 节点 | `dlopen("IOKit")` 查非 Apple/移植节点 | LowLevel / NonRoot-Limit | 极低（被拒正常） | strong~critical |
| HW-07 | Metal GPU 名称/特性/Compute | `MTLCreateSystemDefaultDevice` + 计算比对 | Public | 低 | strong~critical |
| HW-08 | 屏幕像素/刷新率/色域/安全区 | `nativeBounds`/`maxFPS`/`P3`/`safeArea` | Public | 中（覆盖 Zoom） | medium~strong |
| HW-09 | 外设与专有传感器生态 | Biometry/Haptics/NFC/Gyro/Altimeter/Camera | Public / Public+Perm | 低 | medium~strong |
| HW-10 | 版本/Build/Darwin 内核映射 | `systemVersion`/`kern.*`/`uname`/`MGCopyAnswer` | Public / LowLevel | 低（支持 Beta 表） | critical |
| HW-11 | 电池与热状态驱动真实性 | `batteryLevel`/`batteryState`/`thermalState` | Public | 高（单次 1.0 正常） | weak~medium |
| HW-12 | Data Protection/Keychain 语义 | `.completeFileProtection` + `ThisDeviceOnly` | Public | 低（前台解锁） | medium~strong |
| HW-13 | 工程机/内部固件特征 | `/AppleInternal`/`DEVELOPMENT`/`SigningFuse` | LowLevel | 极低 | strong~critical |
| HW-14 | 改码/扩容/混刷（补偿） | 容量 SKU 档位 + 历史跳变 | NonRoot-Limit+Opt-Server | 中 | medium |
| RT-01 | `dyld` 镜像白名单双枚举 | `_dyld_*` 与 `TASK_DYLD_INFO` | LowLevel | 低（含 Cryptex） | critical |
| RT-02 | 匿名可执行页/隐藏 Mach-O | `vm_region_recurse_64` (`RWX`/隐藏头) | LowLevel | 中（排除 JSC JIT） | critical |
| RT-03 | 系统函数 `dladdr` 与 trampoline | `dladdr` + 入口指令（兼容 PAC） | LowLevel | 低 | critical |
| RT-04 | `__TEXT` 内存↔磁盘↔基线哈希 | 无 FairPlay 加密直接全量精确对比 | LowLevel | 极低 | critical |
| RT-05 | PLT/GOT / 符号重绑定 | 指针槽位 + `ptrauth_strip` + `dladdr` | LowLevel | 低（放行 stub） | critical |
| RT-06 | ObjC Swizzling / 动态类 | `IMP` 归属、`isa`、`objc_getClassList` | LowLevel | 中（白名单自有 SDK） | strong~critical |
| RT-07 | Swift Vtable / Witness 防篡改 | `final`/C 封装 + 函数指针 `dladdr` | LowLevel | 极低 | critical |
| RT-08 | libc vs ARM64 `svc #0x80` | `access`/`stat64`/`lstat64`/`open`/`getppid`/`sysctl`/`csops`/`fork` | LowLevel | 极低 | critical |
| RT-09 | 调试器附加 `P_TRACED`/`ppid` | `sysctl`/`getppid`/`isatty`（可选 `PT_DENY_ATTACH`） | LowLevel | 极低（非调试态） | strong~critical |
| RT-10 | Mach 异常端口接管 | `task_get_exception_ports` | LowLevel | 中（先于崩溃 SDK） | strong~critical |
| RT-11 | 硬件/软件断点 | `ARM_DEBUG_STATE64` + 内存 vs 磁盘差异 | LowLevel | 极低 | critical |
| RT-12 | 异常线程名/栈/FD | `task_threads`/`backtrace`/`F_GETPATH` | LowLevel | 极低 | critical |
| RT-13 | 执行耗时尖峰（反 Stalker） | 多轮微基准中位数对比 | LowLevel | 中 | medium |
| RT-14 | Mach-O / `LC_CODE_SIGNATURE` | LoadCmd、SuperBlob、CDHash、CMS（忽略 `cryptid=0`） | LowLevel | 极低 | critical / carrierNote |
| RT-15 | `csops` 状态与内核 Entitlements | `SYS_csops` (`STATUS`/`CDHASH`/`ENTITLEMENTS`) | LowLevel | 极低 | critical / carrierNote |
| RT-16 | 重签载体与资源完整性 | `mobileprovision`/Golden Manifest 资源哈希 | Public | 极低 | critical / carrierNote |
| TS-01 | `_TrollStore`/`_TrollStoreLite` | Bundle 父目录标记探测 + `svc` | Public / LowLevel | 极低 | carrierNote / critical |
| TS-02 | 安装类型（`System` vs `User`） | 路径正则 + 私有 `LSApplicationProxy` | LowLevel / NonRoot-Limit | 极低 | carrierNote / critical |
| TS-03 | CoreTrust 异常 CMS 双签特征 | 解析 `BLOBWRAPPER` + `!provision && !receipt` | LowLevel | 低 | carrierNote / critical |
| TS-04 | 非预期高危 Entitlements | 磁盘 + `csops` 双核对私有权限 | LowLevel | 极低 | critical |
| TS-05 | TrollFools 插件注入 | `Frameworks/` + `LC_LOAD_DYLIB` ↔ Golden Manifest | LowLevel / Public | 极低 | critical |
| TS-06 | JIT 激活态 `CS_DEBUGGED` | `csops(CS_OPS_STATUS)` | LowLevel | 极低 | strong~critical |
| TS-07 | TrollStore 生态探测 | Scheme + `LSApplicationWorkspace`（禁单判 magnifier） | Public / LowLevel / NonRoot-Limit | 高（magnifier） | info~strong |
| OS-01 | SSV 与系统挂载完整性 | 复用 `JB-05` | LowLevel | 低 | critical |
| OS-02 | Developer Mode 线索 | 载体签名形态 + DVT/调试副作用 | LowLevel / NonRoot-Limit | 高 | weak~medium |
| OS-03 | 非越狱漏洞与 `MGCopyAnswer` | `libMobileGestalt.dylib` + UI/硬件交叉 + plist 探测 | LowLevel / NonRoot-Limit | 中 | medium~critical |
| OS-04 | 沙盒边界松动 | 只开不读探测系统隐私 DB | LowLevel | 极低 | critical |
| OS-05 | Root CA 与 TLS Pinning | SPKI Pinning + 无效证书负向自测 | Public | 中（企业代理） | strong~critical |
| OS-06 | MDM / 监督 / 描述文件线索 | `com.apple.configuration.managed` + 侧证 | Public / NonRoot-Limit | 高 | weak~medium |
| OS-07 | 时间与 `boottime`/单调时钟 | `CLOCK_UPTIME_RAW` vs `CLOCK_MONOTONIC_RAW` vs `Δwall` | Public / LowLevel / Opt-Server | 低 | medium~strong |
| OS-08 | 区域/时区/语言/IP/GPS 矛盾 | 多源地理属性交叉 | Public / Opt-Server | 高 | weak~medium |
| OS-09 | 克隆机 / 改机指纹漂移 | `ThisDeviceOnly` + 本地/服务端历史快照 | Public / Opt-Server | 低 | strong~critical |
| OS-10 | 外设与机房长期状态 | `EAAccessoryManager` + 长时满电/恒姿态 | Public | 高 | weak~medium |
| OS-11 | 自身异常崩溃/退出模式 | MetricKit 异常诊断 | Public / NonRoot-Limit | 中 | weak~medium |
| NET-01 | 系统代理与 PAC / 环境变量 | `CFNetworkCopyProxiesForURL` + `__SCOPED__` | Public | 中 | medium~strong |
| NET-02 | MITM 与连接指标异常 | `URLSessionTaskTransactionMetrics` + Pinning | Public / Opt-Server | 低 | strong~critical |
| NET-03 | VPN 与 `utun` 智能识别 | `getifaddrs` + `__SCOPED__` + 可路由 IP | Public / LowLevel | 高（系统 `utun`） | weak~medium |
| NET-04 | DNS / FakeIP / hosts 异常 | `getaddrinfo` vs DoH + `198.18.0.0/15` | Public / LowLevel / Opt-Server | 低 | medium~strong |
| NET-05 | 出口 IP 情报画像 | IDC/VPS/代理池/Tor/不可能瞬移 | Opt-Server | 中 | medium~strong |
| NET-06 | TCP/JA3/JA4/HTTP2 指纹 | 服务端被动指纹库 | Opt-Server | 低 | strong~critical |
| NET-07 | 回环重定向与 USB 共享接口 | `bridge*`/异常 `en*` + metrics 地址 | Public / LowLevel | 中 | weak~strong |
| NET-08 | 选择性屏蔽上报/重放 | 业务绑定 nonce + 签名 + 心跳 | Public / Opt-Server | 低 | strong~critical |
| NET-09 | 网络状态与实际接口矛盾 | `NWPathMonitor` vs `metrics.interfaceName` | Public | 中 | medium |
| NET-10 | 脱机协议脚本 | App Attest 请求签名 + 指纹 + 行为凭证 | Opt-Server / Opt-Ent | 极低 | critical |
| VM-01 | Xcode Simulator | 环境变量 + `/CoreSimulator/` + 架构 | Public / LowLevel | 极低 | critical |
| VM-02 | iOS on Mac / Catalyst | `isiOSAppOnMac`/`isMacCatalystApp`/`hw.model` | Public | 按策略决定 | info~strong |
| VM-03 | 虚拟机 / Hypervisor | `kern.hv_vmm_present` + 节点 + MAC + 计时 | LowLevel / Public | 低 | medium~critical |
| VM-04 | 云真机 / 矩阵农场 | 满电/恒姿态/投屏/WDA/IP 多维画像 | Public+Perm / Opt-Server | 中 | medium~strong |
| VM-05 | 定位模拟官方标志 | `CLLocationSourceInformation` (iOS 15+) | Public+Perm | 低 | medium~critical |
| VM-06 | 定位运动学与多源矛盾 | 速度/精度整数恒定/无抖动/气压/Motion | Public+Perm / Opt-Server | 中 | strong |
| VM-07 | 改机指纹多通道不一致 | ObjC/sysctl/uname/svc/MGCopyAnswer/Metal/WebView | Public / LowLevel / Opt-Server | 极低 | critical |
| VM-08 | 虚拟摄像头/换脸/翻拍 | 帧重复/噪声/TrueDepth 深度/主动打光 | Public+Perm | 低 | strong~critical |
| VM-09 | 音频注入/静音/重放 | 输入路由/零底噪/频谱/重复哈希 | Public+Perm | 中 | medium~strong |
| VM-10 | `CoreMotion` 零噪声/假数据 | `1g` 模长/热噪声方差/朝向/磁场 | Public | 低 | medium~strong |
| VM-11 | 生物识别防 Hook | `.biometryCurrentSet` + SEP 挑战签名 | Public+Perm | 极低 | critical |
| VM-12 | 时间/视口/归因伪造 | 复核 `OS-07`/`HW-08` | Public / Opt-Server | 低 | medium |
| VM-13 | `WKWebView` JS 一致性 | `webdriver`/`WebGL`/`screen`/`[native code]` | Public | 低 | medium~strong |
| AUTO-01 | XCUITest / WDA / Appium | 环境变量/镜像/端口 `8100`/`8200`/`9100` | Public / LowLevel | 低 | strong~critical |
| AUTO-02 | 辅助功能与快捷指令 | `isSwitchControl`/`AssistiveTouch`/`VoiceOver` | Public | 极高 | info~weak |
| AUTO-03 | 物理点击器 / HID 外设 | `UITouch.type`/`GCMouse`/`GCKeyboard` | Public / Public+Perm | 高 | weak~strong |
| AUTO-04 | 录屏 / 投屏 / 多屏采集 | `isCaptured`/`sceneCaptureState`/`screens.count` | Public | 高 | weak~strong |
| AUTO-05 | 远程控制 / VNC | `5900` 端口 + 投屏 + 触控特征 | LowLevel / Public | 中 | medium~strong |
| AUTO-06 | `UITouch` 物理特征异常 | `majorRadius`/`force`/相位/duration/多点同步 | Public | 低 | strong |
| AUTO-07 | 坐标离散度与轨迹熵 | 方差/直线残差/速度曲线/帧间隔 | Public | 低 | strong |
| AUTO-08 | 触控-CoreMotion 微震耦合 | 点击前后 80ms 加速度脉冲相关性 | Public | 中 | medium~critical |
| AUTO-09 | 操作时序与生理阈值 | `CV`/反应下限/打字节奏/作息 | Public / Opt-Server | 低 | strong |
| AUTO-10 | 输入方式与业务路径 | 剪贴板批灌/后台触发 UI/跳前置/轮号 | Public / Opt-Server | 中 | medium~critical |
| AUTO-11 | 姿态/亮度长期死板 | 亮度/方向/重力长期静止 | Public / Opt-Server | 高 | weak |
| SELF-01 | 核心函数自校验与金丝雀 | 自身 `dladdr` + 不存在路径/无效证书负测 | LowLevel | 极低 | critical |
| SELF-02 | 多层交叉矛盾告警 | 全通道一致性断言表（含 `MGCopyAnswer` 与 `svc`） | Public / LowLevel / Opt-Server | 极低 | critical |
| SELF-03 | 报告完整性签名与防重放 | `nonce` + SEP/App Attest 签名 | Public / Opt-Ent / Opt-Server | 极低 | critical |
| SELF-04 | 检测位图完整性 | 必选检查完成位图 + `durationUs` 校验 | Public / LowLevel | 极低 | critical |
| SELF-05 | 静态混淆与随机延迟复检 | 字符串与私有符号混淆/内联 C/多时机复检 | 构建工程实践 | 无 | 防护基线 |
| SELF-06 | 禁止 Fail-Open 静默清零 | 显式区分 `CheckStatus` 全状态 | Public / LowLevel | 无 | 防护基线 |
| SELF-07 | 签名下发动态规则基线 | 可选服务端签名热更 | Opt-Server | 无 | 防护基线 |

---

## 13. 落地实施优先级建议（纯单机未签名 `.ipa` → 可选后端）

1. **第一期（本地单机核心检测 + 未签名 `.ipa` 自动打包闭环）**
   - CI/脚本：`xcodebuild` 无签名构建 → 生成 **Golden Manifest**（`__TEXT,__text` SHA-256、Load Commands、动态库与资源白名单）→ `zip -r -y` 打包未签名 `.ipa`。
   - 底层全能力模块：`JB-01`~`JB-12`（含 `svc #0x80`、`fork`、`getfsstat`、`LSApplicationWorkspace`、`KERN_PROC_ALL`、`bootstrap_look_up`）、`TS-01`~`TS-07`（区分 Carrier Profile 与非预期注入/越权）、`RT-01`~`RT-16`（含无 FairPlay 干扰的 `__TEXT` 内存 vs 磁盘全量哈希、`vm_region_recurse_64`、`ARM_DEBUG_STATE64`、`csops`、`LC_CODE_SIGNATURE`）。
   - 硬件与非官方移植专项：`HW-02`~`HW-10`、`HW-12`~`HW-13`（含 `24 MHz` / `CNTFRQ_EL0` / `MIDR_EL1` `SIGILL` 保护探针、`kern.bootargs`、`IOKit`、`MGCopyAnswer`、Metal Compute、16KB 页/128B cacheline、Darwin 版本映射）、`OS-01`~`OS-07`、`VM-01`~`VM-03`、`VM-05`、`VM-07`、`VM-10`~`VM-11`、`VM-13`。
   - 基础网络与自校验：`NET-01`~`NET-04`、`NET-07`、`NET-09`、`SELF-01`、`SELF-02`、`SELF-04`、`SELF-06`。
2. **第二期（交互行为与传感器/音视频深度检测）**
   - `AUTO-01`~`AUTO-11`（含 `UITouch` 采集面板 + `CoreMotion` 微震耦合曲线实时计算展示）、`VM-06`、`VM-08`、`VM-09`。
   - 编译期字符串/私有符号异或混淆、多时机复检与本地 SEP 签名报告导出（JSON）。
3. **第三期（可选服务端协同）**
   - 接入 `HW-01`（App Attest 验签，若重签含对应 Capability）、`NET-05`/`NET-06`/`NET-08`/`NET-10`（IP 画像、TCP/JA3/JA4/HTTP2 指纹、防重放）、`OS-09` 跨设备克隆图谱与 `SELF-07` 动态规则包热更新。

> 工程提醒：在未签名 `.ipa` 交付测试前，先在至少三类设备上做基线回归：① 未越狱原厂 iPhone/iPad（含开发签、个人免费签、企业签、TrollStore 直接安装作为对照）；② 越狱机（Rootless / RootHide）；③ `UniXNU` / `Hackios` / Simulator / 代理抓包环境，校准 `Carrier Profile` 与异常告警阈值后再固化默认规则。
