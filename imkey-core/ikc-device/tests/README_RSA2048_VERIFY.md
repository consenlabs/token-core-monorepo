# RSA-2048 & ECDSA P-256 新 COS 外部真机验证说明（Issue #31）

本测试套件位于 `imkey-core/ikc-device/tests/rsa2048_verify.rs`，直接复用 `ikc-transport` 的 USB-HID 通道与已安装 `RsaVerifyApplet`（分支 `imkey-applet@feature/rsa2048-verify`）的物理 imKey Pro 测试设备通信。

## 前置条件

1. 在 Windows JCIDE 环境中拉取 `imkey-applet` 的 `feature/rsa2048-verify` 分支，编译 `com.imkey.rsaverify.applet` 生成 CAP，并加载安装到**空白测试设备**（推荐 Instance AID：`695F727361`）。
2. 通过 USB 将测试设备连接到本机。

> **注意**：`ikc-transport/src/hid_api.rs` 读取响应长度时存在 `(buf[5] as u8) + (buf[6] as u8)` 的 `>=256B` 截断问题，因此本测试默认启用了 Applet 缓冲分片读取模式（`USE_BUFFERED_MODE = true`，每次 HID 回包 ≤ 130B），无需修改生产 `ikc-transport` 即可稳定读取完整 256 字节 RSA 签名与公钥模数。

## 常用执行命令

### 1. 无硬件离线自检（验证本地 RSA-2048 CRT / PKCS#1 v1.5 / P-256 向量与 APDU 编解码）

```bash
cargo test -p ikc-device --test rsa2048_verify test_offline_rsa2048_crt_and_apdu_codec -- --nocapture
```

### 2. 一键全量真机验证（输出 Issue #31 Markdown 报告表与全部耗时）

```bash
cargo test -p ikc-device --test rsa2048_verify test_device_run_all -- --ignored --nocapture
```

如需打印每一条收发的原始 APDU 十六进制报文（便于抓包排查）：

```bash
IMKEY_VERBOSE_APDU=1 cargo test -p ikc-device --test rsa2048_verify test_device_run_all -- --ignored --nocapture
```

### 3. 单项分步执行（便于修改参数反复观察某一项）

```bash
# 01: SELECT 与 EEPROM/RAM 初始信息
cargo test -p ikc-device --test rsa2048_verify test_device_01_select_and_info -- --ignored --nocapture

# 02: A1/A3/A4/A5 能力矩阵探测（含 RSA-2048 与 RSA-4096）
cargo test -p ikc-device --test rsa2048_verify test_device_02_probe_capabilities -- --ignored --nocapture

# 03: A2/A3 Android 外部私钥导入 + 4 种 RSA-2048 签名模式逐字节对比与耗时
cargo test -p ikc-device --test rsa2048_verify test_device_03_android_import_and_sign -- --ignored --nocapture

# 04: A4 iOS 片内生成 RSA-2048 CRT 密钥对、测耗时、导出公钥并验签
# （若 COS 仅支持 NOPAD+DECRYPT 或 PKCS1+ENCRYPT，可设 IMKEY_RSA_SIGN_MODE=02 或 03）
cargo test -p ikc-device --test rsa2048_verify test_device_04_ios_onchip_keygen_and_sign -- --ignored --nocapture

# 05: A5 WebAuthn ECDSA P-256 外部验签（单包/流式/片内 SHA-256 + 篡改反例）
cargo test -p ikc-device --test rsa2048_verify test_device_05_webauthn_p256_verify -- --ignored --nocapture

# 06: 底层安全区 CoinManager.PersonalizeData 只读容量边界探测（安全无写入）
cargo test -p ikc-device --test rsa2048_verify test_device_06_probe_personalize_area_readonly -- --ignored --nocapture

# 07: （仅限空白测试卡）PersonalizeData 写入-回读-恢复验证，可自定义偏移和长度
IMKEY_PROBE_OFFSET=128 IMKEY_PROBE_LEN=32 cargo test -p ikc-device --test rsa2048_verify test_device_07_probe_personalize_area_write_restore -- --ignored --nocapture

# 08: 拔插设备完全断电重连后，验证 EEPROM 密钥与单调计数器掉电持久化
cargo test -p ikc-device --test rsa2048_verify test_device_08_post_reset_persistence -- --ignored --nocapture
```

## 可选环境变量

- `IMKEY_RSA_AID`：自定义已安装的 Instance AID（默认 `695F727361`）
- `IMKEY_VERBOSE_APDU=1`：打印全部原始 APDU 收发报文
- `IMKEY_RSA_SIGN_MODE`：为 `04` / `08` 指定签名模式十六进制字节（`01`=NOPAD+ENC，`02`=NOPAD+DEC，`03`=PKCS1+ENC，`04`=Signature 基线）
- `IMKEY_PROBE_OFFSET` / `IMKEY_PROBE_LEN`：为 `07` 指定 `PersonalizeData` 探测偏移与长度（最大 64）
