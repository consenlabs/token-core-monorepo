# 新 COS RSA-2048 和 P-256 真机验证

本测试通过 `ikc-transport` 的 USB-HID 通道连接 imKey Pro，覆盖 [imkey-applet Issue #31](https://github.com/consenlabs/imkey-applet/issues/31) 的 A1–A6，以及测试密钥和计数器的断电持久化。所有命令从 `token-core-monorepo` 根目录执行。

## 前置条件

1. 在 Windows JCIDE 中使用 `imkey-applet` 的 `feature/rsa2048-verify` 分支构建 CAP。将 `RsaVerifyApplet` 安装到专用测试设备，默认 Instance AID 为 `695F727361`。本套件要求 SELECT 返回 `1.1.00`。
2. 安装仓库 `rust-toolchain.toml` 指定的 Rust 工具链。在 Windows 上使用 MSVC 工具链时，安装 Visual Studio Build Tools 的 C++ 生成工具与 Windows SDK。
3. 通过 USB 连接一台装有新 COS 的 imKey Pro 测试设备。测试会导入临时生成的 RSA-2048 私钥并在卡上生成另一把测试密钥，后续运行会更新这些测试密钥和计数器。

## 离线自检

```powershell
cargo test --locked -p ikc-device --test rsa2048_verify -- --nocapture
```

离线用例检查 RSA 参考签名、APDU 格式、COS 剩余空间响应解析、P-256 向量结构以及断电快照的读写格式。OpenSSL CLI 可选。未安装时，真机测试使用内置 P-256 固定向量。

## 真机验收

```powershell
cargo test --locked -p ikc-device --test rsa2048_verify test_device_run_all -- --exact --ignored --nocapture
```

A1 要求 RSA-2048 CRT 对象探测通过。A2 要求五个 CRT 分量导入后密钥初始化成功。A3 探测 `01`、`02`、`03`、`06` 四条预哈希路径，并使用 `04` 对原文签名作基线。至少一条预哈希路径的 256 字节签名必须与主机参考签名逐字节一致。A4 片内生成 RSA-2048 密钥对并用导出的公钥在主机验签。A5 检查 P-256 单包、分片、片内 SHA-256 以及篡改反例。A6 记录 APDU 往返时间。

`PersonalizeData` 探针只读，按 `75..=330`、`331..=586`、`587..=714` 三段记录读取状态。各段可读时，可以确认这些地址的读取状态。空间分配和写权限需结合厂商说明核实。部分范围读失败时，结论记为待确认并保留 COS 错误码。

全量通过后脚本保存 `rsa2048-persistence.json`，其中含两把公钥、各自可用的签名模式、Applet AID、版本和计数器。不含私钥。现有同名快照会在下一次全量通过时更新。

将设备完全断电后重新连接，并在相同目录执行下列命令。重连前不要重新运行全量测试。测试会比对断电前的公钥与计数器，并用断电前的公钥验证两把密钥的签名。通过后计数器再自增一次并回读。

```powershell
cargo test --locked -p ikc-device --test rsa2048_verify test_device_08_post_reset_persistence -- --exact --ignored --nocapture
```

## 导出片内生成密钥的签名样本

可单独运行，也可在 VS Code 中运行该用例。用例直接读取设备当前的片内生成 RSA-2048 公钥，无需快照。若生成槽为空，可先运行第 04 项生成测试密钥。用例使用设备中已有的密钥，以模式 `04` 对固定原文做 SHA-256 + RSASSA-PKCS1-v1_5 签名。主机用公钥验证原文并拒绝篡改后的原文。私钥保留在 COS 内。

```powershell
cargo test --locked -p ikc-device --test rsa2048_verify test_device_09_export_generated_rsa2048_signature -- --exact --ignored --nocapture
```

通过后，用例在 `target/rsa2048-signature-<时间戳>` 保存 `message.txt`（原文，无末尾换行）、`public-key.pem`（SPKI 公钥）和 `signature.bin`（原始 256 字节签名）。可通过 `IMKEY_RSA_SIGNING_SAMPLE_DIR` 指定一个新目录。进入用例输出的目录，执行以下命令进行独立验签。

```powershell
openssl dgst -sha256 -verify public-key.pem -signature signature.bin message.txt
```

## 分项与诊断

第 10 项直接查询 COS ISD 的剩余空间，包括临时 RAM COD（取消选择时清除）、RAM COR（重置时清除）和持久化 ROM/NVM（EEPROM）空间，输出原始响应及字节数、KB 和往返时间。此项无需预先安装或选中 `RsaVerifyApplet`，但需要连接 imKey Pro。

```powershell
# COS ISD 剩余 RAM 与 ROM/NVM 空间
cargo test --locked -p ikc-device --test rsa2048_verify test_device_10_read_cos_remaining_space -- --exact --ignored --nocapture
# SELECT 与内存信息
cargo test --locked -p ikc-device --test rsa2048_verify test_device_01_select_and_info -- --exact --ignored --nocapture
# 基础能力矩阵，含 RSA-4096 的对象创建探针
cargo test --locked -p ikc-device --test rsa2048_verify test_device_02_probe_capabilities -- --exact --ignored --nocapture
# 外部 CRT 导入与预哈希签名比对
cargo test --locked -p ikc-device --test rsa2048_verify test_device_03_android_import_and_sign -- --exact --ignored --nocapture
# 片内 RSA-2048 密钥生成和独立验签
cargo test --locked -p ikc-device --test rsa2048_verify test_device_04_ios_onchip_keygen_and_sign -- --exact --ignored --nocapture
# P-256 WebAuthn 验签
cargo test --locked -p ikc-device --test rsa2048_verify test_device_05_webauthn_p256_verify -- --exact --ignored --nocapture
# PersonalizeData 只读诊断
cargo test --locked -p ikc-device --test rsa2048_verify test_device_06_probe_personalize_area_readonly -- --exact --ignored --nocapture
# 可选的 RSA-4096 片内生成诊断
cargo test --locked -p ikc-device --test rsa2048_verify test_device_07_probe_rsa4096_keygen -- --exact --ignored --nocapture
```

RSA-4096 生成诊断独立于 RSA-2048 验收。`[SUPPORTED]` 表示已生成 4096 位 CRT 密钥对，签名能力需单独验证。`[UNSUPPORTED]` 表示卡端明确返回 `CryptoException(NO_SUCH_ALGORITHM=0x0003)`，探针正常结束。通信错误、其他卡端错误和无效响应仍会导致测试失败。

`com.ftsafe.security` 的预哈希接口和导出签名由 Applet 仓库的 Windows 构建验证流程核查，`06` 测试 Java Card 标准 `Signature.signPreComputedHash()`。

可按需设置 PowerShell 环境变量。`IMKEY_RSA_SIGN_MODE` 可指定片内生成键的签名模式 `01`、`02`、`03`、`04` 或 `06`，默认先试 `04`。第 08 项使用快照记录的模式。`IMKEY_RSA_SNAPSHOT` 需在断电前后指向同一文件。

```powershell
$env:IMKEY_RSA_AID = '695F727361'
$env:IMKEY_RSA_SIGN_MODE = '06'
$env:IMKEY_RSA_SNAPSHOT = 'C:\temp\rsa2048-persistence.json'
$env:IMKEY_VERBOSE_APDU = '1'
```

`IMKEY_VERBOSE_APDU` 会输出原始 APDU，包括临时生成的测试私钥 CRT 分量。
