[English](README.md) | 简体中文

# webauthn（中文文档）

基于 [Lin](https://github.com/linlang-dev/lin) 编写的纯 Lin W3C WebAuthn Level 2/3（**Passkeys / FIDO2**）服务端验证库，复用官方索引包 [`cbor`](https://github.com/lin-community/cbor)、[`asn1`](https://github.com/lin-community/asn1) 与标准库 `std.crypto`。

> **安全免责声明**：本库**尚未经过独立第三方安全审计**。在生产环境中请结合 HTTPS/TLS 传输保护、服务端单次有效且带过期时间的 Challenge 存储、会话绑定以及明确的 Attestation 信任策略使用，并自行评估安全风险。

## 环境要求

- Lin `>= 0.22.0-rc.1`
- 纯 Lin 依赖：`"lin-community/cbor" = ">=0.1.0"`、`"lin-community/asn1" = ">=0.1.2"`

## 核心能力

- **独立纯 Lin RFC 8949 CBOR 与直连 COSE 解析**：通过纯 Lin `lin-community/cbor >=0.1.0` 解码 `attestationObject`、COSE 公钥与扩展映射，内置严格重复键拒绝、防溢出减法边界校验与零拷贝签名切片路径（已移除 `msgpack` 依赖）。
- **Challenge 生成**：`GenerateChallenge()` 调用操作系统 CSPRNG 生成 256-bit（32 字节）随机挑战值，并编码为无填充 Base64URL。
- **严格 `clientDataJSON` 校验**：使用 `std.json.ParseWith`（禁重复键 `allowDuplicateKeys: false`、最大深度 `16`），验证 `type`、`challenge`（恒定时间字节比对）、`origin`（完整遍历 `expectedOrigins` 且无提前短路），并拒绝 `crossOrigin: true`。
- **`authenticatorData` 二进制解析**：校验最小/最大长度预算、`rpIdHash`（`SHA-256(rpId)` 恒定时间比对）、`UP`/`UV`/`AT`/`ED` 标志位、`credentialId` 长度范围（`1..=1023`）、COSE 公钥 CBOR 映射、扩展 CBOR 映射，并拒绝末尾多余字节。
- **COSE 公钥与 `std.crypto` 验签分发**：
  - **ES256（`-7`）**：NIST P-256 ECDSA + SHA-256（WebAuthn ES256 签名本身为 ASN.1 DER，直接调用 `std.crypto.EcdsaP256VerifySha256`）
  - **EdDSA（`-8`）**：严格 Ed25519 验签（含小阶点拒绝），直接调用 `std.crypto.Ed25519Verify`
  - **RS256（`-257`）**：RSASSA-PKCS1-v1_5 + SHA-256，直接调用 `std.crypto.RsaVerifyPkcs1v15Sha256`
  - 严拒重复 CBOR Map 键、错误曲线/密钥类型、RSA 模数/指数前导零字节及未支持算法。
- **注册与声明验证（`FinishRegistration`）**：支持 `none`（要求 `attStmt` 为空 Map）与 `packed`（支持自签名 Self-Attestation 与 `x5c` X.509 叶子证书验签，复用 `asn1.ParseX509Summary` 并拒绝 `CA=true` 的叶子证书）。
- **认证与防克隆回退检测（`FinishAssertion`）**：验证 `authData || SHA-256(clientDataJSON)` 签名，当存储或上报的 `signCount` 任一非零且 `newSignCount <= stored.signCount` 时返回 `.ClonedAuthenticator`。
- **纯 Lin 零 `unsafe`**：非测试源码零 `unsafe`、零 FFI、零 `@Extern`/`@Link`。

## 安装

在 `lin.toml` 中添加依赖：

```toml
[dependencies]
"lin-community/webauthn" = "0.2.4"
```

## 快速开始

```lin
import webauthn

fun Demo() -> Unit ! webauthn.WebAuthnError {
	let cfg = webauthn.WebAuthnConfig{
		rpId: "example.com"
		rpName: "Example App"
		expectedOrigins: ["https://example.com"]
		requireUserVerification: true
	}

	// 1. 生成 256-bit 随机 Challenge（需绑定会话并限制单次消费与过期时间）。
	let challenge = try webauthn.GenerateChallenge()

	// 2. 完成注册校验（传入浏览器 navigator.credentials.create 返回的 JSON 与 CBOR）。
	// let cred = try webauthn.FinishRegistration(cfg, challenge, clientDataJson, attestationObjectCbor)

	// 3. 完成登录断言校验（传入浏览器 navigator.credentials.get 返回的字节与签名）。
	// let newSignCount = try webauthn.FinishAssertion(cfg, challenge, cred, assertClientDataJson, authData, signature)
	// 将 newSignCount 持久化更新至对应凭证记录。
	.Ok(.())
}
```

## 公开契约概览

- 错误类型：`WebAuthnErrorKind`、`WebAuthnError`
- 配置与数据结构：`WebAuthnConfig`、`StoredCredential`、`ParsedAuthData`
- 常量：`COSE_ALG_ES256`（`-7`）、`COSE_ALG_EDDSA`（`-8`）、`COSE_ALG_RS256`（`-257`）、`FLAG_UP`、`FLAG_UV`、`FLAG_BE`、`FLAG_BS`、`FLAG_AT`、`FLAG_ED`
- 核心函数：
  - `GenerateChallenge() -> String ! WebAuthnError`
  - `ParseAuthData(raw: Slice[U8]) -> ParsedAuthData ! WebAuthnError`
  - `VerifyClientData(clientDataJson: String, expectedType: String, expectedChallenge: String, expectedOrigins: List[String]) -> Unit ! WebAuthnError`
  - `FinishRegistration(cfg: WebAuthnConfig, expectedChallenge: String, clientDataJson: String, attestationObjectCbor: Slice[U8]) -> StoredCredential ! WebAuthnError`
  - `FinishAssertion(cfg: WebAuthnConfig, expectedChallenge: String, cred: StoredCredential, clientDataJson: String, authData: Slice[U8], signature: Slice[U8]) -> U32 ! WebAuthnError`

## 性能基准（Performance Benchmarks）

在 `Lin 0.22.0-rc.1`（`aarch64-macos`，Apple Silicon，全部源码 **`0 unsafe`**）下执行 `lin bench --opt speed --samples 5 --time 300ms .` 实测（`0.2.3` vs `0.2.4`）：

| 基准测试 | `0.2.3` 中位数（`B/op`, `allocs`） | `0.2.4` 中位数（`B/op`, `allocs`） | 提速 |
| :--- | ---: | ---: | ---: |
| `BenchVerifyClientData` | `2.4 us`（`769 B`, `4`） | **`500.3 ns`**（`0 B`, `0`） | **4.80x** |
| `BenchVerifyAssertionEdDsa` | `305.8 us`（`1.5 KB`, `18`） | **`281.6 us`**（`0 B`, `0`） | **1.09x**（`18 -> 0` 次分配） |
| `BenchParseAuthData` | `835.4 ns`（`209 B`, `5`） | **`777.2 ns`**（`208 B`, `5`） | **1.07x** |
| `BenchGenerateChallenge` | `532.8 ns`（`128 B`, `3`） | **`534.1 ns`**（`129 B`, `3`） | 受 OS CSPRNG 系统调用主导 |

### 历史基线（`Lin 0.20.2`）

迁移前的历史基准数据（`lin bench . --samples 5 --time 200ms`，`Lin 0.20.2`，`aarch64-macos`）：

| 基准项 | 中位数 | 波动 | 均值 | 吞吐量 | B/op | allocs/op |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `BenchParseAuthData` | `12.0 us` | `10.1%` | `11.5 us` | `5.9 MB/s` | `504 B` | `9` |
| `BenchVerifyClientData` | `14.6 us` | `15.2%` | `15.7 us` | `8.9 MB/s` | `768 B` | `4` |
| `BenchVerifyAssertionEdDsa` | `7.5 ms` | `2.9%` | `7.5 ms` | `0.0 MB/s` | `3.2 KB` | `39` |
| `BenchGenerateChallenge` | `5.9 us` | `184.8%` | `12.1 us` | `5.2 MB/s` | `225 B` | `5` |

## 已知限制（Known Limitations）

- 仅支持 `none` 与 `packed`（自签名与 `x5c` 叶子证书）声明格式；`tpm`、`android-safetynet`、`android-key`、`apple` 与 `fido-u2f` 会返回 `.UnsupportedAlg`。
- 未内置 FIDO Alliance MDS 厂商根证书库；如需校验硬件认证器根证书链，请由上层业务结合受信 CA 集合完成 `x5c` 链验证。
- RS256 解析器允许 `>= 64` 字节（512 位）模数以兼容历史测试向量；生产环境建议策略强制要求至少 **2048 位**（256 字节）RSA 密钥。
- 仅提供服务端验证逻辑，不包含 USB HID / CTAP2 客户端驱动。
- 本库尚未通过第三方专业密码学机构独立安全审计。

## 许可证

Apache-2.0，详见 [LICENSE](LICENSE)。
