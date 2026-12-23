# webauthn

Pure-Lin W3C WebAuthn Level 2/3 (**Passkeys / FIDO2**) server-side verification library built on top of [`msgpack`](https://github.com/lin-community/msgpack), [`asn1`](https://github.com/lin-community/asn1), [`crypto`](https://github.com/lin-community/crypto), and [`tls`](https://github.com/lin-community/tls), for [Lin](https://github.com/linlang-dev/lin).

> **Security Disclaimer**: This library has **NOT** undergone an independent third-party security audit. Do not rely on it as the sole security boundary in high-assurance production systems without an independent review. Ensure your application enforces HTTPS/TLS, single-use server-side challenge storage with expiration, session binding, and an appropriate attestation trust policy.

## Features

- **Challenge generation**: `GenerateChallenge()` generates 256-bit (32-byte) OS CSPRNG challenges encoded as unpadded Base64URL.
- **Strict `clientDataJSON` verification**: Parses JSON with `allowDuplicateKeys: false` and `maxDepth: 16`; validates `type`, `challenge` (constant-time byte comparison), `origin` (full scan over `expectedOrigins`), and rejects `crossOrigin: true`.
- **`authenticatorData` parser**: Strictly validates length bounds, `rpIdHash` (constant-time `SHA-256(rpId)` check), `UP`/`UV`/`AT`/`ED` flags, `credentialId` length (`1..=1023`), COSE public key CBOR map, extension CBOR map, and rejects trailing bytes.
- **COSE public keys & signatures**:
  - **ES256 (`-7`)**: P-256 ECDSA w/ SHA-256 (WebAuthn ASN.1 DER signatures passed directly to `tls.EcdsaP256VerifySha256`)
  - **EdDSA (`-8`)**: Ed25519 strict verification via `crypto.Ed25519VerifyStrict`
  - **RS256 (`-257`)**: RSASSA-PKCS1-v1_5 w/ SHA-256 via `tls.RsaPkcs1v15Verify`
  - Rejects duplicate CBOR map labels, invalid curves, wrong key types, leading zero bytes in RSA `n`/`e`, and unsupported algorithms.
- **Registration & attestation (`FinishRegistration`)**: Supports `none` (enforcing empty `attStmt`) and `packed` (both self-attestation and `x5c` X.509 leaf certificate verification via `asn1.ParseX509Summary`, rejecting `CA=true` leaf certs).
- **Assertion & clone detection (`FinishAssertion`)**: Verifies `authData || SHA-256(clientDataJSON)` signature and detects cloned/replayed authenticators (when stored or reported `signCount` is non-zero and `newSignCount <= stored.signCount`, returns `.ClonedAuthenticator`).
- **Pure-Lin, zero `unsafe`**: All parsing and orchestration in `src/` contains zero `unsafe`, FFI, or `@Extern`/`@Link` usage.

## Installation

Add `webauthn` to `lin.toml`:

```toml
[dependencies]
"lin-community/webauthn" = ">=0.1.0"
```

## Quick Start

```lin
import webauthn

fun Demo() -> Unit ! webauthn.WebAuthnError {
	let cfg = webauthn.WebAuthnConfig{
		rpId: "example.com"
		rpName: "Example App"
		expectedOrigins: ["https://example.com"]
		requireUserVerification: true
	}

	// 1. Issue a fresh 256-bit challenge (store server-side per session, single-use).
	let challenge = try webauthn.GenerateChallenge()

	// 2. Complete registration (replace slices with payload from browser navigator.credentials.create).
	// let cred = try webauthn.FinishRegistration(cfg, challenge, clientDataJson, attestationObjectCbor)

	// 3. Complete assertion (replace slices with payload from browser navigator.credentials.get).
	// let newSignCount = try webauthn.FinishAssertion(cfg, challenge, cred, assertClientDataJson, authData, signature)
	// Persist newSignCount alongside cred.
	.Ok(.())
}
```

## Public API Summary

- Error types: `WebAuthnErrorKind`, `WebAuthnError`
- Config & data types: `WebAuthnConfig`, `StoredCredential`, `ParsedAuthData`
- Constants: `COSE_ALG_ES256` (`-7`), `COSE_ALG_EDDSA` (`-8`), `COSE_ALG_RS256` (`-257`), `FLAG_UP`, `FLAG_UV`, `FLAG_BE`, `FLAG_BS`, `FLAG_AT`, `FLAG_ED`
- Functions:
  - `GenerateChallenge() -> String ! WebAuthnError`
  - `ParseAuthData(raw: Slice[U8]) -> ParsedAuthData ! WebAuthnError`
  - `VerifyClientData(clientDataJson: String, expectedType: String, expectedChallenge: String, expectedOrigins: List[String]) -> Unit ! WebAuthnError`
  - `FinishRegistration(cfg: WebAuthnConfig, expectedChallenge: String, clientDataJson: String, attestationObjectCbor: Slice[U8]) -> StoredCredential ! WebAuthnError`
  - `FinishAssertion(cfg: WebAuthnConfig, expectedChallenge: String, cred: StoredCredential, clientDataJson: String, authData: Slice[U8], signature: Slice[U8]) -> U32 ! WebAuthnError`

## Performance Baselines

Measured with `lin bench . --samples 5 --time 200ms` (`Lin 0.20.2`, `aarch64-macos`):

| Benchmark | Median | +/- | Mean | Throughput | B/op | allocs/op |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `BenchParseAuthData` | `12.0 us` | `10.1%` | `11.5 us` | `5.9 MB/s` | `504 B` | `9` |
| `BenchVerifyClientData` | `14.6 us` | `15.2%` | `15.7 us` | `8.9 MB/s` | `768 B` | `4` |
| `BenchVerifyAssertionEdDsa` | `7.5 ms` | `2.9%` | `7.5 ms` | `0.0 MB/s` | `3.2 KB` | `39` |
| `BenchGenerateChallenge` | `5.9 us` | `184.8%` | `12.1 us` | `5.2 MB/s` | `225 B` | `5` |

`BenchVerifyAssertionEdDsa` is dominated by pure-Lin constant-time Ed25519 scalar multiplication in `crypto@0.1.8`; future delegation to `std.crypto` in Lin `0.21.0+` will significantly reduce assertion latency.

## Known Limitations

- Supports `none` and `packed` (self-attestation and `x5c` leaf certificate) attestation formats only. TPM, Android SafetyNet, Android Key, Apple Anonymous, and FIDO-U2F formats return `.UnsupportedAlg`.
- Does not bundle FIDO Alliance Metadata Service (MDS) root certificates; callers requiring hardware vendor trust chains should validate the `x5c` chain against their own trusted CA roots.
- COSE RS256 accepts moduli `>= 64` bytes (512 bits) to match `tls.RsaPkcs1v15Verify` and legacy OpenSSL test vectors; production relying parties should require RSA keys of at least **2048 bits** (256 bytes).
- Server-side verification only; no USB HID / CTAP2 client driver.
- `lin-community/webauthn` has not been independently audited by a third-party cryptography firm.

## License

Apache-2.0. See [LICENSE](LICENSE).
