# Security Policy

`zigbee-host` implements cryptographic framing, Trust Center key management, and network admission for Zigbee 3.0 networks. Security regressions in a Zigbee coordinator can expose an entire smart-home mesh to spoofing, replay, or key extraction; we treat all cryptographic and protocol-security invariants as strict requirements.

---

## Cryptographic & Protocol Invariants

The following invariants are enforced across the workspace and covered by automated tests:

1. **Constant-Time AES-128-CCM\*:**
   - By default, all NWK and APS encryption/authentication uses the RustCrypto `aes` crate (constant-time software implementation with the `zeroize` feature enabled) in `ieee802154-core::aes_ccm`.
   - When the optional `esp32s3-hw-aes` feature is enabled (e.g., in `firmware/esp32s3-zigbee-ncp-shim`), block/CCM\* operations delegate to the ESP32-S3 hardware AES peripheral via three C FFI hooks with length and null-empty pointer validation; constant-time MIC verification and plaintext zeroization on authentication failure remain in Rust.
   - Authentication tags (MIC-32) and BDB `Verify-Key` / `Confirm-Key` AES-MMO-128 hashes are compared strictly in constant time via `subtle::ConstantTimeEq`.

2. **Secret Zeroization (`zeroize`):**
   - Network keys, Trust Center Link Keys (TCLK), install-code-derived keys, Green Power keys (`gp_keys`), key-transport/key-load derived keys, and intermediate plaintext/MMO hash buffers are explicitly zeroized on drop or scope exit via `zeroize::Zeroize` / `Zeroizing`.

3. **Strict Monotonic Frame Counters (Replay Protection):**
   - Outbound NWK and APS frame counters are strictly monotonic and never reused with the same key.
   - Inbound per-device NWK, APS, and Green Power (`GpReplayTable`) frame counters are strictly enforced and persisted to reject replayed or stale frames.

4. **Snapshot Integrity Verification (`CoordinatorSnapshot` v2 CRC32) & Crash-Safe `+1024` Frame Counter Jump on Restore:**
   - `CoordinatorSnapshot` v2 (`SNAPSHOT_VERSION = 2`) appends a mandatory trailing IEEE 802.3 CRC-32 TLV (`TAG_CRC32 = 0xFE`) covering the entire preceding header and TLV payload. Truncated or bit-corrupted v2 snapshots fail decoding rather than silently restoring partial keys, routes, or frame counters (v1 snapshots remain accepted for backward compatibility with existing NVS partitions).
   - When restoring persisted coordinator state from non-volatile storage (`CoordinatorSnapshot`), the outgoing NWK frame counter merges with `NV_ITEM_HOST_FC` and advances by `SNAPSHOT_FC_SAFETY_JUMP` (`+1024`) to guarantee nonce uniqueness across unexpected power loss or flash write coalescing (including the 30-minute `rx_fc_dirty` flush cadence used to cut embedded NOR flash wear by ~30×).

5. **Fail-Closed Frame Counter & `tclk_seed` Persistence / Restoration (R29–R37):**
   - Outgoing NWK frame counter persistence (`NV_ITEM_HOST_FC`) advances on a step of `512` frames; if NV write persistence fails, outbound encrypted transmission is hard-blocked once the unpersisted delta reaches `960` frames (strictly below the `+1024` restore safety jump) so a reboot can never reuse a CCM\* nonce. On restore, if `CoordinatorSnapshot` decoding or persisted frame-counter/TCLK state fails integrity checks, the coordinator refuses to silently resume with zeroed/stale counters or ephemeral keys.
   - `tclk_seed` persistence in `zigbee-ncp` fails closed: if an NV write fails when storing or initializing the 32-byte Trust Center Link Key seed, the error is surfaced rather than silently falling back to volatile/ephemeral key derivation state. In embedded builds (`ffi-nv-fallback` disabled), passing a NULL NV vtable also fails closed (`zigbee_ncp_create` returns `NULL`).

6. **Broadcast `Verify-Key` Rejection & `VERIFIED_KEY` Compliance:**
   - Unauthenticated or broadcast APS `Verify-Key` commands are unconditionally rejected; key verification must be unicast to the Trust Center, protected at the NWK layer (`VERIFIED_KEY` NWK-only `Verify-Key` compliance per Zigbee PRO `05-3474-23` §4.6.3.7 / BDB `13-0402` §10.2.5), and match the expected constant-time MMO-128 hash for the device's IEEE address and link key.

7. **Authenticated Trust Center Rejoin & Per-Device Link Keys:**
   - Trust Center rejoin requires valid cryptographic authentication rather than blind unencrypted key distribution.
   - Supports BDB 3.0 per-device Trust Center Link Key exchange (`Request-Key` -> `Transport-Key` -> `Verify-Key` -> `Confirm-Key`) and install-code-derived link keys (`CRC-16` validated + `AES-MMO-128`), with optional CSPRNG seed injection (`tclk_seed_32` in `zigbee_ncp_create`).

8. **Memory Safety:**
   - `zigbee-host` and `zigbee-znp` unconditionally compile with `#![forbid(unsafe_code)]`.
   - `ieee802154-core` compiles with `#![cfg_attr(not(feature = "esp32s3-hw-aes"), forbid(unsafe_code))]` and `#![cfg_attr(feature = "esp32s3-hw-aes", deny(unsafe_op_in_unsafe_fn))]`, restricting `unsafe` strictly to the feature-gated ESP32-S3 hardware AES FFI boundary (`esp32s3_hw_aes128_ecb_encrypt`, `esp32s3_hw_aes128_ecb_encrypt_blocks`, `esp32s3_hw_aes128_ccm_star_crypt`) with bounds and null-empty pointer checks.
   - `zigbee-ncp` restricts `unsafe` strictly to the `ffi` C ABI boundary, validating null pointers and slice bounds before constructing Rust references.

---

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for suspected security vulnerabilities.**

Instead, report vulnerabilities privately using **GitHub Private Vulnerability Reporting**:

1. Navigate to the repository's **Security** tab: `https://github.com/gregoreesmaa/zigbee-host/security/advisories/new`
2. Provide:
   - A clear description of the vulnerability and affected crate(s) / version(s).
   - Steps to reproduce, proof-of-concept frame hex, or failing unit test.
   - Impact assessment (e.g., nonce reuse, auth bypass, DoS/panic on malformed frame, FFI UB).

### What to Expect

- **Acknowledgement:** Within 72 hours of submission.
- **Triage & Fix:** We will work with you to validate the issue, develop a fix with regression tests, and coordinate disclosure once a patched release is available.
- **Credit:** Reporters will be credited in the security advisory and release notes unless they prefer to remain anonymous.
