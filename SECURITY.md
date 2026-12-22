# Security Policy

`open-znp` implements cryptographic framing, Trust Center key management, and network admission for Zigbee 3.0 networks. Security regressions in a Zigbee coordinator can expose an entire smart-home mesh to spoofing, replay, or key extraction; we treat all cryptographic and protocol-security invariants as strict requirements.

---

## Cryptographic & Protocol Invariants

The following invariants are enforced across the workspace and covered by automated tests:

1. **Constant-Time AES-128-CCM\*:**
   - By default, all NWK and APS encryption/authentication uses the RustCrypto `aes` crate (constant-time software implementation with the `zeroize` feature enabled) in `ieee802154-core::aes_ccm`.
   - When optional hardware AES features are enabled (`aes-hw-esp32s3` for ESP32-S3 or `aes-hw-ffi` for EFR32MG21/MG24 CRYPTOACC/SE), block/CCM\* operations delegate to the hardware AES peripheral via C FFI hooks with length and null-empty pointer validation; constant-time MIC verification and plaintext zeroization on authentication failure remain in Rust.
   - Authentication tags (MIC-32) and BDB `Verify-Key` / `Confirm-Key` AES-MMO-128 hashes are compared strictly in constant time via `subtle::ConstantTimeEq`.

2. **Secret Zeroization (`zeroize`) & `Debug` Redaction:**
   - Network keys, Trust Center Link Keys (TCLK), install-code-derived keys, Green Power keys (`gp_keys`), key-transport/key-load derived keys, and intermediate plaintext/MMO hash buffers are explicitly zeroized on drop or scope exit via `zeroize::Zeroize` / `Zeroizing`, and redacted in `Debug` output so key material is never leaked into logs.

3. **Strict Monotonic Frame Counters (Replay Protection):**
   - Outbound NWK and APS frame counters are strictly monotonic and never reused with the same key.
   - Inbound per-device NWK, APS, and Green Power (`GpReplayTable`) frame counters are strictly enforced and persisted to reject replayed or stale frames.
   - **Flash-Wear Coalescing Caveat (Up-to-30-Minute Inbound Replay Window on Ungraceful Power Loss):** To reduce embedded NOR flash wear by ~30×, inbound-only RX frame counter updates (`rx_fc_dirty`) flush to NVS on a 30-minute cadence (`RX_FC_SNAPSHOT_FLUSH_INTERVAL_US = 1_800_000_000` µs). If the coordinator suffers an ungraceful power loss before the next flush, per-device inbound RX frame counters roll back to the last persisted snapshot, creating an up-to-30-minute inbound replay window for frames captured prior to the outage (outbound frame counters are unaffected because of the `+1024` restore safety jump and immediate persistence of key/table mutations).

4. **Snapshot Integrity Verification (`CoordinatorSnapshot` v2 CRC32) & Crash-Safe `+1024` Frame Counter Jump on Restore:**
   - `CoordinatorSnapshot` v2 (`SNAPSHOT_VERSION = 2`) appends a mandatory trailing IEEE 802.3 CRC-32 TLV (`TAG_CRC32 = 0xFE`) covering the entire preceding header and TLV payload. Truncated or bit-corrupted v2 snapshots fail decoding rather than silently restoring partial keys, routes, or frame counters.
   - **v1 Backward-Compatibility Caveat:** Legacy `CoordinatorSnapshot` v1 payloads (which lack `TAG_CRC32`) remain accepted during restore for backward-compatible migration from older NVS partitions; once restored, subsequent flushes upgrade storage to CRC-32-protected v2. Support for CRC-less v1 decoding is planned for deprecation in a future release.
   - When restoring persisted coordinator state from non-volatile storage (`CoordinatorSnapshot`), the outgoing NWK frame counter merges with `NV_ITEM_HOST_FC` and advances by `SNAPSHOT_FC_SAFETY_JUMP` (`+1024`) to guarantee nonce uniqueness across unexpected power loss or flash write coalescing.

5. **Fail-Closed Frame Counter & `tclk_seed` Persistence / Restoration (R29-R37):**
   - Outgoing NWK frame counter persistence (`NV_ITEM_HOST_FC`) advances on a step of `512` frames; if NV write persistence fails, outbound encrypted transmission is hard-blocked once the unpersisted delta reaches `960` frames (strictly below the `+1024` restore safety jump) so a reboot can never reuse a CCM\* nonce. On restore, if `CoordinatorSnapshot` decoding or persisted frame-counter/TCLK state fails integrity checks, the coordinator refuses to silently resume with zeroed/stale counters or ephemeral keys.
   - `tclk_seed` persistence in `zigbee-ncp` fails closed: if an NV write fails when storing or initializing the 32-byte Trust Center Link Key seed, the error is surfaced rather than silently falling back to volatile/ephemeral key derivation state. In embedded builds (`nv-ffi-fallback` disabled), passing a NULL NV vtable also fails closed (`zigbee_ncp_create` returns `NULL`).

6. **Broadcast `Verify-Key` Rejection & `VERIFIED_KEY` Compliance:**
   - Unauthenticated or broadcast APS `Verify-Key` commands are unconditionally rejected; key verification must be unicast to the Trust Center, protected at the NWK layer (`VERIFIED_KEY` NWK-only `Verify-Key` compliance per Zigbee PRO `05-3474-23` §4.6.3.7 / BDB `13-0402` §10.2.5), and match the expected constant-time MMO-128 hash for the device's IEEE address and link key.

7. **Authenticated Trust Center Rejoin, Forced-Leave Protection, & Per-Device Link Keys:**
   - Trust Center rejoin requires valid cryptographic authentication rather than blind unencrypted key distribution; zero-key direct-rejoin replay downgrade attempts and passive-replay forced-leave DoS frames are rejected.
   - Supports BDB 3.0 per-device Trust Center Link Key exchange (`Request-Key` -> `Transport-Key` -> `Verify-Key` -> `Confirm-Key`) and install-code-derived link keys (`CRC-16` validated + `AES-MMO-128`), with CSPRNG seed injection (`tclk_seed` / `tclk_seed_32` in `zigbee_ncp_create`).
   - **Production Warning (`tclk_seed = None` / `NULL` & `NV_PRECFGKEY`):** Do NOT pass `None` / `NULL` for `tclk_seed` in production. When omitted (and no `NV_TCLK_SEED` is already persisted), the stack falls back to deterministic derivation from the public `ieee_addr || extended_pan_id`, making per-device TCLKs predictable to passive observers. Similarly, forming a network without configuring a random `NV_PRECFGKEY` falls back to a well-known default network key. Production firmware MUST supply 32 bytes from a hardware CSPRNG (e.g., `esp_fill_random()` or EFR32 TRNG/SE) and provision a random network key.

8. **RF Regulatory Compliance (Channel 26 FCC Power Ordering):**
   - Across all deployment targets (Direct-RAIL EFR32, ESP32-S3 Spinel, and Host Spinel), IEEE 802.15.4 Channel 26 enforces the FCC `<= 0 dBm` TX power ceiling with power-before-channel ordering so no frame is ever transmitted on Channel 26 above the regulatory limit.

9. **Host Daemon Security (`zigbee-ncp-host`):**
   - **Network Exposure:** `zigbee-ncp-host` defaults to `--listen 127.0.0.1:6638` (loopback-only). The ZNP-over-TCP socket is **unauthenticated** (any host able to reach port `6638` can issue ZNP commands, read NV keys, or control the Zigbee mesh), so avoid explicitly binding `--listen 0.0.0.0:6638` on untrusted or shared LANs unless TCP port `6638` is restricted via host firewall rules or an isolated management VLAN.
   - **Windows TCLK Seed Fallback (Not for Production):** On Unix (Linux/macOS), `zigbee-ncp-host` reads 32 bytes from `/dev/urandom` when initializing `NV_TCLK_SEED`. On Windows (where `/dev/urandom` is unavailable), creating a fresh NV store falls back to a non-cryptographic LCG TCLK seed derived from `SystemTime` + PID, making derived Trust Center Link Keys predictable; `zigbee-ncp-host` on Windows is **not suitable for production** unless using a pre-seeded NV file.

10. **Memory Safety:**
   - `zigbee-host` and `zigbee-znp` unconditionally compile with `#![forbid(unsafe_code)]`.
   - `ieee802154-core` compiles with `#![cfg_attr(not(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi")), forbid(unsafe_code))]` and `#![cfg_attr(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi"), deny(unsafe_op_in_unsafe_fn))]`, restricting `unsafe` strictly to the feature-gated hardware AES FFI boundaries (`esp32s3_hw_aes128_*` and `zigbee_hw_aes128_*`) with bounds and null-empty pointer checks.
   - `zigbee-ncp` compiles with `#![cfg_attr(not(feature = "ffi"), forbid(unsafe_code))]` and `#![cfg_attr(feature = "ffi", deny(unsafe_code))]` (with `#![deny(unsafe_op_in_unsafe_fn)]`), restricting `unsafe` strictly to the `ffi` C ABI boundary (`#[allow(unsafe_code)]`), validating null pointers and slice bounds before constructing Rust references.

---

## Supported Versions

Security fixes are backported only to the latest minor release line:

| Version | Supported |
| :--- | :---: |
| `1.0.x` (latest release) | Yes |
| `main` (development branch) | Yes |
| `< 1.0.0` | No |

---

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for suspected security vulnerabilities.**

Instead, report vulnerabilities privately using **GitHub Private Vulnerability Reporting**:

1. Navigate to the repository's **Security** tab: `https://github.com/gregoreesmaa/open-znp/security/advisories/new`
2. Provide:
   - A clear description of the vulnerability and affected crate(s) / version(s).
   - Steps to reproduce, proof-of-concept frame hex, or failing unit test.
   - Impact assessment (e.g., nonce reuse, auth bypass, DoS/panic on malformed frame, FFI UB).

### Coordinated Vulnerability Disclosure (CVD) & CVE Process

- **Acknowledgement:** Within 72 hours of submission.
- **Triage & Fix:** We will work with you to validate the issue, develop a fix with regression tests, and prepare a patched release.
- **90-Day Disclosure Window:** We follow a **90-day Coordinated Vulnerability Disclosure (CVD)** policy from the date of initial report. If a patch requires additional time for complex embedded or downstream firmware coordination, we will communicate an updated target date before day 90.
- **CVE Assignment:** For confirmed medium-to-critical vulnerabilities in `open-znp` crates or `zigbee-ncp-host`, we request a CVE identifier through GitHub's CNA via the repository's GitHub Security Advisory and publish the advisory alongside the patched release.
- **Credit:** Reporters will be credited in the security advisory and release notes unless they prefer to remain anonymous.

### Good-Faith Security Research Safe Harbor

We welcome good-faith security research conducted against your own hardware, local test setups, or isolated networks. When you make a good-faith effort to comply with this policy, avoid accessing or disrupting third-party networks or data, and report findings privately under our CVD process, we will not pursue legal action or ask law enforcement to investigate your research.

### Third-Party & Upstream PSIRT Routing

If a vulnerability originates in an upstream vendor SDK, radio stack, or companion repository rather than `open-znp` itself, please report it directly to the responsible PSIRT (and notify us if `open-znp` integration mitigations are needed):

- **Silicon Labs (Simplicity SDK / RAIL / EFR32 hardware):** <https://www.silabs.com/security>
- **Espressif Systems (ESP-IDF / ESP32-S3 hardware & AES peripheral):** <https://www.espressif.com/en/support/documents/advisories> (`security@espressif.com`)
- **OpenThread (OTBR / Spinel RCP):** <https://github.com/openthread/openthread/security/policy>
- **`open-multipan` (ZBT-2 MultiPAN firmware packaging & MG24 RCP):** <https://github.com/gregoreesmaa/open-multipan/security/advisories/new>
