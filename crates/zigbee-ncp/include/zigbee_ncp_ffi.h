#ifndef ZIGBEE_NCP_FFI_H
#define ZIGBEE_NCP_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Opaque handle to a heap-allocated Zigbee 3.0 NCP instance.
 *
 * Threading & Re-entrancy Contract:
 * - A `ZigbeeNcpHandle` is NOT thread-safe. All calls operating on the same
 *   handle (`zigbee_ncp_feed_znp_bytes`, `zigbee_ncp_feed_spinel_frame`,
 *   `zigbee_ncp_tick`, `zigbee_ncp_on_host_disconnect`,
 *   `zigbee_ncp_set_ot_stream_raw_meta`, `zigbee_ncp_set_znp_tx_batching`,
 *   `zigbee_ncp_destroy`) require
 *   exclusive access (external synchronization if used across threads/tasks).
 * - Callbacks invoked by the NCP (`nv.*`, `znp_tx_cb`, `spinel_tx_cb`) MUST
 *   NOT re-enter any `zigbee_ncp_*` function on the same handle.
 * - Any non-NULL input buffer (`data`/`frame` with `len > 0`, or
 *   `tclk_seed_32`) must point to `len` (or 32) readable, initialized bytes
 *   within a single allocation and remain immutable for the duration of the call.
 */
typedef struct ZigbeeNcpHandle ZigbeeNcpHandle;

/**
 * Callback invoked by the NCP when an outbound ZNP MT frame or Spinel IID 1
 * frame is ready for transmission.
 *
 * Spinel framing boundary (`spinel_tx_cb`):
 * - Frames delivered to `spinel_tx_cb` are **HDLC-Lite decoded** (no `0x7E`
 *   flag bytes, escape sequences, or CRC-16 FCS) and carry **Spinel header
 *   `IID 1`**. The host transport must HDLC-Lite encode frames before placing
 *   them on a UART/SPI wire; single-IID transports must rewrite `IID 1 -> 0`
 *   outbound (and `IID 0 -> 1` inbound).
 *
 * @param data  Pointer to encoded frame bytes (valid only for duration of callback).
 * @param len   Byte length of `data`.
 * @param ctx   Opaque user context pointer passed to `zigbee_ncp_create`.
 */
typedef void (*zigbee_ncp_tx_fn)(const uint8_t *data, size_t len, void *ctx);

/**
 * Non-volatile storage vtable backing ZNP OSAL and Z-Stack 3.x extended NV items.
 *
 * Callback requirements:
 * - `get` and `set` are **required**: if either `get` or `set` is NULL,
 *   `zigbee_ncp_create` fails closed and returns NULL unless built with the
 *   `ffi-nv-fallback` Cargo feature (in-memory fallback for bring-up and unit
 *   tests; disabled in `esp32s3-zigbee-ncp-shim`).
 * - `del` and `len` are optional (may be NULL).
 * - **WARNING (`len == NULL`):** When `len` is NULL, reads are capped at
 *   `512` bytes (`DEFAULT_NV_READ_CAP`), which silently truncates larger NV
 *   items such as `CoordinatorSnapshot`. Production firmware MUST implement
 *   `len`.
 */
typedef struct zigbee_ncp_nv_vtable {
    /** Opaque user context pointer passed as the first argument to every callback. */
    void *ctx;

    /**
     * Read NV item `(sys_id, item_id, sub_id)` into `out_buf` (capacity `buf_cap`).
     *
     * @return Number of bytes written (>= 0) on success, -1 if not found (eligible
     *         for negative caching), or <= -2 on buffer-too-small / transient I/O
     *         error (never negative-cached).
     */
    int32_t (*get)(
        void *ctx,
        uint8_t sys_id,
        uint16_t item_id,
        uint16_t sub_id,
        uint8_t *out_buf,
        size_t buf_cap);

    /**
     * Write NV item `(sys_id, item_id, sub_id)` with `len` bytes from `data`.
     *
     * @return 0 on success, non-zero on error.
     */
    int32_t (*set)(
        void *ctx,
        uint8_t sys_id,
        uint16_t item_id,
        uint16_t sub_id,
        const uint8_t *data,
        size_t len);

    /**
     * Delete NV item `(sys_id, item_id, sub_id)`.
     *
     * @return 1 if the item existed and was deleted, 0 if not found, or < 0
     *         on transient I/O error.
     */
    int32_t (*del)(
        void *ctx,
        uint8_t sys_id,
        uint16_t item_id,
        uint16_t sub_id);

    /**
     * Query byte length of NV item `(sys_id, item_id, sub_id)`.
     *
     * @return Byte length (>= 0) if present, -1 if not found (eligible for negative
     *         caching), or <= -2 on transient I/O error (never negative-cached).
     */
    int32_t (*len)(
        void *ctx,
        uint8_t sys_id,
        uint16_t item_id,
        uint16_t sub_id);
} zigbee_ncp_nv_vtable_t;

/**
 * Create a new Zigbee 3.0 NCP instance.
 *
 * @param coordinator_ieee  64-bit IEEE extended address of the coordinator.
 * @param tclk_seed_32      Optional pointer to 32-byte CSPRNG seed for per-device
 *                          Trust Center Link Key generation (may be NULL).
 *                          **SECURITY WARNING:** Passing NULL falls back to a
 *                          deterministic derivation from the public
 *                          `ieee_addr || extended_pan_id`, making per-device
 *                          TCLKs predictable to passive observers. Production
 *                          embedded firmware MUST pass 32 bytes from a hardware
 *                          CSPRNG (e.g., `esp_fill_random()`).
 * @param nv                NV storage vtable (`get` and `set` are required;
 *                          if either is NULL, `zigbee_ncp_create` fails closed
 *                          and returns NULL unless built with `ffi-nv-fallback`).
 * @param znp_tx_cb         Callback for outbound ZNP MT serial frames (may be NULL).
 * @param znp_tx_ctx        Context pointer for `znp_tx_cb`.
 * @param spinel_tx_cb      Callback for outbound HDLC-Lite decoded Spinel `IID 1`
 *                          frames to RCP (may be NULL).
 * @param spinel_tx_ctx     Context pointer for `spinel_tx_cb`.
 *
 * @return Newly allocated handle, or NULL if `nv` is rejected (`get` or `set`
 *         is NULL without `ffi-nv-fallback`). Under `no_std` builds configured
 *         with `panic = "abort"`, out-of-memory conditions abort via the global
 *         allocation error handler rather than returning NULL.
 */
ZigbeeNcpHandle *zigbee_ncp_create(
    uint64_t coordinator_ieee,
    const uint8_t tclk_seed_32[32],
    zigbee_ncp_nv_vtable_t nv,
    zigbee_ncp_tx_fn znp_tx_cb,
    void *znp_tx_ctx,
    zigbee_ncp_tx_fn spinel_tx_cb,
    void *spinel_tx_ctx);

/**
 * Destroy a Zigbee 3.0 NCP instance and free all associated memory.
 * Safe to call with NULL.
 */
void zigbee_ncp_destroy(ZigbeeNcpHandle *handle);

/**
 * Feed raw serial bytes received from the ZNP host (e.g. Zigbee2MQTT / ZHA).
 * Emits any resulting ZNP responses/indications via `znp_tx_cb` and Spinel IID 1
 * frames via `spinel_tx_cb`.
 */
void zigbee_ncp_feed_znp_bytes(
    ZigbeeNcpHandle *handle,
    const uint8_t *data,
    size_t len,
    uint64_t now_us);

/**
 * Feed one **HDLC-Lite decoded** Spinel `IID 1` frame received from the
 * MultiPAN RCP (MG24) — no `0x7E` flags, escape bytes, or CRC-16 FCS.
 * Single-IID transports must rewrite the Spinel header `IID 0 -> 1` before
 * calling this function (and `IID 1 -> 0` on frames emitted via `spinel_tx_cb`).
 * Emits any resulting ZNP indications via `znp_tx_cb` and Spinel replies via
 * `spinel_tx_cb`.
 */
void zigbee_ncp_feed_spinel_frame(
    ZigbeeNcpHandle *handle,
    const uint8_t *frame,
    size_t len,
    uint64_t now_us);

/**
 * Advance periodic NCP timers (permit-join expiry, 15s Link Status, StormShaper
 * pacing/retries, indirect TX persistence) to `now_us`.
 *
 * Timing contract:
 * - `now_us` MUST be a monotonic microsecond timestamp (non-decreasing across
 *   all `zigbee_ncp_feed_*` and `zigbee_ncp_tick` calls, e.g., `esp_timer_get_time()`).
 * - Recommended call cadence: `20 ms` (`20,000 us`) or faster so `StormShaper`
 *   broadcast/unicast pacing and retry timers fire accurately.
 */
void zigbee_ncp_tick(ZigbeeNcpHandle *handle, uint64_t now_us);

/**
 * Notify the NCP that the USB/serial host disconnected.
 * Resets the ZNP MT frame decoder and drops unsent ZNP TX frames without
 * tearing down the formed Zigbee network or Spinel IID 1 radio state.
 */
void zigbee_ncp_on_host_disconnect(ZigbeeNcpHandle *handle);

/**
 * Enable or disable OpenThread `StreamRaw` TX metadata framing
 * (`u16 LE psdu_len || psdu || StreamRawTxMeta`) on outbound Spinel IID 1 frames.
 */
void zigbee_ncp_set_ot_stream_raw_meta(ZigbeeNcpHandle *handle, bool enabled);

/**
 * Enable or disable contiguous ZNP TX batching in `znp_tx_cb`.
 *
 * When `enabled` is `false` (default), `znp_tx_cb` is invoked once per queued
 * ZNP MT frame. When `enabled` is `true`, all ZNP MT frames queued during a
 * single `zigbee_ncp_*` call are delivered as one contiguous byte slice in a
 * single `znp_tx_cb` invocation.
 */
void zigbee_ncp_set_znp_tx_batching(ZigbeeNcpHandle *handle, bool enabled);

/**
 * External C Linker Contract for `firmware/esp32s3-zigbee-ncp-shim` &
 * `ieee802154-core/esp32s3-hw-aes`
 *
 * Required libc symbols (`firmware/esp32s3-zigbee-ncp-shim`):
 * - `malloc`, `free`, `realloc`, `memalign`, and `abort` (provided by ESP-IDF
 *   newlib/FreeRTOS heap).
 *
 * Hardware AES-128 symbols (`ieee802154-core/esp32s3-hw-aes`):
 * When linking a `libzigbee_ncp.a` static library built with the
 * `ieee802154-core/esp32s3-hw-aes` Cargo feature enabled (such as
 * `firmware/esp32s3-zigbee-ncp-shim`), the host firmware MUST provide the
 * three ESP32-S3 hardware AES-128 C symbols declared below. Define
 * `ZIGBEE_NCP_ESP32S3_HW_AES` before including this header to expose their
 * `extern` prototypes for compile-time signature verification.
 *
 * Reference ESP-IDF C implementation:
 * https://github.com/gregoreesmaa/open-multipan/blob/main/firmware/zbt2-stock-multipan/esp32s3/main/zigbee_ncp_task.c
 *
 * Contract for `esp32s3_hw_aes128_ccm_star_crypt`:
 * - Implements RFC 3610 / IEEE 802.15.4 AES-128-CCM* (`L = 2`, `mic_len` in
 *   `{0, 4, 8, 16}`) under a single hardware AES peripheral lock acquisition
 *   and key load.
 * - Must NOT dereference `aad` when `aad_len == 0`, `buf` when `buf_len == 0`,
 *   or `mic_out` when `mic_len == 0` (`mic_out` is `NULL` when `mic_len == 0`).
 * - When `encrypt == true`, authenticates `aad` + plaintext `buf`, encrypts
 *   `buf` in place, and writes `mic_len` bytes to `mic_out`.
 * - When `encrypt == false`, decrypts `buf` in place, authenticates `aad` +
 *   recovered plaintext `buf`, and writes `mic_len` bytes to `mic_out` (Rust
 *   performs constant-time MIC verification and zeroes `buf` on failure).
 *
 * Note: Builds without `ieee802154-core/esp32s3-hw-aes` use pure-Rust software
 * AES-128 and do NOT require any of these external symbols.
 */
#ifdef ZIGBEE_NCP_ESP32S3_HW_AES
extern void esp32s3_hw_aes128_ecb_encrypt(
    const uint8_t key[16],
    const uint8_t input[16],
    uint8_t output[16]);

extern void esp32s3_hw_aes128_ecb_encrypt_blocks(
    const uint8_t key[16],
    const uint8_t *in_blocks,
    uint8_t *out_blocks,
    size_t num_blocks);

extern void esp32s3_hw_aes128_ccm_star_crypt(
    const uint8_t key[16],
    const uint8_t nonce[13],
    const uint8_t *aad,
    size_t aad_len,
    uint8_t *buf,
    size_t buf_len,
    uint8_t mic_len,
    bool encrypt,
    uint8_t *mic_out);
#endif /* ZIGBEE_NCP_ESP32S3_HW_AES */

#ifdef __cplusplus
}
#endif

#endif /* ZIGBEE_NCP_FFI_H */
