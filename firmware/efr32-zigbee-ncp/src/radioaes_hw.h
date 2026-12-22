/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/**
 * @file radioaes_hw.h
 * @brief Hardware AES-128-ECB and RFC 3610 / IEEE 802.15.4 CCM* offload via
 *        Silicon Labs direct-MMIO RADIOAES (`sli_aes_crypt_ecb_radio`).
 *
 * Works identically on EFR32MG21 (ZBT-1) and EFR32MG24 (ZBT-2) with zero SE or
 * RTOS overhead. Implements the C ABI expected by `ieee802154-core/aes-hw-ffi`.
 */

#ifndef ZIGBEE_EFR32_RADIOAES_HW_H
#define ZIGBEE_EFR32_RADIOAES_HW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Constant-time zeroization that cannot be elided by the compiler.
 */
void zigbee_hw_secure_zero(void *ptr, size_t len);

/**
 * Constant-time byte-slice equality check (returns true iff all `len` bytes match).
 */
bool zigbee_hw_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len);

/**
 * Encrypt a single 16-byte block with AES-128-ECB using EFR32 RADIOAES.
 */
void zigbee_hw_aes128_ecb_encrypt(
    const uint8_t key[16],
    const uint8_t input[16],
    uint8_t output[16]);

/**
 * Encrypt `num_blocks` contiguous 16-byte blocks with AES-128-ECB using EFR32 RADIOAES.
 */
void zigbee_hw_aes128_ecb_encrypt_blocks(
    const uint8_t key[16],
    const uint8_t *in_blocks,
    uint8_t *out_blocks,
    size_t num_blocks);

/**
 * Perform full-frame RFC 3610 / IEEE 802.15.4 AES-128-CCM* (`L = 2`,
 * `mic_len` in `{0, 4, 8, 16}`) encrypt or decrypt + MIC computation.
 *
 * Contract (matching `ieee802154-core/src/aes_ccm.rs`):
 * - Must NOT dereference `aad` when `aad_len == 0`, `buf` when `buf_len == 0`,
 *   or `mic_out` when `mic_len == 0`.
 * - When `encrypt == true`: authenticates `aad` + plaintext `buf`, encrypts
 *   `buf` in place, and writes `mic_len` bytes to `mic_out`.
 * - When `encrypt == false`: decrypts `buf` in place, authenticates `aad` +
 *   recovered plaintext `buf`, and writes `mic_len` bytes to `mic_out`.
 */
void zigbee_hw_aes128_ccm_star_crypt(
    const uint8_t key[16],
    const uint8_t nonce[13],
    const uint8_t *aad,
    size_t aad_len,
    uint8_t *buf,
    size_t buf_len,
    uint8_t mic_len,
    bool encrypt,
    uint8_t *mic_out);

/**
 * Decrypt and verify an RFC 3610 / IEEE 802.15.4 AES-128-CCM* frame in place
 * with constant-time MIC verification. Zeroes `buf` on authentication failure.
 *
 * @return true if authentication succeeded (or `mic_len == 0`), false on MIC mismatch.
 */
bool zigbee_hw_aes128_ccm_star_decrypt_verify(
    const uint8_t key[16],
    const uint8_t nonce[13],
    const uint8_t *aad,
    size_t aad_len,
    uint8_t *buf,
    size_t buf_len,
    const uint8_t *expected_mic,
    uint8_t mic_len);

#ifdef __cplusplus
}
#endif

#endif /* ZIGBEE_EFR32_RADIOAES_HW_H */
