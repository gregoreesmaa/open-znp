/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/**
 * @file radioaes_hw.c
 * @brief Silicon Labs EFR32MG21/EFR32MG24 hardware RADIOAES implementation of
 *        `zigbee_hw_aes128_*` (`sli_protocol_crypto` / `sli_aes_crypt_ecb_radio`).
 *
 * Compile with `-DEFR32_GSDK_PRESENT` inside Simplicity SDK 2026.6.1.
 * All intermediate CBC-MAC state and keystream blocks on the stack are
 * explicitly zeroized before returning.
 */

#include "radioaes_hw.h"

#include <string.h>

#ifdef EFR32_GSDK_PRESENT
#include "sl_status.h"
#include "sli_protocol_crypto.h"
#endif

/* Diagnostic counter latched whenever hardware RADIOAES returns an error. */
volatile uint32_t g_radioaes_hw_faults = 0u;

#if defined(EFR32_GSDK_PRESENT) && !defined(ZIGBEE_SIM_ALLOW_CRYPTO_FAULT)
extern __attribute__((noreturn)) void zigbee_efr32_panic_trap(void);
#endif

static void radioaes_on_hw_fault(void)
{
    g_radioaes_hw_faults++;
#if defined(EFR32_GSDK_PRESENT) && !defined(ZIGBEE_SIM_ALLOW_CRYPTO_FAULT)
    zigbee_efr32_panic_trap();
#endif
}

void zigbee_hw_secure_zero(void *ptr, size_t len)
{
    if (ptr == NULL || len == 0u) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len > 0u) {
        *p++ = 0u;
        len--;
    }
}

bool zigbee_hw_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len)
{
    if (len == 0u) {
        return true;
    }
    if (a == NULL || b == NULL) {
        return false;
    }
    volatile uint8_t diff = 0u;
    for (size_t i = 0u; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0u;
}

static inline bool radioaes_ecb_block(
    const uint8_t key[16],
    const uint8_t in_blk[16],
    uint8_t out_blk[16])
{
#ifdef EFR32_GSDK_PRESENT
    return sli_aes_crypt_ecb_radio(true, key, 128u, in_blk, out_blk) == SL_STATUS_OK;
#else
#if defined(__arm__) || defined(__thumb__)
#error "EFR32_GSDK_PRESENT required on ARM"
#endif
    /* Host-compile stub when Simplicity SDK headers are not present. */
    (void)key;
    if (in_blk != out_blk) {
        memcpy(out_blk, in_blk, 16u);
    }
    return true;
#endif
}

void zigbee_hw_aes128_ecb_encrypt(
    const uint8_t key[16],
    const uint8_t input[16],
    uint8_t output[16])
{
    if (key == NULL || input == NULL || output == NULL) {
        return;
    }
    if (!radioaes_ecb_block(key, input, output)) {
        zigbee_hw_secure_zero(output, 16u);
        radioaes_on_hw_fault();
    }
}

void zigbee_hw_aes128_ecb_encrypt_blocks(
    const uint8_t key[16],
    const uint8_t *in_blocks,
    uint8_t *out_blocks,
    size_t num_blocks)
{
    if (key == NULL || in_blocks == NULL || out_blocks == NULL || num_blocks == 0u) {
        return;
    }
    for (size_t i = 0u; i < num_blocks; i++) {
        if (!radioaes_ecb_block(key, &in_blocks[i * 16u], &out_blocks[i * 16u])) {
            zigbee_hw_secure_zero(out_blocks, num_blocks * 16u);
            radioaes_on_hw_fault();
            return;
        }
    }
}

static bool cbc_mac_absorb_aad(
    const uint8_t key[16],
    uint8_t cbc[16],
    const uint8_t *aad,
    size_t aad_len)
{
    /* RFC 3610 Section 2.2: 2-byte big-endian length prefix for 0 < aad_len < 0xFF00. */
    uint8_t blk[16];
    memset(blk, 0, sizeof(blk));
    blk[0] = (uint8_t)((aad_len >> 8u) & 0xFFu);
    blk[1] = (uint8_t)(aad_len & 0xFFu);

    size_t first_copy = (aad_len <= 14u) ? aad_len : 14u;
    if (first_copy > 0u) {
        memcpy(&blk[2], aad, first_copy);
    }
    for (size_t i = 0u; i < 16u; i++) {
        cbc[i] ^= blk[i];
    }
    if (!radioaes_ecb_block(key, cbc, cbc)) {
        zigbee_hw_secure_zero(blk, sizeof(blk));
        return false;
    }

    size_t off = first_copy;
    while (off < aad_len) {
        size_t chunk = aad_len - off;
        if (chunk > 16u) {
            chunk = 16u;
        }
        for (size_t i = 0u; i < chunk; i++) {
            cbc[i] ^= aad[off + i];
        }
        if (!radioaes_ecb_block(key, cbc, cbc)) {
            zigbee_hw_secure_zero(blk, sizeof(blk));
            return false;
        }
        off += chunk;
    }

    zigbee_hw_secure_zero(blk, sizeof(blk));
    return true;
}

static bool ccm_star_crypt_checked(
    const uint8_t key[16],
    const uint8_t nonce[13],
    const uint8_t *aad,
    size_t aad_len,
    uint8_t *buf,
    size_t buf_len,
    uint8_t mic_len,
    bool encrypt,
    uint8_t *mic_out)
{
    if (key == NULL || nonce == NULL
        || (mic_len != 0u && mic_len != 4u && mic_len != 8u && mic_len != 16u)
        || aad_len >= 0xFF00u || buf_len > 0xFFFFu
        || (aad_len > 0u && aad == NULL)
        || (buf_len > 0u && buf == NULL)
        || (mic_len > 0u && mic_out == NULL)) {
        if (buf != NULL && buf_len > 0u && buf_len <= 0xFFFFu) {
            zigbee_hw_secure_zero(buf, buf_len);
        }
        if (mic_out != NULL && mic_len > 0u && mic_len <= 16u) {
            zigbee_hw_secure_zero(mic_out, (size_t)mic_len);
        }
        return false;
    }

#ifdef EFR32_GSDK_PRESENT
    /* Single-shot BA411E DMA CCM* fast-path for authenticated non-empty encrypt.
     * Guard mic_len > 0 && buf_len > 0 (let mic_len == 0 and buf_len == 0 use
     * the ECB loop) and buf_len <= 255 && aad_len <= 255 against SiSDK's
     * `(uint8_t)length >> 8` bug. */
    if (encrypt && mic_len > 0u && buf_len > 0u && buf_len <= 255u && aad_len <= 255u) {
        uint8_t dummy_aad = 0u;
        const uint8_t *aad_ptr = (aad != NULL) ? aad : &dummy_aad;
        sl_status_t st = sli_ccm_zigbee(
            true,
            buf,
            buf,
            buf_len,
            key,
            nonce,
            aad_ptr,
            aad_len,
            mic_out,
            (size_t)mic_len);
        if (st == SL_STATUS_OK) {
            return true;
        }
        zigbee_hw_secure_zero(buf, buf_len);
        zigbee_hw_secure_zero(mic_out, (size_t)mic_len);
        radioaes_on_hw_fault();
        return false;
    }
#endif

    /* A_0 = [L'=1, nonce[0..13], ctr=0x0000]. */
    uint8_t a_blk[16];
    uint8_t s_blk[16];
    uint8_t cbc[16];
    memset(a_blk, 0, sizeof(a_blk));
    memset(s_blk, 0, sizeof(s_blk));
    memset(cbc, 0, sizeof(cbc));

    a_blk[0] = 0x01u;
    memcpy(&a_blk[1], nonce, 13u);
    a_blk[14] = 0x00u;
    a_blk[15] = 0x00u;

    bool ok = true;

    /* 1. Initialize CBC-MAC with B_0 and AAD if MIC is requested. */
    if (mic_len > 0u) {
        uint8_t b0[16];
        uint8_t m_prime = (uint8_t)(((mic_len - 2u) >> 1u) << 3u);
        b0[0] = (uint8_t)((aad_len > 0u ? 0x40u : 0x00u) | m_prime | 0x01u);
        memcpy(&b0[1], nonce, 13u);
        b0[14] = (uint8_t)((buf_len >> 8u) & 0xFFu);
        b0[15] = (uint8_t)(buf_len & 0xFFu);

        ok = radioaes_ecb_block(key, b0, cbc);
        zigbee_hw_secure_zero(b0, sizeof(b0));

        if (ok && aad_len > 0u) {
            ok = cbc_mac_absorb_aad(key, cbc, aad, aad_len);
        }
    }

    /* 2. Payload CTR encryption/decryption + CBC-MAC authentication. */
    uint16_t ctr = 1u;
    size_t off = 0u;
    while (ok && off < buf_len) {
        size_t chunk = buf_len - off;
        if (chunk > 16u) {
            chunk = 16u;
        }

        a_blk[14] = (uint8_t)((ctr >> 8u) & 0xFFu);
        a_blk[15] = (uint8_t)(ctr & 0xFFu);
        if (!radioaes_ecb_block(key, a_blk, s_blk)) {
            ok = false;
            break;
        }

        if (encrypt) {
            if (mic_len > 0u) {
                for (size_t i = 0u; i < chunk; i++) {
                    cbc[i] ^= buf[off + i];
                }
                if (!radioaes_ecb_block(key, cbc, cbc)) {
                    ok = false;
                    break;
                }
            }
            for (size_t i = 0u; i < chunk; i++) {
                buf[off + i] ^= s_blk[i];
            }
        } else {
            for (size_t i = 0u; i < chunk; i++) {
                buf[off + i] ^= s_blk[i];
            }
            if (mic_len > 0u) {
                for (size_t i = 0u; i < chunk; i++) {
                    cbc[i] ^= buf[off + i];
                }
                if (!radioaes_ecb_block(key, cbc, cbc)) {
                    ok = false;
                    break;
                }
            }
        }

        ctr++;
        off += chunk;
    }

    /* 3. Mask authentication tag T with S_0 = E(K, A_0). */
    if (ok && mic_len > 0u) {
        a_blk[14] = 0x00u;
        a_blk[15] = 0x00u;
        if (!radioaes_ecb_block(key, a_blk, s_blk)) {
            ok = false;
        } else {
            for (size_t i = 0u; i < (size_t)mic_len; i++) {
                mic_out[i] = (uint8_t)(cbc[i] ^ s_blk[i]);
            }
        }
    }

    if (!ok) {
        if (buf != NULL && buf_len > 0u) {
            zigbee_hw_secure_zero(buf, buf_len);
        }
        if (mic_out != NULL && mic_len > 0u) {
            zigbee_hw_secure_zero(mic_out, (size_t)mic_len);
        }
    }

    /* Zeroize all stack intermediates before returning or trapping on HW fault. */
    zigbee_hw_secure_zero(a_blk, sizeof(a_blk));
    zigbee_hw_secure_zero(s_blk, sizeof(s_blk));
    zigbee_hw_secure_zero(cbc, sizeof(cbc));
    if (!ok) {
        radioaes_on_hw_fault();
    }
    return ok;
}

void zigbee_hw_aes128_ccm_star_crypt(
    const uint8_t key[16],
    const uint8_t nonce[13],
    const uint8_t *aad,
    size_t aad_len,
    uint8_t *buf,
    size_t buf_len,
    uint8_t mic_len,
    bool encrypt,
    uint8_t *mic_out)
{
    (void)ccm_star_crypt_checked(
        key, nonce, aad, aad_len, buf, buf_len, mic_len, encrypt, mic_out);
}

bool zigbee_hw_aes128_ccm_star_decrypt_verify(
    const uint8_t key[16],
    const uint8_t nonce[13],
    const uint8_t *aad,
    size_t aad_len,
    uint8_t *buf,
    size_t buf_len,
    const uint8_t *expected_mic,
    uint8_t mic_len)
{
    if (key == NULL || nonce == NULL || aad_len >= 0xFF00u || buf_len > 0xFFFFu
        || (aad_len > 0u && aad == NULL) || (buf_len > 0u && buf == NULL)) {
        if (buf != NULL && buf_len > 0u && buf_len <= 0xFFFFu) {
            zigbee_hw_secure_zero(buf, buf_len);
        }
        return false;
    }
    if (mic_len == 0u) {
        return ccm_star_crypt_checked(
            key, nonce, aad, aad_len, buf, buf_len, 0u, false, NULL);
    }
    if (expected_mic == NULL || (mic_len != 4u && mic_len != 8u && mic_len != 16u)) {
        if (buf != NULL && buf_len > 0u) {
            zigbee_hw_secure_zero(buf, buf_len);
        }
        return false;
    }

#ifdef EFR32_GSDK_PRESENT
    /* Single-shot BA411E DMA CCM* decrypt + hardware tag verify.
     * Guard mic_len > 0 && buf_len > 0 (let buf_len == 0 use ECB loop) and
     * buf_len <= 255 && aad_len <= 255 against SiSDK's `(uint8_t)length >> 8` bug. */
    if (mic_len > 0u && buf_len > 0u && buf_len <= 255u && aad_len <= 255u) {
        uint8_t dummy_aad = 0u;
        const uint8_t *aad_ptr = (aad != NULL) ? aad : &dummy_aad;
        uint8_t tag_copy[16];
        memcpy(tag_copy, expected_mic, (size_t)mic_len);
        sl_status_t st = sli_ccm_zigbee(
            false,
            buf,
            buf,
            buf_len,
            key,
            nonce,
            aad_ptr,
            aad_len,
            tag_copy,
            (size_t)mic_len);
        zigbee_hw_secure_zero(tag_copy, sizeof(tag_copy));
        if (st == SL_STATUS_OK) {
            return true;
        }
        zigbee_hw_secure_zero(buf, buf_len);
        if (st != SL_STATUS_INVALID_SIGNATURE) {
            radioaes_on_hw_fault();
        }
        return false;
    }
#endif

    uint8_t computed_mic[16];
    memset(computed_mic, 0, sizeof(computed_mic));
    bool crypt_ok = ccm_star_crypt_checked(
        key, nonce, aad, aad_len, buf, buf_len, mic_len, false, computed_mic);

    bool ok = crypt_ok && zigbee_hw_ct_memeq(computed_mic, expected_mic, (size_t)mic_len);
    zigbee_hw_secure_zero(computed_mic, sizeof(computed_mic));
    if (!ok && buf != NULL && buf_len > 0u) {
        zigbee_hw_secure_zero(buf, buf_len);
    }
    return ok;
}
