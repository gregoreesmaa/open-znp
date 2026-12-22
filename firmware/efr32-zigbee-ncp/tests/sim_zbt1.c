/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/**
 * @file sim_zbt1.c
 * @brief Full host-side C simulator & verification harness for the actual
 *        ZBT-1 (EFR32MG21) C firmware (`src/main.c`, `src/rail_driver.c`,
 *        `src/nvm3_store.c`, `src/radioaes_hw.c`).
 */

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mock_gsdk.h"
#include "nvm3_store.h"
#include "radioaes_hw.h"
#include "rail_driver.h"
#include "zigbee_ncp_ffi.h"

/* Declarations from src/main.c */
extern void app_init(void);
extern void app_process_action(void);
extern void zigbee_efr32_panic_trap(void);
extern void HardFault_Handler(void);
extern bool zigbee_efr32_sniff_bootloader_trigger(const uint8_t *data, size_t len);

/* =========================================================================
 * 1. Global Mock Peripheral Instances & State
 * ========================================================================= */

EMU_TypeDef g_mock_emu;
CMU_TypeDef g_mock_cmu;
WDOG_TypeDef g_mock_wdog0;
DEVINFO_TypeDef g_mock_devinfo;
USART_TypeDef g_mock_usart0;

static sl_iostream_t g_vcom_stream;
static sl_iostream_uart_t g_vcom_uart;
sl_iostream_t *sl_iostream_vcom_handle = &g_vcom_stream;
sl_iostream_uart_t *sl_iostream_uart_vcom_handle = &g_vcom_uart;

static nvm3_Handle_t g_nvm3_handle_obj;
nvm3_Handle_t *nvm3_defaultHandle = &g_nvm3_handle_obj;

static RAIL_TxPowerConfig_t g_pa_cfg_2p4;
static int g_rail_handle_sentinel;

mock_gsdk_state_t g_mock;
bool *g_mock_early_boot_checked_ptr = NULL;

void mock_gsdk_simulate_mcu_reset(void)
{
    if (g_mock_early_boot_checked_ptr != NULL) {
        *g_mock_early_boot_checked_ptr = false;
    }
}

/* =========================================================================
 * 2. Minimal Standard Reference AES-128 ECB (FIPS 197) for RADIOAES Mock
 * ========================================================================= */

static const uint8_t k_aes_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static uint8_t aes_xtime(uint8_t x)
{
    return (uint8_t)((x << 1u) ^ ((x & 0x80u) ? 0x1Bu : 0x00u));
}

static void ref_aes128_encrypt_block(
    const uint8_t key[16],
    const uint8_t in[16],
    uint8_t out[16])
{
    static const uint8_t rcon[10] = {
        0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36
    };
    uint8_t rk[176];
    memcpy(rk, key, 16u);
    for (int i = 4; i < 44; i++) {
        uint8_t t[4];
        memcpy(t, &rk[(i - 1) * 4], 4u);
        if ((i % 4) == 0) {
            uint8_t tmp = t[0];
            t[0] = k_aes_sbox[t[1]] ^ rcon[(i / 4) - 1];
            t[1] = k_aes_sbox[t[2]];
            t[2] = k_aes_sbox[t[3]];
            t[3] = k_aes_sbox[tmp];
        }
        for (int j = 0; j < 4; j++) {
            rk[i * 4 + j] = rk[(i - 4) * 4 + j] ^ t[j];
        }
    }

    uint8_t s[16];
    memcpy(s, in, 16u);
    for (int i = 0; i < 16; i++) {
        s[i] ^= rk[i];
    }

    for (int round = 1; round <= 10; round++) {
        for (int i = 0; i < 16; i++) {
            s[i] = k_aes_sbox[s[i]];
        }
        /* ShiftRows */
        uint8_t t;
        t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        t = s[2]; s[2] = s[10]; s[10] = t;
        t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;

        if (round < 10) {
            /* MixColumns */
            for (int c = 0; c < 4; c++) {
                uint8_t *col = &s[c * 4];
                uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
                uint8_t x = a0 ^ a1 ^ a2 ^ a3;
                col[0] ^= x ^ aes_xtime((uint8_t)(a0 ^ a1));
                col[1] ^= x ^ aes_xtime((uint8_t)(a1 ^ a2));
                col[2] ^= x ^ aes_xtime((uint8_t)(a2 ^ a3));
                col[3] ^= x ^ aes_xtime((uint8_t)(a3 ^ a0));
            }
        }
        for (int i = 0; i < 16; i++) {
            s[i] ^= rk[round * 16 + i];
        }
    }
    memcpy(out, s, 16u);
}

sl_status_t sli_aes_crypt_ecb_radio(
    bool encrypt,
    const uint8_t *key,
    unsigned int key_bits,
    const uint8_t *input,
    uint8_t *output)
{
    if (g_mock.radioaes_force_fail) {
        return SL_STATUS_FAIL;
    }
    if (g_mock.radioaes_fail_countdown > 0u) {
        g_mock.radioaes_fail_countdown--;
        if (g_mock.radioaes_fail_countdown == 0u) {
            return SL_STATUS_FAIL;
        }
    }
    if (!encrypt || key == NULL || key_bits != 128u || input == NULL || output == NULL) {
        return SL_STATUS_FAIL;
    }
    ref_aes128_encrypt_block(key, input, output);
    return SL_STATUS_OK;
}

sl_status_t sli_ccm_zigbee(
    bool encrypt,
    const unsigned char *data_in,
    unsigned char *data_out,
    size_t length,
    const unsigned char *key,
    const unsigned char *iv,
    const unsigned char *aad,
    size_t aad_len,
    unsigned char *tag,
    size_t tag_len)
{
    g_mock.sli_ccm_zigbee_calls++;
    if (g_mock.radioaes_force_fail) {
        return SL_STATUS_FAIL;
    }
    if (g_mock.radioaes_fail_countdown > 0u) {
        g_mock.radioaes_fail_countdown--;
        if (g_mock.radioaes_fail_countdown == 0u) {
            return SL_STATUS_FAIL;
        }
    }
    if (key == NULL || iv == NULL) {
        return SL_STATUS_FAIL;
    }
    if (tag_len != 0u && tag_len != 4u && tag_len != 8u && tag_len != 16u) {
        return SL_STATUS_FAIL;
    }
    if (tag_len > 0u && tag == NULL) {
        return SL_STATUS_FAIL;
    }
    /* Reproduce SiSDK `(uint8_t) length >> 8` bug if caller forgets the <= 255 guard. */
    uint8_t b0_len_hi = (uint8_t)((uint8_t)length >> 8u);
    uint8_t b0_len_lo = (uint8_t)length;
    uint8_t aad_len_hi = (uint8_t)((uint8_t)aad_len >> 8u);
    uint8_t aad_len_lo = (uint8_t)aad_len;

    uint8_t a_blk[16], s_blk[16], cbc[16];
    memset(a_blk, 0, sizeof(a_blk));
    memset(s_blk, 0, sizeof(s_blk));
    memset(cbc, 0, sizeof(cbc));
    a_blk[0] = 0x01u;
    memcpy(&a_blk[1], iv, 13u);

    if (tag_len > 0u) {
        uint8_t b0[16];
        uint8_t m_prime = (uint8_t)(((tag_len - 2u) >> 1u) << 3u);
        b0[0] = (uint8_t)((aad_len > 0u ? 0x40u : 0x00u) | m_prime | 0x01u);
        memcpy(&b0[1], iv, 13u);
        b0[14] = b0_len_hi;
        b0[15] = b0_len_lo;
        ref_aes128_encrypt_block(key, b0, cbc);
        if (aad_len > 0u) {
            uint8_t blk[16];
            memset(blk, 0, sizeof(blk));
            blk[0] = aad_len_hi;
            blk[1] = aad_len_lo;
            size_t first = (aad_len <= 14u) ? aad_len : 14u;
            memcpy(&blk[2], aad, first);
            for (size_t i = 0u; i < 16u; i++) {
                cbc[i] ^= blk[i];
            }
            ref_aes128_encrypt_block(key, cbc, cbc);
            size_t off = first;
            while (off < aad_len) {
                size_t chunk = ((aad_len - off) > 16u) ? 16u : (aad_len - off);
                for (size_t i = 0u; i < chunk; i++) {
                    cbc[i] ^= aad[off + i];
                }
                ref_aes128_encrypt_block(key, cbc, cbc);
                off += chunk;
            }
        }
    }

    uint16_t ctr = 1u;
    size_t off = 0u;
    while (off < length) {
        size_t chunk = ((length - off) > 16u) ? 16u : (length - off);
        a_blk[14] = (uint8_t)((ctr >> 8u) & 0xFFu);
        a_blk[15] = (uint8_t)(ctr & 0xFFu);
        ref_aes128_encrypt_block(key, a_blk, s_blk);
        if (encrypt) {
            if (tag_len > 0u) {
                for (size_t i = 0u; i < chunk; i++) {
                    cbc[i] ^= data_in[off + i];
                }
                ref_aes128_encrypt_block(key, cbc, cbc);
            }
            for (size_t i = 0u; i < chunk; i++) {
                data_out[off + i] = (uint8_t)(data_in[off + i] ^ s_blk[i]);
            }
        } else {
            for (size_t i = 0u; i < chunk; i++) {
                data_out[off + i] = (uint8_t)(data_in[off + i] ^ s_blk[i]);
            }
            if (tag_len > 0u) {
                for (size_t i = 0u; i < chunk; i++) {
                    cbc[i] ^= data_out[off + i];
                }
                ref_aes128_encrypt_block(key, cbc, cbc);
            }
        }
        ctr++;
        off += chunk;
    }

    if (tag_len > 0u) {
        a_blk[14] = 0x00u;
        a_blk[15] = 0x00u;
        ref_aes128_encrypt_block(key, a_blk, s_blk);
        if (encrypt) {
            for (size_t i = 0u; i < tag_len; i++) {
                tag[i] = (uint8_t)(cbc[i] ^ s_blk[i]);
            }
        } else {
            uint8_t diff = 0u;
            for (size_t i = 0u; i < tag_len; i++) {
                diff |= (uint8_t)((cbc[i] ^ s_blk[i]) ^ tag[i]);
            }
            if (diff != 0u) {
                return SL_STATUS_INVALID_SIGNATURE;
            }
        }
    }
    return SL_STATUS_OK;
}

/* =========================================================================
 * 3. Virtual Flash-Backed NVM3 Mock
 * ========================================================================= */

#define MOCK_NVM3_MAX_OBJECTS 512u
#define MOCK_NVM3_MAX_OBJ_LEN 2048u

typedef struct {
    bool in_use;
    uint32_t key;
    size_t len;
    uint8_t data[MOCK_NVM3_MAX_OBJ_LEN];
} mock_nvm3_obj_t;

static mock_nvm3_obj_t g_nvm3_flash[MOCK_NVM3_MAX_OBJECTS];

void mock_gsdk_nvm3_wipe_flash(void)
{
    memset(g_nvm3_flash, 0, sizeof(g_nvm3_flash));
}

static int mock_nvm3_find(uint32_t key)
{
    for (uint32_t i = 0u; i < MOCK_NVM3_MAX_OBJECTS; i++) {
        if (g_nvm3_flash[i].in_use && g_nvm3_flash[i].key == key) {
            return (int)i;
        }
    }
    return -1;
}

Ecode_t nvm3_initDefault(void)
{
    g_mock.nvm3_init_calls++;
    return ECODE_NVM3_OK;
}

size_t nvm3_enumObjects(
    nvm3_Handle_t *h,
    nvm3_ObjectKey_t *keyListPtr,
    size_t keyListSize,
    nvm3_ObjectKey_t keyMin,
    nvm3_ObjectKey_t keyMax)
{
    (void)h;
    size_t found = 0u;
    for (uint32_t i = 0u; i < MOCK_NVM3_MAX_OBJECTS; i++) {
        if (g_nvm3_flash[i].in_use
            && g_nvm3_flash[i].key >= keyMin
            && g_nvm3_flash[i].key <= keyMax) {
            if (keyListPtr != NULL) {
                if (found >= keyListSize) {
                    break;
                }
                keyListPtr[found] = g_nvm3_flash[i].key;
            }
            found++;
        }
    }
    return found;
}

static void mock_nvm3_log_op(uint8_t op_type, uint32_t key)
{
    if (g_mock.nvm3_op_log_len < 16u) {
        g_mock.nvm3_op_log_types[g_mock.nvm3_op_log_len] = op_type;
        g_mock.nvm3_op_log_keys[g_mock.nvm3_op_log_len] = key;
        g_mock.nvm3_op_log_len++;
    }
}

Ecode_t nvm3_getObjectInfo(
    nvm3_Handle_t *h,
    uint32_t key,
    uint32_t *type,
    size_t *len)
{
    (void)h;
    if (g_mock.nvm3_fail_next_info) {
        g_mock.nvm3_fail_next_info = false;
        return ECODE_NVM3_ERR_IO;
    }
    int idx = mock_nvm3_find(key);
    if (idx < 0) {
        return ECODE_NVM3_ERR_KEY_NOT_FOUND;
    }
    if (type != NULL) {
        *type = NVM3_OBJECTTYPE_DATA;
    }
    if (len != NULL) {
        *len = g_nvm3_flash[idx].len;
    }
    return ECODE_NVM3_OK;
}

Ecode_t nvm3_readData(
    nvm3_Handle_t *h,
    uint32_t key,
    void *value,
    size_t len)
{
    (void)h;
    if (g_mock.nvm3_fail_next_read) {
        g_mock.nvm3_fail_next_read = false;
        return ECODE_NVM3_ERR_IO;
    }
    int idx = mock_nvm3_find(key);
    if (idx < 0) {
        return ECODE_NVM3_ERR_KEY_NOT_FOUND;
    }
    if (len > g_nvm3_flash[idx].len) {
        return ECODE_NVM3_ERR_IO;
    }
    if (len > 0u) {
        memcpy(value, g_nvm3_flash[idx].data, len);
    }
    return ECODE_NVM3_OK;
}

Ecode_t nvm3_readPartialData(
    nvm3_Handle_t *h,
    uint32_t key,
    void *value,
    size_t ofs,
    size_t len)
{
    (void)h;
    if (g_mock.nvm3_fail_next_read) {
        g_mock.nvm3_fail_next_read = false;
        return ECODE_NVM3_ERR_IO;
    }
    int idx = mock_nvm3_find(key);
    if (idx < 0) {
        return ECODE_NVM3_ERR_KEY_NOT_FOUND;
    }
    if (ofs > g_nvm3_flash[idx].len || len > (g_nvm3_flash[idx].len - ofs)) {
        return ECODE_NVM3_ERR_IO;
    }
    if (len > 0u) {
        memcpy(value, &g_nvm3_flash[idx].data[ofs], len);
    }
    return ECODE_NVM3_OK;
}

Ecode_t nvm3_writeData(
    nvm3_Handle_t *h,
    uint32_t key,
    const void *value,
    size_t len)
{
    (void)h;
    if (g_mock.nvm3_fail_next_write) {
        g_mock.nvm3_fail_next_write = false;
        return ECODE_NVM3_ERR_IO;
    }
    if (g_mock.nvm3_storage_full_next_write) {
        g_mock.nvm3_storage_full_next_write = false;
        return ECODE_NVM3_ERR_STORAGE_FULL;
    }
    if (len > MOCK_NVM3_MAX_OBJ_LEN) {
        return ECODE_NVM3_ERR_IO;
    }
    int idx = mock_nvm3_find(key);
    if (idx < 0) {
        for (uint32_t i = 0u; i < MOCK_NVM3_MAX_OBJECTS; i++) {
            if (!g_nvm3_flash[i].in_use) {
                idx = (int)i;
                break;
            }
        }
    }
    if (idx < 0) {
        return ECODE_NVM3_ERR_STORAGE_FULL;
    }
    g_nvm3_flash[idx].in_use = true;
    g_nvm3_flash[idx].key = key;
    g_nvm3_flash[idx].len = len;
    if (len > 0u && value != NULL) {
        memcpy(g_nvm3_flash[idx].data, value, len);
    }
    g_mock.nvm3_write_calls++;
    mock_nvm3_log_op(MOCK_NVM3_OP_WRITE, key);
    return ECODE_NVM3_OK;
}

Ecode_t nvm3_deleteObject(nvm3_Handle_t *h, uint32_t key)
{
    (void)h;
    if (g_mock.nvm3_fail_next_delete) {
        g_mock.nvm3_fail_next_delete = false;
        return ECODE_NVM3_ERR_IO;
    }
    mock_nvm3_log_op(MOCK_NVM3_OP_DELETE, key);
    int idx = mock_nvm3_find(key);
    if (idx < 0) {
        return ECODE_NVM3_ERR_KEY_NOT_FOUND;
    }
    g_nvm3_flash[idx].in_use = false;
    g_nvm3_flash[idx].key = 0u;
    g_nvm3_flash[idx].len = 0u;
    return ECODE_NVM3_OK;
}

bool nvm3_repackNeeded(nvm3_Handle_t *h)
{
    (void)h;
    return g_mock.nvm3_repack_needed;
}

Ecode_t nvm3_repack(nvm3_Handle_t *h)
{
    (void)h;
    g_mock.nvm3_repack_calls++;
    g_mock.nvm3_repack_needed = false;
    return ECODE_NVM3_OK;
}

/* =========================================================================
 * 4. Virtual RAIL 2.x Mock
 * ========================================================================= */

#define MOCK_RAIL_RXQ_CAP 16u

typedef struct {
    bool valid;
    uint8_t buf[130]; /* [0]=PHR, [1..psdu_len]=PSDU */
    uint16_t packet_bytes;
    bool is_ack;
    int8_t rssi;
    uint8_t lqi;
} mock_rail_rx_pkt_t;

static mock_rail_rx_pkt_t g_rail_rxq[MOCK_RAIL_RXQ_CAP];
static uint32_t g_rail_rxq_head = 0u;
static uint32_t g_rail_rxq_tail = 0u;

const RAIL_TxPowerConfig_t *sl_rail_util_pa_get_tx_power_config_2p4ghz(void)
{
    return &g_pa_cfg_2p4;
}

RAIL_Handle_t RAIL_Init(RAIL_Config_t *config, void *initCompleteCallback)
{
    (void)initCompleteCallback;
    g_mock.rail_init_calls++;
    if (config != NULL) {
        g_mock.rail_cb = config->eventsCallback;
    }
    return (RAIL_Handle_t)&g_rail_handle_sentinel;
}

RAIL_Status_t RAIL_ConfigCal(RAIL_Handle_t handle, RAIL_CalMask_t calEnable)
{
    (void)handle;
    (void)calEnable;
    return RAIL_STATUS_NO_ERROR;
}

uint16_t RAIL_SetTxFifo(
    RAIL_Handle_t handle,
    uint8_t *addr,
    uint16_t initLength,
    uint16_t size)
{
    (void)handle;
    (void)addr;
    (void)initLength;
    return size;
}

RAIL_Status_t RAIL_IEEE802154_Init(
    RAIL_Handle_t handle,
    const RAIL_IEEE802154_Config_t *config)
{
    (void)handle;
    if (config != NULL) {
        g_mock.rail_last_ack_timeout_us = config->ackConfig.ackTimeout;
    }
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_IEEE802154_Config2p4GHzRadio(RAIL_Handle_t handle)
{
    (void)handle;
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_Calibrate(
    RAIL_Handle_t handle,
    void *calValues,
    RAIL_CalMask_t calForce)
{
    (void)handle;
    (void)calValues;
    (void)calForce;
    g_mock.rail_calibrate_order = ++g_mock.rail_init_seq;
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_ConfigTxPower(
    RAIL_Handle_t handle,
    const RAIL_TxPowerConfig_t *config)
{
    (void)handle;
    (void)config;
    g_mock.rail_config_tx_power_order = ++g_mock.rail_init_seq;
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_SetTxPowerDbm(RAIL_Handle_t handle, RAIL_TxPower_t power)
{
    (void)handle;
    g_mock.rail_last_tx_power_ddbm = power;
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_ConfigRxOptions(
    RAIL_Handle_t handle,
    RAIL_RxOptions_t mask,
    RAIL_RxOptions_t options)
{
    (void)handle;
    (void)mask;
    (void)options;
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_ConfigEvents(
    RAIL_Handle_t handle,
    RAIL_Events_t mask,
    RAIL_Events_t events)
{
    (void)handle;
    (void)mask;
    g_mock.rail_last_events_mask = events;
    return RAIL_STATUS_NO_ERROR;
}

void mock_gsdk_sync_wdog_regs(void)
{
    /* Emulate EFR32 Series-2 SET/CLR register aliasing for WDOG0->EN and CMD.
     * Process EN_CLR before EN_SET so disable-then-reenable in wdog0_init_4s()
     * accurately leaves WDOG0 enabled. */
    if (WDOG0->EN_CLR != 0u) {
        WDOG0->EN &= ~WDOG0->EN_CLR;
        WDOG0->EN_CLR = 0u;
    }
    if (WDOG0->EN_SET != 0u) {
        WDOG0->EN |= WDOG0->EN_SET;
        WDOG0->EN_SET = 0u;
    }
    if ((WDOG0->CMD & WDOG_CMD_CLEAR) != 0u) {
        WDOGn_Feed(WDOG0);
        WDOG0->CMD &= ~WDOG_CMD_CLEAR;
    }
}

uint32_t RAIL_GetTime(void)
{
    mock_gsdk_sync_wdog_regs();
    return g_mock.rail_time_us;
}

uint16_t RAIL_WriteTxFifo(
    RAIL_Handle_t handle,
    const uint8_t *dataPtr,
    uint16_t writeLength,
    bool reset)
{
    (void)handle;
    (void)reset;
    if (writeLength > sizeof(g_mock.rail_last_tx_fifo)) {
        return 0u;
    }
    memcpy(g_mock.rail_last_tx_fifo, dataPtr, writeLength);
    g_mock.rail_last_tx_fifo_len = writeLength;
    return writeLength;
}

static uint32_t g_mock_rail_tx_fail_count = 0u;
static RAIL_TxPower_t g_mock_power_at_last_start_rx = 0;

RAIL_Status_t RAIL_StartCcaCsmaTx(
    RAIL_Handle_t handle,
    uint16_t channel,
    RAIL_TxOptions_t options,
    const RAIL_CsmaConfig_t *csmaConfig,
    void *schedulerInfo)
{
    (void)handle;
    (void)schedulerInfo;
    g_mock.rail_tx_calls++;
    g_mock.rail_last_tx_channel = channel;
    g_mock.rail_last_tx_options = options;
    if (csmaConfig != NULL) {
        g_mock.rail_last_csma_cfg = *csmaConfig;
    }
    if (g_mock_rail_tx_fail_count > 0u) {
        g_mock_rail_tx_fail_count--;
        return RAIL_STATUS_INVALID_STATE;
    }
    g_mock.rail_radio_state = RAIL_RF_STATE_TX;
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_StopTx(RAIL_Handle_t handle, uint8_t mode)
{
    (void)handle;
    (void)mode;
    g_mock.rail_stop_tx_calls++;
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_StartRx(
    RAIL_Handle_t handle,
    uint16_t channel,
    void *schedulerInfo)
{
    (void)handle;
    (void)schedulerInfo;
    g_mock.rail_start_rx_calls++;
    g_mock.rail_last_rx_channel = channel;
    g_mock_power_at_last_start_rx = g_mock.rail_last_tx_power_ddbm;
    g_mock.rail_radio_state = RAIL_RF_STATE_RX;
    return RAIL_STATUS_NO_ERROR;
}

void RAIL_Idle(RAIL_Handle_t handle, uint8_t mode, bool wait)
{
    (void)handle;
    (void)mode;
    (void)wait;
    g_mock.rail_idle_calls++;
    g_mock.rail_radio_state = RAIL_RF_STATE_IDLE;
}

void RAIL_ResetFifo(RAIL_Handle_t handle, bool txFifo, bool rxFifo)
{
    (void)handle;
    if (txFifo) {
        g_mock.rail_reset_tx_fifo_calls++;
    }
    if (rxFifo) {
        g_mock.rail_reset_rx_fifo_calls++;
        g_rail_rxq_head = 0u;
        g_rail_rxq_tail = 0u;
    }
}

RAIL_RadioState_t RAIL_GetRadioState(RAIL_Handle_t handle)
{
    (void)handle;
    return g_mock.rail_radio_state;
}

RAIL_Status_t RAIL_IEEE802154_SetPanId(RAIL_Handle_t h, uint16_t panId, uint8_t idx)
{
    (void)h; (void)panId; (void)idx;
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_IEEE802154_SetShortAddress(RAIL_Handle_t h, uint16_t addr, uint8_t idx)
{
    (void)h; (void)addr; (void)idx;
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_IEEE802154_SetLongAddress(RAIL_Handle_t h, const uint8_t *addr, uint8_t idx)
{
    (void)h; (void)addr; (void)idx;
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_IEEE802154_GetAddress(
    RAIL_Handle_t handle,
    RAIL_IEEE802154_Address_t *pAddress)
{
    (void)handle;
    if (!g_mock.rail_data_req_addr_valid || pAddress == NULL) {
        return RAIL_STATUS_INVALID_STATE;
    }
    *pAddress = g_mock.rail_data_req_addr;
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_IEEE802154_SetFramePending(RAIL_Handle_t handle)
{
    (void)handle;
    g_mock.rail_frame_pending_calls++;
    return RAIL_STATUS_NO_ERROR;
}

void mock_gsdk_queue_rx_frame(
    const uint8_t *psdu,
    uint8_t psdu_len,
    bool is_ack,
    int8_t rssi,
    uint8_t lqi)
{
    uint32_t next = (g_rail_rxq_head + 1u) % MOCK_RAIL_RXQ_CAP;
    if (next == g_rail_rxq_tail) {
        return;
    }
    mock_rail_rx_pkt_t *p = &g_rail_rxq[g_rail_rxq_head];
    p->valid = true;
    p->buf[0] = psdu_len;
    if (psdu_len > 0u && psdu != NULL) {
        memcpy(&p->buf[1], psdu, psdu_len);
    }
    p->packet_bytes = (uint16_t)(psdu_len + 1u);
    p->is_ack = is_ack;
    p->rssi = rssi;
    p->lqi = lqi;
    g_rail_rxq_head = next;
}

void mock_gsdk_fire_rail_events(RAIL_Events_t events)
{
    if (g_mock.rail_cb != NULL) {
        g_mock.rail_cb((RAIL_Handle_t)&g_rail_handle_sentinel, events);
    }
}

RAIL_RxPacketHandle_t RAIL_GetRxPacketInfo(
    RAIL_Handle_t handle,
    RAIL_RxPacketHandle_t packetHandle,
    RAIL_RxPacketInfo_t *pPacketInfo)
{
    (void)handle;
    (void)packetHandle;
    if (g_rail_rxq_tail == g_rail_rxq_head) {
        return RAIL_RX_PACKET_HANDLE_INVALID;
    }
    mock_rail_rx_pkt_t *p = &g_rail_rxq[g_rail_rxq_tail];
    pPacketInfo->packetStatus = RAIL_RX_PACKET_READY_SUCCESS;
    pPacketInfo->packetBytes = p->packet_bytes;
    pPacketInfo->firstPortionBytes = p->packet_bytes;
    pPacketInfo->firstPortionData = p->buf;
    return (RAIL_RxPacketHandle_t)g_rail_rxq_tail;
}

RAIL_Status_t RAIL_GetRxPacketDetailsAlt(
    RAIL_Handle_t handle,
    RAIL_RxPacketHandle_t packetHandle,
    RAIL_RxPacketDetails_t *pPacketDetails)
{
    (void)handle;
    if (packetHandle >= MOCK_RAIL_RXQ_CAP) {
        return RAIL_STATUS_INVALID_PARAMETER;
    }
    mock_rail_rx_pkt_t *p = &g_rail_rxq[packetHandle];
    pPacketDetails->isAck = p->is_ack;
    pPacketDetails->rssi = p->rssi;
    pPacketDetails->lqi = p->lqi;
    return RAIL_STATUS_NO_ERROR;
}

void RAIL_CopyRxPacket(uint8_t *pDest, const RAIL_RxPacketInfo_t *pPacketInfo)
{
    if (pDest != NULL && pPacketInfo != NULL && pPacketInfo->firstPortionData != NULL) {
        memcpy(pDest, pPacketInfo->firstPortionData, pPacketInfo->packetBytes);
    }
}

RAIL_Status_t RAIL_ReleaseRxPacket(
    RAIL_Handle_t handle,
    RAIL_RxPacketHandle_t packetHandle)
{
    (void)handle;
    (void)packetHandle;
    if (g_rail_rxq_tail != g_rail_rxq_head) {
        g_rail_rxq[g_rail_rxq_tail].valid = false;
        g_rail_rxq_tail = (g_rail_rxq_tail + 1u) % MOCK_RAIL_RXQ_CAP;
    }
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_StartAverageRssi(
    RAIL_Handle_t handle,
    uint16_t channel,
    uint32_t averagingTimeUs,
    void *schedulerInfo)
{
    (void)handle; (void)channel; (void)averagingTimeUs; (void)schedulerInfo;
    return RAIL_STATUS_NO_ERROR;
}

int16_t RAIL_GetAverageRssi(RAIL_Handle_t handle)
{
    (void)handle;
    return -320; /* -80.0 dBm in quarter-dBm */
}

sl_status_t sl_se_init_command_context(sl_se_command_context_t *cmd_ctx)
{
    if (cmd_ctx == NULL) {
        return SL_STATUS_FAIL;
    }
    cmd_ctx->dummy = 1;
    return SL_STATUS_OK;
}

sl_status_t sl_se_deinit_command_context(sl_se_command_context_t *cmd_ctx)
{
    if (cmd_ctx == NULL) {
        return SL_STATUS_FAIL;
    }
    cmd_ctx->dummy = 0;
    g_mock.se_deinit_calls++;
    return SL_STATUS_OK;
}

sl_status_t sl_se_get_random(
    sl_se_command_context_t *cmd_ctx,
    void *data,
    uint32_t num_bytes)
{
    (void)cmd_ctx;
    g_mock.se_random_calls++;
    if (g_mock.se_force_fail || data == NULL) {
        return SL_STATUS_FAIL;
    }
    uint8_t *out = (uint8_t *)data;
    for (uint32_t i = 0u; i < num_bytes; i++) {
        out[i] = (uint8_t)(0x5Cu ^ (uint8_t)(i * 29u));
    }
    return SL_STATUS_OK;
}

uint16_t RAIL_GetRadioEntropy(RAIL_Handle_t handle, uint8_t *buffer, uint16_t bytes)
{
    (void)handle;
    g_mock.rail_entropy_calls++;
    if (g_mock.rail_entropy_force_zero) {
        return 0u;
    }
    for (uint16_t i = 0u; i < bytes; i++) {
        buffer[i] = (uint8_t)(0xA5u ^ (uint8_t)(i * 17u));
    }
    return bytes;
}

/* =========================================================================
 * 5. IRQ, WDOG0, Bootloader/Reset Traps, IOStream VCOM
 * ========================================================================= */

uint32_t mock_core_enter_atomic(void) { return 0u; }
void mock_core_exit_atomic(uint32_t prev) { (void)prev; }
uint32_t mock_core_enter_critical(void) { return 0u; }
void mock_core_exit_critical(uint32_t prev) { (void)prev; }

void __disable_irq(void)
{
    g_mock.irq_disable_calls++;
}

void WDOGn_Feed(WDOG_TypeDef *wdog)
{
    (void)wdog;
    g_mock.wdog_feed_count++;
}

void bootloader_rebootAndInstall(void)
{
    g_mock.bootloader_calls++;
    g_mock.last_trap = MOCK_TRAP_BOOTLOADER;
    if (g_mock.trap_armed) {
        longjmp(g_mock.trap_env, MOCK_TRAP_BOOTLOADER);
    }
    fprintf(stderr, "FATAL: unarmed bootloader_rebootAndInstall()\n");
    exit(99);
}

void NVIC_SystemReset(void)
{
    g_mock.nvic_reset_calls++;
    g_mock.last_trap = MOCK_TRAP_NVIC_RESET;
    if (g_mock.trap_armed) {
        longjmp(g_mock.trap_env, MOCK_TRAP_NVIC_RESET);
    }
    fprintf(stderr, "FATAL: unarmed NVIC_SystemReset()\n");
    exit(98);
}

void sl_iostream_uart_set_auto_cr_lf(sl_iostream_uart_t *uart, bool on)
{
    (void)uart;
    (void)on;
}

void mock_gsdk_uart_push_rx(const uint8_t *data, size_t len)
{
    for (size_t i = 0u; i < len; i++) {
        size_t next = (g_mock.uart_rx_head + 1u) % sizeof(g_mock.uart_rx_buf);
        if (next == g_mock.uart_rx_tail) {
            break;
        }
        g_mock.uart_rx_buf[g_mock.uart_rx_head] = data[i];
        g_mock.uart_rx_head = next;
    }
}

sl_status_t sl_iostream_read(
    sl_iostream_t *stream,
    void *buffer,
    size_t buffer_length,
    size_t *bytes_read)
{
    (void)stream;
    uint8_t *dst = (uint8_t *)buffer;
    size_t limit = buffer_length;
    if (g_mock.uart_rx_max_chunk > 0u && g_mock.uart_rx_max_chunk < limit) {
        limit = g_mock.uart_rx_max_chunk;
    }
    size_t count = 0u;
    while (count < limit && g_mock.uart_rx_tail != g_mock.uart_rx_head) {
        dst[count++] = g_mock.uart_rx_buf[g_mock.uart_rx_tail];
        g_mock.uart_rx_tail = (g_mock.uart_rx_tail + 1u) % sizeof(g_mock.uart_rx_buf);
    }
    if (bytes_read != NULL) {
        *bytes_read = count;
    }
    return (count > 0u) ? SL_STATUS_OK : SL_STATUS_EMPTY;
}

void mock_gsdk_reset_peripherals(void)
{
    memset(&g_mock_emu, 0, sizeof(g_mock_emu));
    memset(&g_mock_cmu, 0, sizeof(g_mock_cmu));
    memset(&g_mock_wdog0, 0, sizeof(g_mock_wdog0));
    memset(&g_mock_devinfo, 0, sizeof(g_mock_devinfo));
    memset(&g_mock_usart0, 0, sizeof(g_mock_usart0));
    g_mock_devinfo.EUI64H = 0x00124B00u;
    g_mock_devinfo.EUI64L = 0x11223344u;
    g_mock_usart0.STATUS = USART_STATUS_TXBL;

    memset(&g_mock, 0, sizeof(g_mock));
    g_mock_rail_tx_fail_count = 0u;
    g_mock_power_at_last_start_rx = 0;
    g_rail_rxq_head = 0u;
    g_rail_rxq_tail = 0u;
}

/* =========================================================================
 * 6. Mock Rust FFI Layer (captures callbacks & calls from C firmware)
 * ========================================================================= */

struct ZigbeeNcpHandle {
    uint64_t ieee;
    zigbee_ncp_nv_vtable_t nv;
    zigbee_ncp_tx_fn znp_tx_cb;
    void *znp_tx_ctx;
    zigbee_ncp_radio_vtable_t radio;
    bool tx_batching;
};

static struct ZigbeeNcpHandle g_ncp_inst;
static uint32_t g_ffi_create_calls = 0u;
static uint8_t g_ffi_last_tclk_seed[32];
static uint32_t g_ffi_tick_calls = 0u;
static uint8_t g_ffi_znp_rx[512];
static size_t g_ffi_znp_rx_len = 0u;

static uint32_t g_ffi_tx_done_calls = 0u;
static uint8_t g_ffi_last_tx_done_token = 0u;
static zigbee_ncp_tx_status_t g_ffi_last_tx_done_status = 0u;

static uint32_t g_ffi_raw_rx_calls = 0u;
static bool g_ffi_reset_radio_on_raw_rx = false;
static bool g_ffi_inject_rx_after_reset = false;
static const uint8_t *g_ffi_inject_rx_psdu = NULL;
static uint8_t g_ffi_inject_rx_len = 0u;
static uint8_t g_ffi_last_raw_rx[128];
static size_t g_ffi_last_raw_rx_len = 0u;
static int8_t g_ffi_last_raw_rssi = 0;
static uint8_t g_ffi_last_raw_lqi = 0u;

static uint32_t g_ffi_ed_result_calls = 0u;
static uint8_t g_ffi_last_ed_channel = 0u;
static int8_t g_ffi_last_ed_rssi = 0;
static bool g_ffi_last_ed_complete = false;

static void reset_ffi_counters(void)
{
    g_ffi_create_calls = 0u;
    g_ffi_tick_calls = 0u;
    g_ffi_znp_rx_len = 0u;
    g_ffi_tx_done_calls = 0u;
    g_ffi_last_tx_done_token = 0u;
    g_ffi_last_tx_done_status = 0u;
    g_ffi_raw_rx_calls = 0u;
    g_ffi_reset_radio_on_raw_rx = false;
    g_ffi_inject_rx_after_reset = false;
    g_ffi_inject_rx_psdu = NULL;
    g_ffi_inject_rx_len = 0u;
    g_ffi_last_raw_rx_len = 0u;
    g_ffi_ed_result_calls = 0u;
    g_ffi_last_ed_channel = 0u;
    g_ffi_last_ed_rssi = 0;
    g_ffi_last_ed_complete = false;
}

ZigbeeNcpHandle *zigbee_ncp_create_direct_radio(
    uint64_t coordinator_ieee,
    const uint8_t tclk_seed_32[32],
    zigbee_ncp_nv_vtable_t nv,
    zigbee_ncp_tx_fn znp_tx_cb,
    void *znp_tx_ctx,
    zigbee_ncp_radio_vtable_t radio)
{
    if (tclk_seed_32 != NULL) {
        memcpy(g_ffi_last_tclk_seed, tclk_seed_32, 32u);
    } else {
        memset(g_ffi_last_tclk_seed, 0, 32u);
    }
    g_ffi_create_calls++;
    g_ncp_inst.ieee = coordinator_ieee;
    g_ncp_inst.nv = nv;
    g_ncp_inst.znp_tx_cb = znp_tx_cb;
    g_ncp_inst.znp_tx_ctx = znp_tx_ctx;
    g_ncp_inst.radio = radio;
    g_ncp_inst.tx_batching = false;
    return &g_ncp_inst;
}

void zigbee_ncp_set_znp_tx_batching(ZigbeeNcpHandle *handle, bool enabled)
{
    if (handle != NULL) {
        handle->tx_batching = enabled;
    }
}

void zigbee_ncp_feed_znp_bytes(
    ZigbeeNcpHandle *handle,
    const uint8_t *data,
    size_t len,
    uint64_t now_us)
{
    (void)handle;
    (void)now_us;
    if (data == NULL || len == 0u) {
        return;
    }
    size_t avail = sizeof(g_ffi_znp_rx) - g_ffi_znp_rx_len;
    size_t copy = (len < avail) ? len : avail;
    memcpy(&g_ffi_znp_rx[g_ffi_znp_rx_len], data, copy);
    g_ffi_znp_rx_len += copy;
}

void zigbee_ncp_tick(ZigbeeNcpHandle *handle, uint64_t now_us)
{
    (void)handle;
    (void)now_us;
    g_ffi_tick_calls++;
}

void zigbee_ncp_on_radio_tx_done(
    ZigbeeNcpHandle *handle,
    uint8_t tx_token,
    zigbee_ncp_tx_status_t status,
    uint64_t now_us)
{
    (void)handle;
    (void)now_us;
    g_ffi_tx_done_calls++;
    g_ffi_last_tx_done_token = tx_token;
    g_ffi_last_tx_done_status = status;
}

void zigbee_ncp_feed_raw_frame(
    ZigbeeNcpHandle *handle,
    const uint8_t *psdu,
    size_t psdu_len,
    int8_t rssi_dbm,
    uint8_t lqi,
    uint64_t now_us)
{
    (void)handle;
    (void)now_us;
    g_ffi_raw_rx_calls++;
    size_t copy = (psdu_len < sizeof(g_ffi_last_raw_rx)) ? psdu_len : sizeof(g_ffi_last_raw_rx);
    if (copy > 0u && psdu != NULL) {
        memcpy(g_ffi_last_raw_rx, psdu, copy);
    }
    g_ffi_last_raw_rx_len = copy;
    g_ffi_last_raw_rssi = rssi_dbm;
    g_ffi_last_raw_lqi = lqi;
    if (g_ffi_reset_radio_on_raw_rx && handle != NULL && handle->radio.reset != NULL) {
        g_ffi_reset_radio_on_raw_rx = false;
        handle->radio.reset(handle->radio.ctx);
        if (g_ffi_inject_rx_after_reset && g_ffi_inject_rx_psdu != NULL && g_ffi_inject_rx_len > 0u) {
            g_ffi_inject_rx_after_reset = false;
            mock_gsdk_queue_rx_frame(g_ffi_inject_rx_psdu, g_ffi_inject_rx_len, false, -58, 240u);
            mock_gsdk_fire_rail_events(RAIL_EVENT_RX_PACKET_RECEIVED);
        }
    }
}

void zigbee_ncp_on_energy_scan_result(
    ZigbeeNcpHandle *handle,
    uint8_t channel,
    int8_t rssi_dbm,
    bool scan_complete,
    uint64_t now_us)
{
    (void)handle;
    (void)now_us;
    g_ffi_ed_result_calls++;
    g_ffi_last_ed_channel = channel;
    g_ffi_last_ed_rssi = rssi_dbm;
    g_ffi_last_ed_complete = scan_complete;
}

/* =========================================================================
 * 7. Assertion Helpers
 * ========================================================================= */

static int g_checks_passed = 0;
static int g_checks_failed = 0;

#define CHECK(cond, msg) do {                                            \
    if (cond) {                                                          \
        g_checks_passed++;                                               \
    } else {                                                             \
        g_checks_failed++;                                               \
        fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg);\
    }                                                                    \
} while (0)

static mock_trap_kind_t run_app_init_trapped(void)
{
    g_mock.last_trap = MOCK_TRAP_NONE;
    g_mock.trap_armed = true;
    int jumped = setjmp(g_mock.trap_env);
    if (jumped == 0) {
        app_init();
        mock_gsdk_sync_wdog_regs();
    }
    g_mock.trap_armed = false;
    return (mock_trap_kind_t)jumped;
}

static mock_trap_kind_t run_app_process_trapped(void)
{
    g_mock.last_trap = MOCK_TRAP_NONE;
    g_mock.trap_armed = true;
    int jumped = setjmp(g_mock.trap_env);
    if (jumped == 0) {
        app_process_action();
        mock_gsdk_sync_wdog_regs();
    }
    g_mock.trap_armed = false;
    return (mock_trap_kind_t)jumped;
}

static mock_trap_kind_t run_panic_trapped(void)
{
    g_mock.last_trap = MOCK_TRAP_NONE;
    g_mock.trap_armed = true;
    int jumped = setjmp(g_mock.trap_env);
    if (jumped == 0) {
        zigbee_efr32_panic_trap();
    }
    g_mock.trap_armed = false;
    return (mock_trap_kind_t)jumped;
}

static mock_trap_kind_t run_hardfault_trapped(void)
{
    g_mock.last_trap = MOCK_TRAP_NONE;
    g_mock.trap_armed = true;
    int jumped = setjmp(g_mock.trap_env);
    if (jumped == 0) {
        HardFault_Handler();
    }
    g_mock.trap_armed = false;
    return (mock_trap_kind_t)jumped;
}

/* =========================================================================
 * 8. Test Suite 1: 3-Strike Crash-Loop Auto-Bootloader
 * ========================================================================= */

static void test_1_three_strike_crash_loop(void)
{
    printf("[Test 1] 3-strike crash-loop auto-bootloader...\n");
    CHECK(g_mock_early_boot_checked_ptr != NULL && *g_mock_early_boot_checked_ptr == true,
          "constructor(101) ran early boot guard before main()");
    mock_gsdk_reset_peripherals();
    mock_gsdk_nvm3_wipe_flash();
    reset_ffi_counters();

    /* Boot 1: Cold POR -> strike 1, boots normally */
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_POR;
    mock_trap_kind_t trap1 = run_app_init_trapped();
    CHECK(trap1 == MOCK_TRAP_NONE, "Strike 1 (POR) boots normally");
    CHECK(g_mock.bootloader_calls == 0u, "Strike 1 does not enter bootloader");
    CHECK(g_mock.nvm3_init_calls == 1u, "Strike 1 initializes NVM3");
    CHECK(g_mock.rail_init_calls == 1u, "Strike 1 initializes RAIL");
    CHECK(g_ffi_create_calls == 1u, "Strike 1 creates Rust NCP");
    CHECK((EMU->CMD & EMU_CMD_RSTCAUSECLR) != 0u, "Strike 1 clears EMU->RSTCAUSE");

    /* Idempotency check: second app_init() on same boot must NOT double-increment */
    EMU->RSTCAUSE = EMU_RSTCAUSE_WDOG0;
    CHECK(run_app_init_trapped() == MOCK_TRAP_NONE,
          "Repeated app_init() without MCU reset does not double-increment");

    /* Boot 2: Warm WDOG reset before 10 s -> strike 2, boots normally */
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_WDOG0;
    mock_trap_kind_t trap2 = run_app_init_trapped();
    CHECK(trap2 == MOCK_TRAP_NONE, "Strike 2 (warm reset) boots normally");
    CHECK(g_mock.bootloader_calls == 0u, "Strike 2 does not enter bootloader");
    CHECK(g_mock.nvm3_init_calls == 3u, "Strike 2 initializes NVM3");
    CHECK(g_mock.rail_init_calls == 3u, "Strike 2 initializes RAIL");
    CHECK(g_ffi_create_calls == 3u, "Strike 2 creates Rust NCP");

    /* Boot 3: Warm WDOG reset before 10 s -> strike 3, IMMEDIATE bootloader BEFORE NVM3/RAIL/Rust! */
    uint32_t nvm3_before = g_mock.nvm3_init_calls;
    uint32_t rail_before = g_mock.rail_init_calls;
    uint32_t ffi_before = g_ffi_create_calls;
    uint32_t irq_before = g_mock.irq_disable_calls;
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_WDOG0;
    mock_trap_kind_t trap3 = run_app_init_trapped();
    CHECK(trap3 == MOCK_TRAP_BOOTLOADER, "Strike 3 immediately invokes bootloader_rebootAndInstall()");
    CHECK(g_mock.bootloader_calls == 1u, "Bootloader call count == 1");
    CHECK(g_mock.irq_disable_calls > irq_before, "Strike 3 disables IRQs before bootloader");
    CHECK(g_mock.nvm3_init_calls == nvm3_before, "Strike 3 skips nvm3_store_init()");
    CHECK(g_mock.rail_init_calls == rail_before, "Strike 3 skips rail_driver_init()");
    CHECK(g_ffi_create_calls == ffi_before, "Strike 3 skips zigbee_ncp_create_direct_radio()");

    /* Boot 4 after bootloader cleared crash_count to 0 -> boots normally as strike 1 */
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_SYSREQ;
    mock_trap_kind_t trap4 = run_app_init_trapped();
    CHECK(trap4 == MOCK_TRAP_NONE, "Post-bootloader warm reset starts fresh at strike 1");
}

/* =========================================================================
 * 9. Test Suite 2: 10 s Healthy-Uptime Clear
 * ========================================================================= */

static void test_2_healthy_uptime_clear(void)
{
    printf("[Test 2] 10 s healthy-uptime clear...\n");
    mock_gsdk_reset_peripherals();
    mock_gsdk_nvm3_wipe_flash();
    reset_ffi_counters();

    /* Boot 1 (POR -> strike 1), then Boot 2 (warm -> strike 2) */
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_POR;
    CHECK(run_app_init_trapped() == MOCK_TRAP_NONE, "Healthy test boot 1 OK");
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_WDOG0;
    g_mock.rail_time_us = 1000000u; /* 1.0 s */
    CHECK(run_app_init_trapped() == MOCK_TRAP_NONE, "Healthy test boot 2 (strike 2) OK");

    /* Advance to 9,999,999 us elapsed (< 10 s): crash_count NOT cleared yet */
    g_mock.rail_time_us = 1000000u + 9999999u;
    CHECK(run_app_process_trapped() == MOCK_TRAP_NONE, "Tick at 9.999999 s OK");

    /* Advance to 10,000,000 us elapsed (>= 10 s): crash_count resets to 0 */
    g_mock.rail_time_us = 1000000u + 10000000u;
    CHECK(run_app_process_trapped() == MOCK_TRAP_NONE, "Tick at 10.000000 s OK");

    /* Next warm reset -> strike 1 (NOT strike 3!) */
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_WDOG0;
    CHECK(run_app_init_trapped() == MOCK_TRAP_NONE, "Warm reset #1 after 10 s healthy boots normally");

    /* Second warm reset -> strike 2 (still NOT bootloader!) */
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_WDOG0;
    CHECK(run_app_init_trapped() == MOCK_TRAP_NONE, "Warm reset #2 after 10 s healthy boots normally");
    CHECK(g_mock.bootloader_calls == 0u, "Bootloader not entered on strikes 1-2 after clear");

    /* Third warm reset without 10 s healthy -> strike 3 -> bootloader! */
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_WDOG0;
    CHECK(run_app_init_trapped() == MOCK_TRAP_BOOTLOADER, "Warm reset #3 hits strike 3 -> bootloader");
}

/* =========================================================================
 * 10. Test Suite 3: zigbee_efr32_panic_trap() & HardFault_Handler()
 * ========================================================================= */

static void test_3_panic_trap(void)
{
    printf("[Test 3] zigbee_efr32_panic_trap() & HardFault_Handler() (single-increment)...\n");
    mock_gsdk_reset_peripherals();
    mock_gsdk_nvm3_wipe_flash();
    reset_ffi_counters();

    /* Single-increment crash loop:
     * Boot 1 (POR -> count=1) -> panic_trap resets WITHOUT double-incrementing ->
     * Boot 2 (SYSREQ -> count=2) -> HardFault_Handler resets WITHOUT double-incrementing ->
     * Boot 3 (SYSREQ -> count=3) -> immediate bootloader_rebootAndInstall()! */
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_POR;
    CHECK(run_app_init_trapped() == MOCK_TRAP_NONE, "Boot 1 (POR -> count=1) OK");
    mock_trap_kind_t p1 = run_panic_trapped();
    CHECK(p1 == MOCK_TRAP_NVIC_RESET, "Boot 1 panic invokes NVIC_SystemReset() (single-increment)");
    CHECK(g_mock.nvic_reset_calls == 1u, "nvic_reset_calls == 1");
    CHECK(g_mock.bootloader_calls == 0u, "bootloader_calls == 0 after boot 1 panic");

    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_SYSREQ;
    CHECK(run_app_init_trapped() == MOCK_TRAP_NONE, "Boot 2 (SYSREQ -> count=2) boots normally");
    mock_trap_kind_t hf2 = run_hardfault_trapped();
    CHECK(hf2 == MOCK_TRAP_NVIC_RESET,
          "Boot 2 HardFault_Handler delegates to panic_trap -> NVIC_SystemReset()");
    CHECK(g_mock.nvic_reset_calls == 2u, "nvic_reset_calls == 2");
    CHECK(g_mock.bootloader_calls == 0u, "bootloader_calls == 0 after boot 2 HardFault");

    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_SYSREQ;
    CHECK(run_app_init_trapped() == MOCK_TRAP_BOOTLOADER,
          "Boot 3 (SYSREQ -> count=3) immediately invokes bootloader_rebootAndInstall()");
    CHECK(g_mock.bootloader_calls == 1u, "bootloader_calls == 1 on strike 3");

    /* Healthy boot (10 s clears count=0) followed by panic still requires 3 full crash-boots */
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_SYSREQ;
    CHECK(run_app_init_trapped() == MOCK_TRAP_NONE, "Post-bootloader clean boot OK");
    g_mock.rail_time_us = 10000001u;
    CHECK(run_app_process_trapped() == MOCK_TRAP_NONE, "Healthy clear sets crash_count = 0");
    CHECK(run_panic_trapped() == MOCK_TRAP_NVIC_RESET, "Panic after healthy clear invokes NVIC_SystemReset()");

    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_SYSREQ;
    CHECK(run_app_init_trapped() == MOCK_TRAP_NONE, "Warm boot 1 after healthy panic -> count=1");
    CHECK(run_panic_trapped() == MOCK_TRAP_NVIC_RESET, "Warm boot 1 panic -> NVIC_SystemReset()");

    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_SYSREQ;
    CHECK(run_app_init_trapped() == MOCK_TRAP_NONE, "Warm boot 2 after healthy panic -> count=2");
    CHECK(run_hardfault_trapped() == MOCK_TRAP_NVIC_RESET, "Warm boot 2 HardFault -> NVIC_SystemReset()");

    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_SYSREQ;
    CHECK(run_app_init_trapped() == MOCK_TRAP_BOOTLOADER, "Warm boot 3 hits count=3 -> bootloader");
    CHECK(g_mock.bootloader_calls == 2u, "bootloader_calls == 2 on second 3-strike loop");
}

/* =========================================================================
 * 11. Test Suite 4: In-Band Bootloader Escape (Anti-Bricking via USART0 RX)
 * ========================================================================= */

static void test_4_inband_bootloader_escape(void)
{
    printf("[Test 4] In-band bootloader escape via virtual USART0 RX (ZNP-framed FCS)...\n");
    static const uint8_t frame_sys_reset_btl[6]  = { 0xFE, 0x01, 0x41, 0x00, 0x02, 0x42 };
    static const uint8_t frame_bad_fcs_btl[6]    = { 0xFE, 0x01, 0x41, 0x00, 0x02, 0x43 };
    static const uint8_t frame_legacy_magic[6]   = { 0xFE, 0x00, 0x41, 0x00, 0x02, 0x43 };
    static const uint8_t frame_sys_reset_norm[6] = { 0xFE, 0x01, 0x41, 0x00, 0x00, 0x40 };
    static const uint8_t non_sof_noise[4]        = { 0xAA, 0x55, 0x00, 0x11 };

    /* 4a: Normal SYS_RESET_REQ Type=0x00 must NOT trigger bootloader */
    mock_gsdk_reset_peripherals();
    mock_gsdk_nvm3_wipe_flash();
    reset_ffi_counters();
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_POR;
    CHECK(run_app_init_trapped() == MOCK_TRAP_NONE, "Boot for 4a");
    mock_gsdk_uart_push_rx(frame_sys_reset_norm, sizeof(frame_sys_reset_norm));
    CHECK(run_app_process_trapped() == MOCK_TRAP_NONE, "Normal SYS_RESET_REQ Type=0x00 does NOT trigger bootloader");
    CHECK(g_mock.bootloader_calls == 0u, "Bootloader not called for Type=0x00");
    CHECK(g_ffi_znp_rx_len == 6u && memcmp(g_ffi_znp_rx, frame_sys_reset_norm, 6u) == 0,
          "Normal SYS_RESET_REQ Type=0x00 forwarded to Rust NCP");

    /* 4b: ZNP SYS_RESET_REQ Type=0x02 (FE 01 41 00 02 42) triggers bootloader immediately */
    reset_ffi_counters();
    mock_gsdk_uart_push_rx(frame_sys_reset_btl, sizeof(frame_sys_reset_btl));
    CHECK(run_app_process_trapped() == MOCK_TRAP_BOOTLOADER,
          "ZNP SYS_RESET_REQ Type=0x02 immediately triggers bootloader");
    CHECK(g_mock.bootloader_calls == 1u, "Bootloader called once for Type=0x02");
    CHECK(g_ffi_znp_rx_len == 0u, "Bootloader frame intercepted before Rust NCP");

    /* 4c: Genuine ZNP SYS_RESET_REQ Type=0x02 split across three 2-byte UART chunks */
    mock_gsdk_reset_peripherals();
    reset_ffi_counters();
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_POR;
    CHECK(run_app_init_trapped() == MOCK_TRAP_NONE, "Boot for 4c");
    g_mock.uart_rx_max_chunk = 2u;
    mock_gsdk_uart_push_rx(frame_sys_reset_btl, 2u);
    CHECK(run_app_process_trapped() == MOCK_TRAP_NONE, "Chunk 1 (2 B) of Type=0x02 does not trigger yet");
    mock_gsdk_uart_push_rx(frame_sys_reset_btl + 2u, 4u);
    CHECK(run_app_process_trapped() == MOCK_TRAP_NONE, "Chunk 2 (2 B) of Type=0x02 does not trigger yet");
    CHECK(run_app_process_trapped() == MOCK_TRAP_BOOTLOADER,
          "Chunk 3 (final 2 B) of ZNP SYS_RESET_REQ Type=0x02 triggers bootloader");

    /* 4d: Bad-FCS Type=0x02 and legacy FE 00 41 00 02 43 rejected; valid frame after noise accepted */
    mock_gsdk_reset_peripherals();
    reset_ffi_counters();
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_POR;
    CHECK(run_app_init_trapped() == MOCK_TRAP_NONE, "Boot for 4d");
    mock_gsdk_uart_push_rx(frame_bad_fcs_btl, sizeof(frame_bad_fcs_btl));
    CHECK(run_app_process_trapped() == MOCK_TRAP_NONE,
          "Bad-FCS SYS_RESET_REQ Type=0x02 does NOT trigger bootloader");
    mock_gsdk_uart_push_rx(frame_legacy_magic, sizeof(frame_legacy_magic));
    CHECK(run_app_process_trapped() == MOCK_TRAP_NONE,
          "Malformed LEN=0x00 legacy magic does NOT trigger bootloader");
    CHECK(g_mock.bootloader_calls == 0u, "Bootloader not called for bad-FCS or malformed frame");
    mock_gsdk_uart_push_rx(non_sof_noise, sizeof(non_sof_noise));
    mock_gsdk_uart_push_rx(frame_sys_reset_btl, sizeof(frame_sys_reset_btl));
    CHECK(run_app_process_trapped() == MOCK_TRAP_BOOTLOADER,
          "ZNP frame state machine catches valid SYS_RESET_REQ Type=0x02 after non-SOF noise");

    /* 4e: Embedded FE 01 41 00 02 42 inside a larger ZNP AF_DATA_REQUEST payload MUST NOT trigger! */
    mock_gsdk_reset_peripherals();
    reset_ffi_counters();
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_POR;
    CHECK(run_app_init_trapped() == MOCK_TRAP_NONE, "Boot for 4e");
    uint8_t af_data_req[21] = {
        0xFE, 0x10, 0x24, 0x01,             /* SOF, LEN=16, CMD0=0x24 (SREQ|AF), CMD1=0x01 (AF_DATA_REQUEST) */
        0x34, 0x12, 0x01, 0x01, 0x06, 0x00, /* DstAddr=0x1234, DstEP=1, SrcEP=1, Cluster=0x0006 */
        0x01, 0x00, 0x1E, 0x06,             /* TransId=1, Options=0, Radius=30, DataLen=6 */
        0xFE, 0x01, 0x41, 0x00, 0x02, 0x42, /* Embedded bootloader trigger bytes inside AF payload! */
        0x00                                /* FCS placeholder */
    };
    uint8_t af_fcs = 0u;
    for (size_t i = 1u; i < 20u; i++) {
        af_fcs ^= af_data_req[i];
    }
    af_data_req[20] = af_fcs;
    mock_gsdk_uart_push_rx(af_data_req, sizeof(af_data_req));
    CHECK(run_app_process_trapped() == MOCK_TRAP_NONE,
          "Embedded FE 01 41 00 02 42 inside ZNP AF_DATA_REQUEST payload does NOT trigger bootloader");
    CHECK(g_mock.bootloader_calls == 0u,
          "Bootloader call count remains 0 after AF_DATA_REQUEST with embedded trigger bytes");
    CHECK(g_ffi_znp_rx_len == sizeof(af_data_req)
          && memcmp(g_ffi_znp_rx, af_data_req, sizeof(af_data_req)) == 0,
          "AF_DATA_REQUEST with embedded trigger bytes forwarded intact to Rust NCP");

    /* Genuine SYS_RESET_REQ Type=0x02 right after AF_DATA_REQUEST still triggers cleanly */
    mock_gsdk_uart_push_rx(frame_sys_reset_btl, sizeof(frame_sys_reset_btl));
    CHECK(run_app_process_trapped() == MOCK_TRAP_BOOTLOADER,
          "Genuine SYS_RESET_REQ Type=0x02 immediately after AF_DATA_REQUEST triggers bootloader");
}

/* =========================================================================
 * 12. Test Suite 5: CTS-Deasserted Bounded-Wait UART & WDOG0 Feed
 * ========================================================================= */

static void test_5_cts_deasserted_bounded_wait(void)
{
    printf("[Test 5] CTS-deasserted bounded-wait UART & WDOG0 feed...\n");
    mock_gsdk_reset_peripherals();
    mock_gsdk_nvm3_wipe_flash();
    reset_ffi_counters();

    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_POR;
    CHECK(run_app_init_trapped() == MOCK_TRAP_NONE, "Boot for CTS-deasserted test");
    CHECK((WDOG0->EN & WDOG_EN_EN) != 0u, "WDOG0 enabled during app_init()");
    CHECK(g_ncp_inst.znp_tx_cb != NULL, "znp_tx_cb captured from app_init()");

    /* Simulate closed host port: USART_STATUS_TXBL never ready */
    USART0->STATUS = 0u;
    USART0->TXDATA = 0xDEADu;

    /* Oversized single frame (> 2047 B ring capacity) is dropped atomically (0 bytes queued) */
    uint8_t oversized[2048];
    memset(oversized, 0xAA, sizeof(oversized));
    g_ncp_inst.znp_tx_cb(oversized, sizeof(oversized), g_ncp_inst.znp_tx_ctx);

    /* Fill all 2047 usable bytes cleanly via 7x 256 B + 1x 255 B frames */
    uint8_t frame[256];
    for (uint32_t f = 0u; f < 8u; f++) {
        size_t flen = (f < 7u) ? 256u : 255u;
        for (size_t i = 0u; i < flen; i++) {
            frame[i] = (uint8_t)((f * 256u + i) & 0xFFu);
        }
        g_ncp_inst.znp_tx_cb(frame, flen, g_ncp_inst.znp_tx_ctx);
    }
    /* One more 64 B frame when ring is full -> dropped atomically */
    uint8_t overflow_frame[64];
    memset(overflow_frame, 0xEE, sizeof(overflow_frame));
    g_ncp_inst.znp_tx_cb(overflow_frame, sizeof(overflow_frame), g_ncp_inst.znp_tx_ctx);

    /* Run 20 main-loop ticks advancing 250 ms each (5.0 s total > 4.1 s WDOG0) */
    uint32_t feeds_before = g_mock.wdog_feed_count;
    for (uint32_t tick = 1u; tick <= 20u; tick++) {
        g_mock.rail_time_us = tick * 250000u;
        CHECK(run_app_process_trapped() == MOCK_TRAP_NONE, "CTS-deasserted tick returns cleanly");
    }
    uint32_t feeds_during = g_mock.wdog_feed_count - feeds_before;
    CHECK(USART0->TXDATA == 0xDEADu, "No TXDATA written while USART_STATUS_TXBL == 0");
    CHECK(feeds_during >= 19u, "WDOG0 fed continuously (~every 250 ms) despite stalled UART");

    /* Re-assert TXBL: verify bounded drain sends at most 512 bytes per tick */
    USART0->STATUS = USART_STATUS_TXBL;
    g_mock.rail_time_us += 1000u;
    CHECK(run_app_process_trapped() == MOCK_TRAP_NONE, "Post-CTS-recovery tick 1 returns cleanly");
    CHECK(USART0->TXDATA == 0xFFu, "First 512-byte bounded tick ends on byte 511 (0xFF)");

    /* Drain remaining 3 ticks (2047 bytes total in 2048-byte ring -> 4 ticks) */
    for (uint32_t t = 0u; t < 4u; t++) {
        g_mock.rail_time_us += 1000u;
        (void)run_app_process_trapped();
    }
    CHECK(USART0->TXDATA == (uint32_t)(2046u & 0xFFu), "Ring drains all 2047 buffered bytes cleanly");
}

/* =========================================================================
 * 13. Test Suite 6: radioaes_hw.c RFC 3610 / IEEE 802.15.4 Annex C KATs
 * ========================================================================= */

static void test_6_radioaes_kats(void)
{
    printf("[Test 6] radioaes_hw.c FIPS-197 / RFC 3610 / IEEE 802.15.4 Annex C KATs...\n");

    /* 6a: NIST FIPS-197 Appendix B AES-128 ECB KAT */
    {
        static const uint8_t key[16] = {
            0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
        };
        static const uint8_t pt[16] = {
            0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34
        };
        static const uint8_t exp_ct[16] = {
            0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32
        };
        uint8_t out[16];
        zigbee_hw_aes128_ecb_encrypt(key, pt, out);
        CHECK(memcmp(out, exp_ct, 16u) == 0, "FIPS-197 Appendix B AES-128 ECB KAT exact match");
    }

    /* 6b: RFC 3610 Section 8 Packet Vector #1 (L=2, M=8, aad=8B, payload=23B) */
    {
        static const uint8_t key[16] = {
            0xC0,0xC1,0xC2,0xC3,0xC4,0xC5,0xC6,0xC7,0xC8,0xC9,0xCA,0xCB,0xCC,0xCD,0xCE,0xCF
        };
        static const uint8_t nonce[13] = {
            0x00,0x00,0x00,0x03,0x02,0x01,0x00,0xA0,0xA1,0xA2,0xA3,0xA4,0xA5
        };
        static const uint8_t aad[8] = {
            0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07
        };
        static const uint8_t pt[23] = {
            0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
            0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E
        };
        static const uint8_t exp_ct[23] = {
            0x58,0x8C,0x97,0x9A,0x61,0xC6,0x63,0xD2,0xF0,0x66,0xD0,0xC2,0xC0,0xF9,0x89,0x80,
            0x6D,0x5F,0x6B,0x61,0xDA,0xC3,0x84
        };
        static const uint8_t exp_mic[8] = {
            0x17,0xE8,0xD1,0x2C,0xFD,0xF9,0x26,0xE0
        };
        uint8_t buf[23];
        uint8_t mic[8];
        memcpy(buf, pt, sizeof(pt));
        zigbee_hw_aes128_ccm_star_crypt(key, nonce, aad, sizeof(aad), buf, sizeof(buf), 8u, true, mic);
        CHECK(memcmp(buf, exp_ct, sizeof(exp_ct)) == 0, "RFC 3610 Vector #1 ciphertext exact match");
        CHECK(memcmp(mic, exp_mic, sizeof(exp_mic)) == 0, "RFC 3610 Vector #1 MIC-8 exact match");
        bool ok = zigbee_hw_aes128_ccm_star_decrypt_verify(
            key, nonce, aad, sizeof(aad), buf, sizeof(buf), mic, 8u);
        CHECK(ok && memcmp(buf, pt, sizeof(pt)) == 0, "RFC 3610 Vector #1 decrypt_verify recovers plaintext");
    }

    /* 6c: RFC 3610 Section 8 Packet Vector #2 (L=2, M=8, aad=8B, payload=24B) */
    {
        static const uint8_t key[16] = {
            0xC0,0xC1,0xC2,0xC3,0xC4,0xC5,0xC6,0xC7,0xC8,0xC9,0xCA,0xCB,0xCC,0xCD,0xCE,0xCF
        };
        static const uint8_t nonce[13] = {
            0x00,0x00,0x00,0x04,0x03,0x02,0x01,0xA0,0xA1,0xA2,0xA3,0xA4,0xA5
        };
        static const uint8_t aad[8] = {
            0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07
        };
        static const uint8_t pt[24] = {
            0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
            0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F
        };
        static const uint8_t exp_ct[24] = {
            0x72,0xC9,0x1A,0x36,0xE1,0x35,0xF8,0xCF,0x29,0x1C,0xA8,0x94,0x08,0x5C,0x87,0xE3,
            0xCC,0x15,0xC4,0x39,0xC9,0xE4,0x3A,0x3B
        };
        static const uint8_t exp_mic[8] = {
            0xA0,0x91,0xD5,0x6E,0x10,0x40,0x09,0x16
        };
        uint8_t buf[24];
        uint8_t mic[8];
        memcpy(buf, pt, sizeof(pt));
        zigbee_hw_aes128_ccm_star_crypt(key, nonce, aad, sizeof(aad), buf, sizeof(buf), 8u, true, mic);
        CHECK(memcmp(buf, exp_ct, sizeof(exp_ct)) == 0, "RFC 3610 Vector #2 ciphertext exact match");
        CHECK(memcmp(mic, exp_mic, sizeof(exp_mic)) == 0, "RFC 3610 Vector #2 MIC-8 exact match");
    }

    /* 6d: IEEE 802.15.4-2011 Annex C.2.1.1 (MAC Beacon, SecLvl=2 MIC-64 = 8 B, 0-byte payload, 26-byte AAD) */
    {
        static const uint8_t key[16] = {
            0xC0,0xC1,0xC2,0xC3,0xC4,0xC5,0xC6,0xC7,0xC8,0xC9,0xCA,0xCB,0xCC,0xCD,0xCE,0xCF
        };
        static const uint8_t nonce[13] = {
            0xAC,0xDE,0x48,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x05,0x02
        };
        static const uint8_t aad[26] = {
            0x08,0xD0,0x84,0x21,0x43,0x01,0x00,0x00,0x00,0x00,0x48,0xDE,0xAC,0x02,0x05,0x00,
            0x00,0x00,0x55,0xCF,0x00,0x00,0x51,0x52,0x53,0x54
        };
        static const uint8_t exp_mic[8] = { 0x22, 0x3B, 0xC1, 0xEC, 0x84, 0x1A, 0xB5, 0x53 };
        uint8_t mic[8];
        zigbee_hw_aes128_ccm_star_crypt(key, nonce, aad, sizeof(aad), NULL, 0u, 8u, true, mic);
        CHECK(memcmp(mic, exp_mic, 8u) == 0, "IEEE 802.15.4 Annex C.2.1.1 MIC-8 exact match (NULL buf)");
        CHECK(zigbee_hw_aes128_ccm_star_decrypt_verify(key, nonce, aad, sizeof(aad), NULL, 0u, mic, 8u),
              "IEEE 802.15.4 Annex C.2.1.1 decrypt_verify OK");
    }

    /* 6e: All mic_len in {0, 4, 8, 16} + 1-bit ciphertext, AAD, and MIC tamper rejection */
    {
        static const uint8_t key[16] = {
            0x5A,0x69,0x67,0x42,0x65,0x65,0x41,0x6C,0x6C,0x69,0x61,0x6E,0x63,0x65,0x30,0x39
        };
        static const uint8_t nonce[13] = {
            0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x01,0x02,0x03,0x04,0x05
        };
        static const uint8_t aad[22] = {
            0x41,0x88,0x01,0x69,0x6C,0x00,0x00,0x34,0x12,0x28,0x01,0x02,0x03,0x04,0x05,0x06,
            0x07,0x08,0x09,0x0A,0x0B,0x0C
        };
        static const uint8_t pt[38] = "ZBT-1 EFR32MG21 RADIOAES CCM* payload";
        const size_t pt_len = 37u;
        static const uint8_t mic_lens[4] = { 0u, 4u, 8u, 16u };
        static const uint8_t zeros[37] = { 0 };

        for (size_t idx = 0u; idx < 4u; idx++) {
            uint8_t mlen = mic_lens[idx];
            uint8_t ct[37];
            uint8_t mic[16];
            memcpy(ct, pt, pt_len);
            memset(mic, 0, sizeof(mic));

            zigbee_hw_aes128_ccm_star_crypt(
                key, nonce, aad, sizeof(aad), ct, pt_len, mlen, true,
                (mlen > 0u) ? mic : NULL);
            CHECK(memcmp(ct, pt, pt_len) != 0, "Ciphertext differs from plaintext");

            /* Valid decrypt_verify */
            uint8_t dec[37];
            memcpy(dec, ct, pt_len);
            bool ok = zigbee_hw_aes128_ccm_star_decrypt_verify(
                key, nonce, aad, sizeof(aad), dec, pt_len,
                (mlen > 0u) ? mic : NULL, mlen);
            CHECK(ok && memcmp(dec, pt, pt_len) == 0, "Round-trip decrypt_verify matches plaintext");

            if (mlen > 0u) {
                /* 1-bit ciphertext tamper */
                memcpy(dec, ct, pt_len);
                dec[19] ^= 0x04u;
                bool bad_ct = zigbee_hw_aes128_ccm_star_decrypt_verify(
                    key, nonce, aad, sizeof(aad), dec, pt_len, mic, mlen);
                CHECK(!bad_ct, "1-bit ciphertext tamper rejected");
                CHECK(memcmp(dec, zeros, pt_len) == 0, "Ciphertext tamper zeroizes buf");

                /* 1-bit AAD tamper */
                uint8_t bad_aad[22];
                memcpy(bad_aad, aad, sizeof(aad));
                bad_aad[15] ^= 0x01u;
                memcpy(dec, ct, pt_len);
                bool bad_a = zigbee_hw_aes128_ccm_star_decrypt_verify(
                    key, nonce, bad_aad, sizeof(bad_aad), dec, pt_len, mic, mlen);
                CHECK(!bad_a, "1-bit AAD tamper rejected");
                CHECK(memcmp(dec, zeros, pt_len) == 0, "AAD tamper zeroizes buf");

                /* 1-bit MIC tamper */
                uint8_t bad_mic[16];
                memcpy(bad_mic, mic, sizeof(mic));
                bad_mic[mlen - 1u] ^= 0x80u;
                memcpy(dec, ct, pt_len);
                bool bad_m = zigbee_hw_aes128_ccm_star_decrypt_verify(
                    key, nonce, aad, sizeof(aad), dec, pt_len, bad_mic, mlen);
                CHECK(!bad_m, "1-bit MIC tamper rejected");
                CHECK(memcmp(dec, zeros, pt_len) == 0, "MIC tamper zeroizes buf");
            }
        }
    }

    /* 6f: Invalid params & sli_aes_crypt_ecb_radio failure return false and zeroize buf
     *     (including with all-zero expected_mic and mic_len == 0). */
    {
        static const uint8_t key[16] = {
            0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,0x10
        };
        static const uint8_t nonce[13] = {
            0xA0,0xA1,0xA2,0xA3,0xA4,0xA5,0xA6,0xA7,0x01,0x02,0x03,0x04,0x05
        };
        static const uint8_t aad[8] = { 0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80 };
        static const uint8_t zero_mic[16] = { 0 };
        static const uint8_t zeros[24] = { 0 };
        uint8_t buf[24];

        /* Invalid parameter cases must return false AND zeroize buf */
        memset(buf, 0xA5, sizeof(buf));
        CHECK(!zigbee_hw_aes128_ccm_star_decrypt_verify(NULL, nonce, aad, sizeof(aad), buf, sizeof(buf), zero_mic, 8u)
              && memcmp(buf, zeros, sizeof(buf)) == 0,
              "6f: NULL key returns false and zeroizes buf");

        memset(buf, 0xA5, sizeof(buf));
        CHECK(!zigbee_hw_aes128_ccm_star_decrypt_verify(key, NULL, aad, sizeof(aad), buf, sizeof(buf), zero_mic, 8u)
              && memcmp(buf, zeros, sizeof(buf)) == 0,
              "6f: NULL nonce returns false and zeroizes buf");

        memset(buf, 0xA5, sizeof(buf));
        CHECK(!zigbee_hw_aes128_ccm_star_decrypt_verify(key, nonce, NULL, 4u, buf, sizeof(buf), zero_mic, 8u)
              && memcmp(buf, zeros, sizeof(buf)) == 0,
              "6f: aad_len > 0 with NULL aad returns false and zeroizes buf");

        memset(buf, 0xA5, sizeof(buf));
        CHECK(!zigbee_hw_aes128_ccm_star_decrypt_verify(key, nonce, aad, 0xFF00u, buf, sizeof(buf), zero_mic, 8u)
              && memcmp(buf, zeros, sizeof(buf)) == 0,
              "6f: aad_len >= 0xFF00 returns false and zeroizes buf");

        CHECK(!zigbee_hw_aes128_ccm_star_decrypt_verify(key, nonce, aad, sizeof(aad), NULL, 0x10000u, zero_mic, 8u),
              "6f: buf_len > 0xFFFF returns false");

        memset(buf, 0xA5, sizeof(buf));
        CHECK(!zigbee_hw_aes128_ccm_star_decrypt_verify(key, nonce, aad, sizeof(aad), buf, sizeof(buf), zero_mic, 6u)
              && memcmp(buf, zeros, sizeof(buf)) == 0,
              "6f: invalid mic_len=6 returns false and zeroizes buf");

        memset(buf, 0xA5, sizeof(buf));
        CHECK(!zigbee_hw_aes128_ccm_star_decrypt_verify(key, nonce, aad, sizeof(aad), buf, sizeof(buf), NULL, 8u)
              && memcmp(buf, zeros, sizeof(buf)) == 0,
              "6f: NULL expected_mic with mic_len=8 returns false and zeroizes buf");

        /* Invalid mic_len on void-returning ccm_star_crypt fails closed (zeroizes buf and mic_out) */
        uint8_t mic_out[16];
        memset(buf, 0xA5, sizeof(buf));
        memset(mic_out, 0x5A, sizeof(mic_out));
        zigbee_hw_aes128_ccm_star_crypt(key, nonce, aad, sizeof(aad), buf, sizeof(buf), 12u, true, mic_out);
        CHECK(memcmp(buf, zeros, sizeof(buf)) == 0
              && memcmp(mic_out, zero_mic, 12u) == 0
              && mic_out[12] == 0x5Au,
              "6f: invalid mic_len=12 on ccm_star_crypt zeroizes buf and mic_out");

        /* Hardware RADIOAES failure with all-zero expected_mic (mic_len = 4, 8, 16)
         * MUST zeroize buf and fail closed into zigbee_efr32_panic_trap()! */
        mock_gsdk_reset_peripherals();
        mock_gsdk_simulate_mcu_reset();
        EMU->RSTCAUSE = EMU_RSTCAUSE_POR;
        CHECK(run_app_init_trapped() == MOCK_TRAP_NONE, "6f: clean boot before HW fault trap checks");

        static const uint8_t hw_mic_lens[3] = { 4u, 8u, 16u };
        for (size_t i = 0u; i < 3u; i++) {
            memset(buf, 0x5A, sizeof(buf));
            g_mock.radioaes_force_fail = true;
            g_mock.last_trap = MOCK_TRAP_NONE;
            g_mock.trap_armed = true;
            int jumped = setjmp(g_mock.trap_env);
            if (jumped == 0) {
                (void)zigbee_hw_aes128_ccm_star_decrypt_verify(
                    key, nonce, aad, sizeof(aad), buf, sizeof(buf), zero_mic, hw_mic_lens[i]);
            }
            g_mock.trap_armed = false;
            g_mock.radioaes_force_fail = false;
            CHECK((mock_trap_kind_t)jumped == MOCK_TRAP_NVIC_RESET
                  && memcmp(buf, zeros, sizeof(buf)) == 0,
                  "6f: RADIOAES immediate failure traps fail-closed and zeroizes buf");

            /* Mid-operation failure on ECB fallback (>255 B payload or mic_len == 0) */
            memset(buf, 0x5A, sizeof(buf));
            g_mock.radioaes_fail_countdown = 1u;
            g_mock.last_trap = MOCK_TRAP_NONE;
            g_mock.trap_armed = true;
            jumped = setjmp(g_mock.trap_env);
            if (jumped == 0) {
                (void)zigbee_hw_aes128_ccm_star_decrypt_verify(
                    key, nonce, aad, sizeof(aad), buf, sizeof(buf), zero_mic, hw_mic_lens[i]);
            }
            g_mock.trap_armed = false;
            g_mock.radioaes_fail_countdown = 0u;
            CHECK((mock_trap_kind_t)jumped == MOCK_TRAP_NVIC_RESET
                  && memcmp(buf, zeros, sizeof(buf)) == 0,
                  "6f: RADIOAES countdown failure traps fail-closed and zeroizes buf");
        }

        /* Hardware sli_aes_crypt_ecb_radio failure with mic_len == 0 */
        memset(buf, 0x7E, sizeof(buf));
        g_mock.radioaes_force_fail = true;
        g_mock.last_trap = MOCK_TRAP_NONE;
        g_mock.trap_armed = true;
        int jumped_m0 = setjmp(g_mock.trap_env);
        if (jumped_m0 == 0) {
            (void)zigbee_hw_aes128_ccm_star_decrypt_verify(
                key, nonce, aad, sizeof(aad), buf, sizeof(buf), NULL, 0u);
        }
        g_mock.trap_armed = false;
        g_mock.radioaes_force_fail = false;
        CHECK((mock_trap_kind_t)jumped_m0 == MOCK_TRAP_NVIC_RESET
              && memcmp(buf, zeros, sizeof(buf)) == 0,
              "6f: RADIOAES failure with mic_len==0 traps fail-closed and zeroizes buf");

        /* ECB single-block & multi-block zeroize output and trap fail-closed on hardware failure */
        uint8_t ecb_out[32];
        memset(ecb_out, 0xCC, sizeof(ecb_out));
        g_mock.radioaes_force_fail = true;
        g_mock.last_trap = MOCK_TRAP_NONE;
        g_mock.trap_armed = true;
        int jumped_ecb1 = setjmp(g_mock.trap_env);
        if (jumped_ecb1 == 0) {
            zigbee_hw_aes128_ecb_encrypt(key, key, ecb_out);
        }
        g_mock.trap_armed = false;
        CHECK((mock_trap_kind_t)jumped_ecb1 == MOCK_TRAP_NVIC_RESET
              && memcmp(ecb_out, zeros, 16u) == 0,
              "6f: zigbee_hw_aes128_ecb_encrypt zeroizes output and traps on RADIOAES failure");

        memset(ecb_out, 0xCC, sizeof(ecb_out));
        g_mock.last_trap = MOCK_TRAP_NONE;
        g_mock.trap_armed = true;
        int jumped_ecb2 = setjmp(g_mock.trap_env);
        if (jumped_ecb2 == 0) {
            zigbee_hw_aes128_ecb_encrypt_blocks(key, ecb_out, ecb_out, 2u);
        }
        g_mock.trap_armed = false;
        g_mock.radioaes_force_fail = false;
        CHECK((mock_trap_kind_t)jumped_ecb2 == MOCK_TRAP_NVIC_RESET
              && memcmp(ecb_out, zeros, 16u) == 0 && memcmp(ecb_out + 16, zeros, 16u) == 0,
              "6f: zigbee_hw_aes128_ecb_encrypt_blocks zeroizes all blocks and traps on failure");
    }

    /* 6g: mic_len == 0 and buf_len == 0 CCM* bypass sli_ccm_zigbee() and succeed via ECB loop;
     *     non-empty mic_len > 0 && buf_len > 0 with NULL aad uses sli_ccm_zigbee() cleanly. */
    {
        static const uint8_t key[16] = {
            0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
        };
        static const uint8_t nonce[13] = {
            0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C,0x0D
        };
        static const uint8_t aad[8] = { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 };
        static const uint8_t pt[16] = {
            0x43,0x54,0x52,0x2D,0x6F,0x6E,0x6C,0x79,0x20,0x74,0x65,0x73,0x74,0x20,0x30,0x31
        };
        uint8_t buf[16];
        uint8_t mic[8];

        /* mic_len == 0 must bypass sli_ccm_zigbee() */
        g_mock.sli_ccm_zigbee_calls = 0u;
        memcpy(buf, pt, sizeof(pt));
        zigbee_hw_aes128_ccm_star_crypt(key, nonce, aad, sizeof(aad), buf, sizeof(buf), 0u, true, NULL);
        CHECK(memcmp(buf, pt, sizeof(pt)) != 0, "6g: mic_len==0 encrypt modifies payload");
        CHECK(zigbee_hw_aes128_ccm_star_decrypt_verify(key, nonce, aad, sizeof(aad), buf, sizeof(buf), NULL, 0u),
              "6g: mic_len==0 decrypt_verify succeeds");
        CHECK(memcmp(buf, pt, sizeof(pt)) == 0, "6g: mic_len==0 round-trip matches plaintext");
        CHECK(g_mock.sli_ccm_zigbee_calls == 0u,
              "6g: mic_len==0 bypasses sli_ccm_zigbee() and uses ECB loop");

        /* buf_len == 0 must bypass sli_ccm_zigbee() */
        g_mock.sli_ccm_zigbee_calls = 0u;
        memset(mic, 0, sizeof(mic));
        zigbee_hw_aes128_ccm_star_crypt(key, nonce, aad, sizeof(aad), NULL, 0u, 8u, true, mic);
        CHECK(zigbee_hw_aes128_ccm_star_decrypt_verify(key, nonce, aad, sizeof(aad), NULL, 0u, mic, 8u),
              "6g: buf_len==0 decrypt_verify succeeds");
        CHECK(g_mock.sli_ccm_zigbee_calls == 0u,
              "6g: buf_len==0 bypasses sli_ccm_zigbee() and uses ECB loop");

        /* mic_len > 0 && buf_len > 0 with NULL aad (aad_len == 0) uses sli_ccm_zigbee() cleanly */
        g_mock.sli_ccm_zigbee_calls = 0u;
        memcpy(buf, pt, sizeof(pt));
        zigbee_hw_aes128_ccm_star_crypt(key, nonce, NULL, 0u, buf, sizeof(buf), 8u, true, mic);
        CHECK(zigbee_hw_aes128_ccm_star_decrypt_verify(key, nonce, NULL, 0u, buf, sizeof(buf), mic, 8u)
              && memcmp(buf, pt, sizeof(pt)) == 0,
              "6g: mic_len>0 && buf_len>0 with NULL aad round-trips cleanly");
        CHECK(g_mock.sli_ccm_zigbee_calls == 2u,
              "6g: mic_len>0 && buf_len>0 uses sli_ccm_zigbee() fast-path for encrypt and decrypt");
    }
}

/* =========================================================================
 * 14. Test Suite 7: nvm3_store.c 384-Slot & Chunked Persistence Test
 * ========================================================================= */

static void test_7_nvm3_384_slot_persistence(void)
{
    printf("[Test 7] nvm3_store.c 384-slot & 1536 B chunked persistence + repack gating...\n");
    mock_gsdk_reset_peripherals();
    mock_gsdk_nvm3_wipe_flash();

    CHECK(nvm3_store_init() == 0, "nvm3_store_init() succeeds");
    zigbee_ncp_nv_vtable_t nv = nvm3_store_vtable();

    /* Write 220 items: 4x 1536-byte snapshot chunks + 1x 0-byte + 215x varied items */
    uint8_t chunk[1536];
    for (uint16_t c = 0u; c < 4u; c++) {
        for (size_t i = 0u; i < sizeof(chunk); i++) {
            chunk[i] = (uint8_t)((c * 53u + i * 7u) & 0xFFu);
        }
        CHECK(nv.set(nv.ctx, 0x01u, 0x0F00u, c, chunk, sizeof(chunk)) == 0,
              "Write 1536 B snapshot chunk succeeds");
    }

    /* 0-byte item */
    CHECK(nv.set(nv.ctx, 0x01u, 0x0010u, 0u, NULL, 0u) == 0, "Write 0-byte item succeeds");
    CHECK(nv.len(nv.ctx, 0x01u, 0x0010u, 0u) == 0, "0-byte item len == 0");

    /* 215 regular items */
    for (uint16_t i = 0u; i < 215u; i++) {
        uint8_t val[32];
        size_t vlen = (size_t)((i % 29u) + 4u);
        for (size_t j = 0u; j < vlen; j++) {
            val[j] = (uint8_t)((i + j * 3u) & 0xFFu);
        }
        CHECK(nv.set(nv.ctx, 0x01u, 0x0100u, i, val, vlen) == 0, "Write regular NV item");
    }

    /* Overwrite 50 items with new lengths & payloads */
    for (uint16_t i = 0u; i < 50u; i++) {
        uint8_t val[40];
        size_t vlen = 40u;
        memset(val, (int)(0xC0u ^ (i & 0x3Fu)), vlen);
        CHECK(nv.set(nv.ctx, 0x01u, 0x0100u, i, val, vlen) == 0, "Overwrite existing NV item");
    }

    /* Delete 40 items (indices 50..89) */
    for (uint16_t i = 50u; i < 90u; i++) {
        CHECK(nv.del(nv.ctx, 0x01u, 0x0100u, i) == 1, "Delete existing NV item returns 1");
        CHECK(nv.del(nv.ctx, 0x01u, 0x0100u, i) == 0, "Second delete returns 0");
    }

    /* Undersized buffer check -> -2 (IO_ERROR) */
    uint8_t tiny[4];
    CHECK(nv.get(nv.ctx, 0x01u, 0x0F00u, 0u, tiny, sizeof(tiny)) == -2,
          "Undersized get() returns -2 (NVM3_FFI_IO_ERROR)");

    /* Simulate reboot: re-run nvm3_store_init() reloading persisted index pages from virtual flash */
    CHECK(nvm3_store_init() == 0, "Reboot nvm3_store_init() reloads persisted index pages");

    /* Verify all 4x 1536 B snapshot chunks survived reboot byte-for-byte */
    uint8_t rd_chunk[1536];
    for (uint16_t c = 0u; c < 4u; c++) {
        for (size_t i = 0u; i < sizeof(chunk); i++) {
            chunk[i] = (uint8_t)((c * 53u + i * 7u) & 0xFFu);
        }
        CHECK(nv.len(nv.ctx, 0x01u, 0x0F00u, c) == 1536, "Snapshot chunk len == 1536 after reboot");
        CHECK(nv.get(nv.ctx, 0x01u, 0x0F00u, c, rd_chunk, sizeof(rd_chunk)) == 1536,
              "Snapshot chunk get() == 1536 after reboot");
        CHECK(memcmp(rd_chunk, chunk, sizeof(chunk)) == 0, "Snapshot chunk data intact after reboot");
    }

    /* Verify overwritten items (0..49) survived reboot */
    for (uint16_t i = 0u; i < 50u; i++) {
        uint8_t exp[40], got[40];
        memset(exp, (int)(0xC0u ^ (i & 0x3Fu)), sizeof(exp));
        CHECK(nv.get(nv.ctx, 0x01u, 0x0100u, i, got, sizeof(got)) == 40
              && memcmp(got, exp, 40u) == 0, "Overwritten item intact after reboot");
    }

    /* Verify deleted items (50..89) stayed deleted after reboot */
    for (uint16_t i = 50u; i < 90u; i++) {
        CHECK(nv.len(nv.ctx, 0x01u, 0x0100u, i) == -1, "Deleted item returns -1 after reboot");
    }

    /* Fill remaining 204 slots (currently 4 + 1 + 175 = 180 used -> fill to 384) */
    uint8_t marker[4] = { 0x12, 0x34, 0x56, 0x78 };
    for (uint16_t k = 0u; k < 204u; k++) {
        CHECK(nv.set(nv.ctx, 0x02u, 0x0200u, k, marker, sizeof(marker)) == 0,
              "Fill up to 384th ZBT-1 slot succeeds");
    }
    /* 385th slot must fail cleanly */
    CHECK(nv.set(nv.ctx, 0x02u, 0x0200u, 999u, marker, sizeof(marker)) == -1,
          "385th slot rejected cleanly on ZBT-1 384-slot table");

    /* Delete 1 slot and verify reuse succeeds */
    CHECK(nv.del(nv.ctx, 0x02u, 0x0200u, 0u) == 1, "Free 1 slot");
    CHECK(nv.set(nv.ctx, 0x02u, 0x0200u, 999u, marker, sizeof(marker)) == 0,
          "Freed slot reused cleanly");

    /* Verify repack runs ONLY when radio_is_idle == true */
    g_mock.nvm3_repack_needed = true;
    g_mock.nvm3_repack_calls = 0u;
    nvm3_store_service_repack(false);
    CHECK(g_mock.nvm3_repack_calls == 0u, "nvm3_store_service_repack(false) defers repack when radio busy");
    CHECK(g_mock.nvm3_repack_needed == true, "repack_needed remains true while radio busy");
    nvm3_store_service_repack(true);
    CHECK(g_mock.nvm3_repack_calls == 1u, "nvm3_store_service_repack(true) runs repack when radio idle");

    /* 7b: Inline-keyed delete performs 1 NVM3 delete op (no 512 B index page write) */
    g_mock.nvm3_op_log_len = 0u;
    CHECK(nv.del(nv.ctx, 0x02u, 0x0200u, 999u) == 1, "7b: nv.del() succeeds");
    CHECK(g_mock.nvm3_op_log_len == 1u, "7b: nv.del() performs exactly 1 NVM3 op (data delete only)");
    CHECK(g_mock.nvm3_op_log_types[0] == MOCK_NVM3_OP_DELETE
          && g_mock.nvm3_op_log_keys[0] >= 0x41000u,
          "7b: op[0] deletes inline-keyed data object (0x41000+slot) directly");

    /* 7c: If nvm3_deleteObject() fails during nv.del(), in-memory index remains intact */
    uint8_t keep_val[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    uint8_t keep_rd[4] = { 0 };
    CHECK(nv.set(nv.ctx, 0x02u, 0x0200u, 998u, keep_val, sizeof(keep_val)) == 0,
          "7c: write item for failed-delete rollback test");
    g_mock.nvm3_op_log_len = 0u;
    g_mock.nvm3_fail_next_delete = true;
    CHECK(nv.del(nv.ctx, 0x02u, 0x0200u, 998u) == -1,
          "7c: nv.del() returns -1 when nvm3_deleteObject() fails");
    CHECK(g_mock.nvm3_op_log_len == 0u,
          "7c: no flash mutations logged on failed delete");
    CHECK(nv.get(nv.ctx, 0x02u, 0x0200u, 998u, keep_rd, sizeof(keep_rd)) == 4
          && memcmp(keep_rd, keep_val, sizeof(keep_val)) == 0,
          "7c: item remains readable after failed delete (in-memory index preserved)");

    /* 7d: nvm3_store_init() info / partial-read error fails closed (< 0) and disables store */
    g_mock.nvm3_fail_next_info = true;
    CHECK(nvm3_store_init() < 0, "7d: nvm3_store_init() fails closed on nvm3_getObjectInfo() error");
    CHECK(nv.len(nv.ctx, 0x02u, 0x0200u, 998u) == -2, "7d: nv.len() fails closed (-2) when store not ready");
    CHECK(nv.get(nv.ctx, 0x02u, 0x0200u, 998u, keep_rd, sizeof(keep_rd)) == -2,
          "7d: nv.get() fails closed (-2) when store not ready");
    CHECK(nv.set(nv.ctx, 0x02u, 0x0200u, 997u, keep_val, sizeof(keep_val)) == -1,
          "7d: nv.set() fails closed (-1) when store not ready");
    CHECK(nv.del(nv.ctx, 0x02u, 0x0200u, 998u) == -1,
          "7d: nv.del() fails closed (-1) when store not ready");

    g_mock.nvm3_fail_next_read = true;
    CHECK(nvm3_store_init() < 0, "7d: nvm3_store_init() fails closed on nvm3_readPartialData() error");
    CHECK(nv.len(nv.ctx, 0x02u, 0x0200u, 998u) == -2,
          "7d: store remains closed after nvm3_readPartialData() error");

    /* Clean recovery on subsequent healthy init */
    CHECK(nvm3_store_init() == 0, "7d: subsequent healthy nvm3_store_init() recovers cleanly");
    CHECK(nv.get(nv.ctx, 0x02u, 0x0200u, 998u, keep_rd, sizeof(keep_rd)) == 4
          && memcmp(keep_rd, keep_val, sizeof(keep_val)) == 0,
          "7d: previously persisted item still intact after recovery");

    /* 7e: Legacy 0x40000 index-page migration to inline-keyed objects */
    mock_gsdk_nvm3_wipe_flash();
    uint64_t legacy_page[64];
    for (uint32_t i = 0u; i < 64u; i++) {
        legacy_page[i] = 0xFFFFFFFFFFFFFFFFULL;
    }
    legacy_page[0] = ((uint64_t)0x01u << 32u) | ((uint64_t)0x0042u << 16u) | 0x0003u;
    uint8_t legacy_payload[6] = { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
    CHECK(nvm3_writeData(nvm3_defaultHandle, 0x40000u, legacy_page, sizeof(legacy_page)) == ECODE_NVM3_OK,
          "7e: seed legacy 0x40000 index page");
    CHECK(nvm3_writeData(nvm3_defaultHandle, 0x40100u, legacy_payload, sizeof(legacy_payload)) == ECODE_NVM3_OK,
          "7e: seed legacy unprefixed data object at 0x40100");
    CHECK(nvm3_store_init() == 0, "7e: nvm3_store_init() migrates legacy index page cleanly");
    uint8_t mig_rd[6] = { 0 };
    CHECK(nv.get(nv.ctx, 0x01u, 0x0042u, 0x0003u, mig_rd, sizeof(mig_rd)) == 6
          && memcmp(mig_rd, legacy_payload, sizeof(legacy_payload)) == 0,
          "7e: migrated legacy item reads back identically");
    uint32_t legacy_type = 0u;
    size_t legacy_len = 0u;
    CHECK(nvm3_getObjectInfo(nvm3_defaultHandle, 0x40000u, &legacy_type, &legacy_len)
              == ECODE_NVM3_ERR_KEY_NOT_FOUND,
          "7e: legacy 0x40000 index page deleted after migration");
    CHECK(nvm3_getObjectInfo(nvm3_defaultHandle, 0x40100u, &legacy_type, &legacy_len)
              == ECODE_NVM3_ERR_KEY_NOT_FOUND,
          "7e: legacy 0x40100 data object deleted after migration");

    /* 7f: Power-loss mid-migration idempotency (partial migration must NOT double-prepend 8 B header!) */
    mock_gsdk_nvm3_wipe_flash();
    for (uint32_t i = 0u; i < 64u; i++) {
        legacy_page[i] = 0xFFFFFFFFFFFFFFFFULL;
    }
    legacy_page[0] = ((uint64_t)0x01u << 32u) | ((uint64_t)0x0043u << 16u) | 0x0001u;
    legacy_page[1] = ((uint64_t)0x01u << 32u) | ((uint64_t)0x0043u << 16u) | 0x0002u;
    uint8_t p0[6] = { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60 };
    uint8_t p1[8] = { 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18 };
    CHECK(nvm3_writeData(nvm3_defaultHandle, 0x40000u, legacy_page, sizeof(legacy_page)) == ECODE_NVM3_OK,
          "7f: seed legacy index page with 2 slots");
    CHECK(nvm3_writeData(nvm3_defaultHandle, 0x40100u, p0, sizeof(p0)) == ECODE_NVM3_OK,
          "7f: seed legacy slot 0 at 0x40100");
    CHECK(nvm3_writeData(nvm3_defaultHandle, 0x40101u, p1, sizeof(p1)) == ECODE_NVM3_OK,
          "7f: seed legacy slot 1 at 0x40101");

    /* Simulate power cut right after writing 0x41000 (slot 0) before deleting 0x40100 */
    g_mock.nvm3_fail_next_delete = true;
    CHECK(nvm3_store_init() < 0,
          "7f: interrupted migration fails cleanly when legacy delete fails");
    CHECK(nvm3_getObjectInfo(nvm3_defaultHandle, 0x41000u, &legacy_type, &legacy_len) == ECODE_NVM3_OK
          && legacy_len == (8u + sizeof(p0)),
          "7f: slot 0 already migrated to 0x41000 before power cut");
    CHECK(nvm3_getObjectInfo(nvm3_defaultHandle, 0x40000u, &legacy_type, &legacy_len) == ECODE_NVM3_OK,
          "7f: legacy index page 0x40000 preserved on interrupted migration");

    /* Re-run nvm3_store_init() on next boot -> must resume cleanly without double-prepending 8 B! */
    CHECK(nvm3_store_init() == 0, "7f: resumed nvm3_store_init() succeeds idempotently");
    uint8_t p0_rd[6] = { 0 };
    uint8_t p1_rd[8] = { 0 };
    CHECK(nv.get(nv.ctx, 0x01u, 0x0043u, 0x0001u, p0_rd, sizeof(p0_rd)) == (int32_t)sizeof(p0)
          && memcmp(p0_rd, p0, sizeof(p0)) == 0,
          "7f: slot 0 payload intact (no double 8 B header)");
    CHECK(nv.get(nv.ctx, 0x01u, 0x0043u, 0x0002u, p1_rd, sizeof(p1_rd)) == (int32_t)sizeof(p1)
          && memcmp(p1_rd, p1, sizeof(p1)) == 0,
          "7f: slot 1 payload migrated cleanly on resume");
    CHECK(nvm3_getObjectInfo(nvm3_defaultHandle, 0x40000u, &legacy_type, &legacy_len)
              == ECODE_NVM3_ERR_KEY_NOT_FOUND
          && nvm3_getObjectInfo(nvm3_defaultHandle, 0x40100u, &legacy_type, &legacy_len)
              == ECODE_NVM3_ERR_KEY_NOT_FOUND
          && nvm3_getObjectInfo(nvm3_defaultHandle, 0x40101u, &legacy_type, &legacy_len)
              == ECODE_NVM3_ERR_KEY_NOT_FOUND,
          "7f: all legacy keys cleaned up after resumed migration");

    /* 7g: ECODE_NVM3_ERR_STORAGE_FULL in nvm3_cb_set() triggers nvm3_repack() + retry and succeeds */
    g_mock.nvm3_repack_calls = 0u;
    g_mock.nvm3_storage_full_next_write = true;
    uint8_t full_val[5] = { 0x51, 0x52, 0x53, 0x54, 0x55 };
    uint8_t full_rd[5] = { 0 };
    CHECK(nv.set(nv.ctx, 0x01u, 0x0044u, 0x0001u, full_val, sizeof(full_val)) == 0,
          "7g: nv.set() recovers from ECODE_NVM3_ERR_STORAGE_FULL via repack + retry");
    CHECK(g_mock.nvm3_repack_calls == 1u,
          "7g: nvm3_repack() called once on STORAGE_FULL");
    CHECK(nv.get(nv.ctx, 0x01u, 0x0044u, 0x0001u, full_rd, sizeof(full_rd)) == (int32_t)sizeof(full_val)
          && memcmp(full_rd, full_val, sizeof(full_val)) == 0,
          "7g: retried write payload reads back identically");

    /* 7h: WDOG0 is fed during nvm3_store_init() (clean + legacy migration + repack),
     *     nvm3_cb_set() repack, and nvm3_store_service_repack() */
    {
        /* Clean init feeds WDOG0 once before migration + once per page (6 pages on ZBT-1) */
        mock_gsdk_nvm3_wipe_flash();
        g_mock.wdog_feed_count = 0u;
        CHECK(nvm3_store_init() == 0, "7h: clean nvm3_store_init() succeeds");
        CHECK(g_mock.wdog_feed_count == 7u,
              "7h: clean nvm3_store_init() feeds WDOG0 (1 pre-migrate + 6 enum pages)");

        /* Legacy migration with 2 slots + repack feeds WDOG0 per slot and around repack */
        mock_gsdk_nvm3_wipe_flash();
        for (uint32_t i = 0u; i < 64u; i++) {
            legacy_page[i] = 0xFFFFFFFFFFFFFFFFULL;
        }
        legacy_page[0] = ((uint64_t)0x01u << 32u) | ((uint64_t)0x0045u << 16u) | 0x0001u;
        legacy_page[1] = ((uint64_t)0x01u << 32u) | ((uint64_t)0x0045u << 16u) | 0x0002u;
        uint8_t w0[4] = { 0x01, 0x02, 0x03, 0x04 };
        uint8_t w1[4] = { 0x05, 0x06, 0x07, 0x08 };
        CHECK(nvm3_writeData(nvm3_defaultHandle, 0x40000u, legacy_page, sizeof(legacy_page)) == ECODE_NVM3_OK,
              "7h: seed legacy index page");
        CHECK(nvm3_writeData(nvm3_defaultHandle, 0x40100u, w0, sizeof(w0)) == ECODE_NVM3_OK,
              "7h: seed legacy slot 0");
        CHECK(nvm3_writeData(nvm3_defaultHandle, 0x40101u, w1, sizeof(w1)) == ECODE_NVM3_OK,
              "7h: seed legacy slot 1");

        g_mock.wdog_feed_count = 0u;
        g_mock.nvm3_repack_calls = 0u;
        g_mock.nvm3_storage_full_next_write = true;
        CHECK(nvm3_store_init() == 0, "7h: legacy migration + repack nvm3_store_init() succeeds");
        CHECK(g_mock.nvm3_repack_calls == 1u, "7h: legacy migration triggered repack on STORAGE_FULL");
        CHECK(g_mock.wdog_feed_count == 11u,
              "7h: legacy migration feeds WDOG0 (1 pre-migrate + 2 slots + 2 repack + 6 enum pages)");

        /* nvm3_cb_set() STORAGE_FULL repack feeds WDOG0 before and after nvm3_repack() */
        g_mock.wdog_feed_count = 0u;
        g_mock.nvm3_repack_calls = 0u;
        g_mock.nvm3_storage_full_next_write = true;
        CHECK(nv.set(nv.ctx, 0x01u, 0x0046u, 0x0001u, w0, sizeof(w0)) == 0,
              "7h: nv.set() STORAGE_FULL repack succeeds");
        CHECK(g_mock.nvm3_repack_calls == 1u && g_mock.wdog_feed_count == 2u,
              "7h: nv.set() feeds WDOG0 before and after nvm3_repack()");

        /* nvm3_store_service_repack() feeds WDOG0 before and after nvm3_repack() */
        g_mock.nvm3_repack_needed = true;
        g_mock.nvm3_repack_calls = 0u;
        g_mock.wdog_feed_count = 0u;
        nvm3_store_service_repack(false);
        CHECK(g_mock.wdog_feed_count == 0u,
              "7h: nvm3_store_service_repack(false) does not feed WDOG0 when deferred");
        nvm3_store_service_repack(true);
        CHECK(g_mock.nvm3_repack_calls == 1u && g_mock.wdog_feed_count == 2u,
              "7h: nvm3_store_service_repack(true) feeds WDOG0 before and after nvm3_repack()");
    }
}

/* =========================================================================
 * 15. Test Suite 8: rail_driver.c Source-Match, 3-Retry TX & Touchlink RX
 * ========================================================================= */

static void test_8_rail_driver_features(void)
{
    printf("[Test 8] rail_driver.c source-match, 3-retry TX & Touchlink channel-switch RX restore...\n");
    mock_gsdk_reset_peripherals();
    reset_ffi_counters();

    CHECK(rail_driver_init() == 0, "rail_driver_init() succeeds");
    zigbee_ncp_radio_vtable_t rv = rail_driver_vtable();

    rv.set_channel(rv.ctx, 15u);
    rv.set_enabled(rv.ctx, true);
    CHECK(g_mock.rail_last_rx_channel == 15u, "Radio starts RX on active channel 15");
    CHECK(rail_driver_is_idle(), "Radio reports idle when no TX/ED/RX queued");

    /* 8a: Frame-Pending source-match (short + ext little-endian wire order) */
    g_mock.rail_frame_pending_calls = 0u;
    g_mock.rail_data_req_addr_valid = true;
    g_mock.rail_data_req_addr.length = RAIL_IEEE802154_ShortAddress;
    g_mock.rail_data_req_addr.shortAddress = 0x1234u;

    /* Disabled -> no Frame Pending */
    rv.src_match_short(rv.ctx, 0x1234u, true);
    mock_gsdk_fire_rail_events(RAIL_EVENT_IEEE802154_DATA_REQUEST_COMMAND);
    CHECK(g_mock.rail_frame_pending_calls == 0u, "src_match disabled -> no Frame Pending");

    /* Enabled + matching short addr -> Frame Pending set */
    rv.src_match_enable(rv.ctx, true);
    mock_gsdk_fire_rail_events(RAIL_EVENT_IEEE802154_DATA_REQUEST_COMMAND);
    CHECK(g_mock.rail_frame_pending_calls == 1u, "src_match enabled + short match -> SetFramePending()");

    /* Removed short addr -> no Frame Pending */
    rv.src_match_short(rv.ctx, 0x1234u, false);
    mock_gsdk_fire_rail_events(RAIL_EVENT_IEEE802154_DATA_REQUEST_COMMAND);
    CHECK(g_mock.rail_frame_pending_calls == 1u, "removed short addr -> no Frame Pending");

    /* Extended address little-endian wire order match */
    uint64_t ext_addr = 0x00158D0001A2B3C4ULL;
    rv.src_match_ext(rv.ctx, ext_addr, true);
    g_mock.rail_data_req_addr.length = RAIL_IEEE802154_LongAddress;
    for (uint8_t i = 0u; i < 8u; i++) {
        g_mock.rail_data_req_addr.longAddress[i] = (uint8_t)((ext_addr >> (8u * i)) & 0xFFu);
    }
    mock_gsdk_fire_rail_events(RAIL_EVENT_IEEE802154_DATA_REQUEST_COMMAND);
    CHECK(g_mock.rail_frame_pending_calls == 2u, "src_match ext LE wire order -> SetFramePending()");

    rv.src_match_clear(rv.ctx);
    mock_gsdk_fire_rail_events(RAIL_EVENT_IEEE802154_DATA_REQUEST_COMMAND);
    CHECK(g_mock.rail_frame_pending_calls == 2u, "src_match_clear removes ext & short entries");

    /* 8b: 3-retry TX on RAIL_EVENT_RX_ACK_TIMEOUT -> ZIGBEE_NCP_TX_NO_ACK */
    uint8_t psdu[15] = { 0x61, 0x88, 0x01, 0x69, 0x6C, 0x34, 0x12, 0x00, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x00 };
    g_mock.rail_tx_calls = 0u;
    g_ffi_tx_done_calls = 0u;
    CHECK(rv.tx_psdu(rv.ctx, psdu, sizeof(psdu), 15u, true, 7u) == 0, "Initial TX accepted");
    CHECK(g_mock.rail_tx_calls == 1u, "Attempt #1 started");
    CHECK(!rail_driver_is_idle(), "Radio not idle while TX in flight");

    /* 3 retries on ACK timeout */
    for (uint32_t r = 1u; r <= 3u; r++) {
        mock_gsdk_fire_rail_events(RAIL_EVENT_RX_ACK_TIMEOUT);
        rail_driver_poll(&g_ncp_inst, 1000u + r * 5000u);
        CHECK(g_mock.rail_tx_calls == (1u + r), "TX retry fired on RX_ACK_TIMEOUT");
        CHECK(g_ffi_tx_done_calls == 0u, "tx_done not reported while retries remain");
    }
    /* 4th ACK timeout exhausts retries -> ZIGBEE_NCP_TX_NO_ACK */
    mock_gsdk_fire_rail_events(RAIL_EVENT_RX_ACK_TIMEOUT);
    rail_driver_poll(&g_ncp_inst, 30000u);
    CHECK(g_mock.rail_tx_calls == 4u, "Total 1 initial + 3 retries = 4 TX attempts");
    CHECK(g_ffi_tx_done_calls == 1u, "tx_done delivered after retry exhaustion");
    CHECK(g_ffi_last_tx_done_token == 7u, "tx_done token matches 7");
    CHECK(g_ffi_last_tx_done_status == ZIGBEE_NCP_TX_NO_ACK, "tx_done status == ZIGBEE_NCP_TX_NO_ACK");

    /* 8c: Retry succeeds when HW ACK arrives on retry #2 */
    g_mock.rail_tx_calls = 0u;
    g_ffi_tx_done_calls = 0u;
    CHECK(rv.tx_psdu(rv.ctx, psdu, sizeof(psdu), 15u, true, 8u) == 0, "Second TX accepted");
    mock_gsdk_fire_rail_events(RAIL_EVENT_RX_ACK_TIMEOUT);
    rail_driver_poll(&g_ncp_inst, 40000u);
    CHECK(g_mock.rail_tx_calls == 2u, "Retry #1 started");
    uint8_t ack_psdu[5] = { 0x02, 0x00, 0x01, 0x00, 0x00 };
    mock_gsdk_queue_rx_frame(ack_psdu, sizeof(ack_psdu), true, -55, 255u);
    mock_gsdk_fire_rail_events(RAIL_EVENT_RX_PACKET_RECEIVED);
    rail_driver_poll(&g_ncp_inst, 41000u);
    CHECK(g_ffi_tx_done_calls == 1u && g_ffi_last_tx_done_token == 8u
          && g_ffi_last_tx_done_status == ZIGBEE_NCP_TX_OK,
          "HW ACK on retry #1 completes with ZIGBEE_NCP_TX_OK");

    /* 8d: Touchlink channel-switch TX (ch 11 != active ch 15) restores RAIL_StartRx(15) on TX-done */
    uint32_t rx_calls_before = g_mock.rail_start_rx_calls;
    g_mock.rail_last_rx_channel = 0u;
    g_ffi_tx_done_calls = 0u;
    CHECK(rv.tx_psdu(rv.ctx, psdu, sizeof(psdu), 11u, false, 9u) == 0,
          "Touchlink TX on ch 11 accepted while active ch == 15");
    CHECK(g_mock.rail_last_tx_channel == 11u, "RAIL_StartCcaCsmaTx used Touchlink channel 11");
    mock_gsdk_fire_rail_events(RAIL_EVENT_TX_PACKET_SENT);
    rail_driver_poll(&g_ncp_inst, 50000u);
    CHECK(g_mock.rail_start_rx_calls == rx_calls_before + 1u,
          "TX-done calls RAIL_StartRx() when g_tx_channel != g_active_channel");
    CHECK(g_mock.rail_last_rx_channel == 15u,
          "RAIL_StartRx() restored active channel 15 after Touchlink ch 11 TX");
    CHECK(g_ffi_tx_done_calls == 1u && g_ffi_last_tx_done_token == 9u
          && g_ffi_last_tx_done_status == ZIGBEE_NCP_TX_OK,
          "Touchlink TX completion delivered with ZIGBEE_NCP_TX_OK");

    /* 8e: Channel 26 FCC TX power clamp (0 dBm max) & RX SPSC ring delivery */
    CHECK(rv.set_tx_power(rv.ctx, 20) == 20, "Ch 15 allows 20 dBm");
    rv.set_channel(rv.ctx, 26u);
    CHECK(g_mock.rail_last_tx_power_ddbm == 0, "Ch 26 clamps TX power to 0 dBm (0 deci-dBm)");
    rv.set_channel(rv.ctx, 15u);
    CHECK(g_mock.rail_last_tx_power_ddbm == 200, "Returning to ch 15 restores 20 dBm (200 deci-dBm)");

    uint8_t rx_frame[12] = { 0x41, 0x88, 0x05, 0x69, 0x6C, 0x00, 0x00, 0x22, 0x11, 0xDE, 0xAD, 0xBE };
    mock_gsdk_queue_rx_frame(rx_frame, sizeof(rx_frame), false, -62, 220u);
    mock_gsdk_fire_rail_events(RAIL_EVENT_RX_PACKET_RECEIVED);
    CHECK(!rail_driver_is_idle(), "Radio not idle while RX frame queued in SPSC ring");
    rail_driver_poll(&g_ncp_inst, 60000u);
    CHECK(g_ffi_raw_rx_calls == 1u && g_ffi_last_raw_rx_len == sizeof(rx_frame)
          && memcmp(g_ffi_last_raw_rx, rx_frame, sizeof(rx_frame)) == 0
          && g_ffi_last_raw_rssi == -62 && g_ffi_last_raw_lqi == 220u,
          "SPSC RX ring delivers PSDU, RSSI, and LQI cleanly in thread mode");
    CHECK(rail_driver_is_idle(), "Radio returns to idle after draining SPSC RX ring");

    /* 8f: RAIL_EVENT_TX_CHANNEL_BUSY retries cleanly while g_tx_cca_retries_left > 0
     *     (with 2 ms backoff) and succeeds on retry #1, then exhausts 4 CCA retries to CCA_FAIL. */
    g_mock.rail_time_us = 100000u;
    g_mock.rail_tx_calls = 0u;
    g_ffi_tx_done_calls = 0u;
    CHECK(rv.tx_psdu(rv.ctx, psdu, sizeof(psdu), 15u, true, 10u) == 0,
          "8f: TX accepted for TX_CHANNEL_BUSY retry test");
    CHECK(g_mock.rail_tx_calls == 1u, "8f: Attempt #1 started");
    mock_gsdk_fire_rail_events(RAIL_EVENT_TX_CHANNEL_BUSY);
    rail_driver_poll(&g_ncp_inst, 101000u);
    CHECK(g_mock.rail_tx_calls == 1u, "8f: TX_CHANNEL_BUSY retry deferred during 2 ms backoff");
    rail_driver_poll(&g_ncp_inst, 102000u);
    CHECK(g_mock.rail_tx_calls == 2u, "8f: TX_CHANNEL_BUSY schedules retry #1 after 2 ms backoff");
    CHECK(g_ffi_tx_done_calls == 0u, "8f: zero spurious drop on TX_CHANNEL_BUSY with retries left");
    CHECK(!rail_driver_is_idle(), "8f: radio remains in flight after TX_CHANNEL_BUSY retry");
    mock_gsdk_queue_rx_frame(ack_psdu, sizeof(ack_psdu), true, -54, 255u);
    mock_gsdk_fire_rail_events(RAIL_EVENT_RX_PACKET_RECEIVED);
    rail_driver_poll(&g_ncp_inst, 103000u);
    CHECK(g_ffi_tx_done_calls == 1u && g_ffi_last_tx_done_token == 10u
          && g_ffi_last_tx_done_status == ZIGBEE_NCP_TX_OK,
          "8f: HW ACK on TX_CHANNEL_BUSY retry #1 completes with ZIGBEE_NCP_TX_OK");
    CHECK(rail_driver_is_idle(), "8f: radio idle after TX_CHANNEL_BUSY retry success");

    /* 8f-exhaust: 5 consecutive TX_CHANNEL_BUSY (1 initial + 4 CCA retries) -> ZIGBEE_NCP_TX_CCA_FAIL */
    g_mock.rail_time_us = 200000u;
    g_mock.rail_tx_calls = 0u;
    g_ffi_tx_done_calls = 0u;
    CHECK(rv.tx_psdu(rv.ctx, psdu, sizeof(psdu), 15u, true, 11u) == 0,
          "8f-exhaust: TX accepted");
    for (uint32_t r = 0u; r < 4u; r++) {
        uint32_t delay_us = 2000u + r * 1000u;
        mock_gsdk_fire_rail_events(RAIL_EVENT_TX_CHANNEL_BUSY);
        g_mock.rail_time_us += delay_us;
        rail_driver_poll(&g_ncp_inst, g_mock.rail_time_us);
        CHECK(g_mock.rail_tx_calls == (2u + r), "8f-exhaust: CSMA retry fired after backoff");
        CHECK(g_ffi_tx_done_calls == 0u, "8f-exhaust: no premature CCA_FAIL while retries remain");
    }
    mock_gsdk_fire_rail_events(RAIL_EVENT_TX_CHANNEL_BUSY);
    rail_driver_poll(&g_ncp_inst, g_mock.rail_time_us + 1000u);
    CHECK(g_mock.rail_tx_calls == 5u, "8f-exhaust: 1 initial + 4 CCA retries = 5 attempts");
    CHECK(g_ffi_tx_done_calls == 1u && g_ffi_last_tx_done_token == 11u
          && g_ffi_last_tx_done_status == ZIGBEE_NCP_TX_CCA_FAIL,
          "8f-exhaust: retry exhaustion delivers ZIGBEE_NCP_TX_CCA_FAIL");

    /* 8g: RAIL_EVENT_TX_ABORTED, RAIL_EVENT_TX_BLOCKED, and combined
     *     RAIL_EVENT_TX_ABORTED | RAIL_EVENT_TX_BLOCKED retry cleanly while
     *     g_tx_cca_retries_left > 0 and succeed on retry #1 (zero spurious drop!),
     *     while RAIL_EVENT_TX_UNDERFLOW drops immediately without retry. */
    {
        static const RAIL_Events_t retry_events[3] = {
            RAIL_EVENT_TX_ABORTED,
            RAIL_EVENT_TX_BLOCKED,
            RAIL_EVENT_TX_ABORTED | RAIL_EVENT_TX_BLOCKED,
        };
        for (uint32_t i = 0u; i < 3u; i++) {
            uint8_t tok = (uint8_t)(12u + i);
            uint32_t base_us = 300000u + i * 20000u;
            g_mock.rail_time_us = base_us;
            g_mock.rail_tx_calls = 0u;
            g_ffi_tx_done_calls = 0u;
            CHECK(rv.tx_psdu(rv.ctx, psdu, sizeof(psdu), 15u, true, tok) == 0,
                  "8g: TX accepted for TX_ABORTED/TX_BLOCKED retry test");
            mock_gsdk_fire_rail_events(retry_events[i]);
            rail_driver_poll(&g_ncp_inst, base_us + 2000u);
            CHECK(g_mock.rail_tx_calls == 2u, "8g: TX_ABORTED/TX_BLOCKED triggers retry #1");
            CHECK(g_ffi_tx_done_calls == 0u,
                  "8g: zero spurious drop on TX_ABORTED/TX_BLOCKED while retries remain");
            CHECK(!rail_driver_is_idle(), "8g: radio remains in flight for retry #1");
            mock_gsdk_queue_rx_frame(ack_psdu, sizeof(ack_psdu), true, -53, 255u);
            mock_gsdk_fire_rail_events(RAIL_EVENT_RX_PACKET_RECEIVED);
            rail_driver_poll(&g_ncp_inst, base_us + 3000u);
            CHECK(g_ffi_tx_done_calls == 1u && g_ffi_last_tx_done_token == tok
                  && g_ffi_last_tx_done_status == ZIGBEE_NCP_TX_OK,
                  "8g: HW ACK on TX_ABORTED/TX_BLOCKED retry #1 completes with ZIGBEE_NCP_TX_OK");
            CHECK(rail_driver_is_idle(), "8g: radio returns to idle after retry #1 ACK");
        }

        /* TX_UNDERFLOW must NOT retry and immediately delivers ZIGBEE_NCP_TX_ABORTED */
        g_mock.rail_time_us = 380000u;
        g_mock.rail_tx_calls = 0u;
        g_ffi_tx_done_calls = 0u;
        CHECK(rv.tx_psdu(rv.ctx, psdu, sizeof(psdu), 15u, true, 15u) == 0,
              "8g-underflow: TX accepted");
        mock_gsdk_fire_rail_events(RAIL_EVENT_TX_UNDERFLOW);
        rail_driver_poll(&g_ncp_inst, 381000u);
        CHECK(g_mock.rail_tx_calls == 1u, "8g-underflow: no retry attempted on TX_UNDERFLOW");
        CHECK(g_ffi_tx_done_calls == 1u && g_ffi_last_tx_done_token == 15u
              && g_ffi_last_tx_done_status == ZIGBEE_NCP_TX_ABORTED,
              "8g-underflow: TX_UNDERFLOW immediately delivers ZIGBEE_NCP_TX_ABORTED");
    }

    /* 8h: Transient RAIL_StartCcaCsmaTx busy error during g_tx_retry_pending defers
     *     by 500 us per busy attempt until the next eligible poll succeeds. */
    g_mock.rail_time_us = 400000u;
    g_mock.rail_tx_calls = 0u;
    g_ffi_tx_done_calls = 0u;
    CHECK(rv.tx_psdu(rv.ctx, psdu, sizeof(psdu), 15u, true, 16u) == 0,
          "8h: TX accepted for transient RAIL_StartCcaCsmaTx busy test");
    mock_gsdk_fire_rail_events(RAIL_EVENT_TX_CHANNEL_BUSY);
    g_mock_rail_tx_fail_count = 2u; /* Next 2 RAIL_StartCcaCsmaTx calls return INVALID_STATE */

    rail_driver_poll(&g_ncp_inst, 402000u);
    CHECK(g_mock.rail_tx_calls == 2u, "8h: poll #1 attempted retry (transient busy #1)");
    CHECK(g_ffi_tx_done_calls == 0u, "8h: transient busy #1 does NOT drop frame");
    CHECK(!rail_driver_is_idle(), "8h: retry remains armed after transient busy #1");

    /* Poll 200 us later (< 500 us defer): must NOT busy-spin */
    rail_driver_poll(&g_ncp_inst, 402200u);
    CHECK(g_mock.rail_tx_calls == 2u, "8h: poll during 500 us defer window does not spin");

    rail_driver_poll(&g_ncp_inst, 402500u);
    CHECK(g_mock.rail_tx_calls == 3u, "8h: poll #2 attempted retry after 500 us defer (transient busy #2)");
    CHECK(g_ffi_tx_done_calls == 0u, "8h: transient busy #2 does NOT drop frame");
    CHECK(!rail_driver_is_idle(), "8h: retry remains armed after transient busy #2");

    rail_driver_poll(&g_ncp_inst, 403000u);
    CHECK(g_mock.rail_tx_calls == 4u, "8h: poll #3 succeeds starting RAIL_StartCcaCsmaTx");
    CHECK(g_ffi_tx_done_calls == 0u, "8h: waiting for HW ACK after retry launch");
    mock_gsdk_queue_rx_frame(ack_psdu, sizeof(ack_psdu), true, -52, 255u);
    mock_gsdk_fire_rail_events(RAIL_EVENT_RX_PACKET_RECEIVED);
    rail_driver_poll(&g_ncp_inst, 404000u);
    CHECK(g_ffi_tx_done_calls == 1u && g_ffi_last_tx_done_token == 16u
          && g_ffi_last_tx_done_status == ZIGBEE_NCP_TX_OK,
          "8h: deferred retry succeeds with ZIGBEE_NCP_TX_OK after transient busy clears");
    CHECK(rail_driver_is_idle(), "8h: radio idle after deferred retry completion");

    /* 8i: Non-ACK broadcast (ack_req == false) gets 4 CSMA retries on TX_CHANNEL_BUSY. */
    {
        uint8_t bcast_psdu[15] = {
            0x41, 0x88, 0x02, 0x69, 0x6C, 0xFF, 0xFF, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44, 0x00, 0x00
        };
        /* 8i-a: Broadcast succeeds on CSMA retry #1 */
        g_mock.rail_time_us = 500000u;
        g_mock.rail_tx_calls = 0u;
        g_ffi_tx_done_calls = 0u;
        CHECK(rv.tx_psdu(rv.ctx, bcast_psdu, sizeof(bcast_psdu), 15u, false, 17u) == 0,
              "8i-a: non-ACK broadcast TX accepted");
        CHECK(g_mock.rail_tx_calls == 1u, "8i-a: broadcast attempt #1 started");
        mock_gsdk_fire_rail_events(RAIL_EVENT_TX_CHANNEL_BUSY);
        rail_driver_poll(&g_ncp_inst, 502000u);
        CHECK(g_mock.rail_tx_calls == 2u,
              "8i-a: non-ACK broadcast gets CSMA retry on TX_CHANNEL_BUSY after 2 ms backoff");
        CHECK(g_ffi_tx_done_calls == 0u,
              "8i-a: broadcast not dropped on first TX_CHANNEL_BUSY");
        mock_gsdk_fire_rail_events(RAIL_EVENT_TX_PACKET_SENT);
        rail_driver_poll(&g_ncp_inst, 503000u);
        CHECK(g_ffi_tx_done_calls == 1u && g_ffi_last_tx_done_token == 17u
              && g_ffi_last_tx_done_status == ZIGBEE_NCP_TX_OK,
              "8i-a: broadcast TX_PACKET_SENT on retry #1 delivers ZIGBEE_NCP_TX_OK");
        CHECK(rail_driver_is_idle(), "8i-a: radio idle after broadcast retry success");

        /* 8i-b: 5th TX_CHANNEL_BUSY exhausts the 4 broadcast CSMA retries -> CCA_FAIL */
        g_mock.rail_time_us = 520000u;
        g_mock.rail_tx_calls = 0u;
        g_ffi_tx_done_calls = 0u;
        CHECK(rv.tx_psdu(rv.ctx, bcast_psdu, sizeof(bcast_psdu), 15u, false, 18u) == 0,
              "8i-b: second non-ACK broadcast TX accepted");
        for (uint32_t r = 0u; r < 4u; r++) {
            uint32_t delay_us = 2000u + r * 1000u;
            mock_gsdk_fire_rail_events(RAIL_EVENT_TX_CHANNEL_BUSY);
            g_mock.rail_time_us += delay_us;
            rail_driver_poll(&g_ncp_inst, g_mock.rail_time_us);
            CHECK(g_mock.rail_tx_calls == (2u + r) && g_ffi_tx_done_calls == 0u,
                  "8i-b: broadcast CSMA retry fired");
        }
        mock_gsdk_fire_rail_events(RAIL_EVENT_TX_CHANNEL_BUSY);
        rail_driver_poll(&g_ncp_inst, g_mock.rail_time_us + 1000u);
        CHECK(g_mock.rail_tx_calls == 5u,
              "8i-b: broadcast does not exceed 4 CSMA retries");
        CHECK(g_ffi_tx_done_calls == 1u && g_ffi_last_tx_done_token == 18u
              && g_ffi_last_tx_done_status == ZIGBEE_NCP_TX_CCA_FAIL,
              "8i-b: 5th TX_CHANNEL_BUSY delivers ZIGBEE_NCP_TX_CCA_FAIL");
        CHECK(rail_driver_is_idle(), "8i-b: radio idle after broadcast CCA_FAIL");
    }

    /* 8j: Stale now_us < g_tx_started_us must NOT trigger false TX watchdog abort! */
    {
        g_mock.rail_time_us = 600000u;
        g_mock.rail_stop_tx_calls = 0u;
        g_ffi_tx_done_calls = 0u;
        CHECK(rv.tx_psdu(rv.ctx, psdu, sizeof(psdu), 15u, true, 19u) == 0,
              "8j: TX accepted for stale-timestamp watchdog guard test");
        /* Pass stale now_us < g_tx_started_us (would underflow unsigned diff without guard) */
        rail_driver_poll(&g_ncp_inst, 599000ULL);
        CHECK(g_mock.rail_stop_tx_calls == 0u,
              "8j: stale now_us < g_tx_started_us does NOT call RAIL_StopTx()");
        CHECK(g_ffi_tx_done_calls == 0u,
              "8j: stale now_us < g_tx_started_us does NOT falsely abort TX");
        CHECK(!rail_driver_is_idle(),
              "8j: TX remains cleanly in flight after stale timestamp poll");
        /* Normal HW ACK completes cleanly */
        mock_gsdk_queue_rx_frame(ack_psdu, sizeof(ack_psdu), true, -51, 255u);
        mock_gsdk_fire_rail_events(RAIL_EVENT_RX_PACKET_RECEIVED);
        rail_driver_poll(&g_ncp_inst, 601000ULL);
        CHECK(g_ffi_tx_done_calls == 1u && g_ffi_last_tx_done_token == 19u
              && g_ffi_last_tx_done_status == ZIGBEE_NCP_TX_OK,
              "8j: TX completes with ZIGBEE_NCP_TX_OK after stale-timestamp poll");

        /* Genuine TX watchdog expiry (> 250 ms) DOES abort, reset TX FIFO, and recover cleanly */
        g_mock.rail_time_us = 620000u;
        g_mock.rail_stop_tx_calls = 0u;
        g_mock.rail_reset_tx_fifo_calls = 0u;
        g_ffi_tx_done_calls = 0u;
        CHECK(rv.tx_psdu(rv.ctx, psdu, sizeof(psdu), 15u, true, 20u) == 0,
              "8j: TX accepted for genuine watchdog expiry test");
        rail_driver_poll(&g_ncp_inst, 620000ULL + 250000ULL);
        CHECK(g_mock.rail_stop_tx_calls == 0u && g_ffi_tx_done_calls == 0u,
              "8j: TX watchdog does not expire at exact 250 ms boundary");
        rail_driver_poll(&g_ncp_inst, 620000ULL + 250001ULL);
        CHECK(g_mock.rail_stop_tx_calls >= 1u,
              "8j: genuine TX watchdog expiry calls RAIL_StopTx()");
        CHECK(g_mock.rail_reset_tx_fifo_calls >= 1u,
              "8j: genuine TX watchdog expiry calls RAIL_ResetFifo(txFifo=true)");
        CHECK(g_ffi_tx_done_calls == 1u && g_ffi_last_tx_done_token == 20u
              && g_ffi_last_tx_done_status == ZIGBEE_NCP_TX_ABORTED,
              "8j: genuine TX watchdog expiry delivers ZIGBEE_NCP_TX_ABORTED");
        CHECK(rail_driver_is_idle(), "8j: radio idle after TX watchdog recovery");
    }

    /* 8k: ED-scan watchdog recovers cleanly if RAIL_EVENT_RSSI_AVERAGE_DONE never fires! */
    {
        g_ffi_ed_result_calls = 0u;
        g_ffi_last_ed_channel = 0u;
        g_ffi_last_ed_rssi = 0;
        g_ffi_last_ed_complete = false;
        uint32_t idle_before = g_mock.rail_idle_calls;
        uint32_t rx_before = g_mock.rail_start_rx_calls;

        /* 2-channel ED scan on ch 11 and ch 15, duration 20 ms (20000 us) */
        rv.start_energy_scan(rv.ctx, (1UL << 11u) | (1UL << 15u), 20u);
        CHECK(!rail_driver_is_idle(), "8k: radio not idle during ED scan");

        /* Poll 1: starts ch 11 sample at t = 800000 us */
        rail_driver_poll(&g_ncp_inst, 800000ULL);
        CHECK(g_ffi_ed_result_calls == 0u, "8k: ch 11 sample started, waiting for RSSI_AVERAGE_DONE");

        /* Poll 2: exact boundary (duration + 250000 us) does not expire yet */
        rail_driver_poll(&g_ncp_inst, 800000ULL + 20000ULL + 250000ULL);
        CHECK(g_ffi_ed_result_calls == 0u, "8k: ED watchdog does not fire before timeout");

        /* Poll 3: > duration + 250000 us without RSSI_AVERAGE_DONE -> watchdog recovers ch 11! */
        rail_driver_poll(&g_ncp_inst, 800000ULL + 20000ULL + 250001ULL);
        CHECK(g_mock.rail_idle_calls > idle_before, "8k: ED watchdog aborts radio via RAIL_Idle()");
        CHECK(g_ffi_ed_result_calls == 1u && g_ffi_last_ed_channel == 11u
              && g_ffi_last_ed_rssi == -95 && !g_ffi_last_ed_complete,
              "8k: ED watchdog reports ch 11 fallback -95 dBm with scan_complete=false");
        CHECK(!rail_driver_is_idle(), "8k: ED scan continues to ch 15");

        /* Poll 4: starts ch 15 sample at t = 1100000 us */
        rail_driver_poll(&g_ncp_inst, 1100000ULL);
        CHECK(g_ffi_ed_result_calls == 1u, "8k: ch 15 sample started");

        /* Poll 5: > duration + 250000 us without RSSI_AVERAGE_DONE -> watchdog finishes scan & restores RX! */
        rail_driver_poll(&g_ncp_inst, 1100000ULL + 20000ULL + 250001ULL);
        CHECK(g_ffi_ed_result_calls == 2u && g_ffi_last_ed_channel == 15u
              && g_ffi_last_ed_rssi == -95 && g_ffi_last_ed_complete,
              "8k: ED watchdog reports ch 15 fallback -95 dBm with scan_complete=true");
        CHECK(g_mock.rail_start_rx_calls > rx_before && g_mock.rail_last_rx_channel == 15u,
              "8k: ED watchdog restores RAIL_StartRx(15) on completion");
        CHECK(rail_driver_is_idle(), "8k: radio returns to idle after ED watchdog recovery");

        /* Prove radio is not wedged: subsequent TX succeeds cleanly */
        g_mock.rail_time_us = 1500000u;
        g_ffi_tx_done_calls = 0u;
        CHECK(rv.tx_psdu(rv.ctx, psdu, sizeof(psdu), 15u, false, 21u) == 0,
              "8k: subsequent TX accepted after ED watchdog recovery");
        mock_gsdk_fire_rail_events(RAIL_EVENT_TX_PACKET_SENT);
        rail_driver_poll(&g_ncp_inst, 1501000ULL);
        CHECK(g_ffi_tx_done_calls == 1u && g_ffi_last_tx_done_token == 21u
              && g_ffi_last_tx_done_status == ZIGBEE_NCP_TX_OK,
              "8k: subsequent TX completes cleanly after ED watchdog recovery");
    }

    /* 8l: > 4 (6) queued RX frames in RAIL FIFO are all drained in a single rail_event_handler() call */
    {
        g_ffi_raw_rx_calls = 0u;
        for (uint8_t k = 0u; k < 6u; k++) {
            uint8_t burst_psdu[12] = {
                0x41, 0x88, (uint8_t)(0x10u + k), 0x69, 0x6C, 0x00, 0x00, 0x22, 0x11, 0xA0, 0xB0, k
            };
            mock_gsdk_queue_rx_frame(burst_psdu, sizeof(burst_psdu), false, (int8_t)(-55 - k), (uint8_t)(240u - k));
        }
        mock_gsdk_fire_rail_events(RAIL_EVENT_RX_PACKET_RECEIVED);
        rail_driver_poll(&g_ncp_inst, 1600000ULL);
        CHECK(g_ffi_raw_rx_calls == 6u,
              "8l: all 6 queued RX frames drained in a single RAIL_EVENT_RX_PACKET_RECEIVED");
        CHECK(g_ffi_last_raw_rx_len == 12u && g_ffi_last_raw_rx[11] == 5u,
              "8l: 6th RX frame payload delivered intact");
        CHECK(rail_driver_is_idle(), "8l: radio returns to idle after draining 6-frame RX burst");
    }

    /* 8m: Re-entrant cb_reset() during zigbee_ncp_feed_raw_frame() does not corrupt g_rx_tail */
    {
        g_ncp_inst.radio = rv;
        rv.reset(rv.ctx);

        /* Advance g_rx_head and g_rx_tail to 2 (tail > 0) */
        uint8_t warmup_psdu[12] = {
            0x41, 0x88, 0x30, 0x69, 0x6C, 0x00, 0x00, 0x22, 0x11, 0xAA, 0xBB, 0x01
        };
        g_ffi_raw_rx_calls = 0u;
        mock_gsdk_queue_rx_frame(warmup_psdu, sizeof(warmup_psdu), false, -58, 240u);
        warmup_psdu[2] = 0x31;
        mock_gsdk_queue_rx_frame(warmup_psdu, sizeof(warmup_psdu), false, -58, 240u);
        mock_gsdk_fire_rail_events(RAIL_EVENT_RX_PACKET_RECEIVED);
        rail_driver_poll(&g_ncp_inst, 1650000ULL);
        CHECK(g_ffi_raw_rx_calls == 2u && rail_driver_is_idle(),
              "8m: warmup drains 2 frames so g_rx_tail == 2 > 0");

        /* Queue 2 frames into slots 2 and 3; slot 2 callback invokes cb_reset() */
        uint8_t reset_psdu[12] = {
            0x41, 0x88, 0x32, 0x69, 0x6C, 0x00, 0x00, 0x22, 0x11, 0xCC, 0xDD, 0x02
        };
        mock_gsdk_queue_rx_frame(reset_psdu, sizeof(reset_psdu), false, -57, 238u);
        reset_psdu[2] = 0x33;
        mock_gsdk_queue_rx_frame(reset_psdu, sizeof(reset_psdu), false, -57, 238u);
        mock_gsdk_fire_rail_events(RAIL_EVENT_RX_PACKET_RECEIVED);

        g_ffi_raw_rx_calls = 0u;
        g_ffi_reset_radio_on_raw_rx = true;
        rail_driver_poll(&g_ncp_inst, 1660000ULL);
        CHECK(g_ffi_raw_rx_calls == 1u,
              "8m: cb_reset() inside zigbee_ncp_feed_raw_frame() halts RX drain (no stale replay)");
        CHECK(rail_driver_is_idle(),
              "8m: g_rx_tail remains 0 == g_rx_head after re-entrant cb_reset() at tail > 0");

        /* Polling again must NOT replay any stale slots */
        rail_driver_poll(&g_ncp_inst, 1661000ULL);
        CHECK(g_ffi_raw_rx_calls == 1u && rail_driver_is_idle(),
              "8m: subsequent poll replays 0 stale slots after re-entrant cb_reset()");

        /* Queue 2 frames at tail == 0; slot 0 callback also invokes cb_reset() */
        reset_psdu[2] = 0x34;
        mock_gsdk_queue_rx_frame(reset_psdu, sizeof(reset_psdu), false, -56, 236u);
        reset_psdu[2] = 0x35;
        mock_gsdk_queue_rx_frame(reset_psdu, sizeof(reset_psdu), false, -56, 236u);
        mock_gsdk_fire_rail_events(RAIL_EVENT_RX_PACKET_RECEIVED);

        g_ffi_reset_radio_on_raw_rx = true;
        rail_driver_poll(&g_ncp_inst, 1662000ULL);
        CHECK(g_ffi_raw_rx_calls == 2u && rail_driver_is_idle(),
              "8m: re-entrant cb_reset() at tail == 0 also keeps ring empty without wrap");

        /* Fresh frame after reset is delivered cleanly */
        uint8_t fresh_psdu[12] = {
            0x41, 0x88, 0x36, 0x69, 0x6C, 0x00, 0x00, 0x22, 0x11, 0xEE, 0xFF, 0x99
        };
        mock_gsdk_queue_rx_frame(fresh_psdu, sizeof(fresh_psdu), false, -55, 245u);
        mock_gsdk_fire_rail_events(RAIL_EVENT_RX_PACKET_RECEIVED);
        rail_driver_poll(&g_ncp_inst, 1663000ULL);
        CHECK(g_ffi_raw_rx_calls == 3u && g_ffi_last_raw_rx[11] == 0x99u && rail_driver_is_idle(),
              "8m: fresh RX frame delivered cleanly after re-entrant cb_reset()");
    }
}

/* =========================================================================
 * 16. Test Suite 9: WDOG0 ULFRCO Re-Apply & SE Hardware TRNG Primary Seed
 * ========================================================================= */

static void test_9_wdog0_clock_restore_and_se_trng(void)
{
    printf("[Test 9] WDOG0 ULFRCO restore after clock_manager & SE TRNG primary seed...\n");
    mock_gsdk_reset_peripherals();
    mock_gsdk_nvm3_wipe_flash();
    reset_ffi_counters();

    /* 9a: Simulate sl_clock_manager_init() mutating WDOG0CLKCTRL from ULFRCO
     *     to LFRCO between constructor(101) and app_init().
     *     app_init() MUST re-apply ULFRCO, re-enable WDOG0, and feed WDOG0
     *     WITHOUT double-incrementing crash_count! */
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_POR;
    CHECK(run_app_init_trapped() == MOCK_TRAP_NONE,
          "9a: initial boot (strike 1) succeeds");
    CHECK(CMU->WDOG0CLKCTRL == MOCK_WDOG0_CLKSEL_ULFRCO,
          "9a: initial boot sets WDOG0 clock to ULFRCO");
    CHECK((WDOG0->EN & WDOG_EN_EN) != 0u,
          "9a: initial boot leaves WDOG0 enabled");

    /* Mutate WDOG0CLKCTRL to LFRCO as sl_clock_manager_init() would when
     * g_early_boot_checked is already true, then re-invoke app_init(). */
    CMU->WDOG0CLKCTRL = CMU_WDOG0CLKCTRL_CLKSEL_LFRCO;
    g_mock.wdog_feed_count = 0u;
    CHECK(run_app_init_trapped() == MOCK_TRAP_NONE,
          "9a: app_init() after clock_manager mutation succeeds");
    CHECK(CMU->WDOG0CLKCTRL == MOCK_WDOG0_CLKSEL_ULFRCO,
          "9a: app_init() re-applies ULFRCO even when g_early_boot_checked is true");
    CHECK((WDOG0->EN & WDOG_EN_EN) != 0u,
          "9a: WDOG0 remains enabled after disable/re-clock/enable");
    CHECK(g_mock.wdog_feed_count >= 2u,
          "9a: app_init() feeds WDOG0 in wdog0_init_4s() and after NVM3/RAIL init");

    /* Prove crash_count was NOT double-incremented on boot 1:
     * warm reset #2 must still boot normally (strike 2), and warm reset #3
     * must be the one that hits strike 3 -> bootloader. */
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_WDOG0;
    CHECK(run_app_init_trapped() == MOCK_TRAP_NONE,
          "9a: warm reset #2 boots normally (crash_count was NOT double-incremented)");
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_WDOG0;
    CHECK(run_app_init_trapped() == MOCK_TRAP_BOOTLOADER,
          "9a: warm reset #3 hits strike 3 -> bootloader");

    /* 9b-1: SE TRNG succeeds even when RAIL_GetRadioEntropy() returns 0 (radio IDLE) */
    mock_gsdk_reset_peripherals();
    mock_gsdk_nvm3_wipe_flash();
    reset_ffi_counters();
    memset(g_ffi_last_tclk_seed, 0, sizeof(g_ffi_last_tclk_seed));
    g_mock.se_force_fail = false;
    g_mock.rail_entropy_force_zero = true;
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_POR;
    CHECK(run_app_init_trapped() == MOCK_TRAP_NONE,
          "9b-1: app_init() succeeds via SE TRNG when RAIL entropy returns 0");
    CHECK(g_mock.se_random_calls == 1u,
          "9b-1: sl_se_get_random() called once");
    CHECK(g_mock.rail_entropy_calls == 0u,
          "9b-1: RAIL_GetRadioEntropy() skipped when SE TRNG succeeds");
    CHECK(g_ffi_create_calls == 1u
          && g_ffi_last_tclk_seed[0] == 0x5Cu
          && g_ffi_last_tclk_seed[31] == (uint8_t)(0x5Cu ^ (uint8_t)(31u * 29u)),
          "9b-1: SE TRNG seed passed to zigbee_ncp_create_direct_radio()");

    /* 9b-2: SE TRNG fails -> falls back to RAIL_GetRadioEntropy() */
    mock_gsdk_reset_peripherals();
    mock_gsdk_nvm3_wipe_flash();
    reset_ffi_counters();
    memset(g_ffi_last_tclk_seed, 0, sizeof(g_ffi_last_tclk_seed));
    g_mock.se_force_fail = true;
    g_mock.rail_entropy_force_zero = false;
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_POR;
    CHECK(run_app_init_trapped() == MOCK_TRAP_NONE,
          "9b-2: app_init() falls back to RAIL entropy when SE TRNG fails");
    CHECK(g_mock.se_random_calls == 1u,
          "9b-2: sl_se_get_random() attempted first");
    CHECK(g_mock.rail_entropy_calls >= 1u,
          "9b-2: RAIL_GetRadioEntropy() used as fallback");
    CHECK(g_ffi_create_calls == 1u
          && g_ffi_last_tclk_seed[0] == 0xA5u
          && g_ffi_last_tclk_seed[31] == (uint8_t)(0xA5u ^ (uint8_t)(31u * 17u)),
          "9b-2: RAIL fallback entropy seed passed to zigbee_ncp_create_direct_radio()");

    /* 9b-3: Both SE TRNG and RAIL entropy fail -> fail-closed panic trap */
    mock_gsdk_reset_peripherals();
    mock_gsdk_nvm3_wipe_flash();
    reset_ffi_counters();
    g_mock.se_force_fail = true;
    g_mock.rail_entropy_force_zero = true;
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_POR;
    CHECK(run_app_init_trapped() == MOCK_TRAP_NVIC_RESET,
          "9b-3: fail-closed panic trap when both SE TRNG and RAIL entropy fail");
    CHECK(g_mock.se_random_calls == 1u && g_mock.rail_entropy_calls == 16u,
          "9b-3: both SE TRNG and 16 RAIL entropy attempts exhausted before panic");
    CHECK(g_ffi_create_calls == 0u,
          "9b-3: Rust NCP not created when hardware entropy unavailable");
}

/* =========================================================================
 * 17. Test Suite 10: Perf & Reliability (CCA/ACK split, NV dedup, Quiet Repack)
 * ========================================================================= */

static void test_10_perf_reliability_and_latency(void)
{
    printf("[Test 10] CCA/ACK retry split, NV write dedup, quiet-window repack, 1 kHz tick...\n");

    /* 10a: Separated CCA retries vs ACK retries + backoff + CSMA/ACK tuning + StartRx guard */
    {
        mock_gsdk_reset_peripherals();
        reset_ffi_counters();
        CHECK(rail_driver_init() == 0, "10a: rail_driver_init() succeeds");
        CHECK(g_mock.rail_last_ack_timeout_us == 1050u,
              "10a: RAIL_DRV_ACK_TIMEOUT_US set to 1050 us");

        zigbee_ncp_radio_vtable_t rv = rail_driver_vtable();
        rv.set_channel(rv.ctx, 15u);
        rv.set_enabled(rv.ctx, true);

        uint8_t psdu[15] = {
            0x61, 0x88, 0x03, 0x69, 0x6C, 0x34, 0x12, 0x00, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x00
        };
        g_mock.rail_time_us = 1000000u;
        g_mock.rail_tx_calls = 0u;
        g_ffi_tx_done_calls = 0u;
        CHECK(rv.tx_psdu(rv.ctx, psdu, sizeof(psdu), 15u, true, 31u) == 0,
              "10a: unicast TX accepted");
        CHECK(g_mock.rail_last_csma_cfg.csmaMinBoExp == 1u,
              "10a: csmaMinBoExp lowered to 1");
        CHECK(g_mock.rail_tx_calls == 1u, "10a: initial TX attempt started");

        /* Fire 4 TX_CHANNEL_BUSY events (exhausting all 4 CCA retries with increasing backoff) */
        for (uint32_t r = 0u; r < 4u; r++) {
            uint32_t delay_us = 2000u + r * 1000u;
            uint32_t expected_before = g_mock.rail_tx_calls;
            mock_gsdk_fire_rail_events(RAIL_EVENT_TX_CHANNEL_BUSY);

            /* Poll 1 us before backoff deadline -> must NOT transmit yet */
            rail_driver_poll(&g_ncp_inst, g_mock.rail_time_us + delay_us - 1u);
            CHECK(g_mock.rail_tx_calls == expected_before,
                  "10a: CCA retry deferred prior to g_tx_retry_not_before_us");

            /* Advance to exact backoff deadline -> retry fires */
            g_mock.rail_time_us += delay_us;
            rail_driver_poll(&g_ncp_inst, g_mock.rail_time_us);
            CHECK(g_mock.rail_tx_calls == expected_before + 1u,
                  "10a: CCA retry fires once now_us >= g_tx_retry_not_before_us");
            CHECK(g_ffi_tx_done_calls == 0u,
                  "10a: no tx_done during CCA retries");
        }

        /* Now verify all 3 ACK retries remain intact despite 4 prior TX_CHANNEL_BUSY events */
        for (uint32_t a = 0u; a < 3u; a++) {
            uint32_t expected_before = g_mock.rail_tx_calls;
            mock_gsdk_fire_rail_events(RAIL_EVENT_RX_ACK_TIMEOUT);
            g_mock.rail_time_us += 100u;
            rail_driver_poll(&g_ncp_inst, g_mock.rail_time_us);
            CHECK(g_mock.rail_tx_calls == expected_before + 1u,
                  "10a: ACK retry fires (CCA events did not consume ACK retries)");
            CHECK(g_ffi_tx_done_calls == 0u,
                  "10a: no tx_done while ACK retries remain");
        }

        /* 4th ACK timeout exhausts ACK retries -> ZIGBEE_NCP_TX_NO_ACK.
         * Also test RAIL_StartRx guard: when radio is already in RAIL_RF_STATE_RX on
         * the active channel, TX-done error must NOT call RAIL_StartRx(). */
        g_mock.rail_radio_state = RAIL_RF_STATE_RX;
        uint32_t start_rx_before = g_mock.rail_start_rx_calls;
        mock_gsdk_fire_rail_events(RAIL_EVENT_RX_ACK_TIMEOUT);
        g_mock.rail_time_us += 100u;
        rail_driver_poll(&g_ncp_inst, g_mock.rail_time_us);
        CHECK(g_ffi_tx_done_calls == 1u && g_ffi_last_tx_done_token == 31u
              && g_ffi_last_tx_done_status == ZIGBEE_NCP_TX_NO_ACK,
              "10a: 4th ACK timeout delivers ZIGBEE_NCP_TX_NO_ACK after 1+4+3=8 total attempts");
        CHECK(g_mock.rail_tx_calls == 8u, "10a: total 8 TX attempts (1 init + 4 CCA + 3 ACK)");
        CHECK(g_mock.rail_start_rx_calls == start_rx_before,
              "10a: TX-done error skips RAIL_StartRx() when radio is already in RX state");

        /* When radio is IDLE on TX-done error, RAIL_StartRx() IS called to restore RX */
        g_ffi_tx_done_calls = 0u;
        CHECK(rv.tx_psdu(rv.ctx, psdu, sizeof(psdu), 15u, true, 32u) == 0,
              "10a: second TX accepted for StartRx idle-restore check");
        g_mock.rail_radio_state = RAIL_RF_STATE_IDLE;
        start_rx_before = g_mock.rail_start_rx_calls;
        mock_gsdk_fire_rail_events(RAIL_EVENT_TX_UNDERFLOW);
        rail_driver_poll(&g_ncp_inst, g_mock.rail_time_us + 100u);
        CHECK(g_mock.rail_start_rx_calls == start_rx_before + 1u,
              "10a: TX-done error restores RAIL_StartRx() when radio state != RX");
    }

    /* 10b: nvm3_store_set() skips unchanged writes (zero extra flash writes) */
    {
        mock_gsdk_reset_peripherals();
        mock_gsdk_nvm3_wipe_flash();
        CHECK(nvm3_store_init() == 0, "10b: nvm3_store_init() succeeds");
        zigbee_ncp_nv_vtable_t nv = nvm3_store_vtable();

        uint8_t val[32];
        for (size_t i = 0u; i < sizeof(val); i++) {
            val[i] = (uint8_t)(0x30u + i);
        }

        g_mock.nvm3_write_calls = 0u;
        CHECK(nv.set(nv.ctx, 0x01u, 0x0055u, 0x0001u, val, sizeof(val)) == 0,
              "10b: initial nv.set() succeeds");
        CHECK(g_mock.nvm3_write_calls == 1u,
              "10b: initial nv.set() writes inline-keyed object in 1 flash write (zero index-page amplification)");

        /* Identical write must be skipped completely (0 flash writes) */
        CHECK(nv.set(nv.ctx, 0x01u, 0x0055u, 0x0001u, val, sizeof(val)) == 0,
              "10b: duplicate nv.set() returns 0");
        CHECK(g_mock.nvm3_write_calls == 1u,
              "10b: duplicate nv.set() performs 0 additional flash writes");

        /* Modified byte triggers exactly 1 flash write */
        val[15] ^= 0x01u;
        CHECK(nv.set(nv.ctx, 0x01u, 0x0055u, 0x0001u, val, sizeof(val)) == 0,
              "10b: modified nv.set() succeeds");
        CHECK(g_mock.nvm3_write_calls == 2u,
              "10b: modified nv.set() performs 1 flash write");

        uint8_t rd[32];
        CHECK(nv.get(nv.ctx, 0x01u, 0x0055u, 0x0001u, rd, sizeof(rd)) == 32
              && memcmp(rd, val, sizeof(val)) == 0,
              "10b: modified value reads back identically");

        /* 0-byte duplicate write also skipped */
        g_mock.nvm3_write_calls = 0u;
        CHECK(nv.set(nv.ctx, 0x01u, 0x0056u, 0x0000u, NULL, 0u) == 0,
              "10b: initial 0-byte nv.set() succeeds");
        CHECK(g_mock.nvm3_write_calls == 1u,
              "10b: initial 0-byte nv.set() writes 1 inline-keyed object");
        CHECK(nv.set(nv.ctx, 0x01u, 0x0056u, 0x0000u, NULL, 0u) == 0,
              "10b: duplicate 0-byte nv.set() returns 0");
        CHECK(g_mock.nvm3_write_calls == 1u,
              "10b: duplicate 0-byte nv.set() performs 0 additional flash writes");
    }

    /* 10c: Quiet-window nvm3_store_service_repack(), 1 kHz zigbee_ncp_tick(), & UART TX priming */
    {
        mock_gsdk_reset_peripherals();
        mock_gsdk_nvm3_wipe_flash();
        reset_ffi_counters();
        mock_gsdk_simulate_mcu_reset();
        EMU->RSTCAUSE = EMU_RSTCAUSE_POR;
        g_mock.rail_time_us = 1000000u;
        CHECK(run_app_init_trapped() == MOCK_TRAP_NONE, "10c: app_init() succeeds");
        CHECK(!g_ncp_inst.tx_batching,
              "10c: app_init() leaves ZNP TX batching disabled on EFR32");

        /* Verify immediate UART TX priming on znp_tx_cb() without waiting for app_process_action() */
        USART0->STATUS = USART_STATUS_TXBL;
        USART0->TXDATA = 0u;
        uint8_t tx_probe[3] = { 0xFE, 0x00, 0xA5 };
        g_ncp_inst.znp_tx_cb(tx_probe, sizeof(tx_probe), g_ncp_inst.znp_tx_ctx);
        CHECK(USART0->TXDATA == 0xA5u,
              "10c: znp_tx_cb() immediately primes UART TX without waiting for app_process_action()");

        /* Verify 1 kHz rate-limit on zigbee_ncp_tick() */
        g_ffi_tick_calls = 0u;
        for (uint32_t i = 0u; i < 10u; i++) {
            g_mock.rail_time_us += 50u; /* +500 us total < 1000 us */
            CHECK(run_app_process_trapped() == MOCK_TRAP_NONE, "10c: sub-ms tick OK");
        }
        CHECK(g_ffi_tick_calls == 0u,
              "10c: zigbee_ncp_tick() skipped during < 1000 us window");
        g_mock.rail_time_us += 500u; /* now +1000 us since init */
        CHECK(run_app_process_trapped() == MOCK_TRAP_NONE, "10c: 1 ms tick OK");
        CHECK(g_ffi_tick_calls == 1u,
              "10c: zigbee_ncp_tick() fires once >= 1000 us elapsed");

        /* Quiet-window repack: arm repack_needed and generate UART RX traffic */
        g_mock.nvm3_repack_needed = true;
        g_mock.nvm3_repack_calls = 0u;
        uint8_t rx_byte[1] = { 0x42 };
        g_mock.rail_time_us = 2000000u;
        mock_gsdk_uart_push_rx(rx_byte, sizeof(rx_byte));
        CHECK(run_app_process_trapped() == MOCK_TRAP_NONE, "10c: active UART RX tick OK");
        CHECK(g_mock.nvm3_repack_calls == 0u,
              "10c: repack does NOT fire during active UART RX traffic");

        /* Advance 499,999 us (< 500 ms quiet window) -> still must NOT repack */
        g_mock.rail_time_us = 2000000u + 499999u;
        CHECK(run_app_process_trapped() == MOCK_TRAP_NONE, "10c: 499.999 ms idle tick OK");
        CHECK(g_mock.nvm3_repack_calls == 0u,
              "10c: repack does NOT fire before 500 ms quiet window");

        /* Generate RAIL RX traffic -> resets 500 ms quiet window */
        uint8_t rx_frame[12] = { 0x41, 0x88, 0x05, 0x69, 0x6C, 0x00, 0x00, 0x22, 0x11, 0xDE, 0xAD, 0xBE };
        g_mock.rail_time_us = 2499999u;
        mock_gsdk_queue_rx_frame(rx_frame, sizeof(rx_frame), false, -60, 230u);
        mock_gsdk_fire_rail_events(RAIL_EVENT_RX_PACKET_RECEIVED);
        CHECK(run_app_process_trapped() == MOCK_TRAP_NONE, "10c: active RAIL RX tick OK");
        CHECK(g_mock.nvm3_repack_calls == 0u,
              "10c: repack does NOT fire during active RAIL RX traffic");

        /* Advance 499,999 us after RAIL RX -> still blocked */
        g_mock.rail_time_us = 2499999u + 499999u;
        CHECK(run_app_process_trapped() == MOCK_TRAP_NONE, "10c: 499.999 ms post-RAIL-RX OK");
        CHECK(g_mock.nvm3_repack_calls == 0u,
              "10c: repack stays blocked < 500 ms after RAIL RX");

        /* Advance to >= 500 ms idle -> repack fires! */
        g_mock.rail_time_us = 2499999u + 500000u;
        CHECK(run_app_process_trapped() == MOCK_TRAP_NONE, "10c: 500 ms idle tick OK");
        CHECK(g_mock.nvm3_repack_calls == 1u,
              "10c: repack fires once >= 500 ms quiet idle window elapsed");

        /* 10d: 30 s max-deferral deadline prevents continuous traffic from starving nvm3_repack() */
        g_mock.nvm3_repack_needed = true;
        g_mock.nvm3_repack_calls = 0u;
        uint32_t t0 = 5000000u;
        /* Keep sending 1 UART byte every 200 ms (< 500 ms quiet window) for 29.8 s -> no repack yet */
        for (uint32_t step = 0u; step < 150u; step++) {
            g_mock.rail_time_us = t0 + step * 200000u;
            mock_gsdk_uart_push_rx(rx_byte, sizeof(rx_byte));
            CHECK(run_app_process_trapped() == MOCK_TRAP_NONE, "10d: continuous traffic tick OK");
        }
        CHECK(g_mock.nvm3_repack_calls == 0u,
              "10d: repack deferred before 30 s max-deferral deadline under continuous traffic");
        /* At t0 + 30,000,000 us (30 s): repack MUST fire despite active UART traffic! */
        g_mock.rail_time_us = t0 + 30000000u;
        mock_gsdk_uart_push_rx(rx_byte, sizeof(rx_byte));
        CHECK(run_app_process_trapped() == MOCK_TRAP_NONE, "10d: 30 s deadline tick OK");
        CHECK(g_mock.nvm3_repack_calls == 1u,
              "10d: repack fires at 30 s max-deferral deadline even under continuous traffic");
    }
}

/* =========================================================================
 * 18. Test Suite 11: ZBT-1 128-Device + ZGP + Touchlink High-Water Stress
 * ========================================================================= */

/* Lightweight model of Efr32ArenaAllocator<40960> (8-byte alignment + 8-byte
 * BlockHeader per allocation) to verify ZBT-1 tables-128 peak heap stays
 * well inside the 40 KiB static .bss arena ceiling. */
#define SIM_ZBT1_ARENA_CAPACITY_BYTES  40960u
#define SIM_ZBT1_ARENA_HEADER_BYTES    8u
#define SIM_ZBT1_ARENA_MAX_SLOTS       32u

typedef struct {
    uint32_t used_bytes;
    uint32_t peak_bytes;
    uint32_t capacity_bytes;
    uint32_t slot_bytes[SIM_ZBT1_ARENA_MAX_SLOTS];
} sim_zbt1_arena_t;

static uint32_t sim_arena_round_up8(uint32_t n)
{
    return (n + 7u) & ~7u;
}

static int32_t sim_arena_alloc(sim_zbt1_arena_t *a, uint32_t payload_bytes)
{
    uint32_t block = SIM_ZBT1_ARENA_HEADER_BYTES + sim_arena_round_up8(payload_bytes);
    if (block < 16u) {
        block = 16u;
    }
    if (a->used_bytes + block > a->capacity_bytes) {
        return -1;
    }
    for (uint32_t i = 0u; i < SIM_ZBT1_ARENA_MAX_SLOTS; i++) {
        if (a->slot_bytes[i] == 0u) {
            a->slot_bytes[i] = block;
            a->used_bytes += block;
            if (a->used_bytes > a->peak_bytes) {
                a->peak_bytes = a->used_bytes;
            }
            return (int32_t)i;
        }
    }
    return -1;
}

static void sim_arena_free(sim_zbt1_arena_t *a, int32_t slot)
{
    if (slot < 0 || (uint32_t)slot >= SIM_ZBT1_ARENA_MAX_SLOTS) {
        return;
    }
    uint32_t block = a->slot_bytes[slot];
    if (block > 0u && a->used_bytes >= block) {
        a->used_bytes -= block;
        a->slot_bytes[slot] = 0u;
    }
}

static void test_11_128_device_zgp_touchlink_high_water(void)
{
    printf("[Test 11] ZBT-1 128-device + 64-neighbor + 128-route + 32-GP + Touchlink high-water...\n");
    mock_gsdk_reset_peripherals();
    mock_gsdk_nvm3_wipe_flash();
    reset_ffi_counters();

    /* 11a: Clean POR boot with WDOG0 active */
    mock_gsdk_simulate_mcu_reset();
    EMU->RSTCAUSE = EMU_RSTCAUSE_POR;
    g_mock.rail_time_us = 1000000u;
    CHECK(run_app_init_trapped() == MOCK_TRAP_NONE,
          "11a: POR app_init() succeeds for 128-device high-water stress");
    CHECK((WDOG0->EN & WDOG_EN_EN) != 0u,
          "11a: WDOG0 enabled before high-water stress");

    zigbee_ncp_nv_vtable_t nv = nvm3_store_vtable();
    zigbee_ncp_radio_vtable_t rv = rail_driver_vtable();
    rv.set_channel(rv.ctx, 15u);
    rv.set_enabled(rv.ctx, true);

    /* 11b: Exercise Efr32ArenaAllocator<40960> tables-128 high-water budget:
     *   - 128 devices (96 B/entry = 12,288 B)
     *   -  64 neighbors (40 B/entry = 2,560 B)
     *   - 128 source routes, compact 6-hop (24 B/entry = 3,072 B)
     *   -  32 Green Power keys + replay state (48 B/entry = 1,536 B)
     *   -  32 APS dup table entries (16 B/entry = 512 B)
     *   - Transient Touchlink commissioning + 1536 B snapshot serialization buffers */
    sim_zbt1_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    arena.capacity_bytes = SIM_ZBT1_ARENA_CAPACITY_BYTES;

    int32_t s_devices   = sim_arena_alloc(&arena, 128u * 96u);
    int32_t s_neighbors = sim_arena_alloc(&arena, 64u * 40u);
    int32_t s_routes    = sim_arena_alloc(&arena, 128u * 24u);
    int32_t s_gp_keys   = sim_arena_alloc(&arena, 32u * 48u);
    int32_t s_aps_dup   = sim_arena_alloc(&arena, 32u * 16u);
    int32_t s_tl_buf    = sim_arena_alloc(&arena, 512u);
    int32_t s_snap_buf  = sim_arena_alloc(&arena, 1536u);

    CHECK(s_devices >= 0 && s_neighbors >= 0 && s_routes >= 0
          && s_gp_keys >= 0 && s_aps_dup >= 0 && s_tl_buf >= 0 && s_snap_buf >= 0,
          "11b: all tables-128 + transient buffers allocate cleanly inside 40 KiB arena");
    CHECK(arena.peak_bytes < 32768u,
          "11b: peak heap high-water (< 32 KiB) stays well inside 40 KiB Efr32ArenaAllocator");
    CHECK((arena.capacity_bytes - arena.peak_bytes) >= 16384u,
          "11b: >= 16 KiB headroom remains in 40 KiB arena at peak high-water");

    /* 11c: Persist full ZBT-1 tables-128 dataset to NVM3 (184 of 384 slots):
     *   - 128 device records (sys=0x01, item=0x0071, sub=0..127, 40 B each)
     *   -  32 GP key records (sys=0x01, item=0x0062, sub=0..31, 24 B each)
     *   -   8 snapshot chunks (sys=0x01, item=0x0F00, sub=0..7, 1536 B each = 12,288 B
     *       covering packed 64 neighbors + 128 source routes + Touchlink state)
     *   -  16 core NIB/security records (sys=0x01, item=0x0001..0x0010, sub=0, 32 B each) */
    uint32_t wdog_before_nv = g_mock.wdog_feed_count;
    for (uint16_t d = 0u; d < 128u; d++) {
        uint8_t dev_rec[40];
        for (size_t i = 0u; i < sizeof(dev_rec); i++) {
            dev_rec[i] = (uint8_t)((d * 13u + i * 5u + 0x21u) & 0xFFu);
        }
        CHECK(nv.set(nv.ctx, 0x01u, 0x0071u, d, dev_rec, sizeof(dev_rec)) == 0,
              "11c: persist device record to NVM3");
        if ((d & 15u) == 15u) {
            g_mock.rail_time_us += 250000u;
            CHECK(run_app_process_trapped() == MOCK_TRAP_NONE,
                  "11c: main-loop tick feeds WDOG0 during 128-device provisioning");
        }
    }

    uint8_t gp_keys[32][16];
    for (uint16_t g = 0u; g < 32u; g++) {
        uint8_t gp_rec[24];
        for (size_t i = 0u; i < 16u; i++) {
            gp_keys[g][i] = (uint8_t)((0x40u + g * 7u + i * 3u) & 0xFFu);
            gp_rec[i] = gp_keys[g][i];
        }
        /* 4-byte GP SrcId + 4-byte security frame counter */
        gp_rec[16] = (uint8_t)(0x10u + g);
        gp_rec[17] = 0x22u;
        gp_rec[18] = 0x33u;
        gp_rec[19] = 0x44u;
        gp_rec[20] = (uint8_t)(g + 1u);
        gp_rec[21] = 0x00u;
        gp_rec[22] = 0x00u;
        gp_rec[23] = 0x00u;
        CHECK(nv.set(nv.ctx, 0x01u, 0x0062u, g, gp_rec, sizeof(gp_rec)) == 0,
              "11c: persist Green Power key record to NVM3");
    }

    uint8_t snap_chunk[1536];
    for (uint16_t c = 0u; c < 8u; c++) {
        for (size_t i = 0u; i < sizeof(snap_chunk); i++) {
            snap_chunk[i] = (uint8_t)((c * 41u + i * 11u + 0x5Au) & 0xFFu);
        }
        CHECK(nv.set(nv.ctx, 0x01u, 0x0F00u, c, snap_chunk, sizeof(snap_chunk)) == 0,
              "11c: persist 1536 B snapshot chunk (64 neighbors + 128 routes) to NVM3");
    }

    for (uint16_t n = 1u; n <= 16u; n++) {
        uint8_t nib_rec[32];
        memset(nib_rec, (int)(0xA0u + n), sizeof(nib_rec));
        CHECK(nv.set(nv.ctx, 0x01u, n, 0u, nib_rec, sizeof(nib_rec)) == 0,
              "11c: persist core NIB/security record to NVM3");
    }

    CHECK(g_mock.wdog_feed_count > wdog_before_nv,
          "11c: WDOG0 continuously fed during 128-device + 32-GP + snapshot provisioning");

    /* 11d: Write deduplication + STORAGE_FULL automatic repack + WDOG0 feed */
    uint32_t writes_before_dedup = g_mock.nvm3_write_calls;
    uint8_t nib1_dup[32];
    memset(nib1_dup, 0xA1, sizeof(nib1_dup));
    CHECK(nv.set(nv.ctx, 0x01u, 0x0001u, 0u, nib1_dup, sizeof(nib1_dup)) == 0,
          "11d: duplicate NIB write returns 0");
    CHECK(g_mock.nvm3_write_calls == writes_before_dedup,
          "11d: duplicate NIB write skipped with 0 extra flash writes");

    /* Trigger STORAGE_FULL on a GP frame-counter update -> repack + retry + WDOG0 feed */
    g_mock.nvm3_repack_calls = 0u;
    uint32_t wdog_before_full = g_mock.wdog_feed_count;
    g_mock.nvm3_storage_full_next_write = true;
    uint8_t gp0_upd[24];
    memcpy(gp0_upd, gp_keys[0], 16u);
    gp0_upd[16] = 0x10u; gp0_upd[17] = 0x22u; gp0_upd[18] = 0x33u; gp0_upd[19] = 0x44u;
    gp0_upd[20] = 0x09u; gp0_upd[21] = 0x00u; gp0_upd[22] = 0x00u; gp0_upd[23] = 0x00u;
    CHECK(nv.set(nv.ctx, 0x01u, 0x0062u, 0u, gp0_upd, sizeof(gp0_upd)) == 0,
          "11d: GP counter update recovers cleanly from ECODE_NVM3_ERR_STORAGE_FULL");
    CHECK(g_mock.nvm3_repack_calls == 1u,
          "11d: STORAGE_FULL triggered exactly 1 nvm3_repack()");
    CHECK(g_mock.wdog_feed_count >= wdog_before_full + 2u,
          "11d: WDOG0 fed before and after STORAGE_FULL nvm3_repack()");

    /* 11e: 32-key Green Power AES-128-CCM* MIC-32 crypto + Touchlink off-channel scan TX */
    for (uint16_t g = 0u; g < 32u; g++) {
        uint8_t nonce[13] = {
            (uint8_t)(0x10u + g), 0x22u, 0x33u, 0x44u,
            (uint8_t)(0x10u + g), 0x22u, 0x33u, 0x44u,
            (uint8_t)(g + 1u), 0x00u, 0x00u, 0x00u, 0x05u
        };
        uint8_t aad[10] = { 0x8Cu, 0x30u, (uint8_t)(0x10u + g), 0x22u, 0x33u, 0x44u,
                            (uint8_t)(g + 1u), 0x00u, 0x00u, 0x00u };
        uint8_t payload[8] = { 0x20u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, (uint8_t)g };
        uint8_t buf[8];
        uint8_t mic[4] = { 0 };
        memcpy(buf, payload, sizeof(payload));
        zigbee_hw_aes128_ccm_star_crypt(
            gp_keys[g], nonce, aad, sizeof(aad), buf, sizeof(buf), 4u, true, mic);
        CHECK(zigbee_hw_aes128_ccm_star_decrypt_verify(
                  gp_keys[g], nonce, aad, sizeof(aad), buf, sizeof(buf), mic, 4u)
              && memcmp(buf, payload, sizeof(payload)) == 0,
              "11e: GP key AES-128-CCM* MIC-32 encrypt + decrypt_verify round-trip");
    }

    static const uint8_t tl_channels[4] = { 11u, 15u, 20u, 25u };
    uint8_t tl_psdu[15] = {
        0x41, 0xC8, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x34, 0x12, 0x00, 0x01, 0x02, 0x03, 0x00, 0x00
    };
    for (size_t i = 0u; i < 4u; i++) {
        uint8_t ch = tl_channels[i];
        uint8_t tok = (uint8_t)(0x60u + i);
        g_ffi_tx_done_calls = 0u;
        g_mock.rail_time_us += 5000u;
        CHECK(rv.tx_psdu(rv.ctx, tl_psdu, sizeof(tl_psdu), ch, false, tok) == 0,
              "11e: Touchlink scan TX accepted on primary channel");
        CHECK(g_mock.rail_last_tx_channel == ch,
              "11e: Touchlink TX transmitted on requested channel");
        mock_gsdk_fire_rail_events(RAIL_EVENT_TX_PACKET_SENT);
        g_mock.rail_time_us += 1000u;
        rail_driver_poll(&g_ncp_inst, g_mock.rail_time_us);
        CHECK(g_ffi_tx_done_calls == 1u && g_ffi_last_tx_done_token == tok
              && g_ffi_last_tx_done_status == ZIGBEE_NCP_TX_OK,
              "11e: Touchlink TX completed with ZIGBEE_NCP_TX_OK");
        if (ch != 15u) {
            CHECK(g_mock.rail_last_rx_channel == 15u,
                  "11e: off-channel Touchlink TX restores RAIL_StartRx(15)");
        }
    }

    /* Free transient Touchlink & snapshot buffers and verify steady-state heap drop */
    sim_arena_free(&arena, s_tl_buf);
    sim_arena_free(&arena, s_snap_buf);
    CHECK(arena.used_bytes < arena.peak_bytes && arena.used_bytes < 24576u,
          "11e: steady-state tables-128 heap drops below 24 KiB after transient frees");

    /* 11f: Quiet-window repack + continuous WDOG0 feeding over > 5 s simulated uptime */
    g_mock.nvm3_repack_needed = true;
    g_mock.nvm3_repack_calls = 0u;
    uint32_t wdog_before_loop = g_mock.wdog_feed_count;
    for (uint32_t step = 0u; step < 22u; step++) {
        g_mock.rail_time_us += 250000u;
        CHECK(run_app_process_trapped() == MOCK_TRAP_NONE,
              "11f: steady-state main-loop tick succeeds");
    }
    CHECK(g_mock.nvm3_repack_calls == 1u,
          "11f: quiet-window nvm3_repack() ran once after 500 ms idle");
    CHECK((g_mock.wdog_feed_count - wdog_before_loop) >= 20u,
          "11f: WDOG0 fed continuously across > 5 s uptime (zero starvation)");

    /* 11g: Simulated reboot -> nvm3_store_init() reloads all 184 slots byte-for-byte */
    g_mock.wdog_feed_count = 0u;
    CHECK(nvm3_store_init() == 0,
          "11g: reboot nvm3_store_init() reloads all 184 persisted slots cleanly");
    CHECK(g_mock.wdog_feed_count >= 7u,
          "11g: reboot nvm3_store_init() feeds WDOG0 across all 6 ZBT-1 NVM3 pages");

    /* Verify all 128 device records */
    for (uint16_t d = 0u; d < 128u; d++) {
        uint8_t exp[40], got[40];
        for (size_t i = 0u; i < sizeof(exp); i++) {
            exp[i] = (uint8_t)((d * 13u + i * 5u + 0x21u) & 0xFFu);
        }
        CHECK(nv.get(nv.ctx, 0x01u, 0x0071u, d, got, sizeof(got)) == 40
              && memcmp(got, exp, sizeof(exp)) == 0,
              "11g: persisted device record intact after reboot");
    }

    /* Verify all 32 GP key records (including updated GP slot 0) */
    for (uint16_t g = 0u; g < 32u; g++) {
        uint8_t got[24];
        CHECK(nv.get(nv.ctx, 0x01u, 0x0062u, g, got, sizeof(got)) == 24
              && memcmp(got, gp_keys[g], 16u) == 0
              && got[20] == ((g == 0u) ? 0x09u : (uint8_t)(g + 1u)),
              "11g: persisted GP key & counter intact after reboot");
    }

    /* Verify all 8 x 1536 B snapshot chunks */
    for (uint16_t c = 0u; c < 8u; c++) {
        uint8_t exp[1536], got[1536];
        for (size_t i = 0u; i < sizeof(exp); i++) {
            exp[i] = (uint8_t)((c * 41u + i * 11u + 0x5Au) & 0xFFu);
        }
        CHECK(nv.get(nv.ctx, 0x01u, 0x0F00u, c, got, sizeof(got)) == 1536
              && memcmp(got, exp, sizeof(exp)) == 0,
              "11g: persisted 1536 B snapshot chunk intact after reboot");
    }

    /* Verify all 16 core NIB records */
    for (uint16_t n = 1u; n <= 16u; n++) {
        uint8_t exp[32], got[32];
        memset(exp, (int)(0xA0u + n), sizeof(exp));
        CHECK(nv.get(nv.ctx, 0x01u, n, 0u, got, sizeof(got)) == 32
              && memcmp(got, exp, sizeof(exp)) == 0,
              "11g: persisted core NIB record intact after reboot");
    }

    printf("  [Info] ZBT-1 tables-128 arena: peak=%u B / %u B, steady=%u B\n",
           arena.peak_bytes, arena.capacity_bytes, arena.used_bytes);
}

/* =========================================================================
 * 19. Test Suite 12: V1-TR-4 Regression Tests
 * ========================================================================= */

static void test_12_v1_tr4_regressions(void)
{
    printf("[Test 12] V1-TR-4 regressions (pre-ctor panic, Ch26 ED stop, OOB zeroize, SPSC gen)...\n");

    /* 12a: Pre-constructor zigbee_efr32_panic_trap() increments crash_count across 3 boots
     *      until enter_gecko_bootloader() fires (no infinite reboot loop). */
    {
        mock_gsdk_reset_peripherals();
        mock_gsdk_nvm3_wipe_flash();
        reset_ffi_counters();

        /* Establish valid magic with crash_count == 0 via a healthy boot. */
        mock_gsdk_simulate_mcu_reset();
        EMU->RSTCAUSE = EMU_RSTCAUSE_POR;
        g_mock.rail_time_us = 1000000u;
        CHECK(run_app_init_trapped() == MOCK_TRAP_NONE, "12a: clean boot succeeds");
        g_mock.rail_time_us = 11000001u;
        CHECK(run_app_process_trapped() == MOCK_TRAP_NONE, "12a: healthy uptime clears crash_count to 0");

        /* Boot 1: HardFault BEFORE constructor(101) runs (!g_early_boot_checked) -> count 0 -> 1 */
        g_mock.nvic_reset_calls = 0u;
        g_mock.bootloader_calls = 0u;
        mock_gsdk_simulate_mcu_reset();
        CHECK(run_hardfault_trapped() == MOCK_TRAP_NVIC_RESET,
              "12a: pre-constructor fault boot 1 invokes NVIC_SystemReset() (count=1)");
        CHECK(g_mock.nvic_reset_calls == 1u && g_mock.bootloader_calls == 0u,
              "12a: boot 1 reset count == 1, bootloader == 0");

        /* Boot 2: HardFault BEFORE constructor(101) runs -> count 1 -> 2 */
        mock_gsdk_simulate_mcu_reset();
        CHECK(run_panic_trapped() == MOCK_TRAP_NVIC_RESET,
              "12a: pre-constructor panic boot 2 invokes NVIC_SystemReset() (count=2)");
        CHECK(g_mock.nvic_reset_calls == 2u && g_mock.bootloader_calls == 0u,
              "12a: boot 2 reset count == 2, bootloader == 0");

        /* Boot 3: HardFault BEFORE constructor(101) runs -> count 2 -> 3 -> Gecko Bootloader! */
        mock_gsdk_simulate_mcu_reset();
        CHECK(run_hardfault_trapped() == MOCK_TRAP_BOOTLOADER,
              "12a: pre-constructor fault boot 3 hits count=3 and enters Gecko Bootloader");
        CHECK(g_mock.bootloader_calls == 1u,
              "12a: bootloader_calls == 1 on 3rd pre-constructor fault");
    }

    /* 12b: cb_stop_energy_scan() on Ch 26 applies <= 0 dBm BEFORE RAIL_StartRx(26),
     *      and rail_driver_poll() enforces Ch 26 cap when idle/RX. */
    {
        mock_gsdk_reset_peripherals();
        reset_ffi_counters();
        CHECK(rail_driver_init() == 0, "12b: rail_driver_init() succeeds");
        zigbee_ncp_radio_vtable_t rv = rail_driver_vtable();

        rv.set_channel(rv.ctx, 15u);
        rv.set_enabled(rv.ctx, true);
        CHECK(rv.set_tx_power(rv.ctx, 20) == 20, "12b: Ch 15 allows +20 dBm");
        CHECK(g_mock.rail_last_tx_power_ddbm == 200, "12b: PA is at 200 deci-dBm on Ch 15");

        /* Start ED scan so cb_set_channel(26) defers applying TX power. */
        rv.start_energy_scan(rv.ctx, (1UL << 11u) | (1UL << 15u), 20u);
        rail_driver_poll(&g_ncp_inst, 100000ULL);
        rv.set_channel(rv.ctx, 26u);
        CHECK(g_mock.rail_last_tx_power_ddbm == 200,
              "12b: PA remains at 200 deci-dBm while ED scan is active");

        /* Stop ED scan: must apply Ch 26 0 dBm cap BEFORE RAIL_StartRx(26)! */
        g_mock_power_at_last_start_rx = 999;
        rv.stop_energy_scan(rv.ctx);
        CHECK(g_mock.rail_last_rx_channel == 26u,
              "12b: cb_stop_energy_scan() starts RX on Ch 26");
        CHECK(g_mock.rail_last_tx_power_ddbm <= 0,
              "12b: cb_stop_energy_scan() clamps PA to <= 0 dBm on Ch 26");
        CHECK(g_mock_power_at_last_start_rx <= 0,
              "12b: Ch 26 <= 0 dBm cap was applied BEFORE RAIL_StartRx(26)");
    }

    /* 12c: zigbee_hw_aes128_ccm_star_decrypt_verify() rejects buf_len = 0x10000
     *      without OOB zeroization write. */
    {
        static const uint8_t key[16] = {
            0x5A, 0x69, 0x67, 0x42, 0x65, 0x65, 0x41, 0x6C,
            0x6C, 0x69, 0x61, 0x6E, 0x63, 0x65, 0x30, 0x39
        };
        static const uint8_t nonce[13] = {
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
            0x10, 0x00, 0x00, 0x00, 0x05
        };
        static const uint8_t mic[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
        uint8_t small_buf[16];
        memset(small_buf, 0x5A, sizeof(small_buf));

        bool ok = zigbee_hw_aes128_ccm_star_decrypt_verify(
            key, nonce, NULL, 0u, small_buf, 0x10000u, mic, 4u);
        CHECK(!ok, "12c: decrypt_verify rejects buf_len = 0x10000");
        bool untouched = true;
        for (size_t i = 0u; i < sizeof(small_buf); i++) {
            if (small_buf[i] != 0x5Au) {
                untouched = false;
                break;
            }
        }
        CHECK(untouched, "12c: buf_len = 0x10000 returns false without OOB zeroization");
    }

    /* 12d: SPSC RX ring cb_reset() during zigbee_ncp_feed_raw_frame() preserves
     *      a newly received slot-0 frame instead of silently dropping it. */
    {
        mock_gsdk_reset_peripherals();
        reset_ffi_counters();
        CHECK(rail_driver_init() == 0, "12d: rail_driver_init() succeeds");
        zigbee_ncp_radio_vtable_t rv = rail_driver_vtable();
        g_ncp_inst.radio = rv;

        rv.set_channel(rv.ctx, 15u);
        rv.set_enabled(rv.ctx, true);

        static const uint8_t frame_old[12] = {
            0x41, 0x88, 0x11, 0x69, 0x6C, 0x00, 0x00, 0x22, 0x11, 0xAA, 0xBB, 0xCC
        };
        static const uint8_t frame_new[12] = {
            0x41, 0x88, 0x22, 0x69, 0x6C, 0x00, 0x00, 0x33, 0x44, 0x11, 0x22, 0x33
        };

        /* Queue frame_old into slot 0 (tail=0, head=1). During feed_raw_frame(),
         * mock calls cb_reset() (head=0, tail=0, gen++) and immediately injects
         * frame_new into slot 0 via ISR (head=1, tail=0). */
        mock_gsdk_queue_rx_frame(frame_old, sizeof(frame_old), false, -60, 220u);
        mock_gsdk_fire_rail_events(RAIL_EVENT_RX_PACKET_RECEIVED);

        g_ffi_reset_radio_on_raw_rx = true;
        g_ffi_inject_rx_after_reset = true;
        g_ffi_inject_rx_psdu = frame_new;
        g_ffi_inject_rx_len = (uint8_t)sizeof(frame_new);

        rail_driver_poll(&g_ncp_inst, 200000ULL);
        CHECK(g_ffi_raw_rx_calls == 1u,
              "12d: poll #1 delivers frame_old and breaks on g_rx_reset_gen change");
        CHECK(!rail_driver_is_idle(),
              "12d: newly received slot-0 frame_new remains queued after cb_reset()");

        rail_driver_poll(&g_ncp_inst, 201000ULL);
        CHECK(g_ffi_raw_rx_calls == 2u
              && g_ffi_last_raw_rx_len == sizeof(frame_new)
              && memcmp(g_ffi_last_raw_rx, frame_new, sizeof(frame_new)) == 0,
              "12d: poll #2 delivers newly received slot-0 frame_new intact");
        CHECK(rail_driver_is_idle(),
              "12d: radio returns to idle after draining frame_new");
    }
}

/* =========================================================================
 * 20. Test Suite 13: ZBT1-IMP-4 Regression Tests
 * ========================================================================= */

static void test_13_zbt1_imp4_regressions(void)
{
    printf("[Test 13] ZBT1-IMP-4 regressions (RX_FIFO_OVERFLOW, PA cal order, SE deinit, WDOG SYNCBUSY)...\n");

    /* 13a: RAIL_ConfigTxPower() runs BEFORE RAIL_Calibrate(), and RAIL_EVENT_RX_FIFO_OVERFLOW
     *      is enabled in RAIL_ConfigEvents() mask. */
    {
        mock_gsdk_reset_peripherals();
        reset_ffi_counters();
        CHECK(rail_driver_init() == 0, "13a: rail_driver_init() succeeds");
        CHECK(g_mock.rail_config_tx_power_order > 0u
              && g_mock.rail_calibrate_order > g_mock.rail_config_tx_power_order,
              "13a: RAIL_ConfigTxPower() runs before RAIL_Calibrate()");
        CHECK((g_mock.rail_last_events_mask & RAIL_EVENT_RX_FIFO_OVERFLOW) != 0u,
              "13a: RAIL_EVENT_RX_FIFO_OVERFLOW enabled in RAIL_ConfigEvents mask");
    }

    /* 13b: RAIL_EVENT_RX_FIFO_OVERFLOW drains complete packets from RAIL RX FIFO,
     *      delivers them to Rust NCP, resets RX FIFO via RAIL_ResetFifo(false, true),
     *      and restarts RX via RAIL_StartRx(active_channel) so RX never wedges suspended. */
    {
        mock_gsdk_reset_peripherals();
        reset_ffi_counters();
        CHECK(rail_driver_init() == 0, "13b: rail_driver_init() succeeds");
        zigbee_ncp_radio_vtable_t rv = rail_driver_vtable();

        rv.set_channel(rv.ctx, 15u);
        rv.set_enabled(rv.ctx, true);

        static const uint8_t pkt1[12] = {
            0x41, 0x88, 0x01, 0x69, 0x6C, 0x00, 0x00, 0x11, 0x22, 0xAA, 0xBB, 0xCC
        };
        static const uint8_t pkt2[12] = {
            0x41, 0x88, 0x02, 0x69, 0x6C, 0x00, 0x00, 0x33, 0x44, 0xDD, 0xEE, 0xFF
        };

        mock_gsdk_queue_rx_frame(pkt1, sizeof(pkt1), false, -55, 230u);
        mock_gsdk_queue_rx_frame(pkt2, sizeof(pkt2), false, -58, 225u);

        uint32_t start_rx_before = g_mock.rail_start_rx_calls;
        uint32_t reset_rx_before = g_mock.rail_reset_rx_fifo_calls;
        /* Simulate RAIL suspending RX on hardware FIFO overflow. */
        g_mock.rail_radio_state = RAIL_RF_STATE_IDLE;
        mock_gsdk_fire_rail_events(RAIL_EVENT_RX_FIFO_OVERFLOW);

        CHECK(!rail_driver_is_idle(),
              "13b: radio is not idle while overflowed packets + RX FIFO reset are pending");

        rail_driver_poll(&g_ncp_inst, 300000ULL);
        CHECK(g_ffi_raw_rx_calls == 2u,
              "13b: both complete packets drained during RAIL_EVENT_RX_FIFO_OVERFLOW delivered");
        CHECK(g_ffi_last_raw_rx_len == sizeof(pkt2)
              && memcmp(g_ffi_last_raw_rx, pkt2, sizeof(pkt2)) == 0,
              "13b: last delivered packet matches pkt2");
        CHECK(g_mock.rail_reset_rx_fifo_calls == reset_rx_before + 1u,
              "13b: rail_driver_poll() called RAIL_ResetFifo(handle, false, true)");
        CHECK(g_mock.rail_start_rx_calls == start_rx_before + 1u
              && g_mock.rail_last_rx_channel == 15u
              && g_mock.rail_radio_state == RAIL_RF_STATE_RX,
              "13b: rail_driver_poll() restarted RX on Ch 15 (RX not wedged)");
        CHECK(rail_driver_is_idle(),
              "13b: radio returns to idle after draining packets and resetting RX FIFO");
    }

    /* 13c: collect_hw_tclk_seed() calls sl_se_deinit_command_context() on both
     *      SE success and SE failure fallback paths. */
    {
        mock_gsdk_reset_peripherals();
        mock_gsdk_nvm3_wipe_flash();
        reset_ffi_counters();
        mock_gsdk_simulate_mcu_reset();
        EMU->RSTCAUSE = EMU_RSTCAUSE_POR;
        CHECK(run_app_init_trapped() == MOCK_TRAP_NONE, "13c: app_init() succeeds with SE OK");
        CHECK(g_mock.se_random_calls == 1u && g_mock.se_deinit_calls == 1u,
              "13c: sl_se_deinit_command_context() called after SE TRNG success");

        mock_gsdk_reset_peripherals();
        mock_gsdk_nvm3_wipe_flash();
        reset_ffi_counters();
        mock_gsdk_simulate_mcu_reset();
        EMU->RSTCAUSE = EMU_RSTCAUSE_POR;
        g_mock.se_force_fail = true;
        CHECK(run_app_init_trapped() == MOCK_TRAP_NONE,
              "13c: app_init() succeeds via RAIL entropy fallback when SE fails");
        CHECK(g_mock.se_random_calls == 1u && g_mock.se_deinit_calls == 1u,
              "13c: sl_se_deinit_command_context() called even when sl_se_get_random() fails");
    }

    /* 13d: nvm3_store_init() non-blocking per-page WDOG feed skips WDOGn_Feed()
     *      when WDOG0->SYNCBUSY & WDOG_SYNCBUSY_CMD is set. */
    {
        mock_gsdk_reset_peripherals();
        mock_gsdk_nvm3_wipe_flash();
        WDOG0->SYNCBUSY = WDOG_SYNCBUSY_CMD;
        CHECK(nvm3_store_init() == 0, "13d: nvm3_store_init() succeeds with WDOG SYNCBUSY set");
        /* Only the 1 one-shot blocking nvm3_feed_wdog() before migrate_legacy_index_pages()
         * should have fired; the 6 per-page non-blocking feeds were skipped due to SYNCBUSY. */
        CHECK(g_mock.wdog_feed_count == 1u,
              "13d: non-blocking per-page WDOG feeds skipped while SYNCBUSY_CMD is set");
        WDOG0->SYNCBUSY = 0u;
    }
}

/* =========================================================================
 * 21. Main Entry Point
 * ========================================================================= */

int main(void)
{
    printf("=== ZBT-1 (EFR32MG21) C Firmware Full Simulator ===\n");
    test_1_three_strike_crash_loop();
    test_2_healthy_uptime_clear();
    test_3_panic_trap();
    test_4_inband_bootloader_escape();
    test_5_cts_deasserted_bounded_wait();
    test_6_radioaes_kats();
    test_7_nvm3_384_slot_persistence();
    test_8_rail_driver_features();
    test_9_wdog0_clock_restore_and_se_trng();
    test_10_perf_reliability_and_latency();
    test_11_128_device_zgp_touchlink_high_water();
    test_12_v1_tr4_regressions();
    test_13_zbt1_imp4_regressions();

    printf("\n=== SUMMARY: %d passed, %d failed ===\n", g_checks_passed, g_checks_failed);
    return (g_checks_failed == 0) ? 0 : 1;
}
