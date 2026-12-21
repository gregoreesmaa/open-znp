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
    mock_nvm3_log_op(MOCK_NVM3_OP_WRITE, key);
    return ECODE_NVM3_OK;
}

Ecode_t nvm3_deleteObject(nvm3_Handle_t *h, uint32_t key)
{
    (void)h;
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
    (void)config;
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
    return RAIL_STATUS_NO_ERROR;
}

RAIL_Status_t RAIL_ConfigTxPower(
    RAIL_Handle_t handle,
    const RAIL_TxPowerConfig_t *config)
{
    (void)handle;
    (void)config;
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
    (void)events;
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

RAIL_Status_t RAIL_StartCcaCsmaTx(
    RAIL_Handle_t handle,
    uint16_t channel,
    RAIL_TxOptions_t options,
    const RAIL_CsmaConfig_t *csmaConfig,
    void *schedulerInfo)
{
    (void)handle;
    (void)csmaConfig;
    (void)schedulerInfo;
    g_mock.rail_tx_calls++;
    g_mock.rail_last_tx_channel = channel;
    g_mock.rail_last_tx_options = options;
    if (g_mock_rail_tx_fail_count > 0u) {
        g_mock_rail_tx_fail_count--;
        return RAIL_STATUS_INVALID_STATE;
    }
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
    return RAIL_STATUS_NO_ERROR;
}

void RAIL_Idle(RAIL_Handle_t handle, uint8_t mode, bool wait)
{
    (void)handle;
    (void)mode;
    (void)wait;
    g_mock.rail_idle_calls++;
}

void RAIL_ResetFifo(RAIL_Handle_t handle, bool txFifo, bool rxFifo)
{
    (void)handle;
    (void)txFifo;
    (void)rxFifo;
    if (rxFifo) {
        g_rail_rxq_head = 0u;
        g_rail_rxq_tail = 0u;
    }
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

    /* Re-assert TXBL: verify bounded drain sends at most 256 bytes per tick */
    USART0->STATUS = USART_STATUS_TXBL;
    g_mock.rail_time_us += 1000u;
    CHECK(run_app_process_trapped() == MOCK_TRAP_NONE, "Post-CTS-recovery tick 1 returns cleanly");
    CHECK(USART0->TXDATA == 0xFFu, "First 256-byte bounded tick ends on byte 255 (0xFF)");

    /* Drain remaining 7 ticks (2047 bytes total in 2048-byte ring -> 8 ticks) */
    for (uint32_t t = 0u; t < 8u; t++) {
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

        /* Hardware sli_aes_crypt_ecb_radio failure with all-zero expected_mic (mic_len = 4, 8, 16) */
        static const uint8_t hw_mic_lens[3] = { 4u, 8u, 16u };
        for (size_t i = 0u; i < 3u; i++) {
            memset(buf, 0x5A, sizeof(buf));
            g_mock.radioaes_force_fail = true;
            bool ok = zigbee_hw_aes128_ccm_star_decrypt_verify(
                key, nonce, aad, sizeof(aad), buf, sizeof(buf), zero_mic, hw_mic_lens[i]);
            g_mock.radioaes_force_fail = false;
            CHECK(!ok && memcmp(buf, zeros, sizeof(buf)) == 0,
                  "6f: RADIOAES immediate failure with all-zero expected_mic returns false and zeroizes buf");

            /* Mid-operation failure (on 3rd ECB block, during payload/S0) with all-zero expected_mic */
            memset(buf, 0x5A, sizeof(buf));
            g_mock.radioaes_fail_countdown = 3u;
            bool ok_mid = zigbee_hw_aes128_ccm_star_decrypt_verify(
                key, nonce, aad, sizeof(aad), buf, sizeof(buf), zero_mic, hw_mic_lens[i]);
            g_mock.radioaes_fail_countdown = 0u;
            CHECK(!ok_mid && memcmp(buf, zeros, sizeof(buf)) == 0,
                  "6f: RADIOAES mid-op failure with all-zero expected_mic returns false and zeroizes buf");
        }

        /* Hardware sli_aes_crypt_ecb_radio failure with mic_len == 0 */
        memset(buf, 0x7E, sizeof(buf));
        g_mock.radioaes_force_fail = true;
        bool ok_m0 = zigbee_hw_aes128_ccm_star_decrypt_verify(
            key, nonce, aad, sizeof(aad), buf, sizeof(buf), NULL, 0u);
        g_mock.radioaes_force_fail = false;
        CHECK(!ok_m0 && memcmp(buf, zeros, sizeof(buf)) == 0,
              "6f: RADIOAES failure with mic_len==0 returns false and zeroizes buf");

        /* ECB single-block & multi-block zeroize output on hardware failure */
        uint8_t ecb_out[32];
        memset(ecb_out, 0xCC, sizeof(ecb_out));
        g_mock.radioaes_force_fail = true;
        zigbee_hw_aes128_ecb_encrypt(key, key, ecb_out);
        CHECK(memcmp(ecb_out, zeros, 16u) == 0,
              "6f: zigbee_hw_aes128_ecb_encrypt zeroizes output on RADIOAES failure");
        memset(ecb_out, 0xCC, sizeof(ecb_out));
        zigbee_hw_aes128_ecb_encrypt_blocks(key, ecb_out, ecb_out, 2u);
        g_mock.radioaes_force_fail = false;
        CHECK(memcmp(ecb_out, zeros, 16u) == 0 && memcmp(ecb_out + 16, zeros, 16u) == 0,
              "6f: zigbee_hw_aes128_ecb_encrypt_blocks zeroizes all output blocks on RADIOAES failure");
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

    /* 7b: Atomic delete ordering — nvm3_cb_del persists index page BEFORE deleting data object */
    g_mock.nvm3_op_log_len = 0u;
    CHECK(nv.del(nv.ctx, 0x02u, 0x0200u, 999u) == 1, "7b: nv.del() succeeds");
    CHECK(g_mock.nvm3_op_log_len == 2u, "7b: nv.del() performs exactly 2 NVM3 ops (index write + data delete)");
    CHECK(g_mock.nvm3_op_log_types[0] == MOCK_NVM3_OP_WRITE
          && g_mock.nvm3_op_log_keys[0] >= 0x40000u
          && g_mock.nvm3_op_log_keys[0] < 0x40006u,
          "7b: op[0] writes index page (0x40000..0x40005) FIRST");
    CHECK(g_mock.nvm3_op_log_types[1] == MOCK_NVM3_OP_DELETE
          && g_mock.nvm3_op_log_keys[1] >= 0x40100u,
          "7b: op[1] deletes data object (0x40100+slot) AFTER index persist");

    /* 7c: If index persist fails during nv.del(), data object is NOT deleted and index rolls back */
    uint8_t keep_val[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    uint8_t keep_rd[4] = { 0 };
    CHECK(nv.set(nv.ctx, 0x02u, 0x0200u, 998u, keep_val, sizeof(keep_val)) == 0,
          "7c: write item for failed-delete rollback test");
    g_mock.nvm3_op_log_len = 0u;
    g_mock.nvm3_fail_next_write = true;
    CHECK(nv.del(nv.ctx, 0x02u, 0x0200u, 998u) == -1,
          "7c: nv.del() returns -1 when index page persist fails");
    CHECK(g_mock.nvm3_op_log_len == 0u,
          "7c: nvm3_deleteObject() NOT called when index persist fails");
    CHECK(nv.get(nv.ctx, 0x02u, 0x0200u, 998u, keep_rd, sizeof(keep_rd)) == 4
          && memcmp(keep_rd, keep_val, sizeof(keep_val)) == 0,
          "7c: item remains readable after failed delete (in-memory index rolled back)");

    /* 7d: nvm3_store_init() index read / info error fails closed (< 0) and disables store */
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
    CHECK(nvm3_store_init() < 0, "7d: nvm3_store_init() fails closed on nvm3_readData() error");
    CHECK(nv.len(nv.ctx, 0x02u, 0x0200u, 998u) == -2,
          "7d: store remains closed after nvm3_readData() error");

    /* Clean recovery on subsequent healthy init */
    CHECK(nvm3_store_init() == 0, "7d: subsequent healthy nvm3_store_init() recovers cleanly");
    CHECK(nv.get(nv.ctx, 0x02u, 0x0200u, 998u, keep_rd, sizeof(keep_rd)) == 4
          && memcmp(keep_rd, keep_val, sizeof(keep_val)) == 0,
          "7d: previously persisted item still intact after recovery");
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

    /* 8f: RAIL_EVENT_TX_CHANNEL_BUSY retries cleanly while g_tx_retries_left > 0
     *     and succeeds on retry #1 (zero spurious drop), then exhausts to CCA_FAIL. */
    g_mock.rail_time_us = 100000u;
    g_mock.rail_tx_calls = 0u;
    g_ffi_tx_done_calls = 0u;
    CHECK(rv.tx_psdu(rv.ctx, psdu, sizeof(psdu), 15u, true, 10u) == 0,
          "8f: TX accepted for TX_CHANNEL_BUSY retry test");
    CHECK(g_mock.rail_tx_calls == 1u, "8f: Attempt #1 started");
    mock_gsdk_fire_rail_events(RAIL_EVENT_TX_CHANNEL_BUSY);
    rail_driver_poll(&g_ncp_inst, 101000u);
    CHECK(g_mock.rail_tx_calls == 2u, "8f: TX_CHANNEL_BUSY schedules retry #1");
    CHECK(g_ffi_tx_done_calls == 0u, "8f: zero spurious drop on TX_CHANNEL_BUSY with retries left");
    CHECK(!rail_driver_is_idle(), "8f: radio remains in flight after TX_CHANNEL_BUSY retry");
    mock_gsdk_queue_rx_frame(ack_psdu, sizeof(ack_psdu), true, -54, 255u);
    mock_gsdk_fire_rail_events(RAIL_EVENT_RX_PACKET_RECEIVED);
    rail_driver_poll(&g_ncp_inst, 102000u);
    CHECK(g_ffi_tx_done_calls == 1u && g_ffi_last_tx_done_token == 10u
          && g_ffi_last_tx_done_status == ZIGBEE_NCP_TX_OK,
          "8f: HW ACK on TX_CHANNEL_BUSY retry #1 completes with ZIGBEE_NCP_TX_OK");
    CHECK(rail_driver_is_idle(), "8f: radio idle after TX_CHANNEL_BUSY retry success");

    /* 8f-exhaust: 4 consecutive TX_CHANNEL_BUSY -> ZIGBEE_NCP_TX_CCA_FAIL */
    g_mock.rail_time_us = 200000u;
    g_mock.rail_tx_calls = 0u;
    g_ffi_tx_done_calls = 0u;
    CHECK(rv.tx_psdu(rv.ctx, psdu, sizeof(psdu), 15u, true, 11u) == 0,
          "8f-exhaust: TX accepted");
    for (uint32_t r = 1u; r <= 3u; r++) {
        mock_gsdk_fire_rail_events(RAIL_EVENT_TX_CHANNEL_BUSY);
        rail_driver_poll(&g_ncp_inst, 200000u + r * 2000u);
        CHECK(g_mock.rail_tx_calls == (1u + r), "8f-exhaust: CSMA retry fired");
        CHECK(g_ffi_tx_done_calls == 0u, "8f-exhaust: no premature CCA_FAIL while retries remain");
    }
    mock_gsdk_fire_rail_events(RAIL_EVENT_TX_CHANNEL_BUSY);
    rail_driver_poll(&g_ncp_inst, 210000u);
    CHECK(g_mock.rail_tx_calls == 4u, "8f-exhaust: 1 initial + 3 retries = 4 attempts");
    CHECK(g_ffi_tx_done_calls == 1u && g_ffi_last_tx_done_token == 11u
          && g_ffi_last_tx_done_status == ZIGBEE_NCP_TX_CCA_FAIL,
          "8f-exhaust: retry exhaustion delivers ZIGBEE_NCP_TX_CCA_FAIL");

    /* 8g: RAIL_EVENT_TX_ABORTED, RAIL_EVENT_TX_BLOCKED, and combined
     *     RAIL_EVENT_TX_ABORTED | RAIL_EVENT_TX_BLOCKED retry cleanly while
     *     g_tx_retries_left > 0 and succeed on retry #1 (zero spurious drop!),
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
            rail_driver_poll(&g_ncp_inst, base_us + 1000u);
            CHECK(g_mock.rail_tx_calls == 2u, "8g: TX_ABORTED/TX_BLOCKED triggers retry #1");
            CHECK(g_ffi_tx_done_calls == 0u,
                  "8g: zero spurious drop on TX_ABORTED/TX_BLOCKED while retries remain");
            CHECK(!rail_driver_is_idle(), "8g: radio remains in flight for retry #1");
            mock_gsdk_queue_rx_frame(ack_psdu, sizeof(ack_psdu), true, -53, 255u);
            mock_gsdk_fire_rail_events(RAIL_EVENT_RX_PACKET_RECEIVED);
            rail_driver_poll(&g_ncp_inst, base_us + 2000u);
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

    /* 8h: Transient RAIL_StartCcaCsmaTx busy error during g_tx_retry_pending keeps
     *     retry armed across polls until the next poll succeeds (zero spurious drop!). */
    g_mock.rail_time_us = 400000u;
    g_mock.rail_tx_calls = 0u;
    g_ffi_tx_done_calls = 0u;
    CHECK(rv.tx_psdu(rv.ctx, psdu, sizeof(psdu), 15u, true, 16u) == 0,
          "8h: TX accepted for transient RAIL_StartCcaCsmaTx busy test");
    mock_gsdk_fire_rail_events(RAIL_EVENT_TX_CHANNEL_BUSY);
    g_mock_rail_tx_fail_count = 2u; /* Next 2 RAIL_StartCcaCsmaTx calls return INVALID_STATE */

    rail_driver_poll(&g_ncp_inst, 401000u);
    CHECK(g_mock.rail_tx_calls == 2u, "8h: poll #1 attempted retry (transient busy #1)");
    CHECK(g_ffi_tx_done_calls == 0u, "8h: transient busy #1 does NOT drop frame");
    CHECK(!rail_driver_is_idle(), "8h: retry remains armed after transient busy #1");

    rail_driver_poll(&g_ncp_inst, 402000u);
    CHECK(g_mock.rail_tx_calls == 3u, "8h: poll #2 attempted retry (transient busy #2)");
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

    /* 8i: Non-ACK broadcast (ack_req == false) gets 1 CSMA retry on TX_CHANNEL_BUSY. */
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
        rail_driver_poll(&g_ncp_inst, 501000u);
        CHECK(g_mock.rail_tx_calls == 2u,
              "8i-a: non-ACK broadcast gets 1 CSMA retry on TX_CHANNEL_BUSY");
        CHECK(g_ffi_tx_done_calls == 0u,
              "8i-a: broadcast not dropped on first TX_CHANNEL_BUSY");
        mock_gsdk_fire_rail_events(RAIL_EVENT_TX_PACKET_SENT);
        rail_driver_poll(&g_ncp_inst, 502000u);
        CHECK(g_ffi_tx_done_calls == 1u && g_ffi_last_tx_done_token == 17u
              && g_ffi_last_tx_done_status == ZIGBEE_NCP_TX_OK,
              "8i-a: broadcast TX_PACKET_SENT on retry #1 delivers ZIGBEE_NCP_TX_OK");
        CHECK(rail_driver_is_idle(), "8i-a: radio idle after broadcast retry success");

        /* 8i-b: Second TX_CHANNEL_BUSY exhausts the 1 broadcast CSMA retry -> CCA_FAIL */
        g_mock.rail_time_us = 520000u;
        g_mock.rail_tx_calls = 0u;
        g_ffi_tx_done_calls = 0u;
        CHECK(rv.tx_psdu(rv.ctx, bcast_psdu, sizeof(bcast_psdu), 15u, false, 18u) == 0,
              "8i-b: second non-ACK broadcast TX accepted");
        mock_gsdk_fire_rail_events(RAIL_EVENT_TX_CHANNEL_BUSY);
        rail_driver_poll(&g_ncp_inst, 521000u);
        CHECK(g_mock.rail_tx_calls == 2u && g_ffi_tx_done_calls == 0u,
              "8i-b: broadcast retry #1 fired");
        mock_gsdk_fire_rail_events(RAIL_EVENT_TX_CHANNEL_BUSY);
        rail_driver_poll(&g_ncp_inst, 522000u);
        CHECK(g_mock.rail_tx_calls == 2u,
              "8i-b: broadcast does not exceed 1 CSMA retry");
        CHECK(g_ffi_tx_done_calls == 1u && g_ffi_last_tx_done_token == 18u
              && g_ffi_last_tx_done_status == ZIGBEE_NCP_TX_CCA_FAIL,
              "8i-b: second TX_CHANNEL_BUSY delivers ZIGBEE_NCP_TX_CCA_FAIL");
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

        /* Genuine TX watchdog expiry (> 150 ms) DOES abort and recover cleanly */
        g_mock.rail_time_us = 620000u;
        g_mock.rail_stop_tx_calls = 0u;
        g_ffi_tx_done_calls = 0u;
        CHECK(rv.tx_psdu(rv.ctx, psdu, sizeof(psdu), 15u, true, 20u) == 0,
              "8j: TX accepted for genuine watchdog expiry test");
        rail_driver_poll(&g_ncp_inst, 620000ULL + 150000ULL);
        CHECK(g_mock.rail_stop_tx_calls == 0u && g_ffi_tx_done_calls == 0u,
              "8j: TX watchdog does not expire at exact 150 ms boundary");
        rail_driver_poll(&g_ncp_inst, 620000ULL + 150001ULL);
        CHECK(g_mock.rail_stop_tx_calls >= 1u,
              "8j: genuine TX watchdog expiry calls RAIL_StopTx()");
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
 * 17. Main Entry Point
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

    printf("\n=== SUMMARY: %d passed, %d failed ===\n", g_checks_passed, g_checks_failed);
    return (g_checks_failed == 0) ? 0 : 1;
}
