/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/**
 * @file mock_gsdk.h
 * @brief Host-side Simplicity SDK 2026.6.1 mock for simulating the actual
 *        ZBT-1 (EFR32MG21) C firmware (`src/main.c`, `src/rail_driver.c`,
 *        `src/nvm3_store.c`, `src/radioaes_hw.c`) on x86_64 GCC.
 */

#ifndef MOCK_GSDK_H
#define MOCK_GSDK_H

#include <setjmp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * 1. Core / Status / Ecode types
 * ========================================================================= */

typedef uint32_t sl_status_t;
#define SL_STATUS_OK                ((sl_status_t)0x0000u)
#define SL_STATUS_FAIL              ((sl_status_t)0x0001u)
#define SL_STATUS_EMPTY             ((sl_status_t)0x0004u)
#define SL_STATUS_INVALID_SIGNATURE ((sl_status_t)0x0005u)

typedef uint32_t Ecode_t;
#define ECODE_NVM3_OK                ((Ecode_t)0x00000000u)
#define ECODE_NVM3_ERR_KEY_NOT_FOUND ((Ecode_t)0xE000E001u)
#define ECODE_NVM3_ERR_STORAGE_FULL  ((Ecode_t)0xE000E002u)
#define ECODE_NVM3_ERR_IO            ((Ecode_t)0xE000E003u)

/* =========================================================================
 * 2. EFR32MG21 Peripheral Registers (EMU, CMU, WDOG0, DEVINFO, USART0)
 * ========================================================================= */

typedef struct {
    volatile uint32_t RSTCAUSE;
    volatile uint32_t CMD;
} EMU_TypeDef;

#define EMU_RSTCAUSE_POR     (1u << 0)
#define EMU_RSTCAUSE_WDOG0   (1u << 4)
#define EMU_RSTCAUSE_SYSREQ  (1u << 8)
#define EMU_CMD_RSTCAUSECLR  (1u << 0)

typedef struct {
    volatile uint32_t CLKEN0_SET;
    volatile uint32_t WDOG0CLKCTRL;
} CMU_TypeDef;

extern bool *g_mock_early_boot_checked_ptr;
#define CMU_CLKEN0_WDOG0                 (1u << 16)
#define CMU_WDOG0CLKCTRL_CLKSEL_LFRCO    (1u << 0)
#define MOCK_WDOG0_CLKSEL_ULFRCO         (2u << 0)
#define CMU_WDOG0CLKCTRL_CLKSEL_ULFRCO \
    ((g_mock_early_boot_checked_ptr = &g_early_boot_checked), MOCK_WDOG0_CLKSEL_ULFRCO)

typedef struct {
    volatile uint32_t STATUS;
    volatile uint32_t EN;
    volatile uint32_t EN_SET;
    volatile uint32_t EN_CLR;
    volatile uint32_t SYNCBUSY;
    volatile uint32_t CFG;
    volatile uint32_t CMD;
} WDOG_TypeDef;

#define _WDOG_STATUS_LOCK_MASK  (1u << 0)
#define WDOG_STATUS_LOCK_LOCKED (1u << 0)
#define WDOG_EN_EN              (1u << 0)
#define WDOG_EN_DISABLING       (1u << 1)
#define WDOG_SYNCBUSY_CMD       (1u << 0)
#define WDOG_CFG_PERSEL_SEL9    (9u << 16)
#define WDOG_CFG_EM1RUN_ENABLE  (1u << 1)
#define WDOG_CMD_CLEAR          (1u << 0)

typedef struct {
    volatile uint32_t EUI64L;
    volatile uint32_t EUI64H;
} DEVINFO_TypeDef;

typedef struct {
    volatile uint32_t STATUS;
    volatile uint32_t TXDATA;
} USART_TypeDef;

#define USART_STATUS_TXBL (1u << 6)

extern EMU_TypeDef g_mock_emu;
extern CMU_TypeDef g_mock_cmu;
extern WDOG_TypeDef g_mock_wdog0;
extern DEVINFO_TypeDef g_mock_devinfo;
extern USART_TypeDef g_mock_usart0;

#define EMU     (&g_mock_emu)
#define CMU     (&g_mock_cmu)
#define WDOG0   (&g_mock_wdog0)
#define DEVINFO (&g_mock_devinfo)
#define USART0  (&g_mock_usart0)
#define SL_IOSTREAM_USART_VCOM_PERIPHERAL USART0

/* =========================================================================
 * 3. IRQ / Atomic / Bootloader / Reset Traps
 * ========================================================================= */

#define CORE_DECLARE_IRQ_STATE uint32_t mock_irq_state_ = 0u
#define CORE_ENTER_ATOMIC()    do { mock_irq_state_ = mock_core_enter_atomic(); } while (0)
#define CORE_EXIT_ATOMIC()     do { mock_core_exit_atomic(mock_irq_state_); } while (0)
#define CORE_ENTER_CRITICAL()  do { mock_irq_state_ = mock_core_enter_critical(); } while (0)
#define CORE_EXIT_CRITICAL()   do { mock_core_exit_critical(mock_irq_state_); } while (0)

uint32_t mock_core_enter_atomic(void);
void mock_core_exit_atomic(uint32_t prev);
uint32_t mock_core_enter_critical(void);
void mock_core_exit_critical(uint32_t prev);
void __disable_irq(void);
void bootloader_rebootAndInstall(void);
void NVIC_SystemReset(void);
void WDOGn_Feed(WDOG_TypeDef *wdog);

/* =========================================================================
 * 4. IOStream VCOM (USART0)
 * ========================================================================= */

typedef struct {
    int dummy;
} sl_iostream_t;

typedef struct {
    int dummy;
} sl_iostream_uart_t;

extern sl_iostream_t *sl_iostream_vcom_handle;
extern sl_iostream_uart_t *sl_iostream_uart_vcom_handle;

void sl_iostream_uart_set_auto_cr_lf(sl_iostream_uart_t *uart, bool on);
sl_status_t sl_iostream_read(
    sl_iostream_t *stream,
    void *buffer,
    size_t buffer_length,
    size_t *bytes_read);

/* =========================================================================
 * 5. NVM3 Mock API
 * ========================================================================= */

#define NVM3_OBJECTTYPE_DATA 0u

typedef uint32_t nvm3_ObjectKey_t;

typedef struct {
    int dummy;
} nvm3_Handle_t;

extern nvm3_Handle_t *nvm3_defaultHandle;

Ecode_t nvm3_initDefault(void);
size_t nvm3_enumObjects(
    nvm3_Handle_t *h,
    nvm3_ObjectKey_t *keyListPtr,
    size_t keyListSize,
    nvm3_ObjectKey_t keyMin,
    nvm3_ObjectKey_t keyMax);
Ecode_t nvm3_getObjectInfo(
    nvm3_Handle_t *h,
    uint32_t key,
    uint32_t *type,
    size_t *len);
Ecode_t nvm3_readData(
    nvm3_Handle_t *h,
    uint32_t key,
    void *value,
    size_t len);
Ecode_t nvm3_readPartialData(
    nvm3_Handle_t *h,
    uint32_t key,
    void *value,
    size_t ofs,
    size_t len);
Ecode_t nvm3_writeData(
    nvm3_Handle_t *h,
    uint32_t key,
    const void *value,
    size_t len);
Ecode_t nvm3_deleteObject(nvm3_Handle_t *h, uint32_t key);
bool nvm3_repackNeeded(nvm3_Handle_t *h);
Ecode_t nvm3_repack(nvm3_Handle_t *h);

/* =========================================================================
 * 6. RADIOAES Direct-MMIO & Secure Element TRNG Mock API
 * ========================================================================= */

typedef struct {
    int dummy;
} sl_se_command_context_t;

sl_status_t sl_se_init_command_context(sl_se_command_context_t *cmd_ctx);
sl_status_t sl_se_deinit_command_context(sl_se_command_context_t *cmd_ctx);
sl_status_t sl_se_get_random(
    sl_se_command_context_t *cmd_ctx,
    void *data,
    uint32_t num_bytes);

sl_status_t sli_aes_crypt_ecb_radio(
    bool encrypt,
    const uint8_t *key,
    unsigned int key_bits,
    const uint8_t *input,
    uint8_t *output);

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
    size_t tag_len);

/* =========================================================================
 * 7. RAIL 2.x IEEE 802.15.4 Mock API
 * ========================================================================= */

typedef void *RAIL_Handle_t;
typedef uint64_t RAIL_Events_t;
typedef int16_t RAIL_TxPower_t;
typedef uint32_t RAIL_TxOptions_t;
typedef uint32_t RAIL_RxOptions_t;
typedef uint32_t RAIL_CalMask_t;
typedef uint32_t RAIL_RxPacketHandle_t;
typedef uint32_t RAIL_Status_t;
typedef uint32_t RAIL_RadioState_t;

#define RAIL_STATUS_NO_ERROR             ((RAIL_Status_t)0u)
#define RAIL_STATUS_INVALID_PARAMETER    ((RAIL_Status_t)1u)
#define RAIL_STATUS_INVALID_STATE        ((RAIL_Status_t)2u)
#define RAIL_STATUS_INVALID_CALL         ((RAIL_Status_t)3u)

#define RAIL_EVENTS_ALL                               ((RAIL_Events_t)0xFFFFFFFFFFFFFFFFULL)
#define RAIL_EVENT_RX_PACKET_RECEIVED                 ((RAIL_Events_t)(1ULL << 0))
#define RAIL_EVENT_RX_ACK_TIMEOUT                     ((RAIL_Events_t)(1ULL << 1))
#define RAIL_EVENT_TX_PACKET_SENT                     ((RAIL_Events_t)(1ULL << 2))
#define RAIL_EVENT_TX_CHANNEL_BUSY                    ((RAIL_Events_t)(1ULL << 3))
#define RAIL_EVENT_TX_ABORTED                         ((RAIL_Events_t)(1ULL << 4))
#define RAIL_EVENT_TX_BLOCKED                         ((RAIL_Events_t)(1ULL << 5))
#define RAIL_EVENT_TX_UNDERFLOW                       ((RAIL_Events_t)(1ULL << 6))
#define RAIL_EVENT_IEEE802154_DATA_REQUEST_COMMAND    ((RAIL_Events_t)(1ULL << 7))
#define RAIL_EVENT_RSSI_AVERAGE_DONE                  ((RAIL_Events_t)(1ULL << 8))
#define RAIL_EVENT_CAL_NEEDED                         ((RAIL_Events_t)(1ULL << 9))
#define RAIL_EVENT_RX_FIFO_OVERFLOW                   ((RAIL_Events_t)(1ULL << 10))

#define RAIL_TX_OPTIONS_DEFAULT          ((RAIL_TxOptions_t)0u)
#define RAIL_TX_OPTION_WAIT_FOR_ACK      ((RAIL_TxOptions_t)(1u << 0))
#define RAIL_RX_OPTION_STORE_CRC         ((RAIL_RxOptions_t)(1u << 0))

#define RAIL_CAL_ALL                     ((RAIL_CalMask_t)0xFFu)
#define RAIL_CAL_ALL_PENDING             ((RAIL_CalMask_t)0xFFu)

#define RAIL_RF_STATE_IDLE               0u
#define RAIL_RF_STATE_RX                 1u
#define RAIL_RF_STATE_TX                 2u

#define RAIL_IDLE                        0u
#define RAIL_IDLE_ABORT                  1u

#define RAIL_STOP_MODE_ACTIVE            1u
#define RAIL_STOP_MODE_PENDING           2u

#define RAIL_RSSI_INVALID                ((int16_t)0x8000)

#define RAIL_RX_PACKET_HANDLE_OLDEST_COMPLETE ((RAIL_RxPacketHandle_t)0xFFFFFFFEu)
#define RAIL_RX_PACKET_HANDLE_INVALID         ((RAIL_RxPacketHandle_t)0xFFFFFFFFu)
#define RAIL_RX_PACKET_READY_SUCCESS          1u

#define RAIL_IEEE802154_ACCEPT_STANDARD_FRAMES 0x0Fu
#define RAIL_IEEE802154_ShortAddress           2u
#define RAIL_IEEE802154_LongAddress            3u

typedef void (*RAIL_EventsCallback_t)(RAIL_Handle_t handle, RAIL_Events_t events);

typedef struct {
    RAIL_EventsCallback_t eventsCallback;
} RAIL_Config_t;

typedef struct {
    int dummy;
} RAIL_TxPowerConfig_t;

typedef struct {
    int8_t ccaThreshold;
    uint8_t csmaMinBoExp;
    uint8_t csmaMaxBoExp;
    uint8_t csmaTries;
} RAIL_CsmaConfig_t;

#define RAIL_CSMA_CONFIG_802_15_4_2003_2p4_GHz_OQPSK_CSMA { -75, 3u, 5u, 4u }

typedef struct {
    uint8_t success;
    uint8_t error;
} RAIL_StateTransitions_t;

typedef struct {
    bool enable;
    uint16_t ackTimeout;
    RAIL_StateTransitions_t rxTransitions;
    RAIL_StateTransitions_t txTransitions;
} RAIL_AutoAckConfig_t;

typedef struct {
    uint16_t idleToTx;
    uint16_t idleToRx;
    uint16_t rxToTx;
    uint16_t txToRx;
    uint16_t rxSearchTimeout;
    uint16_t txToRxSearchTimeout;
} RAIL_StateTiming_t;

typedef struct {
    void *addresses;
    RAIL_AutoAckConfig_t ackConfig;
    RAIL_StateTiming_t timings;
    uint8_t framesMask;
    bool promiscuousMode;
    bool isPanCoordinator;
    bool defaultFramePendingInOutgoingAcks;
} RAIL_IEEE802154_Config_t;

typedef struct {
    uint8_t length;
    uint16_t shortAddress;
    uint8_t longAddress[8];
} RAIL_IEEE802154_Address_t;

typedef struct {
    uint8_t packetStatus;
    uint16_t packetBytes;
    uint16_t firstPortionBytes;
    uint8_t *firstPortionData;
} RAIL_RxPacketInfo_t;

typedef struct {
    bool isAck;
    int8_t rssi;
    uint8_t lqi;
} RAIL_RxPacketDetails_t;

const RAIL_TxPowerConfig_t *sl_rail_util_pa_get_tx_power_config_2p4ghz(void);

RAIL_Handle_t RAIL_Init(RAIL_Config_t *config, void *initCompleteCallback);
RAIL_Status_t RAIL_ConfigCal(RAIL_Handle_t handle, RAIL_CalMask_t calEnable);
uint16_t RAIL_SetTxFifo(
    RAIL_Handle_t handle,
    uint8_t *addr,
    uint16_t initLength,
    uint16_t size);
RAIL_Status_t RAIL_IEEE802154_Init(
    RAIL_Handle_t handle,
    const RAIL_IEEE802154_Config_t *config);
RAIL_Status_t RAIL_IEEE802154_Config2p4GHzRadio(RAIL_Handle_t handle);
RAIL_Status_t RAIL_Calibrate(
    RAIL_Handle_t handle,
    void *calValues,
    RAIL_CalMask_t calForce);
RAIL_Status_t RAIL_ConfigTxPower(
    RAIL_Handle_t handle,
    const RAIL_TxPowerConfig_t *config);
RAIL_Status_t RAIL_SetTxPowerDbm(RAIL_Handle_t handle, RAIL_TxPower_t power);
RAIL_Status_t RAIL_ConfigRxOptions(
    RAIL_Handle_t handle,
    RAIL_RxOptions_t mask,
    RAIL_RxOptions_t options);
RAIL_Status_t RAIL_ConfigEvents(
    RAIL_Handle_t handle,
    RAIL_Events_t mask,
    RAIL_Events_t events);
uint32_t RAIL_GetTime(void);
uint16_t RAIL_WriteTxFifo(
    RAIL_Handle_t handle,
    const uint8_t *dataPtr,
    uint16_t writeLength,
    bool reset);
RAIL_Status_t RAIL_StartCcaCsmaTx(
    RAIL_Handle_t handle,
    uint16_t channel,
    RAIL_TxOptions_t options,
    const RAIL_CsmaConfig_t *csmaConfig,
    void *schedulerInfo);
RAIL_Status_t RAIL_StopTx(RAIL_Handle_t handle, uint8_t mode);
RAIL_Status_t RAIL_StartRx(
    RAIL_Handle_t handle,
    uint16_t channel,
    void *schedulerInfo);
void RAIL_Idle(RAIL_Handle_t handle, uint8_t mode, bool wait);
void RAIL_ResetFifo(RAIL_Handle_t handle, bool txFifo, bool rxFifo);
RAIL_RadioState_t RAIL_GetRadioState(RAIL_Handle_t handle);
RAIL_Status_t RAIL_IEEE802154_SetPanId(
    RAIL_Handle_t handle,
    uint16_t panId,
    uint8_t index);
RAIL_Status_t RAIL_IEEE802154_SetShortAddress(
    RAIL_Handle_t handle,
    uint16_t shortAddr,
    uint8_t index);
RAIL_Status_t RAIL_IEEE802154_SetLongAddress(
    RAIL_Handle_t handle,
    const uint8_t *longAddr,
    uint8_t index);
RAIL_Status_t RAIL_IEEE802154_GetAddress(
    RAIL_Handle_t handle,
    RAIL_IEEE802154_Address_t *pAddress);
RAIL_Status_t RAIL_IEEE802154_SetFramePending(RAIL_Handle_t handle);
RAIL_RxPacketHandle_t RAIL_GetRxPacketInfo(
    RAIL_Handle_t handle,
    RAIL_RxPacketHandle_t packetHandle,
    RAIL_RxPacketInfo_t *pPacketInfo);
RAIL_Status_t RAIL_GetRxPacketDetailsAlt(
    RAIL_Handle_t handle,
    RAIL_RxPacketHandle_t packetHandle,
    RAIL_RxPacketDetails_t *pPacketDetails);
void RAIL_CopyRxPacket(uint8_t *pDest, const RAIL_RxPacketInfo_t *pPacketInfo);
RAIL_Status_t RAIL_ReleaseRxPacket(
    RAIL_Handle_t handle,
    RAIL_RxPacketHandle_t packetHandle);
RAIL_Status_t RAIL_StartAverageRssi(
    RAIL_Handle_t handle,
    uint16_t channel,
    uint32_t averagingTimeUs,
    void *schedulerInfo);
int16_t RAIL_GetAverageRssi(RAIL_Handle_t handle);
uint16_t RAIL_GetRadioEntropy(RAIL_Handle_t handle, uint8_t *buffer, uint16_t bytes);

/* =========================================================================
 * 8. Test Harness Control Hooks
 * ========================================================================= */

typedef enum {
    MOCK_TRAP_NONE = 0,
    MOCK_TRAP_BOOTLOADER = 1,
    MOCK_TRAP_NVIC_RESET = 2,
} mock_trap_kind_t;

typedef struct {
    /* Trap longjmp target for noreturn bootloader / reset calls */
    jmp_buf trap_env;
    bool trap_armed;
    mock_trap_kind_t last_trap;
    uint32_t bootloader_calls;
    uint32_t nvic_reset_calls;
    uint32_t irq_disable_calls;

    /* Simulated 32-bit RAIL microsecond clock */
    uint32_t rail_time_us;

    /* Watchdog feed tracking */
    uint32_t wdog_feed_count;

    /* Virtual UART RX queue & TX capture */
    uint8_t uart_rx_buf[1024];
    size_t uart_rx_head;
    size_t uart_rx_tail;
    size_t uart_rx_max_chunk;
    uint8_t uart_tx_captured[4096];
    size_t uart_tx_captured_len;

    /* RAIL mock instrumentation */
    RAIL_EventsCallback_t rail_cb;
    uint32_t rail_init_calls;
    uint32_t rail_tx_calls;
    uint16_t rail_last_tx_channel;
    RAIL_TxOptions_t rail_last_tx_options;
    uint8_t rail_last_tx_fifo[256];
    uint16_t rail_last_tx_fifo_len;
    uint32_t rail_start_rx_calls;
    uint16_t rail_last_rx_channel;
    uint32_t rail_stop_tx_calls;
    uint32_t rail_idle_calls;
    uint32_t rail_reset_tx_fifo_calls;
    uint32_t rail_reset_rx_fifo_calls;
    RAIL_Events_t rail_last_events_mask;
    uint32_t rail_init_seq;
    uint32_t rail_config_tx_power_order;
    uint32_t rail_calibrate_order;
    RAIL_RadioState_t rail_radio_state;
    RAIL_CsmaConfig_t rail_last_csma_cfg;
    uint16_t rail_last_ack_timeout_us;
    int16_t rail_last_tx_power_ddbm;
    uint32_t rail_frame_pending_calls;
    RAIL_IEEE802154_Address_t rail_data_req_addr;
    bool rail_data_req_addr_valid;

    /* NVM3 mock instrumentation */
    uint32_t nvm3_init_calls;
    uint32_t nvm3_write_calls;
    bool nvm3_repack_needed;
    uint32_t nvm3_repack_calls;
    bool nvm3_fail_next_write;
    bool nvm3_storage_full_next_write;
    bool nvm3_fail_next_read;
    bool nvm3_fail_next_info;
    bool nvm3_fail_next_delete;
    uint32_t nvm3_op_log_len;
    uint32_t nvm3_op_log_keys[16];
    uint8_t nvm3_op_log_types[16]; /* 1 = write, 2 = delete */

    /* RADIOAES & Hardware TRNG mock instrumentation */
    bool radioaes_force_fail;
    uint32_t radioaes_fail_countdown;
    uint32_t sli_ccm_zigbee_calls;
    bool se_force_fail;
    uint32_t se_random_calls;
    uint32_t se_deinit_calls;
    bool rail_entropy_force_zero;
    uint32_t rail_entropy_calls;
} mock_gsdk_state_t;

#define MOCK_NVM3_OP_WRITE  1u
#define MOCK_NVM3_OP_DELETE 2u

extern mock_gsdk_state_t g_mock;

void mock_gsdk_reset_peripherals(void);
void mock_gsdk_simulate_mcu_reset(void);
void mock_gsdk_nvm3_wipe_flash(void);
void mock_gsdk_uart_push_rx(const uint8_t *data, size_t len);
void mock_gsdk_capture_usart_tx_if_ready(void);
void mock_gsdk_sync_wdog_regs(void);
void mock_gsdk_queue_rx_frame(
    const uint8_t *psdu,
    uint8_t psdu_len,
    bool is_ack,
    int8_t rssi,
    uint8_t lqi);
void mock_gsdk_fire_rail_events(RAIL_Events_t events);

#ifdef __cplusplus
}
#endif

#endif /* MOCK_GSDK_H */
