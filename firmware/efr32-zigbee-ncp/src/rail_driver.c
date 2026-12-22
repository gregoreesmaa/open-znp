/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/**
 * @file rail_driver.c
 * @brief Silicon Labs RAIL 2.x IEEE 802.15.4 2.4 GHz radio-direct driver for
 *        `zigbee-ncp` on EFR32MG21 (ZBT-1) and EFR32MG24 (ZBT-2).
 *
 * Key properties:
 * - Zero ISR re-entrancy: RX callback copies PSDU + RSSI/LQI into a lock-free
 *   SPSC ring buffer (`8` slots on ZBT-1, `16` slots on MG24); TX-done callback
 *   latches a volatile completion slot. All Rust FFI calls happen strictly from
 *   `rail_driver_poll()` in thread mode.
 * - Hardware auto-ACK (`RAIL_IEEE802154_Config_t.ackConfig.enable = true`),
 *   hardware address filtering (PAN ID, short addr, EUI-64), and Frame-Pending
 *   source-match table checked inside `RAIL_EVENT_IEEE802154_DATA_REQUEST_COMMAND`.
 * - CSMA-CA TX with 3 HW ACK retries when `ack_req == true` (0 retries for
 *   broadcast/beacon frames).
 * - Non-blocking ED scan via `RAIL_StartAverageRssi` across `channel_mask`.
 */

#include "rail_driver.h"

#include <limits.h>
#include <string.h>

#ifdef EFR32_GSDK_PRESENT
#include "em_core.h"
#include "em_device.h"
#include "rail.h"
#include "rail_ieee802154.h"
#include "sl_rail_util_compatible_pa.h"
#endif

#if defined(EFR32_GSDK_PRESENT) && (defined(__arm__) || defined(__thumb__)) \
    && (defined(BOARD_ZBT2_MG24) || defined(ZIGBEE_NCP_TARGET_MG24) \
        || defined(EFR32MG24A420F1536IM40) || defined(_SILICON_LABS_32B_SERIES_2_CONFIG_4))
#define ZIGBEE_RAMFUNC __attribute__((section("text_application_ram"), noinline))
#else
#define ZIGBEE_RAMFUNC
#endif

/* Target-specific RAM sizing (must be power-of-2 for SPSC ring mask). */
#if defined(BOARD_ZBT2_MG24) || defined(ZIGBEE_NCP_TARGET_MG24) \
    || defined(EFR32MG24A420F1536IM40) || defined(_SILICON_LABS_32B_SERIES_2_CONFIG_4)
#define RAIL_DRV_RX_RING_SLOTS        16u
#define RAIL_DRV_SRC_MATCH_SHORT_CAP  64u
#define RAIL_DRV_SRC_MATCH_EXT_CAP    32u
#ifdef RAIL_DRV_ALLOW_HIGH_POWER_FCC_ONLY
/* Optional FCC-only override: +20 dBm conducted (+24.16 dBm EIRP on ZBT-2 dipole). */
#define RAIL_DRV_MAX_TX_POWER_DBM     20
#else
/* ZBT-2 +4.16 dBi dipole: +10 dBm conducted = +14.16 dBm EIRP (<= +20 dBm EU limit). */
#define RAIL_DRV_MAX_TX_POWER_DBM     10
#endif
/* +5 dBm conducted = +9.16 dBm EIRP (EU EN 300 328 non-adaptive <= 10 dBm EIRP & FCC). */
#define RAIL_DRV_DEFAULT_TX_POWER_DBM 5
#else
#define RAIL_DRV_RX_RING_SLOTS        8u
#define RAIL_DRV_SRC_MATCH_SHORT_CAP  32u
#define RAIL_DRV_SRC_MATCH_EXT_CAP    16u
#define RAIL_DRV_MAX_TX_POWER_DBM     20
/* +8 dBm conducted on ZBT-1 (~1-2 dBi PCB antenna => ~+9-10 dBm EIRP). */
#define RAIL_DRV_DEFAULT_TX_POWER_DBM 8
#endif

#define RAIL_DRV_RX_RING_MASK       (RAIL_DRV_RX_RING_SLOTS - 1u)
#define RAIL_DRV_MAX_PSDU_LEN       127u
#define RAIL_DRV_TX_FIFO_BYTES      256u
#define RAIL_DRV_CCA_THRESHOLD_DBM  (-75)
#define RAIL_DRV_CH26_MAX_POWER_DBM 0
#define RAIL_DRV_MIN_TX_POWER_DBM   (-30)
#define RAIL_DRV_ACK_TIMEOUT_US      1050u
#define RAIL_DRV_MAX_ACK_RETRIES     3u
// EDGE-CASE: 4 software CCA retries (5 total CSMA attempts) for 2.4 GHz Wi-Fi coexistence.
#define RAIL_DRV_MAX_CCA_RETRIES     4u
#define RAIL_DRV_CCA_BACKOFF_BASE_US 2000ULL
#define RAIL_DRV_CCA_BACKOFF_STEP_US 1000ULL
#define RAIL_DRV_TX_BUSY_DEFER_US    500ULL
#define RAIL_DRV_TX_WATCHDOG_US      250000ULL
#define RAIL_DRV_ED_MIN_DURATION_US 1000u
#define RAIL_DRV_ED_MAX_DURATION_US 500000u
#define RAIL_DRV_VALID_CH_MASK      0x07FFF800u /* Channels 11..26 */

/* Direct-radio TX status codes matching `zigbee_ncp_ffi.h`. */
#define RAIL_DRV_TX_STATUS_OK          ((uint8_t)ZIGBEE_NCP_TX_OK)
#define RAIL_DRV_TX_STATUS_NO_ACK      ((uint8_t)ZIGBEE_NCP_TX_NO_ACK)
#define RAIL_DRV_TX_STATUS_CCA_FAILURE ((uint8_t)ZIGBEE_NCP_TX_CCA_FAIL)
#define RAIL_DRV_TX_STATUS_DROPPED     ((uint8_t)ZIGBEE_NCP_TX_ABORTED)

typedef struct {
    uint8_t psdu[RAIL_DRV_MAX_PSDU_LEN + 1u];
    uint8_t len;
    int8_t rssi_dbm;
    uint8_t lqi;
} rail_rx_slot_t;

/* Lock-free SPSC RX ring (ISR producer, main-loop consumer). */
static rail_rx_slot_t g_rx_ring[RAIL_DRV_RX_RING_SLOTS];
static volatile uint32_t g_rx_head = 0u;
static volatile uint32_t g_rx_tail = 0u;
static uint32_t g_rx_reset_gen = 0u;
static volatile uint32_t g_rx_overflow_drops = 0u;
static volatile bool g_rx_fifo_overflow_reset = false;
static volatile uint32_t g_rail_start_rx_errors = 0u;

/* Active TX state and atomic completion slot. */
static uint8_t g_tx_psdu_copy[RAIL_DRV_MAX_PSDU_LEN];
static uint8_t g_tx_psdu_len = 0u;
static uint8_t g_tx_channel = 15u;
static bool g_tx_ack_req = false;
static uint8_t g_tx_token = 0u;
static volatile uint8_t g_tx_ack_retries_left = 0u;
static volatile uint8_t g_tx_cca_retries_left = 0u;
static volatile bool g_tx_in_flight = false;
static volatile bool g_tx_retry_pending = false;
static volatile uint64_t g_tx_retry_not_before_us = 0ULL;
static volatile uint64_t g_tx_started_us = 0ULL;
static volatile uint64_t g_rail_last_activity_us = 0ULL;

static volatile bool g_tx_done_pending = false;
static volatile uint8_t g_tx_done_token = 0u;
static volatile uint8_t g_tx_done_status = 0u;

/* Radio configuration state. */
static volatile bool g_radio_initialized = false;
static volatile bool g_radio_enabled = false;
static volatile uint8_t g_active_channel = 15u;
static volatile int8_t g_requested_power_dbm = RAIL_DRV_DEFAULT_TX_POWER_DBM;
static volatile int8_t g_active_power_dbm = INT8_MIN;
static uint16_t g_pan_id = 0xFFFFu;
static uint16_t g_short_addr = 0xFFFFu;
static uint64_t g_ext_addr = 0ULL;

/* Source-match table for sleepy end device Frame-Pending ACKs. */
static volatile bool g_src_match_enabled = false;
static uint16_t g_src_short[RAIL_DRV_SRC_MATCH_SHORT_CAP];
static uint8_t g_src_short_count = 0u;
static uint64_t g_src_ext[RAIL_DRV_SRC_MATCH_EXT_CAP];
static uint8_t g_src_ext_count = 0u;

/* Non-blocking Energy Detection (ED) scan state. */
static volatile bool g_ed_active = false;
static volatile bool g_ed_sample_started = false;
static volatile bool g_ed_rssi_ready = false;
static uint64_t g_ed_sample_started_us = 0ULL;
static uint32_t g_ed_mask = 0u;
static uint32_t g_ed_duration_us = 16000u;
static uint8_t g_ed_cur_channel = 11u;

/* Deferred calibration flag. */
static volatile bool g_cal_needed = false;

/* 32-bit RAIL_GetTime() -> 64-bit monotonic microsecond extension. */
static uint32_t g_last_rail_time_32 = 0u;
static uint64_t g_time_high_32 = 0ULL;

#ifdef EFR32_GSDK_PRESENT
static RAIL_Handle_t g_rail_handle = NULL;
static uint8_t g_tx_fifo[RAIL_DRV_TX_FIFO_BYTES] __attribute__((aligned(4)));
static uint8_t g_rx_scratch[RAIL_DRV_MAX_PSDU_LEN + 2u] __attribute__((aligned(4)));
#endif

static inline void rail_mem_barrier(void)
{
#if defined(__GNUC__) || defined(__clang__)
    __atomic_thread_fence(__ATOMIC_ACQ_REL);
#endif
}

#ifdef EFR32_GSDK_PRESENT
static ZIGBEE_RAMFUNC int8_t clamp_tx_power_dbm(uint8_t channel, int8_t dbm)
{
    int8_t max_dbm = (channel == 26u)
        ? (int8_t)RAIL_DRV_CH26_MAX_POWER_DBM
        : (int8_t)RAIL_DRV_MAX_TX_POWER_DBM;
    if (dbm > max_dbm) {
        return max_dbm;
    }
    if (dbm < (int8_t)RAIL_DRV_MIN_TX_POWER_DBM) {
        return (int8_t)RAIL_DRV_MIN_TX_POWER_DBM;
    }
    return dbm;
}
#endif

ZIGBEE_RAMFUNC uint64_t rail_driver_now_us(void)
{
#ifdef EFR32_GSDK_PRESENT
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_CRITICAL();
    uint32_t now32 = RAIL_GetTime();
    if (now32 < g_last_rail_time_32) {
        g_time_high_32 += (1ULL << 32u);
    }
    g_last_rail_time_32 = now32;
    uint64_t res = g_time_high_32 | (uint64_t)now32;
    CORE_EXIT_CRITICAL();
    return res;
#else
    return 0ULL;
#endif
}

static ZIGBEE_RAMFUNC bool src_match_has_short(uint16_t addr)
{
    for (uint8_t i = 0u; i < g_src_short_count; i++) {
        if (g_src_short[i] == addr) {
            return true;
        }
    }
    return false;
}

static ZIGBEE_RAMFUNC bool src_match_has_ext(uint64_t ext)
{
    for (uint8_t i = 0u; i < g_src_ext_count; i++) {
        if (g_src_ext[i] == ext) {
            return true;
        }
    }
    return false;
}

#ifdef EFR32_GSDK_PRESENT
static ZIGBEE_RAMFUNC void latch_tx_done_isr(uint8_t status)
{
    g_tx_in_flight = false;
    g_tx_retry_pending = false;
    g_tx_retry_not_before_us = 0ULL;
    g_tx_done_token = g_tx_token;
    g_tx_done_status = status;
    rail_mem_barrier();
    g_tx_done_pending = true;
}

static ZIGBEE_RAMFUNC bool apply_tx_power_if_needed(uint8_t channel)
{
    if (g_rail_handle == NULL) {
        return false;
    }
    int8_t clamped = clamp_tx_power_dbm(channel, g_requested_power_dbm);
    if (clamped == g_active_power_dbm) {
        return true;
    }
    if (RAIL_SetTxPowerDbm(g_rail_handle, (RAIL_TxPower_t)((int16_t)clamped * 10))
        == RAIL_STATUS_NO_ERROR) {
        g_active_power_dbm = clamped;
        return true;
    }
    /* Fail-closed on Channel 26: refuse TX if active power is unknown or > 0 dBm. */
    if (channel == 26u
        && (g_active_power_dbm == INT8_MIN
            || g_active_power_dbm > (int8_t)RAIL_DRV_CH26_MAX_POWER_DBM)) {
        return false;
    }
    return true;
}

static void rail_start_rx_checked(uint8_t channel)
{
    if (g_rail_handle == NULL) {
        return;
    }
    if (RAIL_StartRx(g_rail_handle, channel, NULL) != RAIL_STATUS_NO_ERROR) {
        g_rail_start_rx_errors++;
        RAIL_Idle(g_rail_handle, RAIL_IDLE_ABORT, true);
        if (RAIL_StartRx(g_rail_handle, channel, NULL) != RAIL_STATUS_NO_ERROR) {
            g_rail_start_rx_errors++;
        }
    }
}

static ZIGBEE_RAMFUNC int32_t start_rail_csma_tx(void)
{
    if (g_rail_handle == NULL || g_tx_psdu_len < 3u || g_tx_psdu_len > RAIL_DRV_MAX_PSDU_LEN) {
        return -1;
    }

    if (!apply_tx_power_if_needed(g_tx_channel)) {
        return -1;
    }

    /* g_tx_psdu_copy already holds [PHR, PSDU_without_2B_FCS]; RAIL appends HW CRC-16. */
    uint16_t total_len = (uint16_t)(g_tx_psdu_len - 1u);
    if (RAIL_WriteTxFifo(g_rail_handle, g_tx_psdu_copy, total_len, true) != total_len) {
        return -1;
    }

    RAIL_CsmaConfig_t csma = RAIL_CSMA_CONFIG_802_15_4_2003_2p4_GHz_OQPSK_CSMA;
    csma.ccaThreshold = RAIL_DRV_CCA_THRESHOLD_DBM;
    // EDGE-CASE: IEEE 802.15.4-2015 allows macMinBE in 0..=macMaxBE; tuned to 1 for low-latency home coordinator.
    csma.csmaMinBoExp = 1u;
    RAIL_TxOptions_t opts = RAIL_TX_OPTIONS_DEFAULT;
    if (g_tx_ack_req) {
        opts |= RAIL_TX_OPTION_WAIT_FOR_ACK;
    }

    RAIL_Status_t st = RAIL_StartCcaCsmaTx(g_rail_handle, g_tx_channel, opts, &csma, NULL);
    return (st == RAIL_STATUS_NO_ERROR) ? 0 : -1;
}

static ZIGBEE_RAMFUNC void handle_data_request_isr(RAIL_Handle_t handle)
{
    if (!g_src_match_enabled) {
        return;
    }
    RAIL_IEEE802154_Address_t src;
    if (RAIL_IEEE802154_GetAddress(handle, &src) != RAIL_STATUS_NO_ERROR) {
        return;
    }
    bool match = false;
    if (src.length == RAIL_IEEE802154_ShortAddress) {
        match = src_match_has_short(src.shortAddress);
    } else if (src.length == RAIL_IEEE802154_LongAddress) {
        /* IEEE 802.15.4 wire order is little-endian EUI-64. */
        uint64_t ext = 0ULL;
        for (uint8_t i = 0u; i < 8u; i++) {
            ext |= ((uint64_t)src.longAddress[i]) << (8u * i);
        }
        match = src_match_has_ext(ext);
    }
    if (match) {
        (void)RAIL_IEEE802154_SetFramePending(handle);
    }
}

static ZIGBEE_RAMFUNC void rail_event_handler(RAIL_Handle_t handle, RAIL_Events_t events)
{
    /* 1. Data Request command: set Frame Pending bit in outgoing HW Imm-Ack. */
    if ((events & RAIL_EVENT_IEEE802154_DATA_REQUEST_COMMAND) != 0u) {
        handle_data_request_isr(handle);
    }

    /* 2. TX completion & ACK timeout events (never re-enter Rust from ISR). */
    if ((events & RAIL_EVENT_TX_PACKET_SENT) != 0u) {
        if (g_tx_in_flight && !g_tx_ack_req) {
            latch_tx_done_isr(RAIL_DRV_TX_STATUS_OK);
        }
    }
    if ((events & RAIL_EVENT_RX_ACK_TIMEOUT) != 0u) {
        if (g_tx_in_flight && g_tx_ack_req) {
            if (g_tx_ack_retries_left > 0u) {
                g_tx_ack_retries_left--;
                g_tx_retry_not_before_us = 0ULL;
                g_tx_retry_pending = true;
            } else {
                latch_tx_done_isr(RAIL_DRV_TX_STATUS_NO_ACK);
            }
        }
    }
    if ((events & RAIL_EVENT_TX_CHANNEL_BUSY) != 0u) {
        if (g_tx_in_flight) {
            if (g_tx_cca_retries_left > 0u) {
                uint8_t attempt = (uint8_t)(RAIL_DRV_MAX_CCA_RETRIES - g_tx_cca_retries_left);
                uint64_t delay_us = RAIL_DRV_CCA_BACKOFF_BASE_US
                    + ((uint64_t)attempt * RAIL_DRV_CCA_BACKOFF_STEP_US);
                g_tx_cca_retries_left--;
                g_tx_retry_not_before_us = rail_driver_now_us() + delay_us;
                g_tx_retry_pending = true;
            } else {
                latch_tx_done_isr(RAIL_DRV_TX_STATUS_CCA_FAILURE);
            }
        }
    }
    if ((events & (RAIL_EVENT_TX_ABORTED
                   | RAIL_EVENT_TX_BLOCKED
                   | RAIL_EVENT_TX_UNDERFLOW)) != 0u) {
        if (g_tx_in_flight) {
            if ((events & RAIL_EVENT_TX_UNDERFLOW) == 0u && g_tx_cca_retries_left > 0u) {
                uint8_t attempt = (uint8_t)(RAIL_DRV_MAX_CCA_RETRIES - g_tx_cca_retries_left);
                uint64_t delay_us = RAIL_DRV_CCA_BACKOFF_BASE_US
                    + ((uint64_t)attempt * RAIL_DRV_CCA_BACKOFF_STEP_US);
                g_tx_cca_retries_left--;
                g_tx_retry_not_before_us = rail_driver_now_us() + delay_us;
                g_tx_retry_pending = true;
            } else {
                latch_tx_done_isr(RAIL_DRV_TX_STATUS_DROPPED);
            }
        }
    }

    /* 3. Completed RX frames: hardware ACK completes TX; data frames push to SPSC ring. */
    if ((events & (RAIL_EVENT_RX_PACKET_RECEIVED | RAIL_EVENT_RX_FIFO_OVERFLOW)) != 0u) {
        for (uint32_t iter = 0u; iter < (RAIL_DRV_RX_RING_SLOTS * 2u); iter++) {
            RAIL_RxPacketInfo_t pkt_info;
            RAIL_RxPacketHandle_t pkt_handle = RAIL_GetRxPacketInfo(
                handle, RAIL_RX_PACKET_HANDLE_OLDEST_COMPLETE, &pkt_info);
            if (pkt_handle == RAIL_RX_PACKET_HANDLE_INVALID) {
                break;
            }
            if (pkt_info.packetStatus == RAIL_RX_PACKET_READY_SUCCESS) {
                RAIL_RxPacketDetails_t details;
                memset(&details, 0, sizeof(details));
                if (RAIL_GetRxPacketDetailsAlt(handle, pkt_handle, &details)
                    == RAIL_STATUS_NO_ERROR) {
                    if (details.isAck) {
                        if (g_tx_in_flight && g_tx_ack_req) {
                            latch_tx_done_isr(RAIL_DRV_TX_STATUS_OK);
                        }
                    } else if (pkt_info.packetBytes >= 4u
                               && pkt_info.packetBytes <= (RAIL_DRV_MAX_PSDU_LEN + 1u)) {
                        uint32_t head = g_rx_head;
                        uint32_t next_head = (head + 1u) & RAIL_DRV_RX_RING_MASK;
                        if (next_head != g_rx_tail) {
                            uint16_t total = pkt_info.packetBytes;
                            uint8_t psdu_len = (uint8_t)(total - 1u);
                            rail_rx_slot_t *slot = &g_rx_ring[head];
                            if (pkt_info.firstPortionBytes == total
                                && pkt_info.firstPortionData != NULL) {
                                memcpy(slot->psdu, pkt_info.firstPortionData + 1u, psdu_len);
                            } else {
                                RAIL_CopyRxPacket(g_rx_scratch, &pkt_info);
                                memcpy(slot->psdu, &g_rx_scratch[1], psdu_len);
                            }
                            slot->len = psdu_len;
                            slot->rssi_dbm = details.rssi;
                            slot->lqi = details.lqi;
                            rail_mem_barrier();
                            g_rx_head = next_head;
                        } else {
                            g_rx_overflow_drops++;
                        }
                    }
                }
            }
            (void)RAIL_ReleaseRxPacket(handle, pkt_handle);
        }
    }
    if ((events & RAIL_EVENT_RX_FIFO_OVERFLOW) != 0u) {
        g_rx_overflow_drops++;
        g_rx_fifo_overflow_reset = true;
    }

    /* 4. Non-blocking Energy Detection sample completion. */
    if ((events & RAIL_EVENT_RSSI_AVERAGE_DONE) != 0u) {
        g_ed_rssi_ready = true;
    }

    /* 5. Deferred RF/temperature calibration request. */
    if ((events & RAIL_EVENT_CAL_NEEDED) != 0u) {
        g_cal_needed = true;
    }
}
#endif /* EFR32_GSDK_PRESENT */

int32_t rail_driver_init(void)
{
    g_rx_head = 0u;
    g_rx_tail = 0u;
    g_rx_overflow_drops = 0u;
    g_rx_fifo_overflow_reset = false;
    g_rail_start_rx_errors = 0u;
    g_tx_in_flight = false;
    g_tx_ack_retries_left = 0u;
    g_tx_cca_retries_left = 0u;
    g_tx_retry_pending = false;
    g_tx_retry_not_before_us = 0ULL;
    g_rail_last_activity_us = 0ULL;
    g_tx_done_pending = false;
    g_radio_enabled = false;
    g_active_channel = 15u;
    g_requested_power_dbm = RAIL_DRV_DEFAULT_TX_POWER_DBM;
    g_active_power_dbm = INT8_MIN;
    g_src_match_enabled = false;
    g_src_short_count = 0u;
    g_src_ext_count = 0u;
    g_ed_active = false;
    g_ed_sample_started = false;
    g_ed_rssi_ready = false;
    g_ed_sample_started_us = 0ULL;
    g_cal_needed = false;
    g_last_rail_time_32 = 0u;
    g_time_high_32 = 0ULL;

#ifdef EFR32_GSDK_PRESENT
    static RAIL_Config_t rail_cfg = {
        .eventsCallback = &rail_event_handler,
    };

    g_rail_handle = RAIL_Init(&rail_cfg, NULL);
    if (g_rail_handle == NULL) {
        return -1;
    }

    if (RAIL_ConfigCal(g_rail_handle, RAIL_CAL_ALL) != RAIL_STATUS_NO_ERROR) {
        return -1;
    }

    if (RAIL_SetTxFifo(g_rail_handle, g_tx_fifo, 0u, RAIL_DRV_TX_FIFO_BYTES)
        < RAIL_DRV_TX_FIFO_BYTES) {
        return -1;
    }

    RAIL_IEEE802154_Config_t cfg_154 = {
        .addresses = NULL,
        .ackConfig = {
            .enable = true,
            .ackTimeout = RAIL_DRV_ACK_TIMEOUT_US,
            .rxTransitions = {
                .success = RAIL_RF_STATE_RX,
                .error = RAIL_RF_STATE_RX,
            },
            .txTransitions = {
                .success = RAIL_RF_STATE_RX,
                .error = RAIL_RF_STATE_RX,
            },
        },
        .timings = {
            .idleToTx = 100u,
            .idleToRx = 100u,
            .rxToTx = 192u,
            .txToRx = 182u,
            .rxSearchTimeout = 0u,
            .txToRxSearchTimeout = 0u,
        },
        .framesMask = RAIL_IEEE802154_ACCEPT_STANDARD_FRAMES,
        .promiscuousMode = false,
        .isPanCoordinator = true,
        .defaultFramePendingInOutgoingAcks = false,
    };

    if (RAIL_IEEE802154_Init(g_rail_handle, &cfg_154) != RAIL_STATUS_NO_ERROR) {
        return -1;
    }
    if (RAIL_IEEE802154_Config2p4GHzRadio(g_rail_handle) != RAIL_STATUS_NO_ERROR) {
        return -1;
    }
    if (RAIL_ConfigTxPower(g_rail_handle, sl_rail_util_pa_get_tx_power_config_2p4ghz())
        != RAIL_STATUS_NO_ERROR) {
        return -1;
    }
    (void)RAIL_Calibrate(g_rail_handle, NULL, RAIL_CAL_ALL_PENDING);
    (void)apply_tx_power_if_needed(g_active_channel);

    /* Keep trailing 2-byte FCS in RX FIFO as expected by `ieee802154-core`. */
    if (RAIL_ConfigRxOptions(
            g_rail_handle,
            RAIL_RX_OPTION_STORE_CRC,
            RAIL_RX_OPTION_STORE_CRC) != RAIL_STATUS_NO_ERROR) {
        return -1;
    }

    RAIL_Events_t mask =
        RAIL_EVENT_RX_PACKET_RECEIVED
        | RAIL_EVENT_RX_FIFO_OVERFLOW
        | RAIL_EVENT_RX_ACK_TIMEOUT
        | RAIL_EVENT_TX_PACKET_SENT
        | RAIL_EVENT_TX_CHANNEL_BUSY
        | RAIL_EVENT_TX_ABORTED
        | RAIL_EVENT_TX_BLOCKED
        | RAIL_EVENT_TX_UNDERFLOW
        | RAIL_EVENT_IEEE802154_DATA_REQUEST_COMMAND
        | RAIL_EVENT_RSSI_AVERAGE_DONE
        | RAIL_EVENT_CAL_NEEDED;

    if (RAIL_ConfigEvents(g_rail_handle, RAIL_EVENTS_ALL, mask) != RAIL_STATUS_NO_ERROR) {
        return -1;
    }
#endif

    g_radio_initialized = true;
    return 0;
}

static int32_t cb_tx_psdu(
    void *ctx,
    const uint8_t *psdu,
    size_t len,
    uint8_t channel,
    bool ack_req,
    uint8_t tx_token)
{
    (void)ctx;
    if (!g_radio_initialized || psdu == NULL || len < 3u || len > RAIL_DRV_MAX_PSDU_LEN) {
        return -1;
    }
    if (channel < 11u || channel > 26u) {
        return -1;
    }
    if (g_tx_in_flight || g_tx_done_pending || g_ed_active) {
        return -1;
    }

    /* Store [PHR, PSDU_without_2B_FCS] once to avoid a second stack copy in start_rail_csma_tx(). */
    g_tx_psdu_copy[0] = (uint8_t)len;
    memcpy(&g_tx_psdu_copy[1], psdu, len - 2u);
    g_tx_psdu_len = (uint8_t)len;
    g_tx_channel = channel;
    g_tx_ack_req = ack_req;
    g_tx_token = tx_token;
    g_tx_ack_retries_left = ack_req ? RAIL_DRV_MAX_ACK_RETRIES : 0u;
    g_tx_cca_retries_left = RAIL_DRV_MAX_CCA_RETRIES;
    g_tx_retry_pending = false;
    g_tx_retry_not_before_us = 0ULL;
    g_tx_started_us = rail_driver_now_us();
    g_rail_last_activity_us = g_tx_started_us;

#ifdef EFR32_GSDK_PRESENT
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_CRITICAL();
    g_tx_in_flight = true;
    int32_t rc = start_rail_csma_tx();
    if (rc != 0) {
        g_tx_in_flight = false;
    }
    CORE_EXIT_CRITICAL();
    return rc;
#else
    g_tx_in_flight = false;
    g_tx_done_token = tx_token;
    g_tx_done_status = RAIL_DRV_TX_STATUS_OK;
    g_tx_done_pending = true;
    return 0;
#endif
}

static void cb_set_enabled(void *ctx, bool enabled)
{
    (void)ctx;
    if (!g_radio_initialized) {
        return;
    }
    if (enabled) {
        g_radio_enabled = true;
#ifdef EFR32_GSDK_PRESENT
        if (!g_tx_in_flight && !g_ed_active) {
            (void)apply_tx_power_if_needed(g_active_channel);
            rail_start_rx_checked(g_active_channel);
        }
#endif
    } else {
        g_radio_enabled = false;
#ifdef EFR32_GSDK_PRESENT
        if (g_rail_handle != NULL) {
            RAIL_Idle(g_rail_handle, RAIL_IDLE_ABORT, true);
        }
        CORE_DECLARE_IRQ_STATE;
        CORE_ENTER_CRITICAL();
#endif
        g_ed_active = false;
        g_ed_sample_started = false;
        g_ed_rssi_ready = false;
        g_tx_in_flight = false;
        g_tx_ack_retries_left = 0u;
        g_tx_cca_retries_left = 0u;
        g_tx_retry_pending = false;
        g_tx_retry_not_before_us = 0ULL;
        g_tx_done_pending = false;
        g_rx_head = 0u;
        g_rx_tail = 0u;
        g_rx_fifo_overflow_reset = false;
        g_rx_reset_gen++;
#ifdef EFR32_GSDK_PRESENT
        CORE_EXIT_CRITICAL();
#endif
    }
}

static void cb_set_channel(void *ctx, uint8_t channel)
{
    (void)ctx;
    if (!g_radio_initialized || channel < 11u || channel > 26u) {
        return;
    }
    bool same_channel = (g_active_channel == channel);
    g_active_channel = channel;
#ifdef EFR32_GSDK_PRESENT
    if (!g_tx_in_flight && !g_ed_active) {
        (void)apply_tx_power_if_needed(channel);
        if (g_radio_enabled
            && (!same_channel
                || (RAIL_GetRadioState(g_rail_handle) & RAIL_RF_STATE_RX) == 0u)) {
            rail_start_rx_checked(channel);
        }
    }
#else
    (void)same_channel;
#endif
}

static int8_t cb_set_tx_power(void *ctx, int8_t power_dbm)
{
    (void)ctx;
    if (!g_radio_initialized) {
        return power_dbm;
    }
    g_requested_power_dbm = power_dbm;
#ifdef EFR32_GSDK_PRESENT
    if (g_tx_in_flight) {
        return clamp_tx_power_dbm(g_active_channel, power_dbm);
    }
    (void)apply_tx_power_if_needed(g_active_channel);
    return (g_active_power_dbm != INT8_MIN)
        ? g_active_power_dbm
        : clamp_tx_power_dbm(g_active_channel, power_dbm);
#else
    return power_dbm;
#endif
}

static void cb_set_pan_id(void *ctx, uint16_t pan_id)
{
    (void)ctx;
    if (!g_radio_initialized) {
        return;
    }
    g_pan_id = pan_id;
#ifdef EFR32_GSDK_PRESENT
    (void)RAIL_IEEE802154_SetPanId(g_rail_handle, pan_id, 0u);
#endif
}

static void cb_set_short_addr(void *ctx, uint16_t short_addr)
{
    (void)ctx;
    if (!g_radio_initialized) {
        return;
    }
    g_short_addr = short_addr;
#ifdef EFR32_GSDK_PRESENT
    (void)RAIL_IEEE802154_SetShortAddress(g_rail_handle, short_addr, 0u);
#endif
}

static void cb_set_ext_addr(void *ctx, uint64_t ext_addr)
{
    (void)ctx;
    if (!g_radio_initialized) {
        return;
    }
    g_ext_addr = ext_addr;
#ifdef EFR32_GSDK_PRESENT
    uint8_t le_bytes[8];
    for (uint8_t i = 0u; i < 8u; i++) {
        le_bytes[i] = (uint8_t)((ext_addr >> (8u * i)) & 0xFFu);
    }
    (void)RAIL_IEEE802154_SetLongAddress(g_rail_handle, le_bytes, 0u);
#endif
}

static void cb_src_match_enable(void *ctx, bool enabled)
{
    (void)ctx;
    g_src_match_enabled = enabled;
}

static void cb_src_match_short(void *ctx, uint16_t short_addr, bool add)
{
    (void)ctx;
#ifdef EFR32_GSDK_PRESENT
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_CRITICAL();
#endif
    if (add) {
        if (!src_match_has_short(short_addr)) {
            if (g_src_short_count < RAIL_DRV_SRC_MATCH_SHORT_CAP) {
                g_src_short[g_src_short_count++] = short_addr;
            }
        }
    } else {
        for (uint8_t i = 0u; i < g_src_short_count; i++) {
            if (g_src_short[i] == short_addr) {
                g_src_short[i] = g_src_short[g_src_short_count - 1u];
                g_src_short_count--;
                break;
            }
        }
    }
#ifdef EFR32_GSDK_PRESENT
    CORE_EXIT_CRITICAL();
#endif
}

static void cb_src_match_ext(void *ctx, uint64_t ext_addr, bool add)
{
    (void)ctx;
#ifdef EFR32_GSDK_PRESENT
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_CRITICAL();
#endif
    if (add) {
        if (!src_match_has_ext(ext_addr)) {
            if (g_src_ext_count < RAIL_DRV_SRC_MATCH_EXT_CAP) {
                g_src_ext[g_src_ext_count++] = ext_addr;
            }
        }
    } else {
        for (uint8_t i = 0u; i < g_src_ext_count; i++) {
            if (g_src_ext[i] == ext_addr) {
                g_src_ext[i] = g_src_ext[g_src_ext_count - 1u];
                g_src_ext_count--;
                break;
            }
        }
    }
#ifdef EFR32_GSDK_PRESENT
    CORE_EXIT_CRITICAL();
#endif
}

static void cb_src_match_clear(void *ctx)
{
    (void)ctx;
#ifdef EFR32_GSDK_PRESENT
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_CRITICAL();
#endif
    g_src_short_count = 0u;
    g_src_ext_count = 0u;
#ifdef EFR32_GSDK_PRESENT
    CORE_EXIT_CRITICAL();
#endif
}

static uint8_t next_scan_channel(uint32_t mask, uint8_t start_ch)
{
    for (uint8_t ch = start_ch; ch <= 26u; ch++) {
        if ((mask & (1UL << ch)) != 0u) {
            return ch;
        }
    }
    return 27u;
}

static void cb_start_energy_scan(void *ctx, uint32_t channel_mask, uint16_t duration_ms)
{
    (void)ctx;
    uint32_t mask = channel_mask & RAIL_DRV_VALID_CH_MASK;
    if (!g_radio_initialized || mask == 0u) {
        return;
    }
    uint32_t dur_us = (uint32_t)duration_ms * 1000u;
    if (dur_us < RAIL_DRV_ED_MIN_DURATION_US) {
        dur_us = RAIL_DRV_ED_MIN_DURATION_US;
    } else if (dur_us > RAIL_DRV_ED_MAX_DURATION_US) {
        dur_us = RAIL_DRV_ED_MAX_DURATION_US;
    }

#ifdef EFR32_GSDK_PRESENT
    if (g_ed_sample_started && !g_tx_in_flight && g_rail_handle != NULL) {
        RAIL_Idle(g_rail_handle, RAIL_IDLE_ABORT, true);
    }
#endif
    g_ed_mask = mask;
    g_ed_duration_us = dur_us;
    g_ed_cur_channel = next_scan_channel(mask, 11u);
    g_ed_sample_started = false;
    g_ed_rssi_ready = false;
    g_ed_active = true;
}

static void cb_stop_energy_scan(void *ctx)
{
    (void)ctx;
#ifdef EFR32_GSDK_PRESENT
    if (g_radio_initialized && g_ed_sample_started && !g_tx_in_flight && g_rail_handle != NULL) {
        RAIL_Idle(g_rail_handle, RAIL_IDLE_ABORT, true);
    }
#endif
    g_ed_active = false;
    g_ed_sample_started = false;
    g_ed_rssi_ready = false;
#ifdef EFR32_GSDK_PRESENT
    if (g_radio_initialized && g_radio_enabled && !g_tx_in_flight) {
        (void)apply_tx_power_if_needed(g_active_channel);
        rail_start_rx_checked(g_active_channel);
    }
#endif
}

static void cb_reset(void *ctx)
{
    (void)ctx;
#ifdef EFR32_GSDK_PRESENT
    if (g_rail_handle != NULL) {
        RAIL_Idle(g_rail_handle, RAIL_IDLE_ABORT, true);
        RAIL_ResetFifo(g_rail_handle, true, true);
    }
    CORE_DECLARE_IRQ_STATE;
    CORE_ENTER_CRITICAL();
#endif
    g_ed_active = false;
    g_ed_sample_started = false;
    g_ed_rssi_ready = false;
    g_tx_in_flight = false;
    g_tx_ack_retries_left = 0u;
    g_tx_cca_retries_left = 0u;
    g_tx_retry_pending = false;
    g_tx_retry_not_before_us = 0ULL;
    g_tx_done_pending = false;
    g_rx_head = 0u;
    g_rx_tail = 0u;
    g_rx_fifo_overflow_reset = false;
    g_rx_reset_gen++;
#ifdef EFR32_GSDK_PRESENT
    CORE_EXIT_CRITICAL();
#endif
    cb_src_match_clear(NULL);
#ifdef EFR32_GSDK_PRESENT
    if (g_rail_handle != NULL && g_radio_enabled) {
        (void)apply_tx_power_if_needed(g_active_channel);
        rail_start_rx_checked(g_active_channel);
    }
#endif
}

zigbee_ncp_radio_vtable_t rail_driver_vtable(void)
{
    zigbee_ncp_radio_vtable_t vt;
    vt.ctx = NULL;
    vt.tx_psdu = &cb_tx_psdu;
    vt.set_enabled = &cb_set_enabled;
    vt.set_channel = &cb_set_channel;
    vt.set_tx_power = &cb_set_tx_power;
    vt.set_pan_id = &cb_set_pan_id;
    vt.set_short_addr = &cb_set_short_addr;
    vt.set_ext_addr = &cb_set_ext_addr;
    vt.src_match_enable = &cb_src_match_enable;
    vt.src_match_short = &cb_src_match_short;
    vt.src_match_ext = &cb_src_match_ext;
    vt.src_match_clear = &cb_src_match_clear;
    vt.start_energy_scan = &cb_start_energy_scan;
    vt.stop_energy_scan = &cb_stop_energy_scan;
    vt.reset = &cb_reset;
    return vt;
}

ZIGBEE_RAMFUNC void rail_driver_poll(ZigbeeNcpHandle *ncp, uint64_t now_us)
{
    if (!g_radio_initialized) {
        return;
    }

    /* 1. Service pending HW ACK/CCA retry and TX watchdog from thread mode. */
#ifdef EFR32_GSDK_PRESENT
    if (g_tx_in_flight && g_tx_retry_pending) {
        CORE_DECLARE_IRQ_STATE;
        CORE_ENTER_CRITICAL();
        bool do_retry = g_tx_in_flight && g_tx_retry_pending && (now_us >= g_tx_retry_not_before_us);
        if (do_retry) {
            g_tx_retry_pending = false;
            g_rail_last_activity_us = now_us;
            if (!g_radio_enabled) {
                g_tx_in_flight = false;
                g_tx_retry_not_before_us = 0ULL;
                g_tx_done_token = g_tx_token;
                g_tx_done_status = RAIL_DRV_TX_STATUS_DROPPED;
                g_tx_done_pending = true;
            } else if (start_rail_csma_tx() != 0) {
                /* Transient radio busy (e.g. incoming RX or outgoing HW Imm-Ack):
                 * defer by 500 us instead of spinning in a critical section. */
                g_tx_retry_not_before_us = now_us + RAIL_DRV_TX_BUSY_DEFER_US;
                g_tx_retry_pending = true;
            }
        }
        CORE_EXIT_CRITICAL();
    }
    if (g_tx_in_flight && now_us > g_tx_started_us
        && (now_us - g_tx_started_us) > RAIL_DRV_TX_WATCHDOG_US) {
        CORE_DECLARE_IRQ_STATE;
        CORE_ENTER_CRITICAL();
        if (g_tx_in_flight) {
            (void)RAIL_StopTx(g_rail_handle, RAIL_STOP_MODE_ACTIVE);
            (void)RAIL_StopTx(g_rail_handle, RAIL_STOP_MODE_PENDING);
            RAIL_ResetFifo(g_rail_handle, true, false);
            g_tx_in_flight = false;
            g_tx_retry_pending = false;
            g_tx_retry_not_before_us = 0ULL;
            g_tx_done_token = g_tx_token;
            g_tx_done_status = RAIL_DRV_TX_STATUS_DROPPED;
            g_tx_done_pending = true;
        }
        CORE_EXIT_CRITICAL();
    }
#endif

    /* 2. Deliver latched TX completion to Rust NCP. */
    if (g_tx_done_pending) {
        uint8_t tok = g_tx_done_token;
        uint8_t st = g_tx_done_status;
        rail_mem_barrier();
        g_tx_done_pending = false;
        g_rail_last_activity_us = now_us;
#ifdef EFR32_GSDK_PRESENT
        if (g_radio_enabled && !g_ed_active
            && (g_tx_channel != g_active_channel
                || (st != RAIL_DRV_TX_STATUS_OK
                    && (RAIL_GetRadioState(g_rail_handle) & RAIL_RF_STATE_RX) == 0u))) {
            (void)apply_tx_power_if_needed(g_active_channel);
            rail_start_rx_checked(g_active_channel);
        }
#endif
        if (ncp != NULL) {
            zigbee_ncp_on_radio_tx_done(ncp, tok, st, now_us);
        }
    }

    /* 3. Drain SPSC RX ring buffer to Rust NCP (zero ISR re-entrancy, zero-copy). */
    for (uint8_t n = 0u; n < RAIL_DRV_RX_RING_SLOTS; n++) {
        uint32_t tail = g_rx_tail;
        if (tail == g_rx_head) {
            break;
        }
        uint32_t gen = g_rx_reset_gen;
        rail_mem_barrier();
        const rail_rx_slot_t *slot = &g_rx_ring[tail];
        g_rail_last_activity_us = now_us;

        if (ncp != NULL) {
            zigbee_ncp_feed_raw_frame(
                ncp,
                slot->psdu,
                slot->len,
                slot->rssi_dbm,
                slot->lqi,
                now_us);
        }
        rail_mem_barrier();
        if (g_rx_reset_gen != gen) {
            break;
        }
        g_rx_tail = (tail + 1u) & RAIL_DRV_RX_RING_MASK;
    }

#ifdef EFR32_GSDK_PRESENT
    /* 3b. Recover RAIL RX FIFO after overflow so RX never wedges suspended. */
    if (g_rx_fifo_overflow_reset && !g_tx_in_flight && !g_ed_active) {
        CORE_DECLARE_IRQ_STATE;
        CORE_ENTER_CRITICAL();
        bool do_rx_reset = g_rx_fifo_overflow_reset;
        g_rx_fifo_overflow_reset = false;
        CORE_EXIT_CRITICAL();
        if (do_rx_reset) {
            RAIL_ResetFifo(g_rail_handle, false, true);
            if (g_radio_enabled) {
                (void)apply_tx_power_if_needed(g_active_channel);
                rail_start_rx_checked(g_active_channel);
            }
        }
    }
#endif

    /* 4. Advance non-blocking Energy Detection scan when no TX is active. */
    if (g_ed_active && !g_tx_in_flight) {
        if (g_ed_cur_channel > 26u) {
            g_ed_active = false;
            g_ed_sample_started = false;
#ifdef EFR32_GSDK_PRESENT
            if (g_radio_enabled) {
                (void)apply_tx_power_if_needed(g_active_channel);
                rail_start_rx_checked(g_active_channel);
            }
#endif
        } else if (!g_ed_sample_started) {
#ifdef EFR32_GSDK_PRESENT
            RAIL_Idle(g_rail_handle, RAIL_IDLE_ABORT, true);
            g_ed_rssi_ready = false;
            if (RAIL_StartAverageRssi(g_rail_handle, g_ed_cur_channel, g_ed_duration_us, NULL)
                == RAIL_STATUS_NO_ERROR) {
                g_ed_sample_started = true;
                g_ed_sample_started_us = now_us;
            } else {
                uint8_t ch = g_ed_cur_channel;
                uint8_t next_ch = next_scan_channel(g_ed_mask, (uint8_t)(ch + 1u));
                bool complete = (next_ch > 26u);
                g_ed_cur_channel = next_ch;
                if (complete) {
                    g_ed_active = false;
                    if (g_radio_enabled) {
                        (void)apply_tx_power_if_needed(g_active_channel);
                        rail_start_rx_checked(g_active_channel);
                    }
                }
                if (ncp != NULL) {
                    zigbee_ncp_on_energy_scan_result(ncp, ch, -95, complete, now_us);
                }
            }
#else
            g_ed_sample_started = true;
            g_ed_sample_started_us = now_us;
            g_ed_rssi_ready = true;
#endif
        } else if (g_ed_rssi_ready) {
            int8_t rssi_dbm = -95;
#ifdef EFR32_GSDK_PRESENT
            int16_t qdbm = RAIL_GetAverageRssi(g_rail_handle);
            if (qdbm != RAIL_RSSI_INVALID) {
                int16_t dbm = (int16_t)(qdbm / 4);
                if (dbm < -128) {
                    dbm = -128;
                } else if (dbm > 127) {
                    dbm = 127;
                }
                rssi_dbm = (int8_t)dbm;
            }
#endif
            uint8_t ch = g_ed_cur_channel;
            uint8_t next_ch = next_scan_channel(g_ed_mask, (uint8_t)(ch + 1u));
            bool complete = (next_ch > 26u);
            g_ed_cur_channel = next_ch;
            g_ed_sample_started = false;
            g_ed_rssi_ready = false;
            if (complete) {
                g_ed_active = false;
#ifdef EFR32_GSDK_PRESENT
                if (g_radio_enabled) {
                    (void)apply_tx_power_if_needed(g_active_channel);
                    rail_start_rx_checked(g_active_channel);
                }
#endif
            }
            if (ncp != NULL) {
                zigbee_ncp_on_energy_scan_result(ncp, ch, rssi_dbm, complete, now_us);
            }
        } else if (now_us > g_ed_sample_started_us
                   && (now_us - g_ed_sample_started_us)
                       > ((uint64_t)g_ed_duration_us + 250000ULL)) {
            /* Watchdog: never let a lost RSSI_AVERAGE_DONE event wedge the radio. */
#ifdef EFR32_GSDK_PRESENT
            if (g_rail_handle != NULL) {
                RAIL_Idle(g_rail_handle, RAIL_IDLE_ABORT, true);
            }
#endif
            uint8_t ch = g_ed_cur_channel;
            uint8_t next_ch = next_scan_channel(g_ed_mask, (uint8_t)(ch + 1u));
            bool complete = (next_ch > 26u);
            g_ed_cur_channel = next_ch;
            g_ed_sample_started = false;
            g_ed_rssi_ready = false;
            if (complete) {
                g_ed_active = false;
#ifdef EFR32_GSDK_PRESENT
                if (g_radio_enabled) {
                    (void)apply_tx_power_if_needed(g_active_channel);
                    rail_start_rx_checked(g_active_channel);
                }
#endif
            }
            if (ncp != NULL) {
                zigbee_ncp_on_energy_scan_result(ncp, ch, -95, complete, now_us);
            }
        }
    }

    /* 5. Ensure channel TX power cap is active whenever idle/RX, and service
     *    deferred RF calibration when completely idle. */
#ifdef EFR32_GSDK_PRESENT
    if (g_radio_enabled && !g_ed_active && !g_tx_in_flight) {
        (void)apply_tx_power_if_needed(g_active_channel);
    }
    if (g_cal_needed && rail_driver_is_idle()) {
        RAIL_Idle(g_rail_handle, RAIL_IDLE, true);
        if (RAIL_Calibrate(g_rail_handle, NULL, RAIL_CAL_ALL_PENDING) == RAIL_STATUS_NO_ERROR) {
            g_cal_needed = false;
        }
        if (g_radio_enabled) {
            (void)apply_tx_power_if_needed(g_active_channel);
            rail_start_rx_checked(g_active_channel);
        }
    }
#endif
}

bool rail_driver_is_idle(void)
{
    return !g_tx_in_flight
        && !g_tx_done_pending
        && !g_ed_active
        && !g_rx_fifo_overflow_reset
        && (g_rx_head == g_rx_tail);
}

uint64_t rail_driver_last_activity_us(void)
{
    return g_rail_last_activity_us;
}

uint16_t rail_driver_get_entropy(uint8_t *out, uint16_t len)
{
    if (out == NULL || len == 0u) {
        return 0u;
    }
#ifdef EFR32_GSDK_PRESENT
    if (g_rail_handle != NULL) {
        return RAIL_GetRadioEntropy(g_rail_handle, out, len);
    }
#endif
    return 0u;
}
