/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/**
 * @file main.c
 * @brief Bare-metal entry point (`sl_main` `app_init` / `app_process_action`)
 *        for the EFR32MG21 (ZBT-1) and EFR32MG24 (ZBT-2) direct-RAIL Rust
 *        `zigbee-ncp` firmware.
 *
 * Anti-bricking guardrails (mandatory for ZBT-1, which has no hardware
 * bootloader entry pin):
 * 1. Retained `.noinit` RAM boot-crash counter (`magic = 0x5A425431`):
 *    incremented at earliest boot before NVM3/RAIL/Rust initialization and
 *    cleared only after 10 seconds of healthy main-loop operation. Three
 *    consecutive crashes immediately invoke `bootloader_rebootAndInstall()`.
 * 2. `zigbee_efr32_panic_trap()` and `HardFault_Handler()` record the crash
 *    and reboot (or enter Gecko Bootloader directly once `crash_count >= 3`).
 * 3. In-band software bootloader trigger uses a ZNP frame-boundary state
 *    machine (SOF=0xFE -> LEN -> CMD0 -> CMD1 -> PAYLOAD -> FCS) that ONLY
 *    invokes `bootloader_rebootAndInstall()` on a genuine, FCS-verified ZNP
 *    `SYS_RESET_REQ` with `Type = 0x02` (`FE 01 41 00 02 42`).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef EFR32_GSDK_PRESENT
#if defined(__has_include)
#if __has_include("sl_component_catalog.h")
#include "sl_component_catalog.h"
#endif
#else
#include "sl_component_catalog.h"
#endif
#include "btl_interface.h"
#include "em_device.h"
#include "sl_iostream.h"
#include "sl_iostream_handles.h"
#include "sl_iostream_uart.h"
#include "sl_se_manager.h"
#include "sl_se_manager_entropy.h"
#if defined(SL_CATALOG_IOSTREAM_EUSART_PRESENT)
#include "sl_iostream_eusart_vcom_config.h"
#elif defined(SL_CATALOG_IOSTREAM_USART_PRESENT)
#include "sl_iostream_usart_vcom_config.h"
#else
#error "No IOSTREAM USART/EUSART VCOM peripheral configured"
#endif
#endif

#include "nvm3_store.h"
#include "radioaes_hw.h"
#include "rail_driver.h"
#include "zigbee_ncp_ffi.h"

#if defined(EFR32_GSDK_PRESENT) && (defined(__arm__) || defined(__thumb__)) \
    && (defined(BOARD_ZBT2_MG24) || defined(ZIGBEE_NCP_TARGET_MG24) \
        || defined(EFR32MG24A420F1536IM40) || defined(_SILICON_LABS_32B_SERIES_2_CONFIG_4))
#define ZIGBEE_RAMFUNC __attribute__((section("text_application_ram"), noinline))
#else
#define ZIGBEE_RAMFUNC
#endif

/* Anti-bricking boot-crash guard in retained `.noinit` SRAM. */
#define ZIGBEE_BOOT_GUARD_MAGIC       0x5A425431u /* "ZBT1" */
#define ZIGBEE_BOOT_GUARD_MAX_CRASHES 3u
#define ZIGBEE_BOOT_HEALTHY_UPTIME_US 10000000ULL /* 10 s healthy uptime */

typedef struct {
    uint32_t magic;
    uint32_t crash_count;
    uint32_t last_reset_cause;
} zigbee_boot_guard_t;

static zigbee_boot_guard_t g_boot_guard __attribute__((section(".noinit")));

/* Target-sized bounded-wait ZNP TX ring buffer (power of 2). */
#if defined(BOARD_ZBT2_MG24) || defined(ZIGBEE_NCP_TARGET_MG24) \
    || defined(EFR32MG24A420F1536IM40) || defined(_SILICON_LABS_32B_SERIES_2_CONFIG_4)
#define ZIGBEE_UART_TX_RING_BYTES 4096u
#elif defined(BOARD_ZBT1_MG21) || defined(EFR32MG21A020F512IM32) \
    || defined(_SILICON_LABS_32B_SERIES_2_CONFIG_1)
#define ZIGBEE_UART_TX_RING_BYTES 1024u
#else
#define ZIGBEE_UART_TX_RING_BYTES 2048u
#endif
#define ZIGBEE_UART_TX_RING_MASK    (ZIGBEE_UART_TX_RING_BYTES - 1u)
#define ZIGBEE_UART_RX_CHUNK_BYTES  128u
#define ZIGBEE_UART_RX_MAX_PER_TICK 512u
#define ZIGBEE_UART_TX_MAX_PER_TICK 512u
#define ZIGBEE_NCP_TICK_INTERVAL_US 1000ULL
#define ZIGBEE_NVM3_REPACK_QUIET_US 500000ULL
#define ZIGBEE_NVM3_REPACK_MAX_DEFER_US 30000000ULL
#define ZIGBEE_WDOG_FEED_INTERVAL_US 250000ULL
#define ZIGBEE_BTL_SNIFF_IDLE_TIMEOUT_US 100000ULL

static uint8_t g_znp_tx_ring[ZIGBEE_UART_TX_RING_BYTES];
static uint32_t g_znp_tx_head = 0u;
static uint32_t g_znp_tx_tail = 0u;
static uint32_t g_znp_tx_drops = 0u;
#ifdef EFR32_GSDK_PRESENT
static uint8_t g_uart_rx_buf[ZIGBEE_UART_RX_CHUNK_BYTES];
static uint64_t g_btl_last_rx_us = 0ULL;
#endif

static ZigbeeNcpHandle *g_ncp = NULL;
static uint64_t g_boot_start_us = 0ULL;
static uint64_t g_last_wdog_feed_us = 0ULL;
static uint64_t g_last_ncp_tick_us = 0ULL;
static uint64_t g_last_activity_us = 0ULL;
static uint64_t g_repack_needed_since_us = 0ULL;
static bool g_boot_marked_healthy = false;
static bool g_early_boot_checked = false;

/* ZNP frame-boundary state machine for in-band software bootloader trigger. */
typedef enum {
    ZNP_SNIFF_SOF = 0,
    ZNP_SNIFF_LEN,
    ZNP_SNIFF_CMD0,
    ZNP_SNIFF_CMD1,
    ZNP_SNIFF_PAYLOAD,
    ZNP_SNIFF_FCS,
} znp_btl_sniff_state_t;

static znp_btl_sniff_state_t g_btl_state = ZNP_SNIFF_SOF;
static uint8_t g_btl_len = 0u;
static uint8_t g_btl_pos = 0u;
static uint8_t g_btl_cmd0 = 0u;
static uint8_t g_btl_cmd1 = 0u;
static uint8_t g_btl_first_byte = 0u;
static uint8_t g_btl_fcs = 0u;

__attribute__((noreturn)) static void enter_gecko_bootloader(void)
{
#ifdef EFR32_GSDK_PRESENT
    __disable_irq();
    g_boot_guard.magic = ZIGBEE_BOOT_GUARD_MAGIC;
    g_boot_guard.crash_count = 0u;
    bootloader_rebootAndInstall();
#else
    g_boot_guard.magic = ZIGBEE_BOOT_GUARD_MAGIC;
    g_boot_guard.crash_count = 0u;
#endif
    for (;;) {
    }
}

__attribute__((noreturn)) void zigbee_efr32_panic_trap(void)
{
#ifdef EFR32_GSDK_PRESENT
    __disable_irq();
#endif
    if (g_boot_guard.magic != ZIGBEE_BOOT_GUARD_MAGIC) {
        g_boot_guard.magic = ZIGBEE_BOOT_GUARD_MAGIC;
        g_boot_guard.crash_count = 1u;
    } else if (!g_early_boot_checked) {
        g_boot_guard.crash_count++;
    }
    if (g_boot_guard.crash_count >= ZIGBEE_BOOT_GUARD_MAX_CRASHES) {
        enter_gecko_bootloader();
    }
#ifdef EFR32_GSDK_PRESENT
    NVIC_SystemReset();
#endif
    for (;;) {
    }
}

#ifdef EFR32_GSDK_PRESENT
#if defined(__ARM_ARCH)
extern uint32_t __StackTop;
__attribute__((naked)) void HardFault_Handler(void)
{
    __asm volatile(
        "ldr r0, =__StackTop\n"
        "msr msp, r0\n"
        "b zigbee_efr32_panic_trap\n"
    );
}
#else
void HardFault_Handler(void)
{
    zigbee_efr32_panic_trap();
}
#endif
#endif

static void boot_guard_early_check(void)
{
    uint32_t rst_cause = 0u;
#ifdef EFR32_GSDK_PRESENT
    rst_cause = EMU->RSTCAUSE;
    EMU->CMD = EMU_CMD_RSTCAUSECLR;
#endif

    bool is_cold_por = false;
#ifdef EFR32_GSDK_PRESENT
    is_cold_por = ((rst_cause & EMU_RSTCAUSE_POR) != 0u);
#endif

    if (g_boot_guard.magic != ZIGBEE_BOOT_GUARD_MAGIC || is_cold_por) {
        g_boot_guard.magic = ZIGBEE_BOOT_GUARD_MAGIC;
        g_boot_guard.crash_count = 1u;
    } else {
        g_boot_guard.crash_count++;
    }
    g_boot_guard.last_reset_cause = rst_cause;

    if (g_boot_guard.crash_count >= ZIGBEE_BOOT_GUARD_MAX_CRASHES) {
        enter_gecko_bootloader();
    }
}

static void wdog0_init_4s(void)
{
#ifdef EFR32_GSDK_PRESENT
#ifdef CMU_CLKEN0_WDOG0
    CMU->CLKEN0_SET = CMU_CLKEN0_WDOG0;
#endif
    if ((WDOG0->STATUS & _WDOG_STATUS_LOCK_MASK) == WDOG_STATUS_LOCK_LOCKED) {
        return;
    }
    if ((WDOG0->EN & WDOG_EN_EN) != 0u) {
        while (WDOG0->SYNCBUSY != 0u) {
        }
        WDOG0->EN_CLR = WDOG_EN_EN;
        while (WDOG0->SYNCBUSY != 0u) {
        }
#ifdef WDOG_EN_DISABLING
        while ((WDOG0->EN & WDOG_EN_DISABLING) != 0u) {
        }
#endif
    }

    CMU->WDOG0CLKCTRL = CMU_WDOG0CLKCTRL_CLKSEL_ULFRCO;

    /* ~4.10 s timeout (4097 cycles on 1 kHz ULFRCO), reset enabled, run in EM1. */
#ifdef WDOG_CFG_EM1RUN_ENABLE
    WDOG0->CFG = WDOG_CFG_PERSEL_SEL9 | WDOG_CFG_EM1RUN_ENABLE;
#else
    WDOG0->CFG = WDOG_CFG_PERSEL_SEL9;
#endif
    WDOG0->EN_SET = WDOG_EN_EN;
    while (WDOG0->SYNCBUSY != 0u) {
    }
    WDOG0->CMD = WDOG_CMD_CLEAR;
#endif
}

static void boot_guard_init_once(void)
{
    if (g_early_boot_checked) {
        return;
    }
    g_early_boot_checked = true;
    boot_guard_early_check();
}

#ifdef EFR32_GSDK_PRESENT
__attribute__((constructor(101))) static void zigbee_efr32_early_boot_guard(void)
{
    boot_guard_init_once();
    wdog0_init_4s();
}
#endif

static void wdog0_feed_now(uint64_t now_us)
{
#ifdef EFR32_GSDK_PRESENT
    if ((WDOG0->EN & WDOG_EN_EN) != 0u
        && (WDOG0->SYNCBUSY & WDOG_SYNCBUSY_CMD) == 0u) {
        WDOG0->CMD = WDOG_CMD_CLEAR;
    }
#endif
    g_last_wdog_feed_us = now_us;
}

static void wdog0_feed(uint64_t now_us)
{
    if ((now_us - g_last_wdog_feed_us) < ZIGBEE_WDOG_FEED_INTERVAL_US) {
        return;
    }
#ifdef EFR32_GSDK_PRESENT
    if ((WDOG0->EN & WDOG_EN_EN) != 0u
        && (WDOG0->SYNCBUSY & WDOG_SYNCBUSY_CMD) == 0u) {
        WDOG0->CMD = WDOG_CMD_CLEAR;
        g_last_wdog_feed_us = now_us;
    }
#else
    g_last_wdog_feed_us = now_us;
#endif
}

static ZIGBEE_RAMFUNC size_t drain_uart_tx_bounded(void)
{
    size_t sent = 0u;
    while (g_znp_tx_tail != g_znp_tx_head && sent < ZIGBEE_UART_TX_MAX_PER_TICK) {
#ifdef EFR32_GSDK_PRESENT
#if defined(SL_CATALOG_IOSTREAM_EUSART_PRESENT)
        EUSART_TypeDef *eusart = SL_IOSTREAM_EUSART_VCOM_PERIPHERAL;
        if ((eusart->STATUS & EUSART_STATUS_TXFL) == 0u) {
            break;
        }
        eusart->TXDATA = (uint32_t)g_znp_tx_ring[g_znp_tx_tail];
#elif defined(SL_CATALOG_IOSTREAM_USART_PRESENT)
        USART_TypeDef *usart = SL_IOSTREAM_USART_VCOM_PERIPHERAL;
        if ((usart->STATUS & USART_STATUS_TXBL) == 0u) {
            break;
        }
        usart->TXDATA = (uint32_t)g_znp_tx_ring[g_znp_tx_tail];
#else
#error "No IOSTREAM USART/EUSART VCOM peripheral configured"
#endif
#endif
        g_znp_tx_tail = (g_znp_tx_tail + 1u) & ZIGBEE_UART_TX_RING_MASK;
        sent++;
    }
    return sent;
}

static ZIGBEE_RAMFUNC void znp_tx_cb(const uint8_t *data, size_t len, void *ctx)
{
    (void)ctx;
    if (data == NULL || len == 0u) {
        return;
    }
    uint32_t used = (g_znp_tx_head - g_znp_tx_tail) & ZIGBEE_UART_TX_RING_MASK;
    uint32_t free_bytes = ZIGBEE_UART_TX_RING_MASK - used;
    if (len > (size_t)free_bytes) {
        /* Ring full (host port closed/stalled): drop whole frame atomically. */
        g_znp_tx_drops++;
        return;
    }
    for (size_t i = 0u; i < len; i++) {
        g_znp_tx_ring[g_znp_tx_head] = data[i];
        g_znp_tx_head = (g_znp_tx_head + 1u) & ZIGBEE_UART_TX_RING_MASK;
    }
    g_last_activity_us = rail_driver_now_us();
    /* Called strictly from main-loop Rust FFI (never ISR): prime UART TX immediately. */
    (void)drain_uart_tx_bounded();
}

bool zigbee_efr32_sniff_bootloader_trigger(const uint8_t *data, size_t len)
{
    if (data == NULL) {
        return false;
    }
    for (size_t i = 0u; i < len; i++) {
        uint8_t b = data[i];
        switch (g_btl_state) {
        case ZNP_SNIFF_SOF:
            if (b == 0xFEu) {
                g_btl_state = ZNP_SNIFF_LEN;
            }
            break;
        case ZNP_SNIFF_LEN:
            if (b > 250u) {
                g_btl_state = (b == 0xFEu) ? ZNP_SNIFF_LEN : ZNP_SNIFF_SOF;
            } else {
                g_btl_len = b;
                g_btl_pos = 0u;
                g_btl_first_byte = 0u;
                g_btl_fcs = b;
                g_btl_state = ZNP_SNIFF_CMD0;
            }
            break;
        case ZNP_SNIFF_CMD0:
            g_btl_cmd0 = b;
            g_btl_fcs ^= b;
            g_btl_state = ZNP_SNIFF_CMD1;
            break;
        case ZNP_SNIFF_CMD1:
            g_btl_cmd1 = b;
            g_btl_fcs ^= b;
            g_btl_state = (g_btl_len == 0u) ? ZNP_SNIFF_FCS : ZNP_SNIFF_PAYLOAD;
            break;
        case ZNP_SNIFF_PAYLOAD:
            if (g_btl_pos == 0u) {
                g_btl_first_byte = b;
            }
            g_btl_fcs ^= b;
            g_btl_pos++;
            if (g_btl_pos >= g_btl_len) {
                g_btl_state = ZNP_SNIFF_FCS;
            }
            break;
        case ZNP_SNIFF_FCS: {
            bool fcs_ok = (b == g_btl_fcs);
            g_btl_state = (!fcs_ok && b == 0xFEu) ? ZNP_SNIFF_LEN : ZNP_SNIFF_SOF;
            if (fcs_ok && g_btl_len == 0x01u && g_btl_cmd0 == 0x41u
                && g_btl_cmd1 == 0x00u && g_btl_first_byte == 0x02u) {
                return true;
            }
            break;
        }
        default:
            g_btl_state = ZNP_SNIFF_SOF;
            break;
        }
    }
    return false;
}

static uint64_t read_factory_eui64(void)
{
#ifdef EFR32_GSDK_PRESENT
    return ((uint64_t)DEVINFO->EUI64H << 32u) | (uint64_t)DEVINFO->EUI64L;
#else
    return 0x00124B0000000001ULL;
#endif
}

static void collect_hw_tclk_seed(uint8_t seed_out[32], uint64_t eui64)
{
    memset(seed_out, 0, 32u);
    uint16_t got = 0u;
#ifdef EFR32_GSDK_PRESENT
    (void)eui64;
    sl_se_command_context_t se_ctx;
    if (sl_se_init_command_context(&se_ctx) == SL_STATUS_OK) {
        if (sl_se_get_random(&se_ctx, seed_out, 32u) == SL_STATUS_OK) {
            got = 32u;
        }
        (void)sl_se_deinit_command_context(&se_ctx);
    }
#endif
    for (uint8_t attempt = 0u; attempt < 16u && got < 32u; attempt++) {
        uint16_t n = rail_driver_get_entropy(seed_out + got, (uint16_t)(32u - got));
        if (n > (uint16_t)(32u - got)) {
            n = (uint16_t)(32u - got);
        }
        got = (uint16_t)(got + n);
    }
#ifdef EFR32_GSDK_PRESENT
    if (got < 32u) {
        zigbee_hw_secure_zero(seed_out, 32u);
        zigbee_efr32_panic_trap();
    }
#else
    if (got < 32u) {
        /* Host/sim-only fallback when GSDK hardware TRNG is unavailable. */
        uint64_t t = rail_driver_now_us();
        for (size_t i = got; i < 32u; i++) {
            uint8_t mix = (uint8_t)((eui64 >> ((i & 7u) * 8u)) ^ (t >> ((i & 7u) * 8u)));
            seed_out[i] ^= (uint8_t)(mix + (uint8_t)(i * 37u));
        }
    }
#endif
}

void app_init(void)
{
    /* 1. Idempotent anti-bricking boot-crash guard (crash_count incremented once per boot). */
    boot_guard_init_once();

    /* 2. Always (re-)configure 4 s WDOG0 on ULFRCO after sl_main_init() / sl_clock_manager_init(). */
    wdog0_init_4s();

#ifdef EFR32_GSDK_PRESENT
    sl_iostream_uart_set_auto_cr_lf(sl_iostream_uart_vcom_handle, false);
#endif

    g_znp_tx_head = 0u;
    g_znp_tx_tail = 0u;
    g_znp_tx_drops = 0u;
    g_btl_state = ZNP_SNIFF_SOF;
    g_btl_len = 0u;
    g_btl_pos = 0u;
    g_btl_cmd0 = 0u;
    g_btl_cmd1 = 0u;
    g_btl_first_byte = 0u;
    g_btl_fcs = 0u;
#ifdef EFR32_GSDK_PRESENT
    g_btl_last_rx_us = 0ULL;
#endif
    g_boot_marked_healthy = false;

    /* 3. Initialize NVM3 storage and direct-RAIL IEEE 802.15.4 radio. */
    if (nvm3_store_init() != 0) {
        zigbee_efr32_panic_trap();
    }
    if (rail_driver_init() != 0) {
        zigbee_efr32_panic_trap();
    }

    uint64_t now_us = rail_driver_now_us();
    g_boot_start_us = now_us;
    g_last_ncp_tick_us = now_us;
    g_last_activity_us = now_us;
    g_repack_needed_since_us = 0ULL;
    wdog0_feed_now(now_us);

    /* 4. Read factory EUI-64 and hardware TRNG seed, then create Rust NCP. */
    uint64_t eui64 = read_factory_eui64();
    uint8_t tclk_seed[32];
    collect_hw_tclk_seed(tclk_seed, eui64);

    g_ncp = zigbee_ncp_create_direct_radio(
        eui64,
        tclk_seed,
        nvm3_store_vtable(),
        &znp_tx_cb,
        NULL,
        rail_driver_vtable());
    zigbee_hw_secure_zero(tclk_seed, sizeof(tclk_seed));

    if (g_ncp == NULL) {
        zigbee_efr32_panic_trap();
    }
}

ZIGBEE_RAMFUNC void app_process_action(void)
{
    uint64_t now_us = rail_driver_now_us();

    /* 1. Rate-limited WDOG0 feed and 10 s healthy-boot crash counter clear. */
    wdog0_feed(now_us);
    if (!g_boot_marked_healthy && (now_us - g_boot_start_us) >= ZIGBEE_BOOT_HEALTHY_UPTIME_US) {
        g_boot_guard.crash_count = 0u;
        g_boot_marked_healthy = true;
    }

    /* 2. Drain non-blocking UART RX bytes and check in-band bootloader trigger. */
#ifdef EFR32_GSDK_PRESENT
    size_t total_rx = 0u;
    while (total_rx < ZIGBEE_UART_RX_MAX_PER_TICK) {
        size_t bytes_read = 0u;
        if (sl_iostream_read(
                sl_iostream_vcom_handle,
                g_uart_rx_buf,
                sizeof(g_uart_rx_buf),
                &bytes_read) != SL_STATUS_OK
            || bytes_read == 0u) {
            break;
        }
        if (g_btl_state != ZNP_SNIFF_SOF
            && now_us >= g_btl_last_rx_us
            && (now_us - g_btl_last_rx_us) >= ZIGBEE_BTL_SNIFF_IDLE_TIMEOUT_US) {
            g_btl_state = ZNP_SNIFF_SOF;
        }
        g_btl_last_rx_us = now_us;
        if (zigbee_efr32_sniff_bootloader_trigger(g_uart_rx_buf, bytes_read)) {
            enter_gecko_bootloader();
        }
        zigbee_ncp_feed_znp_bytes(g_ncp, g_uart_rx_buf, bytes_read, now_us);
        now_us = rail_driver_now_us();
        g_last_activity_us = now_us;
        total_rx += bytes_read;
        if (bytes_read < sizeof(g_uart_rx_buf)) {
            break;
        }
    }
#endif

    /* 3. Refresh timestamp after UART RX, then drain RAIL SPSC RX ring, TX, ED scan, cal. */
    now_us = rail_driver_now_us();
    rail_driver_poll(g_ncp, now_us);
    {
        uint64_t rail_act = rail_driver_last_activity_us();
        if (rail_act > g_last_activity_us) {
            g_last_activity_us = rail_act;
        }
    }

    /* 4. Rate-limit Rust NCP timer ticks to <= 1 kHz (1 ms interval). */
    if (now_us < g_last_ncp_tick_us
        || (now_us - g_last_ncp_tick_us) >= ZIGBEE_NCP_TICK_INTERVAL_US) {
        g_last_ncp_tick_us = now_us;
        zigbee_ncp_tick(g_ncp, now_us);
    }

    /* 5. Bounded-wait UART TX drain so a stalled host never trips WDOG0. */
    if (drain_uart_tx_bounded() > 0u) {
        g_last_activity_us = now_us;
    }

    /* 6. Defer NVM3 flash repack to idle radio windows with >= 500 ms quiet time,
     *    bounded by a 30 s max-deferral deadline so continuous traffic cannot starve it. */
    bool radio_idle = rail_driver_is_idle();
    if (!radio_idle) {
        g_last_activity_us = now_us;
    }
    bool repack_needed = nvm3_store_repack_needed();
    bool repack_deadline_hit = false;
    if (repack_needed) {
        if (g_repack_needed_since_us == 0ULL) {
            g_repack_needed_since_us = (now_us > 0ULL) ? now_us : 1ULL;
        } else if (now_us >= g_repack_needed_since_us
                   && (now_us - g_repack_needed_since_us) >= ZIGBEE_NVM3_REPACK_MAX_DEFER_US) {
            repack_deadline_hit = true;
        }
    } else {
        g_repack_needed_since_us = 0ULL;
    }
    bool radio_quiet = radio_idle
        && now_us >= g_last_activity_us
        && (now_us - g_last_activity_us) >= ZIGBEE_NVM3_REPACK_QUIET_US;
    if (radio_quiet || (radio_idle && repack_deadline_hit)) {
        nvm3_store_service_repack(true);
        if (!nvm3_store_repack_needed()) {
            g_repack_needed_since_us = 0ULL;
        }
    }
}

#ifdef ZIGBEE_NCP_STANDALONE_MAIN
int main(void)
{
    app_init();
    for (;;) {
        app_process_action();
    }
}
#endif
