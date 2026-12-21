/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/**
 * @file rail_driver.h
 * @brief Silicon Labs RAIL 2.x IEEE 802.15.4 2.4 GHz direct-radio driver for
 *        EFR32MG21 (ZBT-1) and EFR32MG24 (ZBT-2) bare-metal `zigbee-ncp`.
 *
 * Enforces zero ISR re-entrancy into Rust: RAIL RX callbacks push frames into a
 * lock-free SPSC ring buffer and TX completion callbacks latch a volatile
 * completion slot. The main loop calls `rail_driver_poll()` to drain RX,
 * TX-done, TX retries, ED scans, and RF calibration.
 */

#ifndef ZIGBEE_EFR32_RAIL_DRIVER_H
#define ZIGBEE_EFR32_RAIL_DRIVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "zigbee_ncp_ffi.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Initialize RAIL IEEE 802.15.4 2.4 GHz radio, hardware auto-ACK, address
 * filtering, PA config, and initial RF calibration.
 *
 * @return 0 on success, negative error code on failure.
 */
int32_t rail_driver_init(void);

/**
 * Populate a `zigbee_ncp_radio_vtable_t` wired to this RAIL driver.
 */
zigbee_ncp_radio_vtable_t rail_driver_vtable(void);

/**
 * Main-loop service routine: drains SPSC RX ring, TX completions, HW ACK
 * retries, non-blocking ED scans, and deferred RF calibration.
 */
void rail_driver_poll(ZigbeeNcpHandle *ncp, uint64_t now_us);

/**
 * Returns true when no TX, ED scan, or buffered RX work is active so NVM3
 * flash repack can safely execute without stalling radio timing.
 */
bool rail_driver_is_idle(void);

/**
 * Monotonic 64-bit microsecond timestamp extended from 32-bit `RAIL_GetTime()`.
 */
uint64_t rail_driver_now_us(void);

/**
 * Fill `out[0..len]` with hardware radio entropy (`RAIL_GetRadioEntropy`).
 *
 * @return Number of random bytes written.
 */
uint16_t rail_driver_get_entropy(uint8_t *out, uint16_t len);

/**
 * Gracefully idle the radio before a software reset or bootloader entry.
 */
void rail_driver_prepare_reboot(void);

#ifdef __cplusplus
}
#endif

#endif /* ZIGBEE_EFR32_RAIL_DRIVER_H */
