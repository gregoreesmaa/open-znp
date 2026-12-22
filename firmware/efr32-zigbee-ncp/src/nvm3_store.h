/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/**
 * @file nvm3_store.h
 * @brief Silicon Labs NVM3 backend implementing `zigbee_ncp_nv_vtable_t`.
 *
 * Maps ZNP `(sys_id, item_id, sub_id)` tuples deterministically onto NVM3
 * object keys in `0x40000..0x4FFFF`, completely isolated from stock EmberZNet
 * keys (`0x00000..0x3FFFF`). Repacking is deferred to the main loop and only
 * executes when the RAIL radio is idle.
 */

#ifndef ZIGBEE_EFR32_NVM3_STORE_H
#define ZIGBEE_EFR32_NVM3_STORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "zigbee_ncp_ffi.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Initialize `nvm3_defaultHandle`, migrate any legacy `0x40000..` index pages
 * to inline-keyed `0x41000..` objects, and rebuild the RAM key-index table.
 *
 * @return 0 on success, negative error code on failure.
 */
int32_t nvm3_store_init(void);

/**
 * Populate a `zigbee_ncp_nv_vtable_t` wired to this NVM3 backend.
 */
zigbee_ncp_nv_vtable_t nvm3_store_vtable(void);

/**
 * Returns true if the NVM3 backend is ready and `nvm3_repackNeeded()` is set.
 */
bool nvm3_store_repack_needed(void);

/**
 * Perform NVM3 flash repack if `nvm3_repackNeeded(nvm3_defaultHandle)` is true.
 * Must only be called from the main loop when the radio is idle so flash erase
 * latency never stalls an active IEEE 802.15.4 TX or RX frame.
 */
void nvm3_store_service_repack(bool radio_is_idle);

#ifdef __cplusplus
}
#endif

#endif /* ZIGBEE_EFR32_NVM3_STORE_H */
