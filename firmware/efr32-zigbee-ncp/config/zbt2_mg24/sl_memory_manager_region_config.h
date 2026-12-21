/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#ifndef SL_MEMORY_MANAGER_REGION_CONFIG_H
#define SL_MEMORY_MANAGER_REGION_CONFIG_H

#include "sl_component_catalog.h"

/* ZBT-2 MG24 (EFR32MG24, 256 KiB SRAM): 6 KiB main stack. */
#ifndef SL_STACK_SIZE
#define SL_STACK_SIZE 6144
#endif

#endif /* SL_MEMORY_MANAGER_REGION_CONFIG_H */
