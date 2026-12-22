/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#ifndef APP_PROPERTIES_CONFIG_H
#define APP_PROPERTIES_CONFIG_H

#include "sl_application_type.h"

#define SL_APPLICATION_SIGNATURE          0
#define SL_APPLICATION_SIGNATURE_LOCATION 0xFFFFFFFF
#define SL_APPLICATION_TYPE               APPLICATION_TYPE
#define SL_APPLICATION_VERSION            1
#define SL_APPLICATION_CAPABILITIES       0

/* Home Assistant Connect ZBT-1 / SkyConnect official product UUID:
 * e9926794-bb2c-4ec8-9f36-d9c6794a81fb */
#define SL_APPLICATION_PRODUCT_ID \
    { 0xE9, 0x92, 0x67, 0x94, 0xBB, 0x2C, 0x4E, 0xC8, \
      0x9F, 0x36, 0xD9, 0xC6, 0x79, 0x4A, 0x81, 0xFB }

#endif /* APP_PROPERTIES_CONFIG_H */
