/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/**
 * @file nvm3_store.c
 * @brief Silicon Labs NVM3 storage backend for `zigbee-ncp`.
 *
 * NVM3 object key layout (isolated in `0x40000..0x4FFFF`, zero collision with
 * stock EmberZNet's `0x00000..0x3FFFF` range):
 * - `0x40000 .. 0x40000 + NVM3_STORE_INDEX_PAGES - 1`: persisted index pages,
 *   each containing 64 `uint64_t` packed keys (`512` bytes per page).
 * - `0x40100 .. 0x40100 + NVM3_STORE_MAX_SLOTS - 1`: raw NV item payloads.
 *
 * Packed key format: `((uint64_t)sys_id << 32) | ((uint64_t)item_id << 16) | sub_id`.
 * Empty slot sentinel: `UINT64_MAX` (valid packed keys always have bits 63..40 == 0).
 */

#include "nvm3_store.h"

#include <limits.h>
#include <string.h>

#ifdef EFR32_GSDK_PRESENT
#include "nvm3.h"
#include "nvm3_default.h"
#endif

#if defined(BOARD_ZBT2_MG24) || defined(ZIGBEE_NCP_TARGET_MG24) \
    || defined(EFR32MG24A420F1536IM40) || defined(_SILICON_LABS_32B_SERIES_2_CONFIG_4)
#define NVM3_STORE_INDEX_PAGES 12u /* 768 slots (6144 B RAM index) on EFR32MG24 */
#else
#define NVM3_STORE_INDEX_PAGES 6u /* 384 slots (3072 B RAM index) on EFR32MG21 ZBT-1 */
#endif

#define NVM3_STORE_ENTRIES_PER_PAGE 64u
#define NVM3_STORE_MAX_SLOTS        (NVM3_STORE_INDEX_PAGES * NVM3_STORE_ENTRIES_PER_PAGE)
#define NVM3_STORE_INDEX_BASE_KEY   0x40000u
#define NVM3_STORE_DATA_BASE_KEY    0x40100u
#define NVM3_STORE_SLOT_EMPTY       0xFFFFFFFFFFFFFFFFULL

/* Sentinel return codes matching `zigbee_ncp_ffi.h` / `FfiNvStore`. */
#define NVM3_FFI_NOT_FOUND          (-1)
#define NVM3_FFI_IO_ERROR           (-2)

static uint64_t g_index[NVM3_STORE_MAX_SLOTS];
static bool g_nvm3_ready = false;

static inline uint64_t pack_nv_key(uint8_t sys_id, uint16_t item_id, uint16_t sub_id)
{
    return ((uint64_t)sys_id << 32u) | ((uint64_t)item_id << 16u) | (uint64_t)sub_id;
}

static int32_t find_slot(uint64_t packed)
{
    for (uint32_t i = 0u; i < NVM3_STORE_MAX_SLOTS; i++) {
        if (g_index[i] == packed) {
            return (int32_t)i;
        }
    }
    return -1;
}

static int32_t find_empty_slot(void)
{
    for (uint32_t i = 0u; i < NVM3_STORE_MAX_SLOTS; i++) {
        if (g_index[i] == NVM3_STORE_SLOT_EMPTY) {
            return (int32_t)i;
        }
    }
    return -1;
}

#ifdef EFR32_GSDK_PRESENT
static int32_t persist_index_page(uint32_t slot)
{
    uint32_t page = slot / NVM3_STORE_ENTRIES_PER_PAGE;
    uint32_t key = NVM3_STORE_INDEX_BASE_KEY + page;
    const uint64_t *page_ptr = &g_index[page * NVM3_STORE_ENTRIES_PER_PAGE];
    size_t page_bytes = NVM3_STORE_ENTRIES_PER_PAGE * sizeof(uint64_t);

    Ecode_t ec = nvm3_writeData(nvm3_defaultHandle, key, page_ptr, page_bytes);
    return (ec == ECODE_NVM3_OK) ? 0 : -1;
}
#endif

int32_t nvm3_store_init(void)
{
    for (uint32_t i = 0u; i < NVM3_STORE_MAX_SLOTS; i++) {
        g_index[i] = NVM3_STORE_SLOT_EMPTY;
    }

#ifdef EFR32_GSDK_PRESENT
    Ecode_t ec = nvm3_initDefault();
    if (ec != ECODE_NVM3_OK) {
        g_nvm3_ready = false;
        return -1;
    }

    for (uint32_t page = 0u; page < NVM3_STORE_INDEX_PAGES; page++) {
        uint32_t key = NVM3_STORE_INDEX_BASE_KEY + page;
        uint32_t obj_type = 0u;
        size_t obj_len = 0u;
        size_t expected = NVM3_STORE_ENTRIES_PER_PAGE * sizeof(uint64_t);
        Ecode_t info_ec = nvm3_getObjectInfo(nvm3_defaultHandle, key, &obj_type, &obj_len);
        if (info_ec == ECODE_NVM3_ERR_KEY_NOT_FOUND) {
            continue;
        }
        if (info_ec != ECODE_NVM3_OK
            || obj_type != NVM3_OBJECTTYPE_DATA
            || obj_len != expected) {
            g_nvm3_ready = false;
            return -1;
        }
        uint64_t *dst = &g_index[page * NVM3_STORE_ENTRIES_PER_PAGE];
        if (nvm3_readData(nvm3_defaultHandle, key, dst, expected) != ECODE_NVM3_OK) {
            g_nvm3_ready = false;
            return -1;
        }
    }
#endif

    g_nvm3_ready = true;
    return 0;
}

static int32_t nvm3_cb_len(void *ctx, uint8_t sys_id, uint16_t item_id, uint16_t sub_id)
{
    (void)ctx;
    if (!g_nvm3_ready) {
        return NVM3_FFI_IO_ERROR;
    }

    int32_t slot = find_slot(pack_nv_key(sys_id, item_id, sub_id));
    if (slot < 0) {
        return NVM3_FFI_NOT_FOUND;
    }

#ifdef EFR32_GSDK_PRESENT
    uint32_t key = NVM3_STORE_DATA_BASE_KEY + (uint32_t)slot;
    uint32_t obj_type = 0u;
    size_t obj_len = 0u;
    Ecode_t ec = nvm3_getObjectInfo(nvm3_defaultHandle, key, &obj_type, &obj_len);
    if (ec == ECODE_NVM3_ERR_KEY_NOT_FOUND) {
        return NVM3_FFI_NOT_FOUND;
    }
    if (ec != ECODE_NVM3_OK || obj_type != NVM3_OBJECTTYPE_DATA || obj_len > (size_t)INT32_MAX) {
        return NVM3_FFI_IO_ERROR;
    }
    return (int32_t)obj_len;
#else
    return NVM3_FFI_NOT_FOUND;
#endif
}

static int32_t nvm3_cb_get(
    void *ctx,
    uint8_t sys_id,
    uint16_t item_id,
    uint16_t sub_id,
    uint8_t *out_buf,
    size_t buf_cap)
{
    (void)ctx;
    if (!g_nvm3_ready) {
        return NVM3_FFI_IO_ERROR;
    }

    int32_t slot = find_slot(pack_nv_key(sys_id, item_id, sub_id));
    if (slot < 0) {
        return NVM3_FFI_NOT_FOUND;
    }

#ifdef EFR32_GSDK_PRESENT
    uint32_t key = NVM3_STORE_DATA_BASE_KEY + (uint32_t)slot;
    uint32_t obj_type = 0u;
    size_t obj_len = 0u;
    Ecode_t ec = nvm3_getObjectInfo(nvm3_defaultHandle, key, &obj_type, &obj_len);
    if (ec == ECODE_NVM3_ERR_KEY_NOT_FOUND) {
        return NVM3_FFI_NOT_FOUND;
    }
    if (ec != ECODE_NVM3_OK || obj_type != NVM3_OBJECTTYPE_DATA || obj_len > (size_t)INT32_MAX) {
        return NVM3_FFI_IO_ERROR;
    }
    if (obj_len > buf_cap) {
        return NVM3_FFI_IO_ERROR;
    }
    if (obj_len == 0u) {
        return 0;
    }
    if (out_buf == NULL) {
        return NVM3_FFI_IO_ERROR;
    }
    ec = nvm3_readData(nvm3_defaultHandle, key, out_buf, obj_len);
    if (ec != ECODE_NVM3_OK) {
        return NVM3_FFI_IO_ERROR;
    }
    return (int32_t)obj_len;
#else
    (void)out_buf;
    (void)buf_cap;
    return NVM3_FFI_NOT_FOUND;
#endif
}

static int32_t nvm3_cb_set(
    void *ctx,
    uint8_t sys_id,
    uint16_t item_id,
    uint16_t sub_id,
    const uint8_t *data,
    size_t len)
{
    (void)ctx;
    if (!g_nvm3_ready || (len > 0u && data == NULL)) {
        return -1;
    }

    uint64_t packed = pack_nv_key(sys_id, item_id, sub_id);
    int32_t slot = find_slot(packed);
    bool is_new = false;
    if (slot < 0) {
        slot = find_empty_slot();
        if (slot < 0) {
            return -1;
        }
        is_new = true;
    }

#ifdef EFR32_GSDK_PRESENT
    uint32_t key = NVM3_STORE_DATA_BASE_KEY + (uint32_t)slot;
    static const uint8_t k_empty_dummy = 0u;
    const void *src = (len > 0u) ? (const void *)data : (const void *)&k_empty_dummy;

    /* Write payload first so a power loss before index commit never leaves a dangling slot. */
    Ecode_t ec = nvm3_writeData(nvm3_defaultHandle, key, src, len);
    if (ec != ECODE_NVM3_OK) {
        return -1;
    }

    if (is_new) {
        g_index[(uint32_t)slot] = packed;
        if (persist_index_page((uint32_t)slot) != 0) {
            g_index[(uint32_t)slot] = NVM3_STORE_SLOT_EMPTY;
            (void)nvm3_deleteObject(nvm3_defaultHandle, key);
            return -1;
        }
    }
    return 0;
#else
    (void)is_new;
    return -1;
#endif
}

static int32_t nvm3_cb_del(void *ctx, uint8_t sys_id, uint16_t item_id, uint16_t sub_id)
{
    (void)ctx;
    if (!g_nvm3_ready) {
        return -1;
    }

    int32_t slot = find_slot(pack_nv_key(sys_id, item_id, sub_id));
    if (slot < 0) {
        return 0;
    }

#ifdef EFR32_GSDK_PRESENT
    uint32_t key = NVM3_STORE_DATA_BASE_KEY + (uint32_t)slot;
    uint64_t prev = g_index[(uint32_t)slot];
    g_index[(uint32_t)slot] = NVM3_STORE_SLOT_EMPTY;
    if (persist_index_page((uint32_t)slot) != 0) {
        g_index[(uint32_t)slot] = prev;
        return -1;
    }

    Ecode_t ec = nvm3_deleteObject(nvm3_defaultHandle, key);
    if (ec != ECODE_NVM3_OK && ec != ECODE_NVM3_ERR_KEY_NOT_FOUND) {
        return -1;
    }
    return (ec == ECODE_NVM3_OK) ? 1 : 0;
#else
    return 0;
#endif
}

zigbee_ncp_nv_vtable_t nvm3_store_vtable(void)
{
    zigbee_ncp_nv_vtable_t vt;
    vt.ctx = NULL;
    vt.get = &nvm3_cb_get;
    vt.set = &nvm3_cb_set;
    vt.del = &nvm3_cb_del;
    vt.len = &nvm3_cb_len;
    return vt;
}

void nvm3_store_service_repack(bool radio_is_idle)
{
    if (!g_nvm3_ready || !radio_is_idle) {
        return;
    }
#ifdef EFR32_GSDK_PRESENT
    if (nvm3_repackNeeded(nvm3_defaultHandle)) {
        (void)nvm3_repack(nvm3_defaultHandle);
    }
#endif
}
