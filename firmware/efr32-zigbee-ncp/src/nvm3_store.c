/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/**
 * @file nvm3_store.c
 * @brief Silicon Labs NVM3 storage backend for `zigbee-ncp`.
 *
 * NVM3 object key layout (isolated in `0x40000..0x4FFFF`, zero collision with
 * stock EmberZNet's `0x00000..0x3FFFF` range):
 * - `0x41000 .. 0x41000 + NVM3_STORE_MAX_SLOTS - 1`: inline-keyed NV objects
 *   stored as `[packed_key: uint64_t LE (8 B)][payload: len B]`.
 * - `g_index[]` is rebuilt once in `nvm3_store_init()` via `nvm3_enumObjects()`
 *   + 8-byte `nvm3_readPartialData()`, eliminating 512 B index-page write
 *   amplification on every new key / delete (92%+ flash write reduction).
 * - Legacy `0x40000..` index pages and `0x40100..` unprefixed data objects
 *   from earlier firmware revisions are migrated idempotently to `0x41000..`
 *   on boot (power-loss-safe) and then deleted cleanly.
 *
 * Packed key format: `((uint64_t)sys_id << 32) | ((uint64_t)item_id << 16) | sub_id`.
 * Empty slot sentinel: `UINT64_MAX` (valid packed keys always have bits 63..40 == 0).
 */

#include "nvm3_store.h"
#include "radioaes_hw.h"

#include <limits.h>
#include <string.h>

#ifdef EFR32_GSDK_PRESENT
#include "em_wdog.h"
#include "nvm3.h"
#include "nvm3_default.h"

static inline void nvm3_feed_wdog(void)
{
    WDOGn_Feed(WDOG0);
}

static inline void nvm3_feed_wdog_nonblocking(void)
{
    if ((WDOG0->SYNCBUSY & WDOG_SYNCBUSY_CMD) == 0u) {
        WDOGn_Feed(WDOG0);
    }
}
#else
#ifdef NVM3_SIM_WDOG_HOOK
extern void nvm3_sim_wdog_feed(void);
static inline void nvm3_feed_wdog(void)
{
    nvm3_sim_wdog_feed();
}
#else
static inline void nvm3_feed_wdog(void) {}
#endif
static inline void nvm3_feed_wdog_nonblocking(void)
{
    nvm3_feed_wdog();
}
#endif

#if defined(BOARD_ZBT2_MG24) || defined(ZIGBEE_NCP_TARGET_MG24) \
    || defined(EFR32MG24A420F1536IM40) || defined(_SILICON_LABS_32B_SERIES_2_CONFIG_4)
#define NVM3_STORE_INDEX_PAGES 12u /* 768 slots (6144 B RAM index) on EFR32MG24 */
#else
#define NVM3_STORE_INDEX_PAGES 6u /* 384 slots (3072 B RAM index) on EFR32MG21 ZBT-1 */
#endif

#define NVM3_STORE_ENTRIES_PER_PAGE  64u
#define NVM3_STORE_MAX_SLOTS         (NVM3_STORE_INDEX_PAGES * NVM3_STORE_ENTRIES_PER_PAGE)
#define NVM3_STORE_LEGACY_INDEX_BASE 0x40000u
#define NVM3_STORE_LEGACY_DATA_BASE  0x40100u
#define NVM3_STORE_DATA_BASE_KEY     0x41000u
#define NVM3_STORE_HEADER_BYTES      8u
#define NVM3_STORE_MAX_OBJ_BYTES     2048u
#define NVM3_STORE_MAX_PAYLOAD_BYTES (NVM3_STORE_MAX_OBJ_BYTES - NVM3_STORE_HEADER_BYTES)
#define NVM3_STORE_SLOT_EMPTY        0xFFFFFFFFFFFFFFFFULL
#define NVM3_STORE_DEDUP_MAX_BYTES   512u

/* Sentinel return codes matching `zigbee_ncp_ffi.h` / `FfiNvStore`. */
#define NVM3_FFI_NOT_FOUND           (-1)
#define NVM3_FFI_IO_ERROR            (-2)

static uint64_t g_index[NVM3_STORE_MAX_SLOTS];
#ifdef EFR32_GSDK_PRESENT
static uint8_t g_nvm3_write_buf[NVM3_STORE_MAX_OBJ_BYTES];
#endif
static bool g_nvm3_ready = false;

static inline uint64_t pack_nv_key(uint8_t sys_id, uint16_t item_id, uint16_t sub_id)
{
    return ((uint64_t)sys_id << 32u) | ((uint64_t)item_id << 16u) | (uint64_t)sub_id;
}

#ifdef EFR32_GSDK_PRESENT
static inline void encode_le64(uint8_t out[8], uint64_t v)
{
    for (uint8_t i = 0u; i < 8u; i++) {
        out[i] = (uint8_t)((v >> (8u * i)) & 0xFFu);
    }
}

static inline uint64_t decode_le64(const uint8_t in[8])
{
    uint64_t v = 0ULL;
    for (uint8_t i = 0u; i < 8u; i++) {
        v |= ((uint64_t)in[i]) << (8u * i);
    }
    return v;
}
#endif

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
static int32_t migrate_legacy_index_pages(void)
{
    const size_t expected = NVM3_STORE_ENTRIES_PER_PAGE * sizeof(uint64_t);
    for (uint32_t page = 0u; page < NVM3_STORE_INDEX_PAGES; page++) {
        uint32_t legacy_key = NVM3_STORE_LEGACY_INDEX_BASE + page;
        uint32_t obj_type = 0u;
        size_t obj_len = 0u;
        Ecode_t info_ec = nvm3_getObjectInfo(nvm3_defaultHandle, legacy_key, &obj_type, &obj_len);
        if (info_ec == ECODE_NVM3_ERR_KEY_NOT_FOUND) {
            continue;
        }
        if (info_ec != ECODE_NVM3_OK
            || obj_type != NVM3_OBJECTTYPE_DATA
            || obj_len != expected) {
            return -1;
        }
        uint64_t legacy_entries[NVM3_STORE_ENTRIES_PER_PAGE];
        if (nvm3_readData(nvm3_defaultHandle, legacy_key, legacy_entries, expected) != ECODE_NVM3_OK) {
            return -1;
        }
        for (uint32_t idx = 0u; idx < NVM3_STORE_ENTRIES_PER_PAGE; idx++) {
            uint64_t packed = legacy_entries[idx];
            if (packed == NVM3_STORE_SLOT_EMPTY) {
                continue;
            }
            nvm3_feed_wdog_nonblocking();
            uint32_t slot = (page * NVM3_STORE_ENTRIES_PER_PAGE) + idx;
            uint32_t old_key = NVM3_STORE_LEGACY_DATA_BASE + slot;
            uint32_t new_key = NVM3_STORE_DATA_BASE_KEY + slot;

            uint32_t new_type = 0u;
            size_t new_len = 0u;
            Ecode_t n_ec = nvm3_getObjectInfo(nvm3_defaultHandle, new_key, &new_type, &new_len);
            if (n_ec == ECODE_NVM3_ERR_KEY_NOT_FOUND) {
                uint32_t data_type = 0u;
                size_t data_len = 0u;
                Ecode_t d_ec = nvm3_getObjectInfo(
                    nvm3_defaultHandle, old_key, &data_type, &data_len);
                if (d_ec == ECODE_NVM3_ERR_KEY_NOT_FOUND) {
                    continue;
                }
                if (d_ec != ECODE_NVM3_OK
                    || data_type != NVM3_OBJECTTYPE_DATA
                    || data_len > NVM3_STORE_MAX_PAYLOAD_BYTES) {
                    return -1;
                }
                encode_le64(g_nvm3_write_buf, packed);
                if (data_len > 0u) {
                    if (nvm3_readData(
                            nvm3_defaultHandle,
                            old_key,
                            &g_nvm3_write_buf[NVM3_STORE_HEADER_BYTES],
                            data_len) != ECODE_NVM3_OK) {
                        zigbee_hw_secure_zero(g_nvm3_write_buf, NVM3_STORE_HEADER_BYTES + data_len);
                        return -1;
                    }
                }
                Ecode_t w_ec = nvm3_writeData(
                    nvm3_defaultHandle,
                    new_key,
                    g_nvm3_write_buf,
                    NVM3_STORE_HEADER_BYTES + data_len);
                if (w_ec == ECODE_NVM3_ERR_STORAGE_FULL
                    || (w_ec != ECODE_NVM3_OK && nvm3_repackNeeded(nvm3_defaultHandle))) {
                    nvm3_feed_wdog();
                    (void)nvm3_repack(nvm3_defaultHandle);
                    nvm3_feed_wdog();
                    w_ec = nvm3_writeData(
                        nvm3_defaultHandle,
                        new_key,
                        g_nvm3_write_buf,
                        NVM3_STORE_HEADER_BYTES + data_len);
                }
                zigbee_hw_secure_zero(g_nvm3_write_buf, NVM3_STORE_HEADER_BYTES + data_len);
                if (w_ec != ECODE_NVM3_OK) {
                    return -1;
                }
            } else if (n_ec != ECODE_NVM3_OK
                       || new_type != NVM3_OBJECTTYPE_DATA
                       || new_len < NVM3_STORE_HEADER_BYTES) {
                return -1;
            }

            Ecode_t del_old_ec = nvm3_deleteObject(nvm3_defaultHandle, old_key);
            if (del_old_ec != ECODE_NVM3_OK && del_old_ec != ECODE_NVM3_ERR_KEY_NOT_FOUND) {
                return -1;
            }
        }
        Ecode_t del_idx_ec = nvm3_deleteObject(nvm3_defaultHandle, legacy_key);
        if (del_idx_ec != ECODE_NVM3_OK && del_idx_ec != ECODE_NVM3_ERR_KEY_NOT_FOUND) {
            return -1;
        }
    }
    return 0;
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

    nvm3_feed_wdog();
    if (migrate_legacy_index_pages() != 0) {
        g_nvm3_ready = false;
        return -1;
    }

    for (uint32_t base = 0u; base < NVM3_STORE_MAX_SLOTS; base += NVM3_STORE_ENTRIES_PER_PAGE) {
        nvm3_feed_wdog_nonblocking();
        nvm3_ObjectKey_t keys[NVM3_STORE_ENTRIES_PER_PAGE];
        uint32_t min_key = NVM3_STORE_DATA_BASE_KEY + base;
        uint32_t max_key = min_key + (NVM3_STORE_ENTRIES_PER_PAGE - 1u);
        size_t count = nvm3_enumObjects(
            nvm3_defaultHandle, keys, NVM3_STORE_ENTRIES_PER_PAGE, min_key, max_key);
        for (size_t i = 0u; i < count; i++) {
            uint32_t key = (uint32_t)keys[i];
            if (key < NVM3_STORE_DATA_BASE_KEY) {
                continue;
            }
            uint32_t slot = key - NVM3_STORE_DATA_BASE_KEY;
            if (slot >= NVM3_STORE_MAX_SLOTS) {
                continue;
            }
            uint32_t obj_type = 0u;
            size_t obj_len = 0u;
            Ecode_t info_ec = nvm3_getObjectInfo(nvm3_defaultHandle, key, &obj_type, &obj_len);
            if (info_ec != ECODE_NVM3_OK
                || obj_type != NVM3_OBJECTTYPE_DATA
                || obj_len < NVM3_STORE_HEADER_BYTES) {
                g_nvm3_ready = false;
                return -1;
            }
            uint8_t hdr[NVM3_STORE_HEADER_BYTES];
            if (nvm3_readPartialData(
                    nvm3_defaultHandle, key, hdr, 0u, NVM3_STORE_HEADER_BYTES) != ECODE_NVM3_OK) {
                g_nvm3_ready = false;
                return -1;
            }
            uint64_t packed = decode_le64(hdr);
            if (packed != NVM3_STORE_SLOT_EMPTY) {
                g_index[slot] = packed;
            }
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
    if (ec != ECODE_NVM3_OK
        || obj_type != NVM3_OBJECTTYPE_DATA
        || obj_len < NVM3_STORE_HEADER_BYTES
        || (obj_len - NVM3_STORE_HEADER_BYTES) > (size_t)INT32_MAX) {
        return NVM3_FFI_IO_ERROR;
    }
    return (int32_t)(obj_len - NVM3_STORE_HEADER_BYTES);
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
    if (ec != ECODE_NVM3_OK
        || obj_type != NVM3_OBJECTTYPE_DATA
        || obj_len < NVM3_STORE_HEADER_BYTES
        || (obj_len - NVM3_STORE_HEADER_BYTES) > (size_t)INT32_MAX) {
        return NVM3_FFI_IO_ERROR;
    }
    size_t payload_len = obj_len - NVM3_STORE_HEADER_BYTES;
    if (payload_len > buf_cap) {
        return NVM3_FFI_IO_ERROR;
    }
    if (payload_len == 0u) {
        return 0;
    }
    if (out_buf == NULL) {
        return NVM3_FFI_IO_ERROR;
    }
    ec = nvm3_readPartialData(
        nvm3_defaultHandle, key, out_buf, NVM3_STORE_HEADER_BYTES, payload_len);
    if (ec != ECODE_NVM3_OK) {
        return NVM3_FFI_IO_ERROR;
    }
    return (int32_t)payload_len;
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
    if (!g_nvm3_ready || (len > 0u && data == NULL) || len > NVM3_STORE_MAX_PAYLOAD_BYTES) {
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
    size_t total_len = NVM3_STORE_HEADER_BYTES + len;

    /* Skip flash write if existing object already has identical length and bytes.
     * Compare in 64-byte chunks via nvm3_readPartialData() to keep stack usage
     * bounded on the 7 KiB EFR32MG21 stack. */
    if (!is_new && len <= NVM3_STORE_DEDUP_MAX_BYTES) {
        uint32_t obj_type = 0u;
        size_t obj_len = 0u;
        Ecode_t info_ec = nvm3_getObjectInfo(nvm3_defaultHandle, key, &obj_type, &obj_len);
        if (info_ec == ECODE_NVM3_OK
            && obj_type == NVM3_OBJECTTYPE_DATA
            && obj_len == total_len) {
            if (len == 0u) {
                return 0;
            }
            uint8_t chunk[64];
            bool identical = true;
            for (size_t offset = 0u; offset < len; offset += sizeof(chunk)) {
                size_t to_read = len - offset;
                if (to_read > sizeof(chunk)) {
                    to_read = sizeof(chunk);
                }
                if (nvm3_readPartialData(
                        nvm3_defaultHandle,
                        key,
                        chunk,
                        NVM3_STORE_HEADER_BYTES + offset,
                        to_read) != ECODE_NVM3_OK
                    || memcmp(chunk, data + offset, to_read) != 0) {
                    identical = false;
                    break;
                }
            }
            zigbee_hw_secure_zero(chunk, sizeof(chunk));
            if (identical) {
                return 0;
            }
        }
    }

    encode_le64(g_nvm3_write_buf, packed);
    if (len > 0u) {
        memcpy(&g_nvm3_write_buf[NVM3_STORE_HEADER_BYTES], data, len);
    }

    Ecode_t ec = nvm3_writeData(nvm3_defaultHandle, key, g_nvm3_write_buf, total_len);
    if (ec == ECODE_NVM3_ERR_STORAGE_FULL
        || (ec != ECODE_NVM3_OK && nvm3_repackNeeded(nvm3_defaultHandle))) {
        nvm3_feed_wdog();
        (void)nvm3_repack(nvm3_defaultHandle);
        nvm3_feed_wdog();
        ec = nvm3_writeData(nvm3_defaultHandle, key, g_nvm3_write_buf, total_len);
    }
    zigbee_hw_secure_zero(g_nvm3_write_buf, total_len);
    if (ec != ECODE_NVM3_OK) {
        return -1;
    }

    if (is_new) {
        g_index[(uint32_t)slot] = packed;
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
    Ecode_t ec = nvm3_deleteObject(nvm3_defaultHandle, key);
    if (ec != ECODE_NVM3_OK && ec != ECODE_NVM3_ERR_KEY_NOT_FOUND) {
        return -1;
    }
    g_index[(uint32_t)slot] = NVM3_STORE_SLOT_EMPTY;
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

bool nvm3_store_repack_needed(void)
{
    if (!g_nvm3_ready) {
        return false;
    }
#ifdef EFR32_GSDK_PRESENT
    return nvm3_repackNeeded(nvm3_defaultHandle);
#else
    return false;
#endif
}

void nvm3_store_service_repack(bool radio_is_idle)
{
    if (!g_nvm3_ready || !radio_is_idle) {
        return;
    }
#ifdef EFR32_GSDK_PRESENT
    if (nvm3_repackNeeded(nvm3_defaultHandle)) {
        nvm3_feed_wdog();
        (void)nvm3_repack(nvm3_defaultHandle);
        nvm3_feed_wdog();
    }
#endif
}
