# Troubleshooting

Quick, plain-English fixes for the most common issues with `open-znp` on a ZBT-2 stick or with the `zigbee-ncp-host` app.

## Smart-Home & Home Assistant

### 1. Home Assistant grabbed the wrong USB port (ZBT-2 auto-discovery fails)

**Symptom:** Home Assistant pops up an auto-discovered **Connect ZBT-2** ZHA card, and clicking through fails to connect or breaks OpenThread Border Router (OTBR).

**Why:** Home Assistant's auto-discovery matches the ZBT-2's **`if00`** USB port, which belongs to Thread/OTBR. On `open-multipan` firmware, Zigbee lives on **`if02`**.

**Fix:** Ignore or dismiss the auto-discovered card. Add ZHA manually (**Settings → Devices & services → + Add Integration → Zigbee Home Automation → Enter Manually**), choose **`...-if02`**, radio type **ZNP**, baud **`460800`**, and flow control **None** (see [ZHA Setup – Option A: ZBT-2 Direct USB](../examples/zha-setup.md#option-a-zbt-2-direct-usb-recommended)).

### 2. Devices won't join or keep dropping offline (Thread + Zigbee on one stick)

**Symptom:** Pairing fails, devices drop offline randomly, or both Thread and Zigbee feel sluggish on a shared MultiPAN stick.

**Why:** Thread and Zigbee share one radio chip. If they run on different channels, the radio misses packets whenever it is busy on the other channel.

**Fix:** Check your Thread channel in Home Assistant (**Settings → Devices & services → Thread**, e.g. channel `15`), pin Zigbee to that **exact same channel**, and restart:

```yaml
# Home Assistant ZHA (configuration.yaml)
zha:
  zigpy_config:
    network:
      channel: 15
      channels: [15]

# Zigbee2MQTT (configuration.yaml)
advanced:
  channel: 15
```

### 3. Devices stop responding after migrating an existing Zigbee network

**Symptom:** Your coordinator starts with the same network key and PAN ID, but existing devices silently ignore every command.

**Why:** Zigbee 3.0 devices reject messages whose security frame counter is lower than or equal to the last one they saw from your old coordinator.

**Fix:**
- **Recommended:** Restore a standard `coordinator_backup.json` (supported by both ZHA and Zigbee2MQTT), or pick ZHA's **Keep radio network settings** (`reuse_settings`). `open-znp` automatically bumps the saved counters ahead safely.
- **Manual `zigbee-ncp-host` migration (no backup file):** Pass `--init-nwk-fc` and `--init-aps-fc` set safely above your old coordinator's counters (for example, +10,000 higher):
  ```bash
  zigbee-ncp-host --spinel /dev/ttyACM1 --listen 127.0.0.1:6638 --nv-file ./zigbee_ncp_nv.bin --init-nwk-fc 500000 --init-aps-fc 500000
  ```

### 4. Battery sensors won't pair directly to the stick (`PAN_AT_CAPACITY`)

**Symptom:** A new battery-powered sensor or button refuses to pair directly to the coordinator and logs `PAN_AT_CAPACITY` (`0x01`).

**Why:** By design, the coordinator defaults to `max_end_device_children = 0` with `auto_bootstrap_end_device_children = 4`. On a brand-new routerless network (zero router neighbors and zero non-child devices), the coordinator accepts up to 4 direct battery-powered end-device children so you can test or bootstrap without a router. As soon as any mains-powered router joins (or once those 4 bootstrap slots are full), the effective direct-child cap drops to `0` so the shared MultiPAN radio does not juggle sleepy battery polling alongside Thread airtime, steering new battery devices to join through always-on mains-powered routers instead.

**Fix:** Pair at least one **plugged-in Zigbee router** (a smart plug, bulb, or wall relay) first, then pair your battery sensors near it. *(Already-paired direct battery sensors migrated via `coordinator_backup.json` keep working automatically until they naturally rejoin a router. Caveat: legacy Xiaomi/Aqara end devices that pin themselves to coordinator parent `0x0000` and refuse to roam may need to be re-paired directly next to a mains-powered router after you add routers to the network.)*

---

## Developers & Custom Builds

### 5. `zigbee-ncp-host` connects, but logs `wrong_iid` or gets no radio response

**Symptom:** `zigbee-ncp-host` opens the serial or TCP link cleanly, but logs `wrong_iid` receive errors or times out with no radio replies.

**Why:** `open-znp` talks Zigbee on Spinel Interface ID (`IID 1`) internally, so `--spinel-wire-iid` must match what the other end expects on the wire:
- **`--spinel-wire-iid 1` (default):** Shared Multi-IID transport (`cpcd` or a multi-IID multiplexer where `IID 0` is Thread and `IID 1` is Zigbee on one stream).
- **`--spinel-wire-iid 0`:** Dedicated Zigbee Spinel port whose bridge already maps that port to `IID 1` (like `open-multipan` `if02` in Spinel-bridge mode) or a standalone single-IID Radio Co-Processor (RCP).

**Fix:** Pass `--spinel-wire-iid 0` for a dedicated `if02` Spinel bridge or single-IID RCP; keep the default `1` for shared Multi-IID streams.

### 6. Linker error about `esp32s3_hw_aes128_*` when building firmware

**Symptom:** Linking `libzigbee_ncp.a` fails with undefined references to `esp32s3_hw_aes128_ecb_encrypt`, `esp32s3_hw_aes128_ecb_encrypt_blocks`, and `esp32s3_hw_aes128_ccm_star_crypt`.

**Why:** Prebuilt `libzigbee_ncp.a` archives enable `ieee802154-core/aes-hw-esp32s3` to use the ESP32-S3 hardware AES engine, which expects your ESP-IDF firmware to provide those three C functions.

**Fix (pick one):**
- **Keep hardware AES:** Implement the three functions matching [`crates/zigbee-ncp/include/zigbee_ncp_ffi.h`](../crates/zigbee-ncp/include/zigbee_ncp_ffi.h). See the working reference in [`open-multipan/.../zigbee_ncp_task.c`](https://github.com/gregoreesmaa/open-multipan/blob/main/firmware/zbt2-stock-multipan/esp32s3/main/zigbee_ncp_task.c).
- **Use pure-Rust software AES instead:** In [`firmware/esp32s3-zigbee-ncp-shim/Cargo.toml`](../firmware/esp32s3-zigbee-ncp-shim/Cargo.toml), remove `"aes-hw-esp32s3"` from `ieee802154-core` and replace `profile-zbt2-esp32s3` with explicit features omitting `aes-hw-esp32s3`, then rebuild (zero external AES symbols required):
  ```toml
  ieee802154-core = { path = "../../crates/ieee802154-core", features = ["crc-small-table"] }
  zigbee-ncp = { path = "../../crates/zigbee-ncp", default-features = false, features = ["ffi", "radio-spinel", "multipan-shaper", "green-power", "touchlink", "tables-256", "nv-ram-cache"] }
  ```
