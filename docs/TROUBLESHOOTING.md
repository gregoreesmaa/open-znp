# Troubleshooting & FAQ

Quick diagnostics and fixes for common issues when running `zigbee-host` (onboard ESP32-S3 `libzigbee_ncp.a` or host daemon `zigbee-ncp-host`) with Home Assistant ZHA (`zigpy-znp`) or Zigbee2MQTT (`adapter: zstack`).

---

## 1. Undefined `esp32s3_hw_aes128_*` Linker Errors (`libzigbee_ncp.a`)

**Symptom:** Linking a prebuilt `libzigbee_ncp.a` into an ESP-IDF or custom embedded firmware fails with undefined references to:
- `esp32s3_hw_aes128_ecb_encrypt`
- `esp32s3_hw_aes128_ecb_encrypt_blocks`
- `esp32s3_hw_aes128_ccm_star_crypt`

**Why:** Prebuilt `libzigbee_ncp.a` binaries from `firmware/esp32s3-zigbee-ncp-shim` enable the `ieee802154-core/esp32s3-hw-aes` feature so AES-128-CCM\* runs on the ESP32-S3 hardware AES accelerator. Those three C functions are provided by the host firmware (for example, `open-multipan`'s ESP-IDF AES glue).

**Fix (choose one):**
- **Keep hardware AES:** Implement the three C symbols in your ESP-IDF firmware following the exact signatures and null-empty pointer contract in [`crates/zigbee-ncp/include/zigbee_ncp_ffi.h`](../crates/zigbee-ncp/include/zigbee_ncp_ffi.h). See the reference ESP-IDF implementation in [`open-multipan/firmware/zbt2-stock-multipan/esp32s3/main/zigbee_ncp_task.c`](https://github.com/gregoreesmaa/open-multipan/blob/main/firmware/zbt2-stock-multipan/esp32s3/main/zigbee_ncp_task.c).
- **Build with pure-Rust software AES instead:** Remove `"esp32s3-hw-aes"` from the `ieee802154-core` dependency features in [`firmware/esp32s3-zigbee-ncp-shim/Cargo.toml`](../firmware/esp32s3-zigbee-ncp-shim/Cargo.toml) and rebuild `libzigbee_ncp.a`:
  ```toml
  ieee802154-core = { path = "../../crates/ieee802154-core", features = ["small-crc"] }
  ```
  Software-AES builds require zero external AES linker symbols and keep `#![forbid(unsafe_code)]` on `ieee802154-core`.

---

## 2. OTBR & Zigbee Channel Mismatch on MultiPAN Radios

**Symptom:** Devices fail to join, drop offline intermittently, or Thread and Zigbee experience high packet loss / CCA failures on a single-PHY MultiPAN radio (such as Connect ZBT-2).

**Why:** A single-PHY MultiPAN RCP shares one 802.15.4 transceiver between Thread (`IID 0`) and Zigbee (`IID 1`). Running Thread and Zigbee on different channels forces off-channel contention or causes frames on the non-active channel to be missed.

**Fix:**
1. Check your active Thread channel in Home Assistant (**Settings → Devices & services → Thread** or OTBR logs; e.g., channel `15`).
2. Pin Zigbee to the **exact same channel**:
   - **ZHA (`configuration.yaml`):**
     ```yaml
     zha:
       zigpy_config:
         network:
           channel: 15
           channels: [15]
     ```
   - **Zigbee2MQTT (`configuration.yaml`):**
     ```yaml
     advanced:
       channel: 15
     ```
3. Restart Home Assistant (or Zigbee2MQTT) before forming or migrating the network.

---

## 3. Home Assistant ZBT-2 Auto-Discovery Grabs `if00` Instead of `if02`

**Symptom:** Home Assistant pops up an auto-discovered **Home Assistant Connect ZBT-2** ZHA card, and clicking through it either fails to probe ZNP or conflicts with OpenThread Border Router (OTBR).

**Why:** Home Assistant's `homeassistant_connect_zbt2` USB discovery matches VID/PID `0x303A:0x831A` on **`if00`**, which serves OTBR Spinel (`IID 0`). On `open-multipan` onboard-NCP firmware, the Zigbee Z-Stack 3.30 ZNP interface is exposed on **`if02`**.

**Fix:**
1. Ignore (or dismiss) the auto-discovered ZBT-2 ZHA prompt on `if00`.
2. Add ZHA manually via **Settings → Devices & services → + Add Integration → Zigbee Home Automation → Enter Manually**.
3. Select the **`...-if02`** serial path (`/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if02`), radio type **ZNP**, baud **`460800`**, and flow control **None** (see [`examples/zha-setup.md`](../examples/zha-setup.md)).

---

## 4. `--spinel-wire-iid 0` vs `1` in `zigbee-ncp-host`

**Symptom:** `zigbee-ncp-host` connects to the Spinel transport, but logs `wrong_iid` RX errors or never receives radio responses during network formation.

**Why:** `zigbee-host` uses Spinel `IID 1` internally for Zigbee, while different Spinel transports expect different wire IIDs:
- **`--spinel-wire-iid 1` (default):** Use when connecting to a Multi-IID Spinel RCP or multiplexer (`cpcd` / multi-IID bridge) where `IID 0` is Thread and `IID 1` is Zigbee on the same serial/TCP stream.
- **`--spinel-wire-iid 0`:** Use when connecting to a dedicated Zigbee Spinel endpoint whose firmware bridge already maps that port to `IID 1` internally (such as `open-multipan` `if02` in Spinel-bridge mode) or a standalone single-IID RCP.

**Fix:** Pass `--spinel-wire-iid 0` when targeting `open-multipan` `if02` Spinel-bridge or a single-IID RCP; leave the default (`1`) for shared Multi-IID transports.

---

## 5. Frame-Counter Replay Drops After Manual Coordinator Migration

**Symptom:** After moving an existing Zigbee network (same PAN ID, Extended PAN ID, and Network Key) to `zigbee-host`, the coordinator starts cleanly, but existing routers and end devices silently ignore commands or fail to respond.

**Why:** Zigbee 3.0 devices enforce strict monotonic NWK and APS frame counters to prevent replay attacks. If the migrated coordinator resumes with an outgoing frame counter lower than or equal to the previous coordinator's counter, every device on the mesh drops its frames.

**Fix:**
- **Recommended (`open-coordinator-backup` / `reuse_settings`):** Restore from a Z-Stack `coordinator_backup.json` (supported by both ZHA and Zigbee2MQTT) or adopt existing NVS via ZHA's **Keep radio network settings** (`reuse_settings`). `zigbee-ncp` restores the persisted counters and automatically applies `SNAPSHOT_FC_SAFETY_JUMP` (`+1024`) on restore.
- **Manual migration (`zigbee-ncp-host` without backup restore):** Pass `--init-nwk-fc <N>` and `--init-aps-fc <N>` with values strictly higher than your old coordinator's counters (for example, add `+10000` headroom):
  ```bash
  zigbee-ncp-host --spinel /dev/ttyACM1 --init-nwk-fc 500000 --init-aps-fc 500000
  ```

---

## 6. Why `MAX_END_DEVICE_CHILDREN = 0` on the Coordinator?

**Question:** Why does the coordinator advertise `end_device_capacity = false` in beacons and reject new direct sleepy end-device (SED) associations with `PAN_AT_CAPACITY` (`0x01`)?

**Why:** On a single-PHY MultiPAN radio shared with Thread, parenting direct battery-powered sleepy end devices on the coordinator requires long-lived indirect TX polling queues, hardware source-match tables, and strict MAC Data Request timing windows that compete with Thread airtime and increase missed polls during bursts. Setting `MAX_END_DEVICE_CHILDREN = 0` steers new sleepy end devices to join through always-on **mains-powered Zigbee routers** (smart plugs, bulbs, relays), which dedicate 100% of their radio airtime to Zigbee and provide far more reliable battery-sensor polling.

**Practical tips:**
- Pair at least one mains-powered Zigbee router first before pairing battery-powered sensors or remotes.
- Existing direct SEDs migrated from a previous coordinator via Z-Stack `EX_DEVICE_LIST` backup restore remain supported via direct SED indirect TX so migrations work without re-pairing; they will naturally re-parent to mains routers over time if they ever rejoin.
