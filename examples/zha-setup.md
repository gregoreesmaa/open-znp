# Setting Up Home Assistant ZHA

`zigbee-host` speaks the standard TI Z-Stack ZNP protocol, so it works out of the box with Home Assistant's built-in **Zigbee Home Automation (ZHA)** integration – no custom add-on or patches needed.

## Option A: ZBT-2 Direct USB (Recommended)

Use this if your **Home Assistant Connect ZBT-2** is flashed with `open-multipan` firmware. Thread runs on `if00` and Zigbee runs directly on `if02` with no extra app required.

> **Ignore the auto-discovered ZBT-2 card:** Home Assistant automatically detects the ZBT-2 on **`if00`** (which is your Thread port). Dismiss or ignore that prompt and add ZHA manually on **`if02`** instead.

1. Find your ZBT-2 Zigbee port on the Home Assistant host:
   ```bash
   ls -l /dev/serial/by-id/*ZBT-2*
   ```
   Pick the path ending in **`-if02`** (leave `-if00` for Thread / OpenThread Border Router).
2. In Home Assistant, open **Settings → Devices & services → + Add Integration → Zigbee Home Automation**.
3. On **Select serial port**, pick the **`-if02`** device (or choose **Enter Manually**).
4. On **Radio Type**, choose **ZNP = Texas Instruments Z-Stack ZNP protocol**.
5. On **Serial Port Settings**, enter:
   - **Serial device path:** `/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if02`
   - **Port speed:** `460800`
   - **Data flow control:** `None`
6. Choose **Keep radio network settings** to adopt an existing network, or **Erase network settings and create a new network** for a fresh start.

## Option B: Linux/macOS App (`socket://127.0.0.1:6638`)

Use this if you are running `zigbee-ncp-host` as a background app (see [`zigbee-ncp-host.service`](zigbee-ncp-host.service)).

1. Open **Settings → Devices & services → + Add Integration → Zigbee Home Automation**.
2. Choose **Enter Manually**, then select **ZNP = Texas Instruments Z-Stack ZNP protocol**.
3. Enter **Serial device path** `socket://127.0.0.1:6638` (or `socket://<host-ip>:6638` from another container/VM), **Port speed** `460800`, and **Data flow control** `None`.
4. Choose **Keep radio network settings** or **Erase network settings and create a new network**.

## Recommended `configuration.yaml`

When Thread and Zigbee share one radio, both **must** use the same channel (for example, channel `15`). Add this to Home Assistant's `configuration.yaml` and restart before setting up ZHA:

```yaml
zha:
  zigpy_config:
    network:
      channel: 15
      channels: [15]
    max_concurrent_requests: 8   # Matches ZNP/MultiPAN airtime concurrency without saturating the shared radio
    znp_config:
      skip_bootloader: false     # Keeps standard zigpy-znp probe/startup handshake enabled
```

## Switching from Zigbee2MQTT (No Re-Pairing)

ZHA and Zigbee2MQTT share the exact same saved network format on the stick (or in `--nv-file`), so you can switch without re-pairing a single device:

1. **Stop and disable Zigbee2MQTT** (never run Zigbee2MQTT and ZHA on the same port at the same time).
2. **Add ZHA** using Option A or B above.
3. Choose **Keep radio network settings** – ZHA automatically loads your existing network key, channel, and paired devices.

**Want to switch back?** Disable ZHA and start Zigbee2MQTT again; your saved network stays intact.

## Upgrading ZBT-2 Firmware (Keeps Your Paired Devices)

Your Zigbee network and paired devices live in a separate NVS partition (`0x9000`). To update the firmware without losing them:

1. Put the ZBT-2 into ESP32-S3 download mode (`150 → 300 → 1200` baud on `if00` + `be` – see [Step 3: Flash via esptool v5](../docs/EMBEDDING_AND_RUNBOOKS.md#step-3-flash-via-esptool-v5)). The stick will reconnect as a new download-mode serial port (`<PORT>` below).
2. Flash only the app and OTA-data partitions with `esptool` v5 (no USB replug needed):

```bash
esptool --chip esp32s3 --port <PORT> --after watchdog-reset write-flash \
  --flash-mode dio --flash-freq 80m --flash-size 8MB \
  0x29000 zbt2_multipan_bridge_ncp_ota_data_initial.bin \
  0x30000 zbt2_multipan_bridge_ncp.bin
```

- **Moving from a different Zigbee stick?** ZHA supports standard `coordinator_backup.json` restores – if devices ignore commands afterward, see [Troubleshooting – Devices stop responding after migrating](../docs/TROUBLESHOOTING.md#3-devices-stop-responding-after-migrating-an-existing-zigbee-network).
- **Hit a snag?** Check Troubleshooting for quick fixes to [channel mismatches](../docs/TROUBLESHOOTING.md#2-devices-wont-join-or-keep-dropping-offline-thread--zigbee-on-one-stick) and [battery-sensor pairing](../docs/TROUBLESHOOTING.md#4-battery-sensors-wont-pair-directly-to-the-stick-pan_at_capacity).
