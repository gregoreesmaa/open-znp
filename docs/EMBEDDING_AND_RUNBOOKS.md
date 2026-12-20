# Embedding & Deployment Runbooks

This guide covers every way to build, link, flash, and deploy `zigbee-host`:

- **Prebuilt ESP32-S3 Static Library** (`libzigbee_ncp.a` + CMake + `esp32s3-hw-aes`)
- **Runbook A: On-Host Daemon (`zigbee-ncp-host`)** for Linux, macOS, and Windows
- **Runbook B: In-Firmware Onboard NCP (ZBT-2 ESP32-S3)** with zero host daemon
- **Embedded C FFI Lifecycle Example** (`zigbee_ncp_ffi.h`)

## Ready-to-Paste Example Configs

- [`examples/z2m-on-host.yaml`](../examples/z2m-on-host.yaml) — Zigbee2MQTT `configuration.yaml` snippet for `zigbee-ncp-host` over TCP (`:6638`)
- [`examples/z2m-in-firmware-zbt2.yaml`](../examples/z2m-in-firmware-zbt2.yaml) — Zigbee2MQTT `configuration.yaml` snippet for direct ZBT-2 onboard NCP on `if02`
- [`examples/zigbee-ncp-host.service`](../examples/zigbee-ncp-host.service) — Hardened `systemd` service unit (`Restart=always`, `UMask=0077`, filesystem confinement)
- [`examples/zha-setup.md`](../examples/zha-setup.md) — Home Assistant ZHA (`zigpy-znp`) setup guide for both on-host TCP and in-firmware USB

---

## Prebuilt C / ESP-IDF Static Library (ESP32-S3)

Download the prebuilt `zigbee-ncp-esp32s3-v0.2.4.tar.gz` archive (and verify with `SHA256SUMS.txt`) from [GitHub Releases](https://github.com/gregoreesmaa/zigbee-host/releases/tag/v0.2.4). The archive contains:

- `libzigbee_ncp.a` — `xtensa-esp32s3-none-elf` static library (`opt-level = "z"`, LTO, `small-crc`, `esp32s3-hw-aes`, fail-closed NV)
- `include/zigbee_ncp_ffi.h` — C ABI header
- `VERSION` — release tag and exact git commit SHA

Link `libzigbee_ncp.a` into your ESP-IDF component (or pass `-DZIGBEE_NCP_LIB=/path/to/libzigbee_ncp.a` in `open-multipan`) and `#include "zigbee_ncp_ffi.h"`:

```cmake
# Component CMakeLists.txt
add_prebuilt_library(zigbee_ncp "${CMAKE_CURRENT_SOURCE_DIR}/prebuilt/libzigbee_ncp.a"
    PRIV_REQUIRES esp_hw_support mbedtls)
target_include_directories(${COMPONENT_LIB} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(${COMPONENT_LIB} PRIVATE zigbee_ncp)
```

> **Required external C symbols for `esp32s3-hw-aes`:** In addition to standard libc `malloc`, `memalign`, `free`, `realloc`, and `abort`, the prebuilt ESP32-S3 `libzigbee_ncp.a` enables `ieee802154-core/esp32s3-hw-aes` for hardware AES-128-CCM\* one-shot acceleration, so your firmware must provide three C linker symbols (exact prototypes and null-pointer contracts are documented in [`zigbee_ncp_ffi.h`](../crates/zigbee-ncp/include/zigbee_ncp_ffi.h); see the reference ESP-IDF implementation in [`open-multipan/firmware/zbt2-stock-multipan/esp32s3/main/zigbee_ncp_task.c`](https://github.com/gregoreesmaa/open-multipan/blob/main/firmware/zbt2-stock-multipan/esp32s3/main/zigbee_ncp_task.c)):
> - `esp32s3_hw_aes128_ecb_encrypt`
> - `esp32s3_hw_aes128_ecb_encrypt_blocks`
> - `esp32s3_hw_aes128_ccm_star_crypt`
>
> **Building a pure-Rust software-AES `libzigbee_ncp.a` (non-ESP32-S3 targets):** Omit `esp32s3-hw-aes` (for example, remove `"esp32s3-hw-aes"` from `ieee802154-core` features in [`firmware/esp32s3-zigbee-ncp-shim/Cargo.toml`](../firmware/esp32s3-zigbee-ncp-shim/Cargo.toml) or depend on `zigbee-ncp` with `default-features = false, features = ["ffi", "small-crc"]`). No external AES symbols are required and `ieee802154-core` compiles under `#![forbid(unsafe_code)]`.

---

## Runbook A: On-Host Daemon (`zigbee-ncp-host`)

> **Platform support:** **Linux and macOS** are primary for direct serial Spinel devices (serial baud configuration invokes `stty`, and CSPRNG TCLK seed generation reads `/dev/urandom`). On **Windows**, run `zigbee-ncp-host` with a TCP Spinel transport (`--spinel tcp://<host>:<port>`) — serial baud configuration (`--baud`) and `/dev/urandom` are Unix-only. **Security note (Windows):** when creating a fresh NV store without `/dev/urandom`, `zigbee-ncp-host` falls back to a non-cryptographic LCG TCLK seed (seeded from `SystemTime` + PID) and is **not suitable for production** unless using a pre-seeded NV file (see [SECURITY.md](../SECURITY.md)).

### 1. Build `zigbee-ncp-host`

Native release build (requires Rust `1.88+`):

```bash
cargo build --release -p zigbee-ncp --features std --bin zigbee-ncp-host
# Output: target/release/zigbee-ncp-host
```

Static Linux ARM64 cross-compile (e.g. Raspberry Pi 4/5 / Home Assistant OS — requires a musl cross-linker such as [`cargo-zigbuild`](https://github.com/rust-cross/cargo-zigbuild) or [`cross`](https://github.com/cross-rs/cross) when building from x86_64/macOS):

```bash
rustup target add aarch64-unknown-linux-musl
cargo zigbuild --release --target aarch64-unknown-linux-musl -p zigbee-ncp --features std --bin zigbee-ncp-host
# (Or on an ARM64 Linux host / configured musl linker: `cargo build --release --target aarch64-unknown-linux-musl ...`)
# Output: target/aarch64-unknown-linux-musl/release/zigbee-ncp-host
```

### 2. Run Against an OpenThread / MultiPAN Spinel RCP

- **ZBT-2 Dual-CDC (`if02`)**: the ESP32-S3 bridge transparently stamps/strips Spinel `IID 1`, so pass `--spinel-wire-iid 0`:

```bash
./target/release/zigbee-ncp-host \
  --spinel /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if02 \
  --baud 460800 \
  --spinel-wire-iid 0 \
  --listen 127.0.0.1:6638 \
  --nv-file /var/lib/zigbee-ncp/zigbee_ncp_nv.bin \
  --ieee 0x00124b0000000001
```

- **Raw MultiPAN Spinel RCP** (direct UART or `tcp://<host>:<port>` carrying multiplexed IIDs on the wire): keep the default `--spinel-wire-iid 1`:

```bash
./target/release/zigbee-ncp-host \
  --spinel /dev/ttyACM1 \
  --baud 460800 \
  --spinel-wire-iid 1 \
  --listen 127.0.0.1:6638 \
  --nv-file /var/lib/zigbee-ncp/zigbee_ncp_nv.bin \
  --ieee 0x00124b0000000001
```

All `zigbee-ncp-host` CLI flags and defaults (verified against [`zigbee_ncp_host.rs`](../crates/zigbee-ncp/src/bin/zigbee_ncp_host.rs)):

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--spinel <target>` | *(required)* | Spinel serial device path or `tcp://host:port` |
| `--baud <rate>` | `460800` | Serial baud rate (Unix `stty`; ignored for `tcp://` and Windows) |
| `--spinel-wire-iid <0..3>` | `1` | Spinel wire IID on transport (`0..=3`; use `0` for ZBT-2 Dual-CDC `if02`, `1` for raw MultiPAN RCP) |
| `--listen <addr>` | `0.0.0.0:6638` | ZNP TCP listen address (**security tip:** pass `--listen 127.0.0.1:6638` whenever HA/Z2M runs on the same host, as TCP ZNP is unauthenticated) |
| `--ieee <hex>` | `0x00124b0000000001` | Coordinator 64-bit IEEE extended address in hex |
| `--nv-file <path>` | `/config/zigbee2mqtt/zigbee_ncp_nv.bin` | Atomic CRC32-verified NV persistence file (`0600` permissions) |
| `--init-nwk-fc <u32>` | `1` | Minimum initial outgoing NWK frame counter (raise when migrating an existing network) |
| `--init-aps-fc <u32>` | `1` | Minimum initial outgoing APS frame counter |
| `--verbose` | `false` | Log all ZNP TX/RX frames and disable Spinel RX error rate-limiting |
| `-h, --help` | — | Show CLI help message and exit |
| `-V, --version` | — | Show version and exit |

### 3. Install as a Hardened `systemd` Service

Use the ready-to-paste unit in [`examples/zigbee-ncp-host.service`](../examples/zigbee-ncp-host.service) (`Restart=always`, `UMask=0077`, `ProtectSystem=strict`, `StateDirectory=zigbee-ncp`, dedicated `zigbee-ncp` user in `dialout`):

```bash
sudo install -m 0755 target/release/zigbee-ncp-host /usr/local/bin/zigbee-ncp-host
sudo useradd --system --no-create-home --groups dialout --shell /usr/sbin/nologin zigbee-ncp
sudo cp examples/zigbee-ncp-host.service /etc/systemd/system/zigbee-ncp-host.service
# Edit /etc/systemd/system/zigbee-ncp-host.service and replace <SERIAL> (and --ieee if needed):
sudo $EDITOR /etc/systemd/system/zigbee-ncp-host.service
sudo systemctl daemon-reload
sudo systemctl enable --now zigbee-ncp-host.service
```

### 4. Connect Stock Zigbee2MQTT or ZHA

- **Zigbee2MQTT** — copy [`examples/z2m-on-host.yaml`](../examples/z2m-on-host.yaml) into your `configuration.yaml`:
  ```yaml
  serial:
    port: tcp://127.0.0.1:6638
    adapter: zstack
  ```
- **Home Assistant ZHA** — follow [`examples/zha-setup.md`](../examples/zha-setup.md) (select **ZNP**, serial device `socket://127.0.0.1:6638`).

---

## Runbook B: In-Firmware Onboard NCP (ZBT-2 ESP32-S3)

Run `zigbee-host` directly inside the Nabu Casa ZBT-2's **ESP32-S3** so USB `if00` serves Thread (OTBR) and USB `if02` exposes **Z-Stack 3.30 ZNP** natively over USB — **zero host daemon required**.

### 1. Cross-Compile `libzigbee_ncp.a` for Xtensa ESP32-S3

Requires the Espressif Rust toolchain (`espup install`, MSRV `1.88` `+esp` toolchain). Note that `firmware/esp32s3-zigbee-ncp-shim` is excluded from the root Cargo workspace and maintains its own `Cargo.lock`:

```bash
source "$HOME/export-esp.sh"
cd firmware/esp32s3-zigbee-ncp-shim
cargo +esp build --release --target xtensa-esp32s3-none-elf -Z build-std=core,alloc
# Output: target/xtensa-esp32s3-none-elf/release/libzigbee_ncp.a
```

### 2. Link Into ESP-IDF (`open-multipan`)

In the companion [`open-multipan`](https://github.com/gregoreesmaa/open-multipan) ESP32-S3 project (`firmware/zbt2-stock-multipan/esp32s3`, ESP-IDF >= 5.2), copy `libzigbee_ncp.a` into `prebuilt/libzigbee_ncp.a` (or pass `-DZIGBEE_NCP_LIB=/path/to/libzigbee_ncp.a`) and build with the onboard NCP overlay (`CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP=y` + `partitions_ncp.csv`):

```bash
cp /path/to/zigbee-host/firmware/esp32s3-zigbee-ncp-shim/target/xtensa-esp32s3-none-elf/release/libzigbee_ncp.a \
   prebuilt/libzigbee_ncp.a

idf.py -B build-ncp \
  -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.ncp.defaults" \
  build
```

`partitions_ncp.csv` defines a **dual-OTA-ready 8 MB partition layout**: a dedicated **128 KB `nvs` partition at `0x9000`** for Z-Stack NV items (network key, device table, frame counters, TCLK seed, GP keys/replay state), `otadata` at **`0x29000`**, `ota_0` at **`0x30000`**, and `ota_1` at **`0x230000`**. Inbound-only RX frame counter updates (`rx_fc_dirty`) coalesce on a **30-minute flush cadence** (~30× NOR flash wear reduction) while outbound FC jumps and key/table mutations persist immediately.

### 3. Flash the ZBT-2 ESP32-S3 via `esptool`

Enter ESP32-S3 ROM USB Download Bootloader by opening ZBT-2 `if00` sequentially at `150` → `300` → `1200` baud (within 5 s) to reach the `cmd> ` prompt and sending `be`.

- **Fresh flash (merged image at `0x0` — first install or partition table change):**
  ```bash
  esptool --chip esp32s3 merge-bin -o zbt2-ncp-merged.bin \
    --flash-mode dio --flash-freq 80m --flash-size 8MB \
    0x0     build-ncp/bootloader/bootloader.bin \
    0x8000  build-ncp/partition_table/partition-table.bin \
    0x29000 build-ncp/ota_data_initial.bin \
    0x30000 build-ncp/zbt2_multipan_bridge.bin

  esptool --chip esp32s3 --port <PORT> --after watchdog-reset write-flash \
    --flash-mode dio --flash-freq 80m --flash-size 8MB \
    0x0 zbt2-ncp-merged.bin
  ```
- **NVS-preserving firmware upgrade (`otadata` + `ota_0` — keeps paired Zigbee network & keys in `0x9000` intact):**
  ```bash
  esptool --chip esp32s3 --port <PORT> --after watchdog-reset write-flash \
    --flash-mode dio --flash-freq 80m --flash-size 8MB \
    0x29000 build-ncp/ota_data_initial.bin \
    0x30000 build-ncp/zbt2_multipan_bridge.bin
  ```
  *(When flashing from a prebuilt release archive instead of a local `idf.py` build, use `zbt2_multipan_bridge_ncp_ota_data_initial.bin` at `0x29000` and `zbt2_multipan_bridge_ncp.bin` at `0x30000`.)*

### 4. Connect Stock Zigbee2MQTT or ZHA Directly Over USB

- **Zigbee2MQTT** — copy [`examples/z2m-in-firmware-zbt2.yaml`](../examples/z2m-in-firmware-zbt2.yaml) into your `configuration.yaml`:
  ```yaml
  serial:
    port: /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if02
    adapter: zstack
    baudrate: 460800
    rtscts: false
  ```
- **Home Assistant ZHA** — follow [`examples/zha-setup.md`](../examples/zha-setup.md) (select **ZNP**, `-if02` device, `460800` baud, flow control `None`).

---

## Embedded C FFI Lifecycle Example (`libzigbee_ncp.a`)

For custom embedded targets, include [`crates/zigbee-ncp/include/zigbee_ncp_ffi.h`](../crates/zigbee-ncp/include/zigbee_ncp_ffi.h) and drive the NCP from your serial/Spinel event loop:

```c
#include "zigbee_ncp_ffi.h"

zigbee_ncp_nv_vtable_t nv = {
    .ctx = my_nvs_ctx,
    .get = my_nv_get,
    .set = my_nv_set,
    .del = my_nv_del,
    .len = my_nv_len,
};

ZigbeeNcpHandle *ncp = zigbee_ncp_create(
    coordinator_ieee,
    tclk_seed_32,          /* REQUIRED in production: 32-byte hardware CSPRNG seed (never NULL in production!) */
    nv,                    /* NULL vtable requires `ffi-nv-fallback`; fails closed otherwise */
    on_znp_tx, znp_ctx,
    on_spinel_tx, rcp_ctx
);
if (!ncp) {
    return;
}

/* Optional: enable OpenThread StreamRaw TX metadata framing on outbound Spinel frames: */
zigbee_ncp_set_ot_stream_raw_meta(ncp, true);

/* Optional: coalesce multiple ZNP MT replies from one call into a single znp_tx_cb slice: */
zigbee_ncp_set_znp_tx_batching(ncp, true);

/* Feed incoming bytes/frames and advance periodic timers (microseconds): */
zigbee_ncp_feed_znp_bytes(ncp, rx_buf, rx_len, now_us);
zigbee_ncp_feed_spinel_frame(ncp, spinel_frame, frame_len, now_us);
zigbee_ncp_tick(ncp, now_us);

/* On USB/serial host disconnect (keeps network & radio state intact): */
zigbee_ncp_on_host_disconnect(ncp);

/* Shutdown: */
zigbee_ncp_destroy(ncp);
```

> **Security warning (`tclk_seed_32`):** Always supply a 32-byte hardware-CSPRNG seed (for example, from `esp_fill_random()`). Passing `NULL` falls back to a deterministic/weak seed and **must never be used in production** — doing so makes derived Trust Center Link Keys predictable.
>
> **Note on NV fallback:** Passing a zero-initialized `zigbee_ncp_nv_vtable_t` falls back to an in-memory NV store **only** when `zigbee-ncp` is compiled with the `ffi-nv-fallback` feature. In `esp32s3-zigbee-ncp-shim`, `ffi-nv-fallback` is disabled so a NULL vtable fails closed (`zigbee_ncp_create` returns `NULL`).
