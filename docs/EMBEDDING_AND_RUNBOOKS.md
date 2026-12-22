# Embedding & Deployment Runbooks

Choose the path that matches how you want to run `open-znp`:

| Path | Best for | Jump to |
| :--- | :--- | :--- |
| **1. Run on Linux/macOS** | Run Zigbee as a normal app on a Raspberry Pi, Linux box, or Mac | [Path 1: Run on Linux/macOS](#path-1-run-on-linuxmacos) |
| **2. Build for ZBT-2 (ESP32-S3)** | Compile & install Zigbee directly onto a Home Assistant Connect ZBT-2 | [Path 2: Build for ZBT-2 (ESP32-S3)](#path-2-build-for-zbt-2-esp32-s3) |
| **3. Embed the C library** | Link `libzigbee_ncp.a` into your own ESP-IDF or C/C++ firmware | [Path 3: Embed the C Library](#path-3-embed-the-c-library) |

*Just want ready-to-flash ZBT-2 firmware without compiling? Grab prebuilt images from [open-multipan Releases](https://github.com/gregoreesmaa/open-multipan/releases/latest) or flash directly in your browser with the [Web Flasher](https://gregoreesmaa.github.io/open-multipan/).*

---

## Path 1: Run on Linux/macOS

Run `zigbee-ncp-host` as a standalone process talking to a Spinel radio (such as a ZBT-2) and exposing Z-Stack ZNP over local TCP for Home Assistant ZHA or Zigbee2MQTT.

### Step 1: Build `zigbee-ncp-host`

Native release build (requires Rust `1.88+`):

```bash
cargo build --release -p zigbee-ncp --features std --bin zigbee-ncp-host
# Output: target/release/zigbee-ncp-host
```

<details>
<summary>Cross-compile for Raspberry Pi (Linux ARM64)</summary>

Build a static ARM64 binary from x86_64 or macOS using [`cargo-zigbuild`](https://github.com/rust-cross/cargo-zigbuild) (or [`cross`](https://github.com/cross-rs/cross)):

```bash
rustup target add aarch64-unknown-linux-musl
cargo zigbuild --release --target aarch64-unknown-linux-musl -p zigbee-ncp --features std --bin zigbee-ncp-host
# (Or on an ARM64 Linux host with a musl linker: `cargo build --release --target aarch64-unknown-linux-musl ...`)
# Output: target/aarch64-unknown-linux-musl/release/zigbee-ncp-host
```

</details>

### Step 2: Run against your radio

Start `zigbee-ncp-host` against a **ZBT-2 USB serial (`if02`)** port:

```bash
./target/release/zigbee-ncp-host \
  --spinel /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if02 \
  --baud 460800 \
  --spinel-wire-iid 0 \
  --listen 127.0.0.1:6638 \
  --nv-file ./zigbee_ncp_nv.bin \
  --ieee 0x00124b0000000001
```

> **Security note:** ZNP over TCP has no password or encryption – keep `--listen 127.0.0.1:6638` whenever Home Assistant or Zigbee2MQTT runs on the same machine, and only expose it over a network behind a firewall.

`--spinel-wire-iid` selects the Spinel virtual interface ID (IID, `0` or `1`): use `0` for ZBT-2 `if02` (where the bridge stamps/strips IID 1 for you), or `1` for raw multiplexed MultiPAN radio links.

For a **raw MultiPAN Spinel Radio Co-Processor (RCP)** (direct UART or `tcp://<host>:<port>` carrying multiplexed IIDs on the wire):

```bash
./target/release/zigbee-ncp-host \
  --spinel /dev/ttyACM1 \
  --baud 460800 \
  --spinel-wire-iid 1 \
  --listen 127.0.0.1:6638 \
  --nv-file ./zigbee_ncp_nv.bin \
  --ieee 0x00124b0000000001
```

### Step 3: Connect Home Assistant ZHA or Zigbee2MQTT

- **Home Assistant ZHA** – follow [ZHA Setup – Option B: Linux/macOS App](../examples/zha-setup.md#option-b-linuxmacos-app-socket1270016638) (select **ZNP**, serial device `socket://127.0.0.1:6638`).
- **Zigbee2MQTT** – copy [`examples/z2m-on-host.yaml`](../examples/z2m-on-host.yaml) into your `configuration.yaml`:
  ```yaml
  serial:
    port: tcp://127.0.0.1:6638
    adapter: zstack
  ```

<details>
<summary>All CLI flags & defaults</summary>

Verified against [`zigbee_ncp_host.rs`](../crates/zigbee-ncp/src/bin/zigbee_ncp_host.rs):

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--spinel <target>` | *(required)* | Spinel serial device path or `tcp://host:port` |
| `--preset <name>` | *(none)* | Hardware/firmware preset (`zbt1-ot-rcp`, `zbt2-ot-rcp`, `zbt2-multipan`); explicit flags override preset defaults |
| `--baud <rate>` | `460800` | Serial baud rate (Unix `stty`; ignored for `tcp://` and Windows) |
| `--flow-control <none\|hardware>` | `none` | Serial flow control (`hardware` enables hardware RTS/CTS) |
| `--spinel-wire-iid <0..3>` | `1` | Spinel wire IID on transport (`0..=3`; use `0` for ZBT-2 USB serial `if02`, `1` for raw MultiPAN RCP) |
| `--listen <addr>` | `127.0.0.1:6638` | ZNP TCP listen address (defaults to loopback-only; avoid binding `0.0.0.0:6638` on untrusted networks since TCP ZNP is unauthenticated) |
| `--ieee <hex>` | `0x00124b0000000001` | Coordinator 64-bit IEEE extended address in hex |
| `--nv-file <path>` | `/config/zigbee2mqtt/zigbee_ncp_nv.bin` | Atomic CRC32-verified NV persistence file (`0600` permissions) |
| `--init-nwk-fc <u32>` | `1` | Minimum initial outgoing NWK frame counter (raise when migrating an existing network) |
| `--init-aps-fc <u32>` | `1` | Minimum initial outgoing APS frame counter |
| `--verbose` | `false` | Log all ZNP TX/RX frames and disable Spinel RX error rate-limiting |
| `-h, --help` | – | Show CLI help message and exit |
| `-V, --version` | – | Show version and exit |

</details>

<details>
<summary>Run in the background with <code>systemd</code></summary>

Install the hardened service unit from [`examples/zigbee-ncp-host.service`](../examples/zigbee-ncp-host.service) (`Restart=always`, `UMask=0077`, `ProtectSystem=strict`, `StateDirectory=zigbee-ncp`, dedicated `zigbee-ncp` user in `dialout`):

```bash
sudo install -m 0755 target/release/zigbee-ncp-host /usr/local/bin/zigbee-ncp-host
sudo useradd --system --no-create-home --groups dialout --shell /usr/sbin/nologin zigbee-ncp
sudo cp examples/zigbee-ncp-host.service /etc/systemd/system/zigbee-ncp-host.service
# Edit /etc/systemd/system/zigbee-ncp-host.service and replace <SERIAL> (and --ieee if needed):
sudo $EDITOR /etc/systemd/system/zigbee-ncp-host.service
sudo systemctl daemon-reload
sudo systemctl enable --now zigbee-ncp-host.service
```

</details>

<details>
<summary>Windows notes & security warning</summary>

- **TCP Spinel only:** On Windows, run `zigbee-ncp-host` with `--spinel tcp://<host>:<port>`. Serial baud configuration (`--baud`, via `stty`) and `/dev/urandom` are Unix-only.
- **Security warning:** On a fresh NV file without `/dev/urandom`, Windows falls back to a non-cryptographic LCG Trust Center Link Key (TCLK) seed derived from `SystemTime` + PID. This makes derived Trust Center Link Keys predictable and is **not suitable for production** unless you provide a pre-seeded NV file (see [Cryptographic & Protocol Invariants in SECURITY.md](../SECURITY.md#cryptographic--protocol-invariants)).

</details>

---

## Path 2: Build for ZBT-2 (ESP32-S3)

Compile `open-znp` directly into the Home Assistant Connect ZBT-2's **ESP32-S3** so USB `if00` serves Thread (OpenThread Border Router / OTBR) and USB `if02` exposes **Z-Stack 3.30 ZNP** natively over USB -- no host daemon required.

### Step 1: Build `libzigbee_ncp.a`

Requires the Espressif Rust toolchain (`espup install`, Rust `1.88+` `+esp` toolchain). Note that `firmware/esp32s3-zigbee-ncp-shim` is excluded from the root Cargo workspace and maintains its own `Cargo.lock`:

```bash
source "$HOME/export-esp.sh"
cd firmware/esp32s3-zigbee-ncp-shim
cargo +esp build --release --target xtensa-esp32s3-none-elf -Z build-std=core,alloc
# Output: target/xtensa-esp32s3-none-elf/release/libzigbee_ncp.a
```

*You can skip Step 1 by downloading the prebuilt `zigbee-ncp-esp32s3-v1.0.0.tar.gz` archive from [GitHub Releases](https://github.com/gregoreesmaa/open-znp/releases/latest).*

### Step 2: Build `open-multipan` ESP-IDF firmware

In the companion `open-multipan` ESP32-S3 project (see the [open-multipan ESP32-S3 bridge README](https://github.com/gregoreesmaa/open-multipan/blob/main/firmware/zbt2-stock-multipan/esp32s3/README.md), ESP-IDF >= 5.2), copy `libzigbee_ncp.a` into `prebuilt/libzigbee_ncp.a` (or pass `-DZIGBEE_NCP_LIB=/path/to/libzigbee_ncp.a`) and build with the onboard Network Co-Processor (NCP) overlay (`CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP=y` + `partitions_ncp.csv`):

```bash
cp /path/to/open-znp/firmware/esp32s3-zigbee-ncp-shim/target/xtensa-esp32s3-none-elf/release/libzigbee_ncp.a \
   prebuilt/libzigbee_ncp.a

idf.py -B build-ncp \
  -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.ncp.defaults" \
  build
```

**8 MB dual-OTA partition layout (`partitions_ncp.csv`):**
- `nvs` at `0x9000` (128 KB – stores Zigbee network keys, paired devices, frame counters, TCLK seed, and Green Power state)
- `otadata` at `0x29000`, `ota_0` at `0x30000`, `ota_1` at `0x230000`

To protect NOR flash longevity, inbound RX frame counter updates flush every 30 minutes (~30× less wear), while outbound frame counter jumps and key/device table changes save immediately.

### Step 3: Flash via `esptool` v5

Enter ESP32-S3 ROM USB Download Bootloader by opening ZBT-2 `if00` sequentially at `150` → `300` → `1200` baud (within 5 s) to reach the `cmd> ` prompt, then send `be` (or run [`scripts/zbt2_enter_bootloader.py`](https://github.com/gregoreesmaa/open-multipan/blob/main/scripts/zbt2_enter_bootloader.py) – see the [`open-multipan` Quickstart](https://github.com/gregoreesmaa/open-multipan/blob/main/docs/QUICKSTART_HOME_ASSISTANT.md#step-3--install-firmware-on-your-zbt-2)). After sending `be`, the ZBT-2 reconnects as a **new** ESP32-S3 download-mode serial port – use that new port as `<PORT>` below (not `-if00` or `-if02`).

- **Fresh flash (merged image at `0x0` – first install or partition table change):**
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
- **NVS-preserving upgrade (`otadata` + `ota_0` – keeps paired Zigbee network & keys in `0x9000` intact):**
  ```bash
  esptool --chip esp32s3 --port <PORT> --after watchdog-reset write-flash \
    --flash-mode dio --flash-freq 80m --flash-size 8MB \
    0x29000 build-ncp/ota_data_initial.bin \
    0x30000 build-ncp/zbt2_multipan_bridge.bin
  ```
  *(When flashing from a prebuilt release archive instead of a local `idf.py` build, use `zbt2_multipan_bridge_ncp_ota_data_initial.bin` at `0x29000` and `zbt2_multipan_bridge_ncp.bin` at `0x30000`.)*

### Step 4: Connect Home Assistant ZHA or Zigbee2MQTT over USB

- **Home Assistant ZHA** – follow [ZHA Setup – Option A: ZBT-2 Direct USB](../examples/zha-setup.md#option-a-zbt-2-direct-usb-recommended) (select **ZNP**, `-if02` device, `460800` baud, flow control `None`).
- **Zigbee2MQTT** – copy [`examples/z2m-in-firmware-zbt2.yaml`](../examples/z2m-in-firmware-zbt2.yaml) into your `configuration.yaml`:
  ```yaml
  serial:
    port: /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if02
    adapter: zstack
    baudrate: 460800
    rtscts: false
  ```

---

## Path 3: Embed the C Library

Link `libzigbee_ncp.a` directly into your own ESP-IDF or C/C++ firmware via the C ABI in [`zigbee_ncp_ffi.h`](../crates/zigbee-ncp/include/zigbee_ncp_ffi.h).

### Download the prebuilt archive (ESP32-S3)

Download `zigbee-ncp-esp32s3-v1.0.0.tar.gz` and verify its checksum with `SHA256SUMS.txt` from [GitHub Releases](https://github.com/gregoreesmaa/open-znp/releases/latest). The archive contains 3 files:

- `libzigbee_ncp.a` – `xtensa-esp32s3-none-elf` static library (`opt-level = 2`, LTO, `profile-zbt2-esp32s3`, `aes-hw-esp32s3`, fail-closed NV)
- `include/zigbee_ncp_ffi.h` – C ABI header
- `VERSION` – release tag and exact git commit SHA

### C lifecycle example

Include `zigbee_ncp_ffi.h` and drive the NCP from your serial/Spinel event loop:

```c
#include "zigbee_ncp_ffi.h"

/* Wire up your persistent key-value store (e.g., ESP-IDF NVS): */
zigbee_ncp_nv_vtable_t nv = {
    .ctx = my_nvs_ctx,
    .get = my_nv_get,
    .set = my_nv_set,
    .del = my_nv_del,
    .len = my_nv_len,
};

/* Create the coordinator instance (returns NULL on invalid/missing NV or OOM): */
ZigbeeNcpHandle *ncp = zigbee_ncp_create(
    coordinator_ieee,
    tclk_seed_32,          /* REQUIRED in production: 32 hardware CSPRNG bytes (never NULL!) */
    nv,                    /* Zeroed vtable fails closed unless compiled with `nv-ffi-fallback` */
    on_znp_tx, znp_ctx,
    on_spinel_tx, rcp_ctx
);
if (!ncp) {
    return;
}

/* Optional: enable OpenThread StreamRaw TX metadata framing on outbound Spinel frames: */
zigbee_ncp_set_ot_stream_raw_meta(ncp, true);

/* Optional: coalesce multiple ZNP replies from one call into a single znp_tx_cb slice: */
zigbee_ncp_set_znp_tx_batching(ncp, true);

/* Feed incoming ZNP bytes, incoming Spinel frames, and advance timers (in microseconds): */
zigbee_ncp_feed_znp_bytes(ncp, rx_buf, rx_len, now_us);
zigbee_ncp_feed_spinel_frame(ncp, spinel_frame, frame_len, now_us);
zigbee_ncp_tick(ncp, now_us);

/* Call when the USB/serial host disconnects (keeps Zigbee network & radio state intact): */
zigbee_ncp_on_host_disconnect(ncp);

/* Free resources on shutdown: */
zigbee_ncp_destroy(ncp);
```

> **Security warning (`tclk_seed_32`):** Always pass 32 bytes from a hardware CSPRNG (such as `esp_fill_random()`). Passing `NULL` falls back to a deterministic/weak seed and **must never be used in production**, as it makes derived Trust Center Link Keys predictable.
>
> **Fail-closed NV note:** A zero-initialized `zigbee_ncp_nv_vtable_t` falls back to in-memory storage **only** when `zigbee-ncp` is compiled with the `nv-ffi-fallback` feature. The prebuilt ESP32-S3 library disables `nv-ffi-fallback`, so a `NULL` vtable fails closed (`zigbee_ncp_create` returns `NULL`).

<details>
<summary>ESP-IDF CMake setup & required hardware AES symbols</summary>

Link `libzigbee_ncp.a` in your ESP-IDF component `CMakeLists.txt`:

```cmake
# Component CMakeLists.txt
add_prebuilt_library(zigbee_ncp "${CMAKE_CURRENT_SOURCE_DIR}/prebuilt/libzigbee_ncp.a"
    PRIV_REQUIRES esp_hw_support mbedtls)
target_include_directories(${COMPONENT_LIB} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(${COMPONENT_LIB} PRIVATE zigbee_ncp)
```

In addition to standard libc `malloc`, `free`, `realloc`, `memalign`, and `abort`, the prebuilt ESP32-S3 archive enables `ieee802154-core/aes-hw-esp32s3` for hardware AES-128-CCM\* acceleration and expects your firmware to provide three C symbols:

- `esp32s3_hw_aes128_ecb_encrypt`
- `esp32s3_hw_aes128_ecb_encrypt_blocks`
- `esp32s3_hw_aes128_ccm_star_crypt`

Exact prototypes and null-pointer contracts are documented in [`zigbee_ncp_ffi.h`](../crates/zigbee-ncp/include/zigbee_ncp_ffi.h); see the reference ESP-IDF implementation in [`open-multipan/.../zigbee_ncp_task.c`](https://github.com/gregoreesmaa/open-multipan/blob/main/firmware/zbt2-stock-multipan/esp32s3/main/zigbee_ncp_task.c).

</details>

<details>
<summary>Pure-Rust software AES for non-ESP32-S3 chips</summary>

To build `libzigbee_ncp.a` for other microcontrollers without external AES symbols, omit `aes-hw-esp32s3`:

- Depend on `zigbee-ncp` with `default-features = false, features = ["ffi", "crc-small-table", "radio-spinel", "tables-256"]`, **or**
- In [`firmware/esp32s3-zigbee-ncp-shim/Cargo.toml`](../firmware/esp32s3-zigbee-ncp-shim/Cargo.toml), remove `"aes-hw-esp32s3"` from `ieee802154-core` and replace `profile-zbt2-esp32s3` with explicit features omitting `aes-hw-esp32s3` (`["ffi", "radio-spinel", "multipan-shaper", "green-power", "touchlink", "tables-256", "nv-ram-cache"]`).

No external AES linker symbols are required, and `ieee802154-core` compiles under `#![forbid(unsafe_code)]`.

</details>
