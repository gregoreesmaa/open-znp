# Device Profiles and Feature Guide

`open-znp` is structured as a composable set of `no_std` Rust crates (`ieee802154-core`, `zigbee-znp`, `zigbee-host`, `zigbee-ncp`) that scale from constrained single-chip Cortex-M33 dongles (64 KiB SRAM) up to dual-chip MultiPAN adapters and full Linux/macOS/Raspberry Pi hosts.

## Device Classes

| Class | Target Hardware | Radio Transport | Default Cargo Profile | RAM / Flash Budget | Notes |
| --- | --- | --- | --- | --- | --- |
| **Class A** | Connect ZBT-1 (`EFR32MG21`, Cortex-M33) | Direct RAIL (`radio-direct`) | `profile-zbt1-mg21` | `<= 64 KiB` RAM (`63,944 / 65,536 B`, `1,588 B` free) / `<= 456 KiB` Flash | Standalone single-chip Zigbee 3.0 ZNP NCP (`zigbee_ncp_zbt1_mg21.gbl`): `128` devices, `128` source routes (`1` route × `6` hops, `3.0 KB`), `32` direct sleepy end-device children (`end_device_capacity = true`), Green Power + Touchlink ON by default, `40 KiB` Rust static `.bss` heap arena, `7,168 B` (7 KiB) stack, `1,024 B` UART RX/TX buffers, chunked NVM3 (`384` slots, `32 KiB`), Direct-RAIL + HW RADIOAES, `115200` bps RTS/CTS (`USART0`), official SkyConnect `product_id` UUID (`e9926794-bb2c-4ec8-9f36-d9c6794a81fb`), anti-bricking recovery |
| **Class B** | Connect ZBT-2 (`ESP32-S3` MultiPAN Bridge + `EFR32MG24` RCP) | OpenThread Multi-IID Spinel IID 1 (`radio-spinel`) | `profile-zbt2-esp32s3` | ESP32-S3 internal SRAM + 8 MB Flash | Onboard Zigbee 3.0 ZNP NCP on USB-CDC `if02` alongside Thread OTBR on `if00`; full tables (`256` devices), Storm Shaper, Green Power, Touchlink, `nv-ram-cache`, ESP32-S3 hardware AES |
| **Class C** | Linux / macOS / Raspberry Pi Host + Stock OpenThread RCP | OpenThread Multi-IID Spinel (`radio-spinel`) | `profile-host` | Host RAM / disk | Runs `zigbee-ncp-host` binary (`std`) exposing a ZNP TCP socket to ZHA (`zigpy-znp`) or Zigbee2MQTT (`zigbee-herdsman`) |
| **Class D** | `EFR32MG24` Standalone NCP / Custom MCUs (Cortex-M33, RISC-V, etc.) | Direct RAIL (`radio-direct`) or custom PHY vtable | `profile-zbt2-mg24` | `<= 256 KiB` RAM / `<= 1400 KiB` Flash (MG24) | Standalone single-chip Zigbee 3.0 ZNP NCP (`zigbee_ncp_zbt2_mg24.gbl`) or custom `libzigbee_ncp.a` staticlib: `256` devices, `256` source routes (`3` routes × `12` hops), `32` direct sleepy children, Green Power + Touchlink ON, `96 KiB` Rust static `.bss` heap arena, chunked NVM3 (`768` slots, `64 KiB`), Direct-RAIL + HW RADIOAES (`+20 dBm`), `460800` bps `FLOW_CTRL_NONE` (`EUSART0`) |

## Preset Cargo Profiles

All preset profiles are defined on `crates/zigbee-ncp/Cargo.toml` and can be built with `--no-default-features --features <profile>`.

| Profile Feature | Enabled Features | Primary Target |
| --- | --- | --- |
| `profile-zbt1-mg21` | `ffi`, `crc-small-table`, `radio-direct`, `tables-128`, `green-power`, `touchlink`, `aes-hw-ffi` | Class A: Connect ZBT-1 (`EFR32MG21`) |
| `profile-zbt2-mg24` | `ffi`, `crc-small-table`, `radio-direct`, `tables-256`, `green-power`, `touchlink`, `nv-ram-cache`, `aes-hw-ffi` | Class D: Standalone `EFR32MG24` (`zigbee_ncp_zbt2_mg24.gbl`) and larger Cortex-M33 MCUs |
| `profile-zbt2-esp32s3` | `ffi`, `radio-spinel`, `multipan-shaper`, `green-power`, `touchlink`, `tables-256`, `nv-ram-cache`, `aes-hw-esp32s3` | Class B: Connect ZBT-2 (`ESP32-S3` onboard MultiPAN NCP) |
| `profile-host` | `std`, `radio-spinel`, `multipan-shaper`, `green-power`, `touchlink`, `tables-256` | Class C: Linux / macOS / Raspberry Pi `zigbee-ncp-host` daemon |

### EFR32 Standalone Profile Specifications

| Spec | `profile-zbt1-mg21` (`EFR32MG21`) | `profile-zbt2-mg24` (`EFR32MG24`) |
| --- | --- | --- |
| Firmware Image | `zigbee_ncp_zbt1_mg21.gbl` | `zigbee_ncp_zbt2_mg24.gbl` |
| Max Devices (Address Map / Link Keys) | `128` | `256` |
| Source Routes | `128` (`1` route × `6` hops, `3.0 KB`) | `256` (`3` routes × `12` hops) |
| Direct Sleepy End-Device Children | `32` (`end_device_capacity = true`) | `32` (`end_device_capacity = true`) |
| Green Power & Touchlink | ON by default | ON by default |
| Rust Static Heap Arena (`.bss`) | `40 KiB` | `96 KiB` |
| Stack / SRAM Budget | `7,168 B` (7 KiB) stack; `63,944 / 65,536 B` used (`1,588 B` free SRAM) | `<= 256 KiB` SRAM |
| UART RX/TX Buffers | `1,024 B` RX / `1,024 B` TX | EUSART0 DMA/ring buffers |
| Persistent Storage | Chunked NVM3 (`384` slots, `32 KiB`) | Chunked NVM3 (`768` slots, `64 KiB`) |
| Radio & Crypto | Direct-RAIL + HW RADIOAES | Direct-RAIL + HW RADIOAES (`+20 dBm`) |
| Host UART | `115200` bps, RTS/CTS (`USART0`) | `460800` bps, `FLOW_CTRL_NONE` (`EUSART0`) |
| GBL `product_id` UUID | Official SkyConnect `e9926794-bb2c-4ec8-9f36-d9c6794a81fb` | Board-validated (`zbt2-mg24` flash layout) |

## Practical Difference: Which Firmware Should I Pick?

| Firmware / Deployment | Hardware | Protocols | Mesh Scale & Direct Children | Host Protocol | Maturity & Practical Trade-offs |
| --- | --- | --- | --- | --- | --- |
| **`zigbee_ncp_zbt1_mg21.gbl`** (`profile-zbt1-mg21`) | Connect ZBT-1 (`EFR32MG21`) | Zigbee 3.0 only (ZGP + Touchlink ON) | `128` devices, `128` source routes (`1` × `6` hops), `32` direct sleepy children | ZNP (`115200` bps RTS/CTS) | Open-source Rust stack with EmberZNet-parity features and anti-bricking recovery. **Verification status:** CI-built, verified with `1,740` `sim_zbt1.c` host-simulation tests, and sibling-MG24-tested; awaiting physical ZBT-1 user verification. |
| **`zigbee_ncp_zbt2_mg24.gbl`** (`profile-zbt2-mg24`) | Connect ZBT-2 radio chip / standalone `EFR32MG24` | Zigbee 3.0 only (ZGP + Touchlink ON) | `256` devices, `256` source routes (`3` × `12` hops), `32` direct sleepy children | ZNP (`460800` bps `FLOW_CTRL_NONE`) | Full-table single-chip Rust NCP with `+20 dBm` TX, `96 KiB` heap, and `64 KiB` NVM3. Best choice if you want dedicated Zigbee-only on MG24 hardware without MultiPAN. |
| **`open-multipan`** (ZBT-2 MultiPAN, `profile-zbt2-esp32s3`) | Connect ZBT-2 (`ESP32-S3` + `EFR32MG24`) | Concurrent Thread (`if00`) + Zigbee 3.0 (`if02`) | `256` devices, full tables, Storm Shaper, ZGP + Touchlink ON | ZNP on USB-CDC `if02` + OTBR Spinel on `if00` | Production-proven on live ZBT-2 hardware with ZHA and OTBR running simultaneously on one stick, with zero host daemon overhead. |
| **`zigbee-ncp-host`** (`profile-host`) | Linux / macOS / Raspberry Pi + any stock OpenThread Multi-IID RCP | Concurrent Thread + Zigbee 3.0 (via RCP) | `256` devices, full tables, Storm Shaper, ZGP + Touchlink ON | ZNP over TCP socket | Best choice when you already run an OpenThread RCP on another dongle or want host-side debugging, logging, and rapid iteration without reflashing MCU firmware. |
| **Native EmberZNet** (Silicon Labs EZSP) | Connect ZBT-1 (`EFR32MG21`) / ZBT-2 (`EFR32MG24`) | Zigbee 3.0 only | ~200+ routed mesh on ZBT-1 (with router backbone), `32` direct children | EZSP / CPC (`bellows` / `ember`) | Closed-source vendor reference stack with years of field history and ~200+ routed device scaling on ZBT-1. Pick this if you need maximum field-proven stability on ZBT-1 today or a 130+ device ZBT-1 mesh. |

## Composable Cargo Feature Reference

You can mix and match individual features instead of (or on top of) a preset profile to tune RAM, Flash, and protocol capabilities for custom hardware:

- **`tables-128`**: Sizes coordinator routing (`128` source routes, `1` route × `6` hops, `3.0 KB`), address-map (`128` devices), child (`32` direct sleepy children), APS group/binding, and ZNP NV item tables (`zigbee-host/tables-128` + `zigbee-znp/nv-compact`) to fit comfortably inside `64 KiB` SRAM MCUs like `EFR32MG21` with a `40 KiB` static heap arena. Mutually contrasted with `tables-256`.
- **`multipan-shaper`**: Enables the Multi-PAN Storm Shaper rate-limiter and TX pacing logic (`zigbee-host/multipan-shaper`) so Zigbee broadcast bursts do not starve concurrent Thread traffic on shared MultiPAN radios.
- **`green-power`**: Enables Zigbee Green Power (ZGP) proxy and ZNP `GP` subsystem commands (`zigbee-host/green-power` + `zigbee-znp/green-power`). Omit on ultra-constrained targets when battery-less Green Power switches are not used.
- **`touchlink`**: Enables Inter-PAN Zigbee Light Link / Touchlink commissioning support (`zigbee-host/touchlink`).
- **`radio-direct`**: Enables the zero-Spinel radio-direct FFI transport (`zigbee_ncp_create_direct_radio` + C radio vtable) for single-chip SoCs where Rust drives a local 802.15.4 transceiver (such as Silicon Labs RAIL) directly.
- **`radio-spinel`**: Enables the OpenThread Multi-IID Spinel / HDLC-Lite codec (`ieee802154-core/spinel` + `zigbee-host/radio-spinel`) for dual-chip MultiPAN bridges and host daemons communicating with an OpenThread RCP over UART.
- **`aes-hw-ffi`**: Routes AES-128 ECB and CCM* operations through target-neutral `extern "C"` symbols (`zigbee_hw_aes128_*`) implemented by platform firmware (for example, EFR32 RADIOAES). Reduces Flash and speeds up frame security compared to software AES.
- **`nv-ram-cache`**: Enables the in-RAM NV read cache in the FFI layer (`zigbee-ncp/nv-ram-cache`) to avoid repeated flash/NVS reads on targets with ample SRAM (such as ESP32-S3). Disable on 64 KiB SRAM MCUs where NVM3 already caches active objects.

Additional low-level flags used by the presets:

- **`crc-small-table`**: Uses a compact nibble-lookup CRC implementation (`ieee802154-core/crc-small-table`) to save Flash on embedded targets.
- **`tables-256`**: Selects full-capacity coordinator tables for 100+ device meshes.
- **`aes-hw-esp32s3`**: Routes AES-128 ECB/CCM* through ESP-IDF `esp32s3_hw_aes128_*` symbols on ESP32-S3 (takes precedence over `aes-hw-ffi` if both are enabled).

## Building EFR32 Staticlibs and `.gbl` Images

From the repository root, install the Cortex-M33 target once:

```bash
rustup target add thumbv8m.main-none-eabihf
```

Build the Rust staticlib for ZBT-1 (`EFR32MG21`) or ZBT-2 radio chip (`EFR32MG24`):

```bash
# ZBT-1 (EFR32MG21, 40 KiB static .bss heap)
cargo build --release --target thumbv8m.main-none-eabihf \
  --manifest-path firmware/efr32-zigbee-ncp-shim/Cargo.toml \
  --no-default-features --features zbt1

# ZBT-2 MG24 (EFR32MG24, 96 KiB static .bss heap)
cargo build --release --target thumbv8m.main-none-eabihf \
  --manifest-path firmware/efr32-zigbee-ncp-shim/Cargo.toml \
  --no-default-features --features mg24
```

Then run `firmware/efr32-zigbee-ncp/build_gbl.sh --board zbt1-mg21` or `--board zbt2-mg24` inside `ghcr.io/nabucasa/silabs-firmware-builder` to link the Simplicity SDK RAIL + NVM3 C shell, enforce the Flash/RAM ceilings (`456 KiB` / `64 KiB` for `zbt1-mg21`, `1400 KiB` / `256 KiB` for `zbt2-mg24`), and emit validated `.gbl` images.

To flash a `.gbl` image safely with GBL3 TLV, CRC-32, flash-bounds, and `product_id` verification, use [`scripts/efr32_flash.py`](../scripts/efr32_flash.py) (`--board zbt1-mg21` or `--board zbt2-mg24`). For stock EmberZNet/RCP migration via `universal-silabs-flasher`, pass `--allow-cross-flashing`; after XMODEM-CRC upload completes, the flasher waits `2.0 s` (`RUN_APPLICATION_DELAY_S = 2.0`) to verify the new application boots cleanly without bouncing back to the `BL >` bootloader prompt.

## Anti-Bricking Recovery on Connect ZBT-1

Home Assistant Connect ZBT-1 (`EFR32MG21`) does not expose a physical bootloader button or dedicated hardware entry pin on the USB dongle. If a faulty firmware image crashed on startup or wedged UART handling without a recovery path, the dongle would be impossible to reflash over USB without disassembling the enclosure for SWD.

To prevent bricking, the EFR32 firmware (`firmware/efr32-zigbee-ncp/src/main.c`) enforces two independent recovery mechanisms:

### 1. Three-Strike Crash-Loop Auto-Bootloader

1. **Retained `.noinit` boot-crash guard**: A small struct (`g_boot_guard`, `magic = 0x5A425431`, `"ZBT1"`) lives in `.noinit` SRAM so its contents survive warm resets, watchdog resets, and hard faults.
2. **Earliest-boot increment**: At the very start of `app_init()`, before NVM3, RAIL, or Rust initialization runs, `boot_guard_early_check()` inspects `EMU->RSTCAUSE`. On a cold power-on reset (`EMU_RSTCAUSE_POR`), `crash_count` is initialized to `1`. On any non-POR reset (watchdog, hard fault, panic, or software reset before healthy uptime), `crash_count` is incremented.
3. **4-second hardware watchdog (`WDOG0`)**: Immediately after the boot guard check, `WDOG0` is armed with a ~4.1 s timeout on the 1 kHz ULFRCO clock. Any initialization wedge or main-loop hang triggers a hardware reset, advancing `crash_count`.
4. **Panic and HardFault traps**: Both the Rust `#[panic_handler]` (`zigbee_efr32_panic_trap()`) and `HardFault_Handler()` increment `crash_count` and trigger `NVIC_SystemReset()`.
5. **Automatic Gecko Bootloader entry on strike 3**: As soon as `crash_count >= 3`, the firmware stops RAIL, resets `crash_count` to `0`, disables IRQs, and calls `bootloader_rebootAndInstall()`. The dongle immediately enters the Silicon Labs Gecko Bootloader UART menu, ready to accept a known-good `.gbl` image over XMODEM-CRC.
6. **10-second healthy-uptime clear**: Once the main loop runs cleanly for 10 continuous seconds (`ZIGBEE_BOOT_HEALTHY_UPTIME_US = 10_000_000`), `crash_count` is cleared to `0` so normal long-term operation never accumulates strikes.

### 2. In-Band ZNP Software Bootloader Entry

For normal firmware updates without power-cycling or inducing a fault, `app_process_action()` runs a 6-byte sliding sniffer (`zigbee_efr32_sniff_bootloader_trigger()`) on raw UART RX bytes before forwarding them to `zigbee_ncp_feed_znp_bytes()`:

- **Standard ZNP `SYS_RESET_REQ` with `Type = 0x02` (bootloader)**: `FE 01 41 00 02 42`
- **Dedicated magic bootloader frame**: `FE 00 41 00 02 43`

When either 6-byte sequence is received on the host UART, the firmware immediately calls `enter_gecko_bootloader()`, cleanly shutting down RAIL and invoking `bootloader_rebootAndInstall()` so host flashing tools (such as [`scripts/efr32_flash.py`](../scripts/efr32_flash.py) or `universal-silabs-flasher`) can upload a new `.gbl` image in-band.

## Verification & Test Suite (`v1.0.0`)

Every release profile is continuously verified in CI across protocol, firmware, and scale harnesses:

- **28-frame Wireshark `tshark` CI cross-dissector ([`scripts/verify_pcap_tshark.py`](../scripts/verify_pcap_tshark.py)):** Generates a 28-frame IEEE 802.15.4 / Zigbee PRO / ZGP / Touchlink PCAP corpus across all 9 protocol families, independently decrypts and dissects every frame with Wireshark `tshark`, and runs a negative 1-byte corruption self-check.
- **100-device 4-phase chaos-mesh simulator ([`crates/zigbee-host/tests/chaos_mesh_100dev.rs`](../crates/zigbee-host/tests/chaos_mesh_100dev.rs)):** Exercises a 100-device routed mesh across 4 stress phases (provisioning, steady-state traffic, churn/fault injection, and recovery).
- **20-vendor ecosystem replay & normal-behavior invariance suites ([`crates/zigbee-host/tests/vendor_20_ecosystems.rs`](../crates/zigbee-host/tests/vendor_20_ecosystems.rs), [`crates/zigbee-ncp/tests/vendor_20_ncp_quirks.rs`](../crates/zigbee-ncp/tests/vendor_20_ncp_quirks.rs)):** Replays real-world join, reporting, and quirk patterns from 20 Zigbee device ecosystems while verifying standard Zigbee 3.0 behavior remains invariant.
- **EFR32 C-shell host simulator ([`firmware/efr32-zigbee-ncp/tests/sim_zbt1.c`](../firmware/efr32-zigbee-ncp/tests/sim_zbt1.c)):** Runs `1,740` automated tests covering Direct-RAIL framing, chunked NVM3 persistence, RADIOAES FFI, three-strike crash-loop recovery, and in-band bootloader sniffing.
