# `efr32-zigbee-ncp-shim`

`#![no_std]` Rust staticlib shim (`libzigbee_ncp.a`) for running `zigbee-ncp` directly on Silicon Labs EFR32 Cortex-M33 SoCs:

- **`zbt1` (default):** `EFR32MG21` (64 KiB SRAM, 512 KiB Flash): `zigbee-ncp/profile-zbt1-mg21` (`radio-direct`, `tables-128`, `green-power`, `touchlink`, `crc-small-table`, `aes-hw-ffi`), `128` devices, `40 KiB` static `.bss` heap, `7,168 B` (7 KiB) stack, `1,024 B` UART RX/TX buffers, `63,944 / 65,536 B` SRAM used (`1,588 B` free SRAM), official SkyConnect `product_id` UUID (`e9926794-bb2c-4ec8-9f36-d9c6794a81fb`).
- **`mg24`:** `EFR32MG24` on ZBT-2 radio chip (256 KiB SRAM, 1536 KiB Flash): `zigbee-ncp/profile-zbt2-mg24` (`radio-direct`, `tables-256`, `green-power`, `touchlink`, `nv-ram-cache`, `crc-small-table`, `aes-hw-ffi`), `256` devices, `96 KiB` static `.bss` heap.

## Prerequisites

Install the Cortex-M33 hard-float target:

```bash
rustup target add thumbv8m.main-none-eabihf
```

## Building `libzigbee_ncp.a`

Run from `firmware/efr32-zigbee-ncp-shim/`:

### ZBT-1 (`EFR32MG21`, default profile)

```bash
cargo build --release --target thumbv8m.main-none-eabihf
```

Output: `target/thumbv8m.main-none-eabihf/release/libzigbee_ncp.a`

### ZBT-2 Radio Chip (`EFR32MG24`)

```bash
cargo build --profile release-mg24 --target thumbv8m.main-none-eabihf --no-default-features --features mg24
```

Output: `target/thumbv8m.main-none-eabihf/release-mg24/libzigbee_ncp.a` (or use `--release` for `opt-level = "z"`).

### Optional Feature Add-ons & Custom Heap Size

You can enable optional features (`green-power`, `touchlink`, `multipan-shaper`) and override the static `.bss` heap size at compile time with `ZIGBEE_NCP_HEAP_BYTES` (must be a multiple of 8 and `>= 1024`):

```bash
ZIGBEE_NCP_HEAP_BYTES=40960 cargo build --release --target thumbv8m.main-none-eabihf --features zbt1,touchlink
```

## C Firmware Integration

The staticlib exports:
- All `zigbee_ncp_*` C ABI functions from `zigbee_ncp::ffi`.
- `void zigbee_ncp_heap_stats(uint32_t *used_out, uint32_t *peak_out, uint32_t *capacity_out)` for live heap usage and peak watermark telemetry (any pointer may be `NULL`).

The linking C firmware must provide:
- `__attribute__((noreturn)) void zigbee_efr32_panic_trap(void)` - called by the Rust `#[panic_handler]` to increment the retained crash counter and reboot into Gecko Bootloader recovery.
- The Direct-RAIL and hardware AES-128 FFI callbacks expected by `zigbee-ncp` (`radio-direct`, `aes-hw-ffi`).

## Testing & Flashing

- **C-shell simulation (`1,740` tests):** `firmware/efr32-zigbee-ncp/tests/sim_zbt1.c` validates Direct-RAIL framing, chunked NVM3 persistence, RADIOAES FFI, three-strike crash-loop recovery, and in-band bootloader sniffing.
- **GBL image build:** Run `firmware/efr32-zigbee-ncp/build_gbl.sh --board zbt1-mg21` or `--board zbt2-mg24` inside `ghcr.io/nabucasa/silabs-firmware-builder`.
- **Safe flashing:** Flash with [`scripts/efr32_flash.py`](../../scripts/efr32_flash.py) (`--board zbt1-mg21` or `--board zbt2-mg24`; pass `--allow-cross-flashing` when migrating from stock EmberZNet/RCP via `universal-silabs-flasher`). After upload, the flasher performs a `2.0 s` post-boot verification check to confirm the application starts cleanly without returning to the `BL >` bootloader prompt.
