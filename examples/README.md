# `zigbee-host` Examples

Ready-to-use configurations, service units, and Rust code showing how to run `zigbee-host` in both **on-host** (`zigbee-ncp-host`) and **in-firmware** (Nabu Casa ZBT-2 ESP32-S3 onboard NCP) deployments with stock **Home Assistant ZHA** (`radio_type: znp`) or **Zigbee2MQTT** (`adapter: zstack`).

## Index

| Example | Use Case | Client / Consumer |
|---|---|---|
| [`zha-setup.md`](zha-setup.md) | Step-by-step Home Assistant ZHA setup (`socket://...` and direct USB `-if02`), MultiPAN channel alignment, and zero-re-pair Z2M migration | Home Assistant ZHA (`zigpy-znp`, `radio_type: znp`) |
| [`z2m-on-host.yaml`](z2m-on-host.yaml) | Zigbee2MQTT `configuration.yaml` snippet for `zigbee-ncp-host` over TCP (`tcp://127.0.0.1:6638`) | Zigbee2MQTT (`adapter: zstack`) |
| [`z2m-in-firmware-zbt2.yaml`](z2m-in-firmware-zbt2.yaml) | Zigbee2MQTT `configuration.yaml` snippet for ZBT-2 onboard ESP32-S3 NCP over USB CDC (`...-if02`) | Zigbee2MQTT (`adapter: zstack`) |
| [`zigbee-ncp-host.service`](zigbee-ncp-host.service) | Hardened Linux `systemd` service unit for running `zigbee-ncp-host` with `0700` state directory and `dialout` access | `zigbee-ncp-host` (Linux) |
| [`../crates/zigbee-ncp/examples/minimal_ncp.rs`](../crates/zigbee-ncp/examples/minimal_ncp.rs) | Minimal runnable `#![no_std]`-compatible Rust example feeding a ZNP `SYS_PING` frame and ticking `ZigbeeNcp` | Embedded / host Rust consumers |

---

## Quick Start

### 1. Build & Run the On-Host Daemon (`zigbee-ncp-host`)

```sh
cargo build --release -p zigbee-ncp --features std --bin zigbee-ncp-host

# Show all flags and connection examples:
./target/release/zigbee-ncp-host --help

# Example: bridge a Spinel RCP on /dev/ttyACM0 (or tcp://127.0.0.1:9999) to ZNP on 127.0.0.1:6638:
./target/release/zigbee-ncp-host \
  --spinel /dev/ttyACM0 \
  --listen 127.0.0.1:6638 \
  --nv-file ./zigbee_ncp_nv.bin
```

> **Note:** Outside Home Assistant OS / Zigbee2MQTT add-on, always pass `--nv-file` pointing to a writable path (the default is `/config/zigbee2mqtt/zigbee_ncp_nv.bin`). On a ZBT-2 Dual-CDC `if02` port, also pass `--spinel-wire-iid 0`.
>
> **Security tip:** Pass `--listen 127.0.0.1:6638` whenever ZHA or Zigbee2MQTT runs on the same host — `--listen` defaults to `0.0.0.0:6638` and the ZNP TCP protocol is unauthenticated.

Then point your Zigbee coordinator at `127.0.0.1:6638`:
- **Home Assistant ZHA:** Radio type **ZNP**, serial device path `socket://127.0.0.1:6638` (see [`zha-setup.md`](zha-setup.md)).
- **Zigbee2MQTT:** `adapter: zstack`, `port: tcp://127.0.0.1:6638` (see [`z2m-on-host.yaml`](z2m-on-host.yaml)).

### 2. Run the Minimal Rust Library Example

```sh
cargo run -p zigbee-ncp --example minimal_ncp
```

This exercises `zigbee_ncp::ZigbeeNcp` directly in-process with `InMemoryNvStore` (no radio hardware required), demonstrating how embedded or custom host integrations feed ZNP bytes, drain responses, and drive `tick(now_us)`.
