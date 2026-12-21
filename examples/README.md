# Examples & Setup Guides

You can run `open-znp` in two ways: flashed directly onto a **Home Assistant Connect ZBT-1 / ZBT-2** stick (no extra software on your server), or as a **Linux/macOS background app** (`zigbee-ncp-host`) bridging a USB radio over localhost. Both work out of the box with **Home Assistant ZHA** and **Zigbee2MQTT**.

| File | When to use it |
|---|---|
| [`zha-setup.md`](zha-setup.md) | Setting up Home Assistant ZHA (ZBT-2 direct USB or Linux/macOS app), matching your Thread channel, or switching from Zigbee2MQTT without re-pairing |
| [`z2m-in-firmware-zbt2.yaml`](z2m-in-firmware-zbt2.yaml) | Connecting Zigbee2MQTT directly to a ZBT-2 running built-in firmware over USB |
| [`z2m-on-host.yaml`](z2m-on-host.yaml) | Connecting Zigbee2MQTT to the `zigbee-ncp-host` background app over `127.0.0.1:6638` |
| [`zigbee-ncp-host.service`](zigbee-ncp-host.service) | Running `zigbee-ncp-host` automatically on Linux with `systemd` |
| [`../crates/zigbee-ncp/examples/minimal_ncp.rs`](../crates/zigbee-ncp/examples/minimal_ncp.rs) | Minimal Rust example showing how to drive the `zigbee-ncp` library in your own app |

## Quick Start: Linux/macOS App (`zigbee-ncp-host`)

```sh
cargo build --release -p zigbee-ncp --features std --bin zigbee-ncp-host
./target/release/zigbee-ncp-host \
  --spinel /dev/ttyACM0 \
  --listen 127.0.0.1:6638 \
  --nv-file ./zigbee_ncp_nv.bin
```

- **Save path (`--nv-file`):** Always point `--nv-file` at a writable file where your paired devices and network keys can be saved safely.
- **Security tip:** Keep `--listen 127.0.0.1:6638` when Home Assistant or Zigbee2MQTT runs on the same machine (`--listen` defaults to `0.0.0.0:6638`, and the ZNP TCP port has no password).
- **Connecting to a ZBT-2 `if02` Spinel bridge?** You may also need `--spinel-wire-iid 0` – see [Troubleshooting – wrong_iid / Spinel Wire IID](../docs/TROUBLESHOOTING.md#5-zigbee-ncp-host-connects-but-logs-wrong_iid-or-gets-no-radio-response).

Then point your smart-home app at `127.0.0.1:6638`:
- **Home Assistant ZHA:** Radio type **ZNP**, path `socket://127.0.0.1:6638` (see [ZHA Setup – Option B: Linux/macOS App](zha-setup.md#option-b-linuxmacos-app-socket1270016638)).
- **Zigbee2MQTT:** `adapter: zstack`, `port: tcp://127.0.0.1:6638` (see [`z2m-on-host.yaml`](z2m-on-host.yaml)).

## Quick Start: Rust Library Example (`minimal_ncp`)

```sh
cargo run -p zigbee-ncp --example minimal_ncp
```

Runs completely in memory with no USB radio required – a quick way to see how `ZigbeeNcp` handles incoming frames, replies, and periodic ticks.
