// SPDX-License-Identifier: MIT OR Apache-2.0

//! Host-side Zigbee 3.0 NCP daemon (`zigbee-ncp-host`).
//!
//! Bridges a MultiPAN RCP Spinel `IID 1` serial/TCP transport (HDLC-Lite framed)
//! to a Z-Stack 3.x.0 ZNP TCP server (`--listen 127.0.0.1:6638`) for stock
//! Home Assistant ZHA (`radio_type: znp`, `socket://<host>:6638`) or
//! Zigbee2MQTT (`adapter: zstack`, `port: tcp://<host>:6638`), with atomic
//! file-backed NV persistence (`--nv-file`) and 20 ms tick cadence.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process;
#[cfg(unix)]
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ieee802154_core::spinel::{
    decode_spinel_frame, decode_uint21, encode_hdlc, encode_spinel_frame, HdlcDecoder, Iid,
    SpinelCmd, SpinelError, SpinelFrame, SpinelHeader, SpinelProp, HDLC_FLAG,
};
use zeroize::Zeroize;
use zigbee_host::HostError;
use zigbee_ncp::{ZigbeeNcp, NV_ITEM_HOST_FC};
use zigbee_znp::{NvStore, NV_SYS_ID_INTERNAL};

const NV_FILE_MAGIC_V1: [u8; 8] = *b"ZNPNV1\0\0";
const NV_FILE_MAGIC_V2: [u8; 8] = *b"ZNPNV2\0\0";
const NV_ITEM_TCLK_SEED: u16 = 0x0002;
const NV_SUB_TCLK_SEED: u16 = 0x0000;
const DEFAULT_COORDINATOR_IEEE: u64 = 0x0012_4B00_0000_0001;
const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:6638";
const DEFAULT_NV_FILE: &str = "/config/zigbee2mqtt/zigbee_ncp_nv.bin";
const DEFAULT_BAUD: u32 = 460_800;
const TICK_INTERVAL: Duration = Duration::from_millis(20);
const NV_FLUSH_DEBOUNCE: Duration = Duration::from_millis(300);
const HDLC_RX_BUF_CAP: usize = 2048;
const SPINEL_RX_READ_BUF_LEN: usize = 2048;
const ZNP_RX_READ_BUF_LEN: usize = 1024;
const EVENT_CHANNEL_CAP: usize = 256;
const SPINEL_TX_CHANNEL_CAP: usize = 32;
const MAX_EVENTS_PER_ITER: usize = 64;
const ZNP_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const RX_ERR_WINDOW: Duration = Duration::from_secs(60);
const RX_ERR_BURST_LIMIT: u32 = 5;
/// OpenThread `SPINEL_RESET_STACK` (`2`) payload for `SPINEL_CMD_RESET`.
const SPINEL_RESET_STACK: u8 = 2;
/// OpenThread Spinel `LAST_STATUS` reset range (`RESET_POWER_ON = 112` .. `RESET_WATCHDOG = 120`).
const SPINEL_STATUS_RESET_MIN: u32 = 112;
const SPINEL_STATUS_RESET_MAX: u32 = 120;
/// Bounded outbound queue capacity for stock OT RCP (`wire_iid == 0`) 1-in-flight pacing.
const OT_RCP_TX_QUEUE_CAP: usize = 128;
/// Fallback timeout waiting for `LAST_STATUS(RESET_*)` after `SPINEL_CMD_RESET(2)`.
const OT_RCP_RESET_TIMEOUT: Duration = Duration::from_millis(500);
/// Safety timeout waiting for `LAST_STATUS` TX-done after `PROP_VALUE_SET(STREAM_RAW)`.
const OT_RCP_STREAM_RAW_TIMEOUT: Duration = Duration::from_millis(2500);

enum DaemonEvent {
    SpinelFrame(Vec<u8>),
    SpinelClosed,
    ClientConnected(TcpStream, SocketAddr),
    ZnpBytes { conn_id: u64, bytes: Vec<u8> },
    ZnpDisconnected { conn_id: u64, error: Option<String> },
}

struct RxErrorBucket {
    window_start: Instant,
    logged: u32,
    suppressed: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RateLimitDecision {
    Log { prior_suppressed: u64 },
    Suppress,
}

struct RxErrorRateLimiter {
    window: Duration,
    burst_limit: u32,
    buckets: BTreeMap<&'static str, RxErrorBucket>,
}

impl RxErrorRateLimiter {
    fn new(window: Duration, burst_limit: u32) -> Self {
        Self {
            window,
            burst_limit,
            buckets: BTreeMap::new(),
        }
    }

    fn check(&mut self, category: &'static str, now: Instant) -> RateLimitDecision {
        let bucket = self.buckets.entry(category).or_insert(RxErrorBucket {
            window_start: now,
            logged: 0,
            suppressed: 0,
        });

        if now.saturating_duration_since(bucket.window_start) >= self.window {
            let prior_suppressed = bucket.suppressed;
            bucket.window_start = now;
            bucket.logged = 1;
            bucket.suppressed = 0;
            return RateLimitDecision::Log { prior_suppressed };
        }

        if bucket.logged < self.burst_limit {
            bucket.logged += 1;
            RateLimitDecision::Log {
                prior_suppressed: 0,
            }
        } else {
            bucket.suppressed = bucket.suppressed.saturating_add(1);
            RateLimitDecision::Suppress
        }
    }

    fn flush_expired(&mut self, now: Instant, mut on_summary: impl FnMut(&'static str, u64)) {
        for (&category, bucket) in &mut self.buckets {
            if now.saturating_duration_since(bucket.window_start) >= self.window {
                if bucket.suppressed > 0 {
                    on_summary(category, bucket.suppressed);
                    bucket.suppressed = 0;
                }
                bucket.logged = 0;
                bucket.window_start = now;
            }
        }
    }
}

fn spinel_rx_error_category(err: &HostError) -> &'static str {
    match err {
        HostError::WrongIid(_) => "wrong_iid",
        HostError::Spinel(_) => "spinel",
        HostError::Frame(_) => "frame",
        HostError::Nwk(_) => "nwk",
        HostError::ApsZcl(_) => "aps_zcl",
        HostError::MissingPendingTclk(_) => "missing_pending_tclk",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlowControl {
    None,
    Hw,
}

impl FlowControl {
    const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Hw => "hw",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DevicePreset {
    Zbt1OtRcp,
    Zbt2OtRcp,
    Zbt2Multipan,
}

struct CliConfig {
    spinel: String,
    baud: u32,
    flow_control: FlowControl,
    listen: String,
    nv_file: PathBuf,
    coordinator_ieee: u64,
    init_nwk_fc: u32,
    init_aps_fc: u32,
    spinel_wire_iid: u8,
    verbose: bool,
}

fn usage_text() -> String {
    format!(
        concat!(
            "zigbee-ncp-host {} - Zigbee 3.0 Z-Stack ZNP TCP bridge over a Spinel RCP\n",
            "\n",
            "Usage:\n",
            "  zigbee-ncp-host --spinel <serial-path|tcp://host:port> [options]\n",
            "\n",
            "Options:\n",
            "  --spinel <target>        Spinel RCP serial device (e.g. /dev/ttyACM0, /dev/cu.usbmodem*, COM3)\n",
            "                           or tcp://host:port (required)\n",
            "  --preset <name>          Hardware/firmware preset (explicit flags override preset defaults):\n",
            "                             zbt1-ot-rcp    (wire-iid 0, baud 460800, flow-control hw)\n",
            "                             zbt2-ot-rcp    (wire-iid 0, baud 460800, flow-control none)\n",
            "                             zbt2-multipan  (wire-iid 1, baud 460800, flow-control none)\n",
            "  --baud <rate>            Serial baud rate (default: {baud}; ignored for tcp:// and Windows)\n",
            "  --flow-control <none|hw> Serial flow control (default: none; hw enables RTS/CTS)\n",
            "  --rtscts                 Enable hardware RTS/CTS flow control (shorthand for --flow-control hw)\n",
            "  --listen <addr>          ZNP TCP listen address (default: {listen};\n",
            "                           use 127.0.0.1:6638 for local-only access)\n",
            "  --nv-file <path>         Atomic NV persistence file (default: {nv_file};\n",
            "                           override outside HAOS/Z2M add-on, e.g. ./zigbee_ncp_nv.bin)\n",
            "  --ieee <hex>             Coordinator 64-bit IEEE address in hex (default: {ieee:#018x})\n",
            "  --init-nwk-fc <u32>      Minimum initial outgoing NWK frame counter (default: 1)\n",
            "  --init-aps-fc <u32>      Minimum initial outgoing APS frame counter (default: 1)\n",
            "  --spinel-wire-iid <0..3> Spinel wire IID on transport (default: 1;\n",
            "                           use 0 for stock OpenThread RCP or ZBT-2 Dual-CDC if02)\n",
            "  --verbose                Log all ZNP TX/RX frames and disable Spinel RX error rate-limiting\n",
            "  -V, --version            Show version and exit\n",
            "  -h, --help               Show this help message and exit\n",
            "\n",
            "Examples:\n",
            "  # Home Assistant Connect ZBT-1 running stock OpenThread RCP:\n",
            "  zigbee-ncp-host --preset zbt1-ot-rcp --spinel /dev/ttyUSB0 --nv-file ./zigbee_ncp_nv.bin\n",
            "\n",
            "  # ZBT-2 Dual-CDC if02 (Linux) with a local NV file:\n",
            "  zigbee-ncp-host --spinel /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if02 \\\n",
            "    --spinel-wire-iid 0 --listen 127.0.0.1:6638 --nv-file ./zigbee_ncp_nv.bin\n",
            "\n",
            "  # Generic MultiPAN Spinel RCP over TCP (Linux / macOS / Windows):\n",
            "  zigbee-ncp-host --spinel tcp://127.0.0.1:9999 --listen 127.0.0.1:6638 \\\n",
            "    --nv-file ./zigbee_ncp_nv.bin\n",
            "\n",
            "Connecting a Zigbee client:\n",
            "  Home Assistant ZHA:  Radio type = ZNP, path = socket://<host>:6638\n",
            "  Zigbee2MQTT:         adapter: zstack,  port: tcp://<host>:6638\n",
        ),
        env!("CARGO_PKG_VERSION"),
        baud = DEFAULT_BAUD,
        listen = DEFAULT_LISTEN_ADDR,
        nv_file = DEFAULT_NV_FILE,
        ieee = DEFAULT_COORDINATOR_IEEE,
    )
}

enum ParseOutcome {
    Run(CliConfig),
    Help,
    Version,
}

fn parse_args_from<I, S>(iter: I) -> Result<ParseOutcome, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut spinel: Option<String> = None;
    let mut preset: Option<DevicePreset> = None;
    let mut baud: Option<u32> = None;
    let mut flow_control: Option<FlowControl> = None;
    let mut listen = DEFAULT_LISTEN_ADDR.to_string();
    let mut nv_file = PathBuf::from(DEFAULT_NV_FILE);
    let mut coordinator_ieee = DEFAULT_COORDINATOR_IEEE;
    let mut init_nwk_fc: u32 = 1;
    let mut init_aps_fc: u32 = 1;
    let mut spinel_wire_iid: Option<u8> = None;
    let mut verbose = false;

    let mut args = iter.into_iter().map(Into::into);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(ParseOutcome::Help),
            "-V" | "--version" => return Ok(ParseOutcome::Version),
            "--spinel" => {
                spinel = Some(args.next().ok_or("--spinel requires a value")?);
            }
            "--preset" => {
                let raw = args.next().ok_or("--preset requires a value")?;
                preset = Some(match raw.as_str() {
                    "zbt1-ot-rcp" => DevicePreset::Zbt1OtRcp,
                    "zbt2-ot-rcp" => DevicePreset::Zbt2OtRcp,
                    "zbt2-multipan" => DevicePreset::Zbt2Multipan,
                    _ => {
                        return Err(format!(
                            "invalid --preset value '{raw}': expected zbt1-ot-rcp, zbt2-ot-rcp, or zbt2-multipan"
                        ));
                    }
                });
            }
            "--baud" => {
                let raw = args.next().ok_or("--baud requires a value")?;
                let val = raw.parse::<u32>().map_err(|_| {
                    format!("invalid --baud value '{raw}': expected positive integer (e.g. 460800)")
                })?;
                if val == 0 {
                    return Err("--baud must be greater than 0".to_string());
                }
                baud = Some(val);
            }
            "--flow-control" => {
                let raw = args.next().ok_or("--flow-control requires a value")?;
                flow_control = Some(match raw.as_str() {
                    "none" => FlowControl::None,
                    "hw" => FlowControl::Hw,
                    _ => {
                        return Err(format!(
                            "invalid --flow-control value '{raw}': expected 'none' or 'hw'"
                        ));
                    }
                });
            }
            "--rtscts" => {
                flow_control = Some(FlowControl::Hw);
            }
            "--listen" => {
                listen = args.next().ok_or("--listen requires a value")?;
            }
            "--nv-file" => {
                nv_file = PathBuf::from(args.next().ok_or("--nv-file requires a value")?);
            }
            "--ieee" => {
                let raw = args.next().ok_or("--ieee requires a value")?;
                let trimmed = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
                coordinator_ieee = u64::from_str_radix(trimmed, 16).map_err(|_| {
                    format!("invalid --ieee hex value '{raw}': expected 64-bit hex (e.g. 0x00124b0000000001)")
                })?;
            }
            "--init-nwk-fc" => {
                let raw = args.next().ok_or("--init-nwk-fc requires a value")?;
                init_nwk_fc = raw.parse::<u32>().map_err(|_| {
                    format!("invalid --init-nwk-fc value '{raw}': expected unsigned 32-bit integer")
                })?;
            }
            "--init-aps-fc" => {
                let raw = args.next().ok_or("--init-aps-fc requires a value")?;
                init_aps_fc = raw.parse::<u32>().map_err(|_| {
                    format!("invalid --init-aps-fc value '{raw}': expected unsigned 32-bit integer")
                })?;
            }
            "--spinel-wire-iid" => {
                let raw = args.next().ok_or("--spinel-wire-iid requires a value")?;
                let val = raw.parse::<u8>().map_err(|_| {
                    format!("invalid --spinel-wire-iid value '{raw}': expected 0..=3 (1 for raw MultiPAN RCP, 0 for stock OT RCP / ZBT-2 if02)")
                })?;
                if val > 3 {
                    return Err(format!(
                        "--spinel-wire-iid must be 0..=3, got {val} (use 1 for raw MultiPAN RCP, 0 for stock OT RCP / ZBT-2 if02)"
                    ));
                }
                spinel_wire_iid = Some(val);
            }
            "--verbose" => {
                verbose = true;
            }
            other => {
                return Err(format!(
                    "unknown argument '{other}' (run with --help to see supported options)"
                ));
            }
        }
    }

    let spinel = spinel.ok_or(
        "missing required --spinel <serial-path|tcp://host:port> (e.g. /dev/ttyACM0 or tcp://127.0.0.1:9999)",
    )?;
    let (preset_wire_iid, preset_baud, preset_flow_control) = match preset {
        Some(DevicePreset::Zbt1OtRcp) => (0u8, 460_800u32, FlowControl::Hw),
        Some(DevicePreset::Zbt2OtRcp) => (0u8, 460_800u32, FlowControl::None),
        Some(DevicePreset::Zbt2Multipan) => (1u8, 460_800u32, FlowControl::None),
        None => (1u8, DEFAULT_BAUD, FlowControl::None),
    };
    Ok(ParseOutcome::Run(CliConfig {
        spinel,
        baud: baud.unwrap_or(preset_baud),
        flow_control: flow_control.unwrap_or(preset_flow_control),
        listen,
        nv_file,
        coordinator_ieee,
        init_nwk_fc,
        init_aps_fc,
        spinel_wire_iid: spinel_wire_iid.unwrap_or(preset_wire_iid),
        verbose,
    }))
}

fn parse_args() -> Result<ParseOutcome, String> {
    parse_args_from(env::args().skip(1))
}

/// File-backed [`NvStore`] with coalesced atomic write-and-rename persistence
/// and trailing IEEE CRC32 integrity verification (`ZNPNV2\0\0`).
const NV_FLUSH_RETRY_BACKOFF: Duration = Duration::from_secs(5);

struct FileNvStore {
    path: PathBuf,
    entries: BTreeMap<(u8, u16, u16), Vec<u8>>,
    dirty: bool,
    dirty_since: Option<Instant>,
    retry_after: Option<Instant>,
}

impl FileNvStore {
    fn open(path: PathBuf) -> io::Result<Self> {
        let mut entries = BTreeMap::new();
        if path.exists() {
            let mut bytes = fs::read(&path)?;
            let parsed_opt = decode_nv_file(&bytes);
            bytes.zeroize();
            if let Some(parsed) = parsed_opt {
                entries = parsed;
            } else {
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let mut backup_os = path.as_os_str().to_os_string();
                backup_os.push(format!(".corrupt.{ts}"));
                let backup_path = PathBuf::from(backup_os);
                match fs::rename(&path, &backup_path) {
                    Ok(()) => {
                        eprintln!(
                            "zigbee-ncp-host: warning: malformed NV file {}; backed up to {}",
                            path.display(),
                            backup_path.display()
                        );
                    }
                    Err(err) => {
                        eprintln!(
                            "zigbee-ncp-host: warning: malformed NV file {} (backup to {} failed: {err})",
                            path.display(),
                            backup_path.display()
                        );
                    }
                }
            }
        }
        Ok(Self {
            path,
            entries,
            dirty: false,
            dirty_since: None,
            retry_after: None,
        })
    }

    fn mark_dirty(&mut self) {
        self.dirty = true;
        if self.dirty_since.is_none() {
            self.dirty_since = Some(Instant::now());
        }
    }

    fn flush_if_dirty(&mut self) {
        if self.dirty && self.persist() {
            self.dirty = false;
            self.dirty_since = None;
            self.retry_after = None;
        }
    }

    fn flush_if_due(&mut self, now: Instant, debounce: Duration) {
        if let Some(retry_after) = self.retry_after {
            if now < retry_after {
                return;
            }
        }
        if let Some(since) = self.dirty_since {
            if now.saturating_duration_since(since) >= debounce {
                self.flush_if_dirty();
                if self.dirty {
                    self.retry_after = Some(now + NV_FLUSH_RETRY_BACKOFF);
                }
            }
        }
    }

    fn persist(&self) -> bool {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        let Some(mut encoded) = encode_nv_file(&self.entries) else {
            return false;
        };
        let mut tmp_os = self.path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp_path = PathBuf::from(tmp_os);
        #[cfg(unix)]
        let created = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path);
        #[cfg(not(unix))]
        let created = File::create(&tmp_path);
        let write_res = created.and_then(|mut f| {
            f.write_all(&encoded)?;
            f.sync_all()
        });
        encoded.zeroize();
        match write_res {
            Ok(()) => {
                if let Err(err) = fs::rename(&tmp_path, &self.path) {
                    eprintln!(
                        "zigbee-ncp-host: failed to rename NV file {}: {err}",
                        self.path.display()
                    );
                    return false;
                }
                if let Some(parent) = self.path.parent() {
                    let dir_path = if parent.as_os_str().is_empty() {
                        Path::new(".")
                    } else {
                        parent
                    };
                    if let Ok(dir) = File::open(dir_path) {
                        let _ = dir.sync_all();
                    }
                }
                true
            }
            Err(err) => {
                eprintln!(
                    "zigbee-ncp-host: failed to write NV file {}: {err}",
                    tmp_path.display()
                );
                false
            }
        }
    }
}

impl Drop for FileNvStore {
    fn drop(&mut self) {
        for val in self.entries.values_mut() {
            val.zeroize();
        }
    }
}

impl NvStore for FileNvStore {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        self.entries.get(&(sys_id, item_id, sub_id)).cloned()
    }

    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
        let data = self.entries.get(&(sys_id, item_id, sub_id))?;
        let n = data.len().min(out.len());
        out[..n].copy_from_slice(&data[..n]);
        Some(data.len())
    }

    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        let key = (sys_id, item_id, sub_id);
        if self.entries.get(&key).map(Vec::as_slice) == Some(value) {
            return;
        }
        if let Some(mut old) = self.entries.insert(key, value.to_vec()) {
            old.zeroize();
        }
        self.mark_dirty();
    }

    fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
        let key = (sys_id, item_id, sub_id);
        if self.entries.get(&key).map(Vec::as_slice) == Some(value) {
            return true;
        }
        if sys_id == NV_SYS_ID_INTERNAL && item_id == NV_ITEM_HOST_FC && sub_id == 0 {
            let prev = self.entries.insert(key, value.to_vec());
            if self.persist() {
                if let Some(mut old) = prev {
                    old.zeroize();
                }
                self.dirty = false;
                self.dirty_since = None;
                self.retry_after = None;
                true
            } else {
                let removed = match prev {
                    Some(old) => self.entries.insert(key, old),
                    None => self.entries.remove(&key),
                };
                if let Some(mut v) = removed {
                    v.zeroize();
                }
                false
            }
        } else {
            if let Some(mut old) = self.entries.insert(key, value.to_vec()) {
                old.zeroize();
            }
            self.mark_dirty();
            true
        }
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        if let Some(mut old) = self.entries.remove(&(sys_id, item_id, sub_id)) {
            old.zeroize();
            self.mark_dirty();
            true
        } else {
            false
        }
    }

    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        self.entries.get(&(sys_id, item_id, sub_id)).map(Vec::len)
    }
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

fn encode_nv_file(entries: &BTreeMap<(u8, u16, u16), Vec<u8>>) -> Option<Vec<u8>> {
    let count = u32::try_from(entries.len()).ok()?;
    let body_entries_len: usize = entries.values().map(|v| 9 + v.len()).sum();
    let mut out = Vec::with_capacity(12 + body_entries_len + 4);
    out.extend_from_slice(&NV_FILE_MAGIC_V2);
    out.extend_from_slice(&count.to_le_bytes());
    for (&(sys_id, item_id, sub_id), val) in entries {
        let val_len = u32::try_from(val.len()).ok()?;
        out.push(sys_id);
        out.extend_from_slice(&item_id.to_le_bytes());
        out.extend_from_slice(&sub_id.to_le_bytes());
        out.extend_from_slice(&val_len.to_le_bytes());
        out.extend_from_slice(val);
    }
    let crc = crc32_ieee(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Some(out)
}

fn decode_nv_entries(body: &[u8]) -> Option<BTreeMap<(u8, u16, u16), Vec<u8>>> {
    if body.len() < 12 {
        return None;
    }
    let count = u32::from_le_bytes([body[8], body[9], body[10], body[11]]) as usize;
    let mut pos = 12usize;
    let mut map = BTreeMap::new();
    for _ in 0..count {
        if body.len().saturating_sub(pos) < 9 {
            return None;
        }
        let sys_id = body[pos];
        let item_id = u16::from_le_bytes([body[pos + 1], body[pos + 2]]);
        let sub_id = u16::from_le_bytes([body[pos + 3], body[pos + 4]]);
        let len = u32::from_le_bytes([body[pos + 5], body[pos + 6], body[pos + 7], body[pos + 8]])
            as usize;
        pos += 9;
        if body.len().saturating_sub(pos) < len {
            return None;
        }
        let val = body[pos..pos + len].to_vec();
        pos += len;
        map.insert((sys_id, item_id, sub_id), val);
    }
    if pos != body.len() {
        return None;
    }
    Some(map)
}

fn decode_nv_file(bytes: &[u8]) -> Option<BTreeMap<(u8, u16, u16), Vec<u8>>> {
    if bytes.len() >= 16 && bytes[0..8] == NV_FILE_MAGIC_V2 {
        let body = &bytes[..bytes.len() - 4];
        let stored_crc = u32::from_le_bytes([
            bytes[bytes.len() - 4],
            bytes[bytes.len() - 3],
            bytes[bytes.len() - 2],
            bytes[bytes.len() - 1],
        ]);
        if crc32_ieee(body) != stored_crc {
            return None;
        }
        decode_nv_entries(body)
    } else if bytes.len() >= 12 && bytes[0..8] == NV_FILE_MAGIC_V1 {
        decode_nv_entries(bytes)
    } else {
        None
    }
}

fn load_or_create_tclk_seed(nv: &mut FileNvStore) -> [u8; 32] {
    if let Some(mut existing) = nv.get(NV_SYS_ID_INTERNAL, NV_ITEM_TCLK_SEED, NV_SUB_TCLK_SEED) {
        if existing.len() == 32 {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&existing);
            existing.zeroize();
            return seed;
        }
        existing.zeroize();
    }

    let mut seed = [0u8; 32];
    let got_urandom = File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .is_ok();
    if !got_urandom {
        #[cfg(unix)]
        {
            eprintln!(
                "FATAL: failed to read 32 bytes from /dev/urandom for TCLK seed; refusing insecure fallback"
            );
            process::exit(1);
        }
        #[cfg(not(unix))]
        {
            eprintln!(
                "WARNING: /dev/urandom unavailable; falling back to non-cryptographic TCLK seed (not suitable for production)"
            );
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0u128, |d| d.as_nanos());
            let pid = u64::from(process::id());
            let mut state = (nanos as u64) ^ ((nanos >> 64) as u64).rotate_left(17) ^ pid;
            for chunk in seed.as_chunks_mut::<8>().0 {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *chunk = state.to_le_bytes();
            }
        }
    }
    nv.set(
        NV_SYS_ID_INTERNAL,
        NV_ITEM_TCLK_SEED,
        NV_SUB_TCLK_SEED,
        &seed,
    );
    seed
}

fn configure_serial_port(path: &Path, baud: u32, flow_control: FlowControl) -> io::Result<()> {
    #[cfg(unix)]
    {
        #[cfg(target_os = "macos")]
        const STTY_FILE_FLAG: &str = "-f";
        #[cfg(not(target_os = "macos"))]
        const STTY_FILE_FLAG: &str = "-F";

        let rtscts_flag = match flow_control {
            FlowControl::Hw => "crtscts",
            FlowControl::None => "-crtscts",
        };

        let status = Command::new("stty")
            .arg(STTY_FILE_FLAG)
            .arg(path)
            .arg(baud.to_string())
            .args([
                "raw", "-echo", "-echoe", "-echok", "-echoctl", "-echoke", "-ixon", "-ixoff",
                rtscts_flag, "min", "1", "time", "0", "cs8", "-cstopb", "-parenb", "clocal",
                "cread", "-hupcl",
            ])
            .status();
        let ok = matches!(status, Ok(ref s) if s.success());
        if !ok {
            // Fallback for BusyBox/minimal stty builds that lack GNU echoctl/echoke flags.
            let fallback = Command::new("stty")
                .arg(STTY_FILE_FLAG)
                .arg(path)
                .arg(baud.to_string())
                .args([
                    "raw", "-echo", "-ixon", "-ixoff", rtscts_flag, "min", "1", "time", "0",
                    "cs8", "-cstopb", "-parenb", "clocal", "cread", "-hupcl",
                ])
                .status();
            match fallback {
                Ok(s) if s.success() => {}
                Ok(s) => {
                    return Err(io::Error::other(format!(
                        "stty exited with {s} while configuring serial port {}",
                        path.display()
                    )));
                }
                Err(err) => {
                    return Err(io::Error::new(
                        err.kind(),
                        format!(
                            "stty failed while configuring serial port {}: {err}",
                            path.display()
                        ),
                    ));
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, baud, flow_control);
    }
    Ok(())
}

fn open_spinel_transport(
    target: &str,
    baud: u32,
    flow_control: FlowControl,
    wire_iid: u8,
    event_tx: SyncSender<DaemonEvent>,
) -> io::Result<SyncSender<Vec<u8>>> {
    let (mut reader, mut writer): (Box<dyn Read + Send>, Box<dyn Write + Send>) =
        if let Some(addr) = target.strip_prefix("tcp://") {
            let stream = TcpStream::connect(addr)?;
            stream.set_nodelay(true)?;
            stream.set_write_timeout(Some(ZNP_WRITE_TIMEOUT))?;
            let reader_stream = stream.try_clone()?;
            (Box::new(reader_stream), Box::new(stream))
        } else {
            let path = Path::new(target);
            // Open the serial fd BEFORE running `stty` so macOS does not reset
            // termios back to defaults when `stty` closes its descriptor.
            let mut file = OpenOptions::new().read(true).write(true).open(path)?;
            configure_serial_port(path, baud, flow_control)?;
            if wire_iid == 0 {
                // Flush any partial garbage in the USB-UART/RCP HDLC decoder on serial open.
                let _ = file.write_all(&[HDLC_FLAG]);
                let _ = file.flush();
            }
            let reader_file = file.try_clone()?;
            (Box::new(reader_file), Box::new(file))
        };

    let reader_event_tx = event_tx.clone();
    thread::spawn(move || {
        let mut decoder: HdlcDecoder<HDLC_RX_BUF_CAP> = HdlcDecoder::new();
        let mut buf = [0u8; SPINEL_RX_READ_BUF_LEN];
        let mut rx_count: u64 = 0;
        loop {
            match reader.read(&mut buf) {
                Ok(0) => {
                    eprintln!("zigbee-ncp-host: Spinel transport closed (EOF)");
                    let _ = reader_event_tx.send(DaemonEvent::SpinelClosed);
                    break;
                }
                Ok(n) => {
                    for &b in &buf[..n] {
                        if let Some(Ok(frame)) = decoder.push_byte(b) {
                            if let Ok(sp) = decode_spinel_frame(frame) {
                                let raw_iid = sp.header.iid as u8;
                                if raw_iid == wire_iid || sp.header.iid == Iid::Zigbee {
                                    let mut owned = frame.to_vec();
                                    // Normalize wire IID to Iid::Zigbee (1) for ZigbeeNcp.
                                    if !owned.is_empty() && raw_iid != (Iid::Zigbee as u8) {
                                        owned[0] = (owned[0] & 0xCF) | ((Iid::Zigbee as u8) << 4);
                                    }
                                    rx_count += 1;
                                    if sp.cmd == SpinelCmd::PropValueIs
                                        && sp.prop == Some(SpinelProp::LastStatus)
                                    {
                                        if let Ok((status, _)) = decode_uint21(sp.payload) {
                                            if status != 0 {
                                                eprintln!(
                                                    "zigbee-ncp-host: Spinel RX LastStatus wire_iid={raw_iid} tid={} status={status} len={}",
                                                    sp.header.tid,
                                                    sp.payload.len()
                                                );
                                            }
                                        }
                                    }
                                    if rx_count <= 5 {
                                        eprintln!(
                                            "zigbee-ncp-host: Spinel RX #{rx_count} wire_iid={raw_iid} cmd={:?} prop={:?} len={}",
                                            sp.cmd, sp.prop, sp.payload.len()
                                        );
                                    }
                                    if reader_event_tx.send(DaemonEvent::SpinelFrame(owned)).is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                    }
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => {
                    eprintln!("zigbee-ncp-host: Spinel read error: {err}");
                    let _ = reader_event_tx.send(DaemonEvent::SpinelClosed);
                    break;
                }
            }
        }
    });

    // Dedicated writer thread backed by a bounded channel so a stalled CTS line
    // can never wedge the main loop or block SIGTERM NV flush.
    let (spinel_tx, spinel_tx_rx) = mpsc::sync_channel::<Vec<u8>>(SPINEL_TX_CHANNEL_CAP);
    thread::spawn(move || {
        while let Ok(batch) = spinel_tx_rx.recv() {
            if let Err(err) = writer.write_all(&batch).and_then(|()| writer.flush()) {
                eprintln!("zigbee-ncp-host: fatal Spinel TX write error: {err}");
                let _ = event_tx.send(DaemonEvent::SpinelClosed);
                break;
            }
        }
    });

    Ok(spinel_tx)
}

fn spawn_tcp_listener(listener: TcpListener, event_tx: SyncSender<DaemonEvent>) {
    thread::spawn(move || loop {
        match listener.accept() {
            Ok((stream, peer)) => {
                if event_tx
                    .send(DaemonEvent::ClientConnected(stream, peer))
                    .is_err()
                {
                    return;
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => {
                eprintln!("zigbee-ncp-host: TCP accept error: {err}");
                thread::sleep(Duration::from_millis(50));
            }
        }
    });
}

fn spawn_client_reader(conn_id: u64, mut reader: TcpStream, event_tx: SyncSender<DaemonEvent>) {
    thread::spawn(move || {
        let mut buf = [0u8; ZNP_RX_READ_BUF_LEN];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => {
                    let _ = event_tx.send(DaemonEvent::ZnpDisconnected {
                        conn_id,
                        error: None,
                    });
                    return;
                }
                Ok(n) => {
                    if event_tx
                        .send(DaemonEvent::ZnpBytes {
                            conn_id,
                            bytes: buf[..n].to_vec(),
                        })
                        .is_err()
                    {
                        return;
                    }
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => {
                    let _ = event_tx.send(DaemonEvent::ZnpDisconnected {
                        conn_id,
                        error: Some(err.to_string()),
                    });
                    return;
                }
            }
        }
    });
}

fn encode_hdlc_into(payload: &[u8], hdlc_batch: &mut Vec<u8>) -> Result<(), SpinelError> {
    let start = hdlc_batch.len();
    let max_encoded = payload.len() * 2 + 16;
    hdlc_batch.resize(start + max_encoded, 0);
    match encode_hdlc(payload, &mut hdlc_batch[start..]) {
        Ok(written) => {
            hdlc_batch.truncate(start + written);
            Ok(())
        }
        Err(err) => {
            hdlc_batch.truncate(start);
            Err(err)
        }
    }
}

enum OutboundItem {
    Reset(Vec<u8>),
    StreamRaw { orig_tid: u8, frame: Vec<u8> },
    Control(Vec<u8>),
}

#[derive(Debug, Clone, Copy)]
struct InFlightStreamRaw {
    wire_tid: u8,
    orig_tid: u8,
    sent_at: Instant,
}

/// Strict 1-in-flight Spinel wire pacer for Stock OpenThread RCP (`wire_iid == 0`).
///
/// Stock Silicon Labs OpenThread RCP (`SL-OPENTHREAD/2.7.2.0`) has a single
/// `SubMac::mTransmitFrame` buffer and asserts (`OT_ASSERT`) if a second
/// `PROP_VALUE_SET(STREAM_RAW)` arrives while a first is in flight. It also suppresses
/// `LAST_STATUS` TX-done notifications when `TID == 0`.
///
/// This pacer:
/// - Serializes all `StreamRaw` frames strictly 1-at-a-time on `wire_iid == 0`.
/// - Assigns a rotating non-zero `wire_tid` (`1..=15`) to every `StreamRaw` (even when
///   `ZigbeeNcp` stamped `orig_tid == 0` for fire-and-forget frames) and maps `LastStatus`
///   replies back to `orig_tid`.
/// - Gates post-reset outbound frames behind `CMD_RESET(2)` until `LAST_STATUS(RESET_*)`
///   arrives or `OT_RCP_RESET_TIMEOUT` (500 ms) expires, deduplicating back-to-back resets.
/// - Releases the TX slot on `LastStatus(wire_tid)`, `LAST_STATUS(RESET_*)`, or
///   `OT_RCP_STREAM_RAW_TIMEOUT` (2500 ms).
struct OtRcpWirePacer {
    queue: VecDeque<OutboundItem>,
    in_flight_reset: Option<Instant>,
    in_flight_stream_raw: Option<InFlightStreamRaw>,
    next_wire_tid: u8,
}

impl OtRcpWirePacer {
    fn new() -> Self {
        Self {
            queue: VecDeque::with_capacity(32),
            in_flight_reset: None,
            in_flight_stream_raw: None,
            next_wire_tid: 1,
        }
    }

    fn alloc_wire_tid(&mut self) -> u8 {
        let tid = self.next_wire_tid;
        self.next_wire_tid = if self.next_wire_tid >= 15 {
            1
        } else {
            self.next_wire_tid + 1
        };
        tid
    }

    fn enqueue_ncp_frame(&mut self, frame: &[u8]) {
        if frame.is_empty() {
            return;
        }
        let item = if let Ok(sp) = decode_spinel_frame(frame) {
            if sp.cmd == SpinelCmd::PropValueSet && sp.prop == Some(SpinelProp::MaxChildren) {
                return;
            }
            if sp.cmd == SpinelCmd::SoftResetIid {
                let already_resetting = (self.in_flight_reset.is_some() && self.queue.is_empty())
                    || matches!(self.queue.back(), Some(OutboundItem::Reset(_)));
                if already_resetting {
                    return;
                }
                let reset_frame = SpinelFrame {
                    header: SpinelHeader::new(Iid::Thread, sp.header.tid),
                    cmd: SpinelCmd::Reset,
                    prop: None,
                    payload: &[SPINEL_RESET_STACK],
                };
                let mut buf = vec![0u8; 8];
                let Ok(written) = encode_spinel_frame(&reset_frame, &mut buf) else {
                    return;
                };
                buf.truncate(written);
                OutboundItem::Reset(buf)
            } else if sp.cmd == SpinelCmd::PropValueSet && sp.prop == Some(SpinelProp::StreamRaw) {
                let mut buf = frame.to_vec();
                buf[0] &= 0xCF;
                OutboundItem::StreamRaw {
                    orig_tid: sp.header.tid,
                    frame: buf,
                }
            } else {
                let mut buf = frame.to_vec();
                buf[0] &= 0xCF;
                OutboundItem::Control(buf)
            }
        } else {
            let mut buf = frame.to_vec();
            buf[0] &= 0xCF;
            OutboundItem::Control(buf)
        };

        if self.queue.len() >= OT_RCP_TX_QUEUE_CAP {
            eprintln!(
                "zigbee-ncp-host: warning: OT RCP TX queue full ({OT_RCP_TX_QUEUE_CAP} frames); dropping oldest frame"
            );
            self.queue.pop_front();
        }
        self.queue.push_back(item);
    }

    fn on_rx_frame(&mut self, frame: &mut Vec<u8>) {
        let Ok(sp) = decode_spinel_frame(frame) else {
            return;
        };
        if sp.cmd != SpinelCmd::PropValueIs || sp.prop != Some(SpinelProp::LastStatus) {
            return;
        }
        let Ok((status, _)) = decode_uint21(sp.payload) else {
            return;
        };
        if (SPINEL_STATUS_RESET_MIN..=SPINEL_STATUS_RESET_MAX).contains(&status) {
            self.in_flight_reset = None;
            self.in_flight_stream_raw = None;
            self.queue
                .retain(|item| !matches!(item, OutboundItem::StreamRaw { .. }));
            return;
        }
        if let Some(inf) = self.in_flight_stream_raw {
            if sp.header.tid == inf.wire_tid {
                self.in_flight_stream_raw = None;
                let payload_len = sp.payload.len();
                if !frame.is_empty() {
                    frame[0] = (frame[0] & 0xF0) | (inf.orig_tid & 0x0F);
                }
                // If an OT RCP returns a short 1-byte/2-byte LAST_STATUS(OK) for a tracked
                // non-ACK StreamRaw TX, pad to 3 bytes so ZigbeeNcp's OT-meta TX-done filter
                // recognizes it unambiguously without weakening MM1-4 on MultiPAN IID 1.
                if inf.orig_tid != 0 && status == 0 && payload_len < 3 {
                    let pad = 3 - payload_len;
                    frame.extend(std::iter::repeat_n(0u8, pad));
                }
            }
        }
    }

    fn poll_timeouts(&mut self, now: Instant) {
        if let Some(sent_at) = self.in_flight_reset {
            if now.saturating_duration_since(sent_at) >= OT_RCP_RESET_TIMEOUT {
                eprintln!(
                    "zigbee-ncp-host: warning: OT RCP reset ACK timed out after {}ms; resuming outbound queue",
                    OT_RCP_RESET_TIMEOUT.as_millis()
                );
                self.in_flight_reset = None;
            }
        }
        if let Some(inf) = self.in_flight_stream_raw {
            if now.saturating_duration_since(inf.sent_at) >= OT_RCP_STREAM_RAW_TIMEOUT {
                eprintln!(
                    "zigbee-ncp-host: warning: OT RCP StreamRaw TX (wire_tid={}, orig_tid={}) timed out after {}ms; releasing TX slot",
                    inf.wire_tid,
                    inf.orig_tid,
                    OT_RCP_STREAM_RAW_TIMEOUT.as_millis()
                );
                self.in_flight_stream_raw = None;
            }
        }
    }

    fn drain_ready_hdlc(&mut self, now: Instant, hdlc_batch: &mut Vec<u8>) {
        self.poll_timeouts(now);
        while self.in_flight_reset.is_none() && self.in_flight_stream_raw.is_none() {
            let Some(item) = self.queue.pop_front() else {
                break;
            };
            match item {
                OutboundItem::Reset(raw) => {
                    if let Err(err) = encode_hdlc_into(&raw, hdlc_batch) {
                        eprintln!("zigbee-ncp-host: HDLC encode error: {err}");
                        continue;
                    }
                    self.in_flight_reset = Some(now);
                    break;
                }
                OutboundItem::StreamRaw {
                    orig_tid,
                    mut frame,
                } => {
                    let wire_tid = self.alloc_wire_tid();
                    frame[0] = (frame[0] & 0xF0) | (wire_tid & 0x0F);
                    if let Err(err) = encode_hdlc_into(&frame, hdlc_batch) {
                        eprintln!("zigbee-ncp-host: HDLC encode error: {err}");
                        continue;
                    }
                    self.in_flight_stream_raw = Some(InFlightStreamRaw {
                        wire_tid,
                        orig_tid,
                        sent_at: now,
                    });
                    break;
                }
                OutboundItem::Control(raw) => {
                    if let Err(err) = encode_hdlc_into(&raw, hdlc_batch) {
                        eprintln!("zigbee-ncp-host: HDLC encode error: {err}");
                    }
                }
            }
        }
    }
}

fn build_ot_rcp_shutdown_hdlc(hdlc_batch: &mut Vec<u8>) {
    let mut raw = [0u8; 16];
    for prop in [SpinelProp::MacRawStreamEnabled, SpinelProp::PhyEnabled] {
        let frame = SpinelFrame {
            header: SpinelHeader::new(Iid::Thread, 0),
            cmd: SpinelCmd::PropValueSet,
            prop: Some(prop),
            payload: &[0],
        };
        if let Ok(n) = encode_spinel_frame(&frame, &mut raw) {
            let _ = encode_hdlc_into(&raw[..n], hdlc_batch);
        }
    }
}

fn append_spinel_hdlc(
    frame: &[u8],
    wire_iid: u8,
    remap_buf: &mut Vec<u8>,
    hdlc_batch: &mut Vec<u8>,
) -> Result<(), SpinelError> {
    let payload: &[u8] = if wire_iid == 0 {
        if let Ok(sp) = decode_spinel_frame(frame) {
            // Stock standalone OpenThread RCP (`wire_iid == 0`) does not implement the
            // FTD-only `MaxChildren (0x150C)` property; suppress it to avoid spurious
            // `SPINEL_STATUS_PROP_NOT_FOUND` responses.
            if sp.cmd == SpinelCmd::PropValueSet && sp.prop == Some(SpinelProp::MaxChildren) {
                return Ok(());
            }
            // Translate Open-MultiPAN vendor `SoftResetIid (0x3C00)` into standard
            // `SPINEL_CMD_RESET (1)` with `SPINEL_RESET_STACK (2)` payload.
            if sp.cmd == SpinelCmd::SoftResetIid {
                let reset_frame = SpinelFrame {
                    header: SpinelHeader::new(Iid::Thread, sp.header.tid),
                    cmd: SpinelCmd::Reset,
                    prop: None,
                    payload: &[SPINEL_RESET_STACK],
                };
                remap_buf.resize(8, 0);
                let written = encode_spinel_frame(&reset_frame, remap_buf)?;
                remap_buf.truncate(written);
                remap_buf.as_slice()
            } else if !frame.is_empty() {
                remap_buf.clear();
                remap_buf.extend_from_slice(frame);
                remap_buf[0] &= 0xCF;
                remap_buf.as_slice()
            } else {
                frame
            }
        } else if !frame.is_empty() {
            remap_buf.clear();
            remap_buf.extend_from_slice(frame);
            remap_buf[0] &= 0xCF;
            remap_buf.as_slice()
        } else {
            frame
        }
    } else if !frame.is_empty() && wire_iid != (Iid::Zigbee as u8) {
        remap_buf.clear();
        remap_buf.extend_from_slice(frame);
        remap_buf[0] = (remap_buf[0] & 0xCF) | ((wire_iid & 0x03) << 4);
        remap_buf.as_slice()
    } else {
        frame
    };

    encode_hdlc_into(payload, hdlc_batch)
}

fn log_znp_tx_frame(frame: &[u8], verbose: bool) {
    if frame.len() >= 5 && frame[0] == 0xFE {
        let cmd0 = frame[2];
        let cmd1 = frame[3];
        if cmd0 == 0x60 && cmd1 == 0x00 && frame.len() >= 8 {
            eprintln!(
                "zigbee-ncp-host: UNHANDLED ZNP RPC_ERROR err={:#04x} req_cmd0={:#04x} req_cmd1={:#04x}",
                frame[4], frame[5], frame[6]
            );
        } else if cmd0 == 0x41 && cmd1 == 0x80 {
            eprintln!("zigbee-ncp-host: ZNP -> SYS_RESET_IND");
        } else if cmd0 == 0x45 && cmd1 == 0xC0 && frame.len() >= 6 {
            eprintln!(
                "zigbee-ncp-host: ZNP -> ZDO_STATE_CHANGE_IND state={:#04x}",
                frame[4]
            );
        } else if verbose {
            eprintln!(
                "zigbee-ncp-host: ZNP TX cmd0={:#04x} cmd1={:#04x} len={}",
                cmd0, cmd1, frame[1]
            );
        }
    }
}

fn main() {
    let cfg = match parse_args() {
        Ok(ParseOutcome::Run(c)) => c,
        Ok(ParseOutcome::Help) => {
            print!("{}", usage_text());
            process::exit(0);
        }
        Ok(ParseOutcome::Version) => {
            println!("zigbee-ncp-host {}", env!("CARGO_PKG_VERSION"));
            process::exit(0);
        }
        Err(msg) => {
            eprintln!("zigbee-ncp-host: {msg}\n");
            eprint!("{}", usage_text());
            process::exit(2);
        }
    };

    let shutdown_requested = Arc::new(AtomicBool::new(false));
    {
        let flag = Arc::clone(&shutdown_requested);
        if let Err(err) = ctrlc::set_handler(move || {
            flag.store(true, Ordering::SeqCst);
        }) {
            eprintln!("zigbee-ncp-host: warning: failed to install signal handler: {err}");
        }
    }

    let mut nv = match FileNvStore::open(cfg.nv_file.clone()) {
        Ok(store) => store,
        Err(err) => {
            eprintln!(
                "zigbee-ncp-host: failed to open NV file '{}': {err}\n\
                 hint: pass --nv-file <writable-path> (e.g. ./zigbee_ncp_nv.bin) when running outside HAOS",
                cfg.nv_file.display()
            );
            process::exit(1);
        }
    };
    let tclk_seed = load_or_create_tclk_seed(&mut nv);
    nv.flush_if_dirty();
    if nv.dirty {
        eprintln!(
            "zigbee-ncp-host: fatal: initial NV write to '{}' failed; refusing to run without persistent NV storage\n\
             hint: pass --nv-file <writable-path> (e.g. ./zigbee_ncp_nv.bin) outside HAOS",
            cfg.nv_file.display()
        );
        process::exit(1);
    }

    let (event_tx, event_rx) = mpsc::sync_channel::<DaemonEvent>(EVENT_CHANNEL_CAP);

    let spinel_tx = match open_spinel_transport(
        &cfg.spinel,
        cfg.baud,
        cfg.flow_control,
        cfg.spinel_wire_iid,
        event_tx.clone(),
    ) {
        Ok(writer) => writer,
        Err(err) => {
            let hint = if cfg.spinel.starts_with("tcp://") {
                "verify the Spinel RCP TCP bridge is running and reachable"
            } else {
                "verify the serial device exists, is not in use by another process, and your user has permission (e.g. dialout group on Linux)"
            };
            eprintln!(
                "zigbee-ncp-host: failed to open Spinel transport '{}': {err}\n\
                     hint: {hint}",
                cfg.spinel
            );
            process::exit(1);
        }
    };

    let listener = match TcpListener::bind(&cfg.listen) {
        Ok(l) => l,
        Err(err) => {
            eprintln!(
                "zigbee-ncp-host: failed to bind ZNP TCP listener on '{}': {err}\n\
                 hint: check whether another zigbee-ncp-host or ZNP daemon is already using this port, or pass --listen <ip:port>",
                cfg.listen
            );
            process::exit(1);
        }
    };
    spawn_tcp_listener(listener, event_tx.clone());

    let mut ncp = ZigbeeNcp::new(nv, cfg.coordinator_ieee, Some(tclk_seed));
    ncp.set_ot_stream_raw_meta(true);
    ncp.set_initial_frame_counters(cfg.init_nwk_fc, cfg.init_aps_fc);

    eprintln!(
        "zigbee-ncp-host: listening for ZNP on {} | Spinel wire_iid={} flow_control={} on {} | NV {} | IEEE {:#018x} | init_fc=({},{})",
        cfg.listen,
        cfg.spinel_wire_iid,
        cfg.flow_control.as_str(),
        cfg.spinel,
        cfg.nv_file.display(),
        cfg.coordinator_ieee,
        cfg.init_nwk_fc,
        cfg.init_aps_fc
    );

    let boot = Instant::now();
    let mut next_tick = boot + TICK_INTERVAL;
    let mut next_conn_id: u64 = 0;
    let mut active_client: Option<(u64, TcpStream)> = None;
    let mut znp_tx_batch: Vec<u8> = Vec::with_capacity(512);
    let mut spinel_remap_buf: Vec<u8> = Vec::with_capacity(256);
    let mut spinel_hdlc_batch: Vec<u8> = Vec::with_capacity(1024);
    let mut ot_rcp_pacer = (cfg.spinel_wire_iid == 0).then(OtRcpWirePacer::new);
    let mut rx_err_limiter = RxErrorRateLimiter::new(RX_ERR_WINDOW, RX_ERR_BURST_LIMIT);

    let graceful_shutdown = |ncp: &mut ZigbeeNcp<FileNvStore>,
                             spinel_tx: &SyncSender<Vec<u8>>,
                             wire_iid: u8,
                             boot: Instant|
     -> ! {
        if wire_iid == 0 {
            let mut shutdown_hdlc = Vec::with_capacity(64);
            build_ot_rcp_shutdown_hdlc(&mut shutdown_hdlc);
            if !shutdown_hdlc.is_empty() {
                let _ = spinel_tx.try_send(shutdown_hdlc);
                thread::sleep(Duration::from_millis(50));
            }
        }
        let now_us = Instant::now().saturating_duration_since(boot).as_micros() as u64;
        ncp.flush_persistence(now_us);
        ncp.server_mut().nv_mut().flush_if_dirty();
        eprintln!("zigbee-ncp-host: received shutdown signal; flushed NV state, exiting");
        process::exit(0);
    };

    loop {
        if shutdown_requested.load(Ordering::SeqCst) {
            graceful_shutdown(&mut ncp, &spinel_tx, cfg.spinel_wire_iid, boot);
        }

        let wait = next_tick
            .saturating_duration_since(Instant::now())
            .min(TICK_INTERVAL);

        let first_event = match event_rx.recv_timeout(wait) {
            Ok(ev) => Some(ev),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => {
                let now_us = Instant::now().saturating_duration_since(boot).as_micros() as u64;
                ncp.flush_persistence(now_us);
                ncp.server_mut().nv_mut().flush_if_dirty();
                eprintln!("zigbee-ncp-host: event channel closed; flushed NV state, exiting");
                process::exit(1);
            }
        };

        if shutdown_requested.load(Ordering::SeqCst) {
            graceful_shutdown(&mut ncp, &spinel_tx, cfg.spinel_wire_iid, boot);
        }

        let mut handle_event = |event: DaemonEvent| {
            let now = Instant::now();
            let now_us = now.saturating_duration_since(boot).as_micros() as u64;
            match event {
                DaemonEvent::ClientConnected(stream, peer) => {
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_write_timeout(Some(ZNP_WRITE_TIMEOUT));
                    let reader = match stream.try_clone() {
                        Ok(r) => r,
                        Err(err) => {
                            eprintln!(
                                "zigbee-ncp-host: failed to clone ZNP client socket from {peer}: {err}"
                            );
                            return;
                        }
                    };
                    if let Some((_, old_stream)) = active_client.take() {
                        let _ = old_stream.shutdown(Shutdown::Both);
                        ncp.on_host_disconnect();
                    }
                    next_conn_id = next_conn_id.wrapping_add(1);
                    let conn_id = next_conn_id;
                    eprintln!("zigbee-ncp-host: ZNP client connected from {peer}");
                    active_client = Some((conn_id, stream));
                    spawn_client_reader(conn_id, reader, event_tx.clone());
                }
                DaemonEvent::ZnpBytes { conn_id, bytes } => {
                    if active_client.as_ref().is_some_and(|(id, _)| *id == conn_id) {
                        if cfg.verbose {
                            eprintln!(
                                "zigbee-ncp-host: ZNP RX ({} B): {:02x?}",
                                bytes.len(),
                                bytes.as_slice()
                            );
                        }
                        ncp.feed_znp_bytes(&bytes, now_us);
                    }
                }
                DaemonEvent::ZnpDisconnected { conn_id, error } => {
                    if active_client.as_ref().is_some_and(|(id, _)| *id == conn_id) {
                        match error {
                            Some(err) => eprintln!("zigbee-ncp-host: ZNP client read error: {err}"),
                            None => eprintln!("zigbee-ncp-host: ZNP client disconnected"),
                        }
                        active_client = None;
                        ncp.on_host_disconnect();
                    }
                }
                DaemonEvent::SpinelFrame(mut frame) => {
                    if let Some(ref mut pacer) = ot_rcp_pacer {
                        pacer.on_rx_frame(&mut frame);
                    }
                    if let Err(err) = ncp.feed_spinel_frame(&frame, now_us) {
                        if cfg.verbose {
                            eprintln!("zigbee-ncp-host: Spinel RX error: {err}");
                        } else {
                            let category = spinel_rx_error_category(&err);
                            if let RateLimitDecision::Log { prior_suppressed } =
                                rx_err_limiter.check(category, now)
                            {
                                if prior_suppressed > 0 {
                                    eprintln!(
                                        "zigbee-ncp-host: Spinel RX error [{category}]: suppressed {prior_suppressed} repeated errors in last {}s",
                                        RX_ERR_WINDOW.as_secs()
                                    );
                                }
                                eprintln!("zigbee-ncp-host: Spinel RX error: {err}");
                            }
                        }
                    }
                }
                DaemonEvent::SpinelClosed => {
                    ncp.flush_persistence(now_us);
                    ncp.server_mut().nv_mut().flush_if_dirty();
                    eprintln!(
                        "zigbee-ncp-host: Spinel transport closed; flushed NV state, exiting"
                    );
                    process::exit(1);
                }
            }
        };

        if let Some(ev) = first_event {
            handle_event(ev);
            let mut drained = 1usize;
            while drained < MAX_EVENTS_PER_ITER {
                match event_rx.try_recv() {
                    Ok(ev) => {
                        handle_event(ev);
                        drained += 1;
                    }
                    Err(_) => break,
                }
            }
        }

        // Advance periodic NCP timers when due (20 ms cadence).
        let now = Instant::now();
        if now >= next_tick {
            let now_us = now.saturating_duration_since(boot).as_micros() as u64;
            ncp.tick(now_us);
            if !cfg.verbose {
                rx_err_limiter.flush_expired(now, |category, suppressed| {
                    eprintln!(
                        "zigbee-ncp-host: Spinel RX error [{category}]: suppressed {suppressed} repeated errors in last {}s",
                        RX_ERR_WINDOW.as_secs()
                    );
                });
            }
            next_tick = now + TICK_INTERVAL;
        }

        // Flush outbound ZNP frames to the active TCP client in a single batched write
        // before disk fsync so radio/ZNP latency is never stalled behind NV persistence.
        znp_tx_batch.clear();
        let has_client = active_client.is_some();
        let mut force_nv_flush = false;
        ncp.drain_znp_tx_with(|frame| {
            if frame.len() >= 5 && frame[0] == 0xFE {
                let cmd0 = frame[2];
                let cmd1 = frame[3];
                // Force immediate NV flush on SYS_RESET_IND (SoftReset) or
                // ZDO_STATE_CHANGE_IND(ZbCoord = 0x09) (FormNetwork).
                if (cmd0 == 0x41 && cmd1 == 0x80)
                    || (cmd0 == 0x45 && cmd1 == 0xC0 && frame.get(4) == Some(&0x09))
                {
                    force_nv_flush = true;
                }
            }
            if has_client {
                log_znp_tx_frame(frame, cfg.verbose);
                znp_tx_batch.extend_from_slice(frame);
            }
        });
        if !znp_tx_batch.is_empty() {
            if let Some((_, ref mut client)) = active_client {
                if let Err(err) = client.write_all(&znp_tx_batch) {
                    eprintln!("zigbee-ncp-host: ZNP client write error: {err}");
                    let _ = client.shutdown(Shutdown::Both);
                    active_client = None;
                    ncp.on_host_disconnect();
                }
            }
        }

        // Flush outbound Spinel frames to the RCP.
        // On `wire_iid == 0` (Stock OT RCP), pace through `OtRcpWirePacer` to enforce
        // strict 1-in-flight `StreamRaw` serialization, non-zero wire TIDs, and reset gating.
        spinel_hdlc_batch.clear();
        if let Some(ref mut pacer) = ot_rcp_pacer {
            ncp.drain_spinel_tx_with(|frame| pacer.enqueue_ncp_frame(frame));
            pacer.drain_ready_hdlc(Instant::now(), &mut spinel_hdlc_batch);
        } else {
            ncp.drain_spinel_tx_with(|frame| {
                if let Err(err) = append_spinel_hdlc(
                    frame,
                    cfg.spinel_wire_iid,
                    &mut spinel_remap_buf,
                    &mut spinel_hdlc_batch,
                ) {
                    eprintln!("zigbee-ncp-host: HDLC encode error: {err}");
                }
            });
        }
        if !spinel_hdlc_batch.is_empty() {
            let batch = std::mem::replace(&mut spinel_hdlc_batch, Vec::with_capacity(1024));
            match spinel_tx.try_send(batch) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    eprintln!(
                        "zigbee-ncp-host: warning: Spinel TX channel full ({SPINEL_TX_CHANNEL_CAP} batches); dropping batch to avoid stalling main loop"
                    );
                }
                Err(TrySendError::Disconnected(_)) => {
                    let now_us = Instant::now().saturating_duration_since(boot).as_micros() as u64;
                    eprintln!(
                        "zigbee-ncp-host: Spinel TX writer exited; flushing NV state and exiting"
                    );
                    ncp.flush_persistence(now_us);
                    ncp.server_mut().nv_mut().flush_if_dirty();
                    process::exit(1);
                }
            }
        }

        // Coalesced atomic NV persistence: immediate on SoftReset / FormNetwork,
        // otherwise debounced by 300 ms to avoid fsync stalls in the hot path.
        if force_nv_flush {
            ncp.server_mut().nv_mut().flush_if_dirty();
        } else {
            ncp.server_mut()
                .nv_mut()
                .flush_if_due(Instant::now(), NV_FLUSH_DEBOUNCE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_nv_store_get_into_zero_copy_and_truncation() {
        let mut store = FileNvStore {
            path: PathBuf::from("unused_test_nv.bin"),
            entries: BTreeMap::new(),
            dirty: false,
            dirty_since: None,
            retry_after: None,
        };
        store.set(0x01, 0x0007, 0x0000, &[0x11, 0x22, 0x33, 0x44, 0x55]);

        let mut exact = [0u8; 5];
        assert_eq!(store.get_into(0x01, 0x0007, 0x0000, &mut exact), Some(5));
        assert_eq!(exact, [0x11, 0x22, 0x33, 0x44, 0x55]);

        let mut small = [0u8; 3];
        assert_eq!(store.get_into(0x01, 0x0007, 0x0000, &mut small), Some(5));
        assert_eq!(small, [0x11, 0x22, 0x33]);

        let mut large = [0xAAu8; 8];
        assert_eq!(store.get_into(0x01, 0x0007, 0x0000, &mut large), Some(5));
        assert_eq!(&large[..5], &[0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_eq!(&large[5..], &[0xAA, 0xAA, 0xAA]);

        assert_eq!(store.get_into(0x01, 0x9999, 0x0000, &mut exact), None);
    }

    #[test]
    fn append_spinel_hdlc_skips_remap_for_zigbee_iid_and_batches_frames() {
        let f1 = [0x91u8, 0x02, 0x01, 0xAA]; // IID=1 (Zigbee), TID=1
        let f2 = [0x92u8, 0x03, 0x7E, 0x7D]; // includes HDLC special bytes

        let mut remap_buf = Vec::new();
        let mut batch = Vec::new();

        append_spinel_hdlc(&f1, Iid::Zigbee as u8, &mut remap_buf, &mut batch).unwrap();
        append_spinel_hdlc(&f2, Iid::Zigbee as u8, &mut remap_buf, &mut batch).unwrap();
        assert!(
            remap_buf.is_empty(),
            "remap_buf should not be touched when wire_iid == Iid::Zigbee"
        );

        let mut dec: HdlcDecoder<256> = HdlcDecoder::new();
        let mut decoded = Vec::new();
        for &b in &batch {
            if let Some(Ok(frame)) = dec.push_byte(b) {
                decoded.push(frame.to_vec());
            }
        }
        assert_eq!(decoded, vec![f1.to_vec(), f2.to_vec()]);
    }

    #[test]
    fn append_spinel_hdlc_remaps_non_zigbee_wire_iid() {
        let f1 = [0x95u8, 0x02, 0x01]; // IID=1, TID=5
        let mut remap_buf = Vec::new();
        let mut batch = Vec::new();

        append_spinel_hdlc(&f1, 0, &mut remap_buf, &mut batch).unwrap();

        let mut dec: HdlcDecoder<256> = HdlcDecoder::new();
        let mut decoded = Vec::new();
        for &b in &batch {
            if let Some(Ok(frame)) = dec.push_byte(b) {
                decoded.push(frame.to_vec());
            }
        }
        assert_eq!(decoded, vec![vec![0x85u8, 0x02, 0x01]]);
    }

    #[test]
    fn rx_error_rate_limiter_enforces_burst_and_window_summary() {
        let window = Duration::from_secs(60);
        let mut limiter = RxErrorRateLimiter::new(window, 5);
        let t0 = Instant::now();

        for _ in 0..5 {
            assert_eq!(
                limiter.check("nwk", t0),
                RateLimitDecision::Log {
                    prior_suppressed: 0
                }
            );
        }
        for _ in 0..3 {
            assert_eq!(
                limiter.check("nwk", t0 + Duration::from_secs(10)),
                RateLimitDecision::Suppress
            );
        }

        // Independent category still gets its own burst allowance.
        assert_eq!(
            limiter.check("frame", t0 + Duration::from_secs(10)),
            RateLimitDecision::Log {
                prior_suppressed: 0
            }
        );

        // After window expires, next event reports prior_suppressed and resets burst.
        assert_eq!(
            limiter.check("nwk", t0 + Duration::from_secs(61)),
            RateLimitDecision::Log {
                prior_suppressed: 3
            }
        );

        // Test periodic flush_expired summary emission.
        let t1 = t0 + Duration::from_secs(61);
        for _ in 0..4 {
            assert_eq!(
                limiter.check("nwk", t1),
                RateLimitDecision::Log {
                    prior_suppressed: 0
                }
            );
        }
        assert_eq!(limiter.check("nwk", t1), RateLimitDecision::Suppress);
        assert_eq!(limiter.check("nwk", t1), RateLimitDecision::Suppress);

        let mut summaries = Vec::new();
        limiter.flush_expired(t1 + Duration::from_secs(60), |cat, count| {
            summaries.push((cat, count));
        });
        assert_eq!(summaries, vec![("nwk", 2)]);
    }

    #[test]
    fn file_nv_store_flush_if_due_backs_off_on_persist_failure() {
        // Pointing at a directory causes persist() rename/create to fail deterministically.
        let unwritable_path = std::env::temp_dir();
        let t0 = Instant::now();
        let mut store = FileNvStore {
            path: unwritable_path,
            entries: BTreeMap::new(),
            dirty: true,
            dirty_since: Some(t0),
            retry_after: None,
        };

        // First attempt past debounce fails and schedules 5 s retry backoff.
        let t1 = t0 + Duration::from_millis(400);
        store.flush_if_due(t1, NV_FLUSH_DEBOUNCE);
        assert!(store.dirty);
        assert_eq!(store.retry_after, Some(t1 + NV_FLUSH_RETRY_BACKOFF));

        // Polling before retry_after does not spin or advance retry_after.
        let t2 = t1 + Duration::from_secs(4);
        store.flush_if_due(t2, NV_FLUSH_DEBOUNCE);
        assert!(store.dirty);
        assert_eq!(store.retry_after, Some(t1 + NV_FLUSH_RETRY_BACKOFF));

        // Polling at/after retry_after retries and schedules the next 5 s backoff.
        let t3 = t1 + NV_FLUSH_RETRY_BACKOFF;
        store.flush_if_due(t3, NV_FLUSH_DEBOUNCE);
        assert!(store.dirty);
        assert_eq!(store.retry_after, Some(t3 + NV_FLUSH_RETRY_BACKOFF));
    }

    #[test]
    fn pp12_1_try_set_host_fc_flushes_synchronously_and_rolls_back_on_io_error() {
        // 1. Writable path: NV_ITEM_HOST_FC write flushes synchronously to disk (`dirty == false`).
        let mut path = std::env::temp_dir();
        path.push(format!("zigbee_ncp_pp12_1_{}.bin", std::process::id()));
        let _ = fs::remove_file(&path);
        let mut store = FileNvStore::open(path.clone()).expect("open new NV store");
        let fc_bytes = [1u8, 2, 3, 4, 5, 6, 7, 8];
        assert!(store.try_set(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, 0, &fc_bytes));
        assert!(!store.dirty);
        let reloaded = FileNvStore::open(path.clone()).expect("reload NV store");
        assert_eq!(
            reloaded
                .get(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, 0)
                .as_deref(),
            Some(&fc_bytes[..])
        );
        let _ = fs::remove_file(&path);

        // 2. Unwritable path (directory): try_set returns false and rolls back in-memory entry.
        let mut bad_store = FileNvStore {
            path: std::env::temp_dir(),
            entries: BTreeMap::new(),
            dirty: false,
            dirty_since: None,
            retry_after: None,
        };
        let old_fc = [0xAAu8; 8];
        bad_store
            .entries
            .insert((NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, 0), old_fc.to_vec());
        let new_fc = [0xBBu8; 8];
        assert!(!bad_store.try_set(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, 0, &new_fc));
        assert_eq!(
            bad_store
                .get(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, 0)
                .as_deref(),
            Some(&old_fc[..])
        );
    }

    #[test]
    fn cli_parse_args_handles_help_version_and_validation() {
        assert!(matches!(
            parse_args_from(["--help"]),
            Ok(ParseOutcome::Help)
        ));
        assert!(matches!(parse_args_from(["-h"]), Ok(ParseOutcome::Help)));
        assert!(matches!(
            parse_args_from(["--version"]),
            Ok(ParseOutcome::Version)
        ));
        assert!(matches!(parse_args_from(["-V"]), Ok(ParseOutcome::Version)));

        assert!(parse_args_from(Vec::<&str>::new()).is_err());
        assert!(parse_args_from(["--spinel", "/dev/ttyACM0", "--baud", "0"]).is_err());
        assert!(parse_args_from(["--spinel", "/dev/ttyACM0", "--spinel-wire-iid", "4"]).is_err());

        let parsed = parse_args_from([
            "--spinel",
            "tcp://127.0.0.1:9999",
            "--listen",
            "127.0.0.1:6638",
            "--nv-file",
            "./nv.bin",
            "--spinel-wire-iid",
            "0",
            "--ieee",
            "0x00124b0011223344",
            "--verbose",
        ])
        .expect("valid args");
        let ParseOutcome::Run(cfg) = parsed else {
            panic!("expected ParseOutcome::Run");
        };
        assert_eq!(cfg.spinel, "tcp://127.0.0.1:9999");
        assert_eq!(cfg.listen, "127.0.0.1:6638");
        assert_eq!(cfg.nv_file, PathBuf::from("./nv.bin"));
        assert_eq!(cfg.spinel_wire_iid, 0);
        assert_eq!(cfg.coordinator_ieee, 0x0012_4b00_1122_3344);
        assert!(cfg.verbose);

        let help = usage_text();
        assert!(help.contains("socket://<host>:6638"));
        assert!(help.contains("tcp://<host>:6638"));
        assert!(help.contains("--nv-file"));
        assert!(help.contains("--rtscts"));
        assert!(help.contains("--flow-control"));
        assert!(help.contains("--preset"));
    }

    #[test]
    fn wire_iid_zero_translates_soft_reset_iid_and_suppresses_max_children() {
        let mut soft_reset_raw = [0u8; 16];
        let sr_len = encode_spinel_frame(
            &SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 3),
                cmd: SpinelCmd::SoftResetIid,
                prop: None,
                payload: &[],
            },
            &mut soft_reset_raw,
        )
        .unwrap();

        let mut max_children_raw = [0u8; 16];
        let mc_len = encode_spinel_frame(
            &SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueSet,
                prop: Some(SpinelProp::MaxChildren),
                payload: &[16],
            },
            &mut max_children_raw,
        )
        .unwrap();

        // wire_iid == 0 (stock standalone OT RCP):
        // SoftResetIid -> Reset(SPINEL_RESET_STACK = 2) on IID 0 preserving TID,
        // and MaxChildren PropValueSet is suppressed.
        let mut remap_buf = Vec::new();
        let mut batch = Vec::new();
        append_spinel_hdlc(&soft_reset_raw[..sr_len], 0, &mut remap_buf, &mut batch).unwrap();
        append_spinel_hdlc(&max_children_raw[..mc_len], 0, &mut remap_buf, &mut batch).unwrap();

        let mut dec: HdlcDecoder<256> = HdlcDecoder::new();
        let mut decoded = Vec::new();
        for &b in &batch {
            if let Some(Ok(frame)) = dec.push_byte(b) {
                decoded.push(frame.to_vec());
            }
        }
        assert_eq!(decoded.len(), 1, "MaxChildren must be suppressed on wire_iid == 0");
        let sp = decode_spinel_frame(&decoded[0]).unwrap();
        assert_eq!(sp.header.iid, Iid::Thread);
        assert_eq!(sp.header.tid, 3);
        assert_eq!(sp.cmd, SpinelCmd::Reset);
        assert_eq!(sp.prop, None);
        assert_eq!(sp.payload, &[SPINEL_RESET_STACK]);

        // wire_iid == 1 (open-multipan): both SoftResetIid and MaxChildren pass through unchanged.
        let mut remap_buf_mp = Vec::new();
        let mut batch_mp = Vec::new();
        append_spinel_hdlc(
            &soft_reset_raw[..sr_len],
            Iid::Zigbee as u8,
            &mut remap_buf_mp,
            &mut batch_mp,
        )
        .unwrap();
        append_spinel_hdlc(
            &max_children_raw[..mc_len],
            Iid::Zigbee as u8,
            &mut remap_buf_mp,
            &mut batch_mp,
        )
        .unwrap();

        let mut dec_mp: HdlcDecoder<256> = HdlcDecoder::new();
        let mut decoded_mp = Vec::new();
        for &b in &batch_mp {
            if let Some(Ok(frame)) = dec_mp.push_byte(b) {
                decoded_mp.push(frame.to_vec());
            }
        }
        assert_eq!(decoded_mp.len(), 2);
        assert_eq!(
            decode_spinel_frame(&decoded_mp[0]).unwrap().cmd,
            SpinelCmd::SoftResetIid
        );
        assert_eq!(
            decode_spinel_frame(&decoded_mp[1]).unwrap().prop,
            Some(SpinelProp::MaxChildren)
        );
    }

    #[test]
    fn cli_parse_args_handles_rtscts_flow_control_and_presets_with_overrides() {
        // Default flow control is None.
        let ParseOutcome::Run(default_cfg) =
            parse_args_from(["--spinel", "/dev/ttyACM0"]).expect("default args")
        else {
            panic!("expected Run");
        };
        assert_eq!(default_cfg.flow_control, FlowControl::None);
        assert_eq!(default_cfg.spinel_wire_iid, 1);
        assert_eq!(default_cfg.baud, DEFAULT_BAUD);

        // --rtscts enables hardware flow control.
        let ParseOutcome::Run(rtscts_cfg) =
            parse_args_from(["--spinel", "/dev/ttyUSB0", "--rtscts"]).expect("--rtscts")
        else {
            panic!("expected Run");
        };
        assert_eq!(rtscts_cfg.flow_control, FlowControl::Hw);

        // --preset zbt1-ot-rcp sets wire_iid=0, baud=460800, flow_control=Hw.
        let ParseOutcome::Run(zbt1_cfg) =
            parse_args_from(["--spinel", "/dev/ttyUSB0", "--preset", "zbt1-ot-rcp"])
                .expect("zbt1-ot-rcp preset")
        else {
            panic!("expected Run");
        };
        assert_eq!(zbt1_cfg.spinel_wire_iid, 0);
        assert_eq!(zbt1_cfg.baud, 460_800);
        assert_eq!(zbt1_cfg.flow_control, FlowControl::Hw);

        // --preset zbt2-ot-rcp sets wire_iid=0, baud=460800, flow_control=None.
        let ParseOutcome::Run(zbt2_ot_cfg) =
            parse_args_from(["--spinel", "/dev/ttyACM0", "--preset", "zbt2-ot-rcp"])
                .expect("zbt2-ot-rcp preset")
        else {
            panic!("expected Run");
        };
        assert_eq!(zbt2_ot_cfg.spinel_wire_iid, 0);
        assert_eq!(zbt2_ot_cfg.baud, 460_800);
        assert_eq!(zbt2_ot_cfg.flow_control, FlowControl::None);

        // --preset zbt2-multipan sets wire_iid=1, baud=460800, flow_control=None.
        let ParseOutcome::Run(zbt2_mp_cfg) =
            parse_args_from(["--spinel", "/dev/ttyACM0", "--preset", "zbt2-multipan"])
                .expect("zbt2-multipan preset")
        else {
            panic!("expected Run");
        };
        assert_eq!(zbt2_mp_cfg.spinel_wire_iid, 1);
        assert_eq!(zbt2_mp_cfg.baud, 460_800);
        assert_eq!(zbt2_mp_cfg.flow_control, FlowControl::None);

        // Explicit CLI flags override preset defaults regardless of argument order.
        let ParseOutcome::Run(override_cfg) = parse_args_from([
            "--baud",
            "115200",
            "--flow-control",
            "none",
            "--spinel-wire-iid",
            "1",
            "--preset",
            "zbt1-ot-rcp",
            "--spinel",
            "/dev/ttyUSB0",
        ])
        .expect("preset overrides")
        else {
            panic!("expected Run");
        };
        assert_eq!(override_cfg.baud, 115_200);
        assert_eq!(override_cfg.flow_control, FlowControl::None);
        assert_eq!(override_cfg.spinel_wire_iid, 1);

        // Invalid preset and flow-control values are rejected.
        assert!(parse_args_from(["--spinel", "/dev/ttyUSB0", "--preset", "unknown"]).is_err());
        assert!(
            parse_args_from(["--spinel", "/dev/ttyUSB0", "--flow-control", "xonxoff"]).is_err()
        );
    }

    /// Strict simulator of Stock Silicon Labs OpenThread RCP (`SL-OPENTHREAD/2.7.2.0`)
    /// `SubMac` + `NcpBase` invariants on `wire_iid == 0`.
    struct StrictStockOtRcpSim {
        decoder: HdlcDecoder<1024>,
        resetting: bool,
        in_flight_tx: Option<u8>,
        tx_count: usize,
        reset_count: usize,
        control_props: Vec<SpinelProp>,
    }

    impl StrictStockOtRcpSim {
        fn new() -> Self {
            Self {
                decoder: HdlcDecoder::new(),
                resetting: false,
                in_flight_tx: None,
                tx_count: 0,
                reset_count: 0,
                control_props: Vec::new(),
            }
        }

        fn feed_wire_hdlc(&mut self, bytes: &[u8]) {
            for &b in bytes {
                if let Some(res) = self.decoder.push_byte(b) {
                    let raw = res.expect("valid HDLC frame on wire");
                    let sp = decode_spinel_frame(raw).expect("valid Spinel frame on wire");
                    assert_eq!(
                        sp.header.iid,
                        Iid::Thread,
                        "wire_iid == 0 must emit IID 0 (Thread)"
                    );
                    assert_ne!(
                        sp.cmd,
                        SpinelCmd::SoftResetIid,
                        "SoftResetIid must be translated to CMD_RESET(2)"
                    );
                    assert_ne!(
                        sp.prop,
                        Some(SpinelProp::MaxChildren),
                        "MaxChildren must be suppressed on Stock OT RCP"
                    );
                    assert!(
                        !self.resetting,
                        "frame {:?}/{:?} arrived while RCP reset was still in flight",
                        sp.cmd, sp.prop
                    );

                    if sp.cmd == SpinelCmd::Reset {
                        assert_eq!(sp.payload, &[SPINEL_RESET_STACK]);
                        self.resetting = true;
                        self.in_flight_tx = None;
                        self.reset_count += 1;
                    } else if sp.cmd == SpinelCmd::PropValueSet
                        && sp.prop == Some(SpinelProp::StreamRaw)
                    {
                        assert!(
                            self.in_flight_tx.is_none(),
                            "OT_ASSERT: 2nd StreamRaw arrived while wire_tid {:?} was still in flight!",
                            self.in_flight_tx
                        );
                        assert_ne!(
                            sp.header.tid, 0,
                            "Stock OT RCP suppresses LinkRawTransmitDone when TID == 0"
                        );
                        assert!(sp.payload.len() >= 2, "StreamRaw missing PSDU length");
                        let psdu_len = u16::from_le_bytes([sp.payload[0], sp.payload[1]]) as usize;
                        assert_eq!(
                            sp.payload.len(),
                            2 + psdu_len + 16,
                            "StreamRaw TX must carry full 16-byte OpenThread metadata"
                        );
                        let psdu = &sp.payload[2..2 + psdu_len];
                        let meta = &sp.payload[2 + psdu_len..];
                        let ch = meta[0];
                        let ack_req = psdu.first().is_some_and(|b| (b & (1 << 5)) != 0);
                        assert!((11..=26).contains(&ch), "invalid channel {ch}");
                        assert_eq!(meta[1], 4, "max_csma_backoffs must be 4");
                        assert_eq!(
                            meta[2],
                            if ack_req { 3 } else { 0 },
                            "max_frame_retries must be 3 (unicast) or 0 (broadcast)"
                        );
                        assert_eq!(meta[3], 1, "csma_ca_enabled must be 1");
                        assert_eq!(meta[4], 1, "is_header_updated must be 1");
                        assert_eq!(meta[5], 0, "is_a_retransmit must be 0");
                        assert_eq!(meta[6], 1, "is_security_processed must be 1");
                        assert_eq!(&meta[7..11], &[0, 0, 0, 0], "tx_delay must be 0");
                        assert_eq!(&meta[11..15], &[0, 0, 0, 0], "tx_delay_base_time must be 0");
                        assert_eq!(meta[15], ch, "rx_channel_after_tx_done must equal ch");

                        self.in_flight_tx = Some(sp.header.tid);
                        self.tx_count += 1;
                    } else if let Some(prop) = sp.prop {
                        self.control_props.push(prop);
                    }
                }
            }
        }

        fn complete_reset(&mut self) -> Vec<u8> {
            assert!(self.resetting, "no reset in flight");
            self.resetting = false;
            Self::build_rx_last_status(0, &[114])
        }

        fn complete_tx(&mut self, payload: &[u8]) -> Vec<u8> {
            let tid = self
                .in_flight_tx
                .take()
                .expect("no StreamRaw TX in flight");
            Self::build_rx_last_status(tid, payload)
        }

        /// Builds an RX `PropValueIs(LastStatus)` already normalized to `Iid::Zigbee`
        /// (matching the reader thread's wire IID normalization).
        fn build_rx_last_status(tid: u8, payload: &[u8]) -> Vec<u8> {
            let mut out = vec![0u8; 16];
            let frame = SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, tid),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::LastStatus),
                payload,
            };
            let n = encode_spinel_frame(&frame, &mut out).unwrap();
            out.truncate(n);
            out
        }
    }

    fn make_ncp_stream_raw_frame(orig_tid: u8, ch: u8, ack_req: bool, seq: u8) -> Vec<u8> {
        let fcf0 = if ack_req { 0x61u8 } else { 0x41u8 };
        let psdu = [fcf0, 0x88, seq, 0x34, 0x12, 0x56, 0x78, 0x00, 0x00];
        let psdu_len_le = (psdu.len() as u16).to_le_bytes();
        let retries = if ack_req { 3u8 } else { 0u8 };
        let mut frame = Vec::with_capacity(5 + psdu.len() + 16);
        frame.extend_from_slice(&[
            SpinelHeader::new(Iid::Zigbee, orig_tid).to_byte(),
            SpinelCmd::PropValueSet as u8,
            SpinelProp::StreamRaw.to_u32() as u8,
            psdu_len_le[0],
            psdu_len_le[1],
        ]);
        frame.extend_from_slice(&psdu);
        frame.extend_from_slice(&[
            ch, 4, retries, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, ch,
        ]);
        frame
    }

    fn make_ncp_control_frame(cmd: SpinelCmd, prop: Option<SpinelProp>, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 32];
        let n = encode_spinel_frame(
            &SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd,
                prop,
                payload,
            },
            &mut out,
        )
        .unwrap();
        out.truncate(n);
        out
    }

    #[test]
    fn stock_ot_rcp_sim_serializes_mixed_stream_raw_burst_and_reset_init() {
        let mut pacer = OtRcpWirePacer::new();
        let mut sim = StrictStockOtRcpSim::new();
        let mut wire = Vec::new();
        let t0 = Instant::now();

        // 1. Enqueue two back-to-back SoftResetIid (deduplicated) + init sequence.
        let sr = make_ncp_control_frame(SpinelCmd::SoftResetIid, None, &[]);
        pacer.enqueue_ncp_frame(&sr);
        pacer.enqueue_ncp_frame(&sr);
        pacer.enqueue_ncp_frame(&make_ncp_control_frame(
            SpinelCmd::PropValueSet,
            Some(SpinelProp::PhyEnabled),
            &[1],
        ));
        pacer.enqueue_ncp_frame(&make_ncp_control_frame(
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MaxChildren),
            &[16],
        ));
        pacer.enqueue_ncp_frame(&make_ncp_control_frame(
            SpinelCmd::PropValueSet,
            Some(SpinelProp::PhyChan),
            &[15],
        ));
        pacer.enqueue_ncp_frame(&make_ncp_control_frame(
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacRxOnWhenIdle),
            &[1],
        ));
        pacer.enqueue_ncp_frame(&make_ncp_control_frame(
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacRawStreamEnabled),
            &[1],
        ));

        // Only CMD_RESET(2) may be emitted while reset is in flight.
        pacer.drain_ready_hdlc(t0, &mut wire);
        sim.feed_wire_hdlc(&wire);
        assert_eq!(sim.reset_count, 1);
        assert!(sim.control_props.is_empty());

        // Complete reset -> init frames drain in order (MaxChildren suppressed).
        let mut reset_ind = sim.complete_reset();
        pacer.on_rx_frame(&mut reset_ind);
        wire.clear();
        pacer.drain_ready_hdlc(t0 + Duration::from_millis(5), &mut wire);
        sim.feed_wire_hdlc(&wire);
        assert_eq!(
            sim.control_props,
            vec![
                SpinelProp::PhyEnabled,
                SpinelProp::PhyChan,
                SpinelProp::MacRxOnWhenIdle,
                SpinelProp::MacRawStreamEnabled,
            ]
        );

        // 2. Enqueue a burst of 8 mixed tracked (TID != 0, including TID=15) + untracked (TID=0)
        // StreamRaw frames (unicast + broadcast).
        let burst: &[(u8, bool, &[u8])] = &[
            (1, true, &[0, 0, 0]),    // tracked unicast -> 3-byte OK
            (0, true, &[0, 0, 0]),    // untracked APS ACK -> TID=0 restored
            (0, false, &[0]),         // untracked MTORR broadcast -> 1-byte OK, TID=0 restored
            (15, true, &[17]),        // tracked TID=15 -> NO_ACK (17)
            (4, false, &[0]),         // tracked broadcast -> 1-byte OK padded to 3 bytes
            (2, true, &[18]),         // tracked unicast -> CCA_FAILURE (18)
            (0, false, &[0, 0, 0]),   // untracked broadcast
            (7, true, &[0, 0, 0]),    // tracked unicast
        ];
        for (idx, &(orig_tid, ack_req, _)) in burst.iter().enumerate() {
            let f = make_ncp_stream_raw_frame(orig_tid, 15, ack_req, idx as u8);
            pacer.enqueue_ncp_frame(&f);
        }

        // Pump strictly 1-at-a-time and verify orig_tid restoration + padding.
        for (idx, &(expected_orig_tid, _, status_payload)) in burst.iter().enumerate() {
            wire.clear();
            pacer.drain_ready_hdlc(t0 + Duration::from_millis(10 + idx as u64), &mut wire);
            sim.feed_wire_hdlc(&wire);
            assert_eq!(sim.tx_count, idx + 1);
            assert!(sim.in_flight_tx.is_some());

            // Calling drain again while TX is in flight MUST emit 0 bytes.
            wire.clear();
            pacer.drain_ready_hdlc(t0 + Duration::from_millis(10 + idx as u64), &mut wire);
            assert!(wire.is_empty(), "must not pipeline 2nd StreamRaw while 1st is in flight");

            let mut rx_status = sim.complete_tx(status_payload);
            pacer.on_rx_frame(&mut rx_status);
            let sp = decode_spinel_frame(&rx_status).unwrap();
            assert_eq!(
                sp.header.tid, expected_orig_tid,
                "orig_tid mismatch at burst index {idx}"
            );
            if expected_orig_tid != 0 && status_payload == [0] {
                assert_eq!(
                    sp.payload.len(),
                    3,
                    "1-byte LAST_STATUS(OK) for tracked StreamRaw must be padded to 3 bytes"
                );
            }
        }

        // Queue is completely drained and quiescent.
        wire.clear();
        pacer.drain_ready_hdlc(t0 + Duration::from_millis(50), &mut wire);
        assert!(wire.is_empty());
        assert_eq!(sim.tx_count, burst.len());
    }

    #[test]
    fn stock_ot_rcp_sim_safety_timeouts_unsolicited_reset_and_shutdown() {
        let mut pacer = OtRcpWirePacer::new();
        let mut sim = StrictStockOtRcpSim::new();
        let mut wire = Vec::new();
        let t0 = Instant::now();

        // 1. Reset timeout (500 ms) releases reset gate when RCP never sends LAST_STATUS(RESET).
        pacer.enqueue_ncp_frame(&make_ncp_control_frame(SpinelCmd::SoftResetIid, None, &[]));
        pacer.enqueue_ncp_frame(&make_ncp_control_frame(
            SpinelCmd::PropValueSet,
            Some(SpinelProp::PhyEnabled),
            &[1],
        ));
        pacer.drain_ready_hdlc(t0, &mut wire);
        sim.feed_wire_hdlc(&wire);
        assert_eq!(sim.reset_count, 1);

        wire.clear();
        pacer.drain_ready_hdlc(t0 + Duration::from_millis(499), &mut wire);
        assert!(wire.is_empty(), "reset gate must still hold before 500 ms");

        // Simulate RCP recovered silently; after 500 ms pacer resumes.
        sim.resetting = false;
        wire.clear();
        pacer.drain_ready_hdlc(t0 + OT_RCP_RESET_TIMEOUT, &mut wire);
        sim.feed_wire_hdlc(&wire);
        assert_eq!(sim.control_props, vec![SpinelProp::PhyEnabled]);

        // 2. StreamRaw safety timeout (2500 ms) releases slot; late stale LastStatus with old
        // wire_tid must NOT clear the newly sent 2nd StreamRaw!
        pacer.enqueue_ncp_frame(&make_ncp_stream_raw_frame(3, 15, true, 1));
        pacer.enqueue_ncp_frame(&make_ncp_stream_raw_frame(4, 15, true, 2));
        pacer.enqueue_ncp_frame(&make_ncp_stream_raw_frame(5, 15, true, 3));

        wire.clear();
        let t1 = t0 + Duration::from_secs(1);
        pacer.drain_ready_hdlc(t1, &mut wire);
        sim.feed_wire_hdlc(&wire);
        let stale_wire_tid = sim.in_flight_tx.take().unwrap();
        assert_eq!(sim.tx_count, 1);

        // At 2499 ms still held; at 2500 ms releases and sends 2nd StreamRaw with a new wire_tid.
        wire.clear();
        pacer.drain_ready_hdlc(t1 + Duration::from_millis(2499), &mut wire);
        assert!(wire.is_empty());

        wire.clear();
        let t2 = t1 + OT_RCP_STREAM_RAW_TIMEOUT;
        pacer.drain_ready_hdlc(t2, &mut wire);
        sim.feed_wire_hdlc(&wire);
        assert_eq!(sim.tx_count, 2);
        let second_wire_tid = sim.in_flight_tx.unwrap();
        assert_ne!(second_wire_tid, stale_wire_tid);

        // Late stale LastStatus for frame #1 must NOT release frame #2.
        let mut stale_status = StrictStockOtRcpSim::build_rx_last_status(stale_wire_tid, &[0, 0, 0]);
        pacer.on_rx_frame(&mut stale_status);
        wire.clear();
        pacer.drain_ready_hdlc(t2 + Duration::from_millis(10), &mut wire);
        assert!(wire.is_empty(), "stale wire_tid must not clear active StreamRaw");

        // 3. Unsolicited LAST_STATUS(RESET_WATCHDOG = 120) clears in-flight TX and drops stale
        // queued StreamRaw (#3), allowing fresh recovery control frames through.
        let mut watchdog = StrictStockOtRcpSim::build_rx_last_status(0, &[120]);
        pacer.on_rx_frame(&mut watchdog);
        sim.in_flight_tx = None;
        pacer.enqueue_ncp_frame(&make_ncp_control_frame(
            SpinelCmd::PropValueSet,
            Some(SpinelProp::PhyChan),
            &[15],
        ));
        wire.clear();
        pacer.drain_ready_hdlc(t2 + Duration::from_millis(20), &mut wire);
        sim.feed_wire_hdlc(&wire);
        assert_eq!(sim.tx_count, 2, "stale queued StreamRaw #3 must be dropped on RCP reset");
        assert_eq!(sim.control_props.last(), Some(&SpinelProp::PhyChan));

        // 4. Graceful shutdown emits MacRawStreamEnabled(0) then PhyEnabled(0) on IID 0, TID 0.
        let mut shutdown_wire = Vec::new();
        build_ot_rcp_shutdown_hdlc(&mut shutdown_wire);
        let mut dec: HdlcDecoder<256> = HdlcDecoder::new();
        let mut shutdown_frames = Vec::new();
        for &b in &shutdown_wire {
            if let Some(Ok(raw)) = dec.push_byte(b) {
                let sp = decode_spinel_frame(raw).unwrap();
                assert_eq!(sp.header.iid, Iid::Thread);
                assert_eq!(sp.header.tid, 0);
                assert_eq!(sp.cmd, SpinelCmd::PropValueSet);
                assert_eq!(sp.payload, &[0]);
                shutdown_frames.push(sp.prop.unwrap());
            }
        }
        assert_eq!(
            shutdown_frames,
            vec![SpinelProp::MacRawStreamEnabled, SpinelProp::PhyEnabled]
        );
    }

    #[test]
    fn stock_ot_rcp_sim_end_to_end_with_real_zigbee_ncp() {
        use zigbee_znp::{
            commands::{af_cmd, app_cnf_cmd, sys_cmd, zdo_cmd, AfDataRequestExt},
            InMemoryNvStore, MtCmdType, MtFrame, MtSubsys,
        };

        let mut ncp = ZigbeeNcp::new(
            InMemoryNvStore::new(),
            DEFAULT_COORDINATOR_IEEE,
            Some([0x5Au8; 32]),
        );
        ncp.set_ot_stream_raw_meta(true);

        let mut pacer = OtRcpWirePacer::new();
        let mut sim = StrictStockOtRcpSim::new();
        let mut wire = Vec::new();
        let t0 = Instant::now();

        // Boot + form network via ZNP (SYS_RESET_REQ -> BDB_SET_CHANNEL -> BDB_START_COMMISSIONING).
        let reset_req = MtFrame::new(MtCmdType::Areq, MtSubsys::Sys, sys_cmd::RESET_REQ, vec![1]);
        ncp.feed_znp_bytes(&reset_req.encode(), 1_000);
        ncp.drain_spinel_tx_with(|f| pacer.enqueue_ncp_frame(f));
        pacer.drain_ready_hdlc(t0, &mut wire);
        sim.feed_wire_hdlc(&wire);
        assert_eq!(sim.reset_count, 1);
        let mut reset_ind = sim.complete_reset();
        pacer.on_rx_frame(&mut reset_ind);
        ncp.feed_spinel_frame(&reset_ind, 2_000).unwrap();

        let ch_mask = (1u32 << 15).to_le_bytes();
        let set_ch = MtFrame::new(
            MtCmdType::Sreq,
            MtSubsys::AppCnf,
            app_cnf_cmd::BDB_SET_CHANNEL,
            vec![1, ch_mask[0], ch_mask[1], ch_mask[2], ch_mask[3]],
        );
        ncp.feed_znp_bytes(&set_ch.encode(), 3_000);
        let form = MtFrame::new(
            MtCmdType::Sreq,
            MtSubsys::AppCnf,
            app_cnf_cmd::BDB_START_COMMISSIONING,
            vec![0x04],
        );
        ncp.feed_znp_bytes(&form.encode(), 4_000);
        let _ = MtFrame::new(
            MtCmdType::Sreq,
            MtSubsys::Zdo,
            zdo_cmd::STARTUP_FROM_APP,
            vec![0, 0],
        );

        wire.clear();
        ncp.drain_spinel_tx_with(|f| pacer.enqueue_ncp_frame(f));
        pacer.drain_ready_hdlc(t0 + Duration::from_millis(5), &mut wire);
        sim.feed_wire_hdlc(&wire);

        // Verify MacRawStreamEnabled comes AFTER MacRxOnWhenIdle in real ZigbeeNcp init.
        let rx_on_pos = sim
            .control_props
            .iter()
            .position(|&p| p == SpinelProp::MacRxOnWhenIdle)
            .expect("MacRxOnWhenIdle in init");
        let raw_en_pos = sim
            .control_props
            .iter()
            .position(|&p| p == SpinelProp::MacRawStreamEnabled)
            .expect("MacRawStreamEnabled in init");
        assert!(
            raw_en_pos > rx_on_pos,
            "MacRawStreamEnabled must follow MacRxOnWhenIdle: {:?}",
            sim.control_props
        );

        // Register endpoint 1 so AF_DATA_REQUEST_EXT is accepted.
        let af_reg = MtFrame::new(
            MtCmdType::Sreq,
            MtSubsys::Af,
            af_cmd::REGISTER,
            vec![1, 0x04, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00],
        );
        ncp.feed_znp_bytes(&af_reg.encode(), 5_000);
        let _ = ncp.drain_znp_tx();

        // Burst 3 AF requests (2 unicasts + 1 broadcast) in a single turn.
        for i in 0..3u8 {
            let mut dst = [0u8; 8];
            let addr: u16 = if i == 2 { 0xFFFD } else { 0x1234 + u16::from(i) };
            dst[0..2].copy_from_slice(&addr.to_le_bytes());
            let req = AfDataRequestExt {
                dst_addr_mode: if i == 2 { 0x0F } else { 0x02 },
                dst_addr: dst,
                dst_endpoint: if i == 2 { 0xFF } else { 1 },
                dst_pan_id: 0,
                src_endpoint: 1,
                cluster_id: 0x0006,
                trans_id: 10 + i,
                options: 0x00,
                radius: 30,
                data: vec![0x01, i, 0x01],
            };
            ncp.feed_znp_bytes(&req.to_frame().encode(), 50_000 + u64::from(i) * 100);
        }

        // Pump pacer <-> simulator until all burst frames finish.
        ncp.drain_spinel_tx_with(|f| pacer.enqueue_ncp_frame(f));
        let mut step = 0usize;
        loop {
            wire.clear();
            pacer.drain_ready_hdlc(t0 + Duration::from_millis(20 + step as u64), &mut wire);
            if wire.is_empty() && sim.in_flight_tx.is_none() {
                break;
            }
            sim.feed_wire_hdlc(&wire);
            if sim.in_flight_tx.is_some() {
                let mut rx_status = sim.complete_tx(&[0, 0, 0]);
                pacer.on_rx_frame(&mut rx_status);
                ncp.feed_spinel_frame(&rx_status, 60_000 + (step as u64) * 1_000)
                    .unwrap();
                ncp.drain_spinel_tx_with(|f| pacer.enqueue_ncp_frame(f));
            }
            step += 1;
            assert!(step < 64, "pacer loop did not converge");
        }
        assert!(
            sim.tx_count >= 3,
            "expected at least 3 serialized StreamRaw frames, got {}",
            sim.tx_count
        );
    }
}
