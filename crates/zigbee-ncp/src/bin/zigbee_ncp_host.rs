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
use zeroize::{Zeroize, Zeroizing};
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
const ZNP_TX_CHANNEL_CAP: usize = 64;
const PENDING_SPINEL_BATCHES_CAP: usize = 16;
const MAX_EVENTS_PER_ITER: usize = 64;
const ZNP_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const RX_ERR_WINDOW: Duration = Duration::from_secs(60);
const RX_ERR_BURST_LIMIT: u32 = 5;
const SPINEL_STATUS_BUSY: u32 = 12;
const SPINEL_STATUS_DROPPED: u32 = 14;
const SPINEL_STATUS_CCA_FAILURE: u32 = 18;
/// OpenThread `SPINEL_RESET_STACK` (`2`) payload for `SPINEL_CMD_RESET`.
const SPINEL_RESET_STACK: u8 = 2;
/// OpenThread Spinel `LAST_STATUS` reset range (`RESET_POWER_ON = 112` .. `RESET_WATCHDOG = 120`).
const SPINEL_STATUS_RESET_MIN: u32 = 112;
const SPINEL_STATUS_RESET_MAX: u32 = 120;
/// Bounded outbound queue capacity for stock OT RCP (`wire_iid == 0`) 1-in-flight pacing.
const OT_RCP_TX_QUEUE_CAP: usize = 128;
/// Fallback timeout waiting for `LAST_STATUS(RESET_*)` after `SPINEL_CMD_RESET(2)`.
const OT_RCP_RESET_TIMEOUT: Duration = Duration::from_millis(500);
/// Safety timeout waiting for `LAST_STATUS` TX-done after `PROP_VALUE_SET(STREAM_RAW)`
/// (< `SPINEL_TX_CONFIRM_TIMEOUT_US` = 2000 ms so pacer recovers before NCP times out).
const OT_RCP_STREAM_RAW_TIMEOUT: Duration = Duration::from_millis(800);
/// Maximum total transmit attempts per `StreamRaw` frame in `OtRcpWirePacer` on
/// transient `BUSY`/`DROPPED`/`CCA_FAILURE` responses.
const OT_RCP_MAX_RETRIES: u8 = 3;
/// Short retry backoff after `SPINEL_STATUS_BUSY` (12) or `SPINEL_STATUS_DROPPED` (14).
const OT_RCP_RETRY_BACKOFF_BUSY: Duration = Duration::from_millis(3);
/// Short retry backoff after `SPINEL_STATUS_CCA_FAILURE` (18).
const OT_RCP_RETRY_BACKOFF_CCA: Duration = Duration::from_millis(8);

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

enum BgNvJob {
    AsyncWrite(Vec<u8>),
    SyncWrite(Vec<u8>, SyncSender<bool>),
    Barrier(SyncSender<()>),
}

struct BgNvWriter {
    tx: SyncSender<BgNvJob>,
    last_async_failed: Arc<AtomicBool>,
}

impl BgNvWriter {
    fn spawn(path: PathBuf) -> Self {
        let (tx, rx) = mpsc::sync_channel::<BgNvJob>(4);
        let last_async_failed = Arc::new(AtomicBool::new(false));
        let failed_flag = Arc::clone(&last_async_failed);
        thread::spawn(move || {
            while let Ok(job) = rx.recv() {
                match job {
                    BgNvJob::AsyncWrite(mut encoded) => {
                        let ok = persist_encoded_to_path(&path, &mut encoded);
                        failed_flag.store(!ok, Ordering::SeqCst);
                    }
                    BgNvJob::SyncWrite(mut encoded, reply) => {
                        let ok = persist_encoded_to_path(&path, &mut encoded);
                        failed_flag.store(!ok, Ordering::SeqCst);
                        let _ = reply.send(ok);
                    }
                    BgNvJob::Barrier(reply) => {
                        let _ = reply.send(());
                    }
                }
            }
        });
        Self {
            tx,
            last_async_failed,
        }
    }
}

fn persist_encoded_to_path(path: &Path, encoded: &mut [u8]) -> bool {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let mut tmp_os = path.as_os_str().to_os_string();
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
        f.write_all(encoded)?;
        f.sync_all()
    });
    encoded.zeroize();
    match write_res {
        Ok(()) => {
            if let Err(err) = fs::rename(&tmp_path, path) {
                eprintln!(
                    "zigbee-ncp-host: failed to rename NV file {}: {err}",
                    path.display()
                );
                return false;
            }
            if let Some(parent) = path.parent() {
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

struct FileNvStore {
    path: PathBuf,
    entries: BTreeMap<(u8, u16, u16), Vec<u8>>,
    dirty: bool,
    dirty_since: Option<Instant>,
    retry_after: Option<Instant>,
    bg_writer: Option<BgNvWriter>,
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
            bg_writer: None,
        })
    }

    fn start_background_writer(&mut self) {
        if self.bg_writer.is_none() {
            self.bg_writer = Some(BgNvWriter::spawn(self.path.clone()));
        }
    }

    fn mark_dirty(&mut self) {
        self.dirty = true;
        if self.dirty_since.is_none() {
            self.dirty_since = Some(Instant::now());
        }
    }

    fn flush_if_dirty(&mut self) {
        if let Some(ref bg) = self.bg_writer {
            if bg.last_async_failed.swap(false, Ordering::SeqCst) {
                self.dirty = true;
            }
        }
        if self.dirty && self.persist() {
            self.dirty = false;
            self.dirty_since = None;
            self.retry_after = None;
        }
    }

    fn flush_and_drain(&mut self) {
        if let Some(ref bg) = self.bg_writer {
            let (barrier_tx, barrier_rx) = mpsc::sync_channel::<()>(1);
            if bg.tx.send(BgNvJob::Barrier(barrier_tx)).is_ok() {
                let _ = barrier_rx.recv();
            }
            if bg.last_async_failed.swap(false, Ordering::SeqCst) {
                self.dirty = true;
            }
        }
        if self.dirty && self.persist() {
            self.dirty = false;
            self.dirty_since = None;
            self.retry_after = None;
        }
    }

    fn flush_if_due(&mut self, now: Instant, debounce: Duration) {
        if let Some(ref bg) = self.bg_writer {
            if bg.last_async_failed.swap(false, Ordering::SeqCst) {
                self.dirty = true;
                if self.dirty_since.is_none() {
                    self.dirty_since = Some(now);
                }
                self.retry_after = Some(now + NV_FLUSH_RETRY_BACKOFF);
            }
        }
        if let Some(retry_after) = self.retry_after {
            if now < retry_after {
                return;
            }
        }
        if let Some(since) = self.dirty_since {
            if now.saturating_duration_since(since) >= debounce {
                if let Some(ref bg) = self.bg_writer {
                    if !self.dirty {
                        self.dirty_since = None;
                        return;
                    }
                    if let Some(encoded) = encode_nv_file(&self.entries) {
                        match bg.tx.try_send(BgNvJob::AsyncWrite(encoded)) {
                            Ok(()) => {
                                self.dirty = false;
                                self.dirty_since = None;
                                self.retry_after = None;
                            }
                            Err(TrySendError::Full(BgNvJob::AsyncWrite(mut buf)))
                            | Err(TrySendError::Disconnected(BgNvJob::AsyncWrite(mut buf))) => {
                                buf.zeroize();
                                // Keep dirty so next tick retries without stalling the event loop.
                            }
                            Err(TrySendError::Full(BgNvJob::SyncWrite(mut buf, _)))
                            | Err(TrySendError::Disconnected(BgNvJob::SyncWrite(mut buf, _))) => {
                                buf.zeroize();
                            }
                            Err(TrySendError::Full(BgNvJob::Barrier(_)))
                            | Err(TrySendError::Disconnected(BgNvJob::Barrier(_))) => {}
                        }
                    } else {
                        self.retry_after = Some(now + NV_FLUSH_RETRY_BACKOFF);
                    }
                } else {
                    self.flush_if_dirty();
                    if self.dirty {
                        self.retry_after = Some(now + NV_FLUSH_RETRY_BACKOFF);
                    }
                }
            }
        }
    }

    fn persist(&self) -> bool {
        let Some(mut encoded) = encode_nv_file(&self.entries) else {
            return false;
        };
        if let Some(ref bg) = self.bg_writer {
            let (reply_tx, reply_rx) = mpsc::sync_channel::<bool>(1);
            match bg.tx.send(BgNvJob::SyncWrite(encoded, reply_tx)) {
                Ok(()) => return reply_rx.recv().unwrap_or(false),
                Err(mpsc::SendError(
                    BgNvJob::SyncWrite(mut buf, _) | BgNvJob::AsyncWrite(mut buf),
                )) => {
                    buf.zeroize();
                    return false;
                }
                Err(mpsc::SendError(BgNvJob::Barrier(_))) => return false,
            }
        }
        persist_encoded_to_path(&self.path, &mut encoded)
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

    #[cfg(unix)]
    {
        let mut seed = [0u8; 32];
        if let Err(err) = File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut seed)) {
            eprintln!(
                "FATAL: failed to read 32 bytes from /dev/urandom for TCLK seed ({err}); refusing insecure fallback"
            );
            process::exit(1);
        }
        nv.set(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_TCLK_SEED,
            NV_SUB_TCLK_SEED,
            &seed,
        );
        seed
    }
    #[cfg(not(unix))]
    {
        eprintln!(
            "FATAL: OS CSPRNG unavailable on this non-Unix target; refusing insecure TCLK seed fallback"
        );
        process::exit(1);
    }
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
                "raw",
                "-echo",
                "-echoe",
                "-echok",
                "-echoctl",
                "-echoke",
                "-ixon",
                "-ixoff",
                rtscts_flag,
                "min",
                "1",
                "time",
                "0",
                "cs8",
                "-cstopb",
                "-parenb",
                "clocal",
                "cread",
                "-hupcl",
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
                    "raw",
                    "-echo",
                    "-ixon",
                    "-ixoff",
                    rtscts_flag,
                    "min",
                    "1",
                    "time",
                    "0",
                    "cs8",
                    "-cstopb",
                    "-parenb",
                    "clocal",
                    "cread",
                    "-hupcl",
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
                                    if reader_event_tx
                                        .send(DaemonEvent::SpinelFrame(owned))
                                        .is_err()
                                    {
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

struct ActiveZnpClient {
    conn_id: u64,
    stream: TcpStream,
    tx: SyncSender<Vec<u8>>,
}

fn spawn_client_writer(
    conn_id: u64,
    mut writer: TcpStream,
    event_tx: SyncSender<DaemonEvent>,
) -> SyncSender<Vec<u8>> {
    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(ZNP_TX_CHANNEL_CAP);
    thread::spawn(move || {
        while let Ok(batch) = rx.recv() {
            if let Err(err) = writer.write_all(&batch) {
                let _ = writer.shutdown(Shutdown::Both);
                let _ = event_tx.send(DaemonEvent::ZnpDisconnected {
                    conn_id,
                    error: Some(format!("write error: {err}")),
                });
                return;
            }
        }
    });
    tx
}

fn enqueue_pending_spinel_batch(pending: &mut VecDeque<Vec<u8>>, batch: Vec<u8>) {
    if batch.is_empty() {
        return;
    }
    if pending.len() >= PENDING_SPINEL_BATCHES_CAP {
        eprintln!(
            "zigbee-ncp-host: warning: pending Spinel TX queue full ({PENDING_SPINEL_BATCHES_CAP} batches); dropping oldest batch"
        );
        let _ = pending.pop_front();
    }
    pending.push_back(batch);
}

fn drain_pending_spinel_batches(
    pending: &mut VecDeque<Vec<u8>>,
    spinel_tx: &SyncSender<Vec<u8>>,
) -> Result<bool, ()> {
    while let Some(batch) = pending.pop_front() {
        match spinel_tx.try_send(batch) {
            Ok(()) => {}
            Err(TrySendError::Full(batch)) => {
                pending.push_front(batch);
                return Ok(true);
            }
            Err(TrySendError::Disconnected(_)) => {
                return Err(());
            }
        }
    }
    Ok(false)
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

enum ControlItem {
    Reset(Vec<u8>),
    Control(Vec<u8>),
}

struct StreamRawItem {
    orig_tid: u8,
    frame: Vec<u8>,
}

#[derive(Debug, Clone)]
struct InFlightStreamRaw {
    wire_tid: u8,
    orig_tid: u8,
    frame: Vec<u8>,
    attempts: u8,
    sent_at: Instant,
}

#[derive(Debug, Clone)]
struct PendingStreamRawRetry {
    orig_tid: u8,
    frame: Vec<u8>,
    attempts: u8,
    retry_after: Instant,
}

struct PacerDrainResult {
    synth_rx: Option<Vec<u8>>,
    dispatched_controls: Vec<Vec<u8>>,
    dispatched_stream_raw: bool,
    dispatched_from_retry: Option<Instant>,
    dispatched_reset: Option<Vec<u8>>,
    prev_consecutive_hi_tx: u8,
}

fn build_synthetic_dropped_last_status(orig_tid: u8) -> Vec<u8> {
    let mut out = vec![0u8; 8];
    let frame = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, orig_tid),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::LastStatus),
        payload: &[SPINEL_STATUS_DROPPED as u8],
    };
    let n = encode_spinel_frame(&frame, &mut out).unwrap_or(0);
    out.truncate(n);
    out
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
/// - Splits `StreamRaw` into a two-tier priority queue: interactive tracked frames
///   (`orig_tid != 0`) drain before background untracked frames (`orig_tid == 0`),
///   with `Reset` acting as a strict barrier.
/// - Patches `orig_tid == 0` background `StreamRaw` metadata to `max_csma_backoffs = 2`
///   and `max_frame_retries <= 1` so an unreachable background peer cannot stall the TX slot.
/// - Auto-retries transient `BUSY (12)` / `DROPPED (14)` (3 ms backoff) and
///   `CCA_FAILURE (18)` (8 ms backoff) up to 3 total attempts while suppressing premature
///   `LAST_STATUS` delivery to `ZigbeeNcp`.
/// - Drops stale/unmatched non-reset `LAST_STATUS` TIDs and consumed `orig_tid == 0`
///   `LAST_STATUS` replies so they never alias active TIDs or abort ED scans.
/// - Releases the TX slot on `LastStatus(wire_tid)`, `LAST_STATUS(RESET_*)`, or
///   `OT_RCP_STREAM_RAW_TIMEOUT` (800 ms, synthesizing `DROPPED` for `orig_tid != 0`).
struct OtRcpWirePacer {
    control_queue: VecDeque<ControlItem>,
    hi_stream_raw: VecDeque<StreamRawItem>,
    lo_stream_raw: VecDeque<StreamRawItem>,
    pending_retry: Option<PendingStreamRawRetry>,
    in_flight_reset: Option<Instant>,
    in_flight_stream_raw: Option<InFlightStreamRaw>,
    next_wire_tid: u8,
    consecutive_hi_tx: u8,
}

impl OtRcpWirePacer {
    fn new() -> Self {
        Self {
            control_queue: VecDeque::with_capacity(16),
            hi_stream_raw: VecDeque::with_capacity(32),
            lo_stream_raw: VecDeque::with_capacity(32),
            pending_retry: None,
            in_flight_reset: None,
            in_flight_stream_raw: None,
            next_wire_tid: 1,
            consecutive_hi_tx: 0,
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

    fn total_queued(&self) -> usize {
        self.control_queue.len() + self.hi_stream_raw.len() + self.lo_stream_raw.len()
    }

    fn enqueue_ncp_frame(&mut self, frame: &[u8]) {
        if frame.is_empty() {
            return;
        }
        if let Ok(sp) = decode_spinel_frame(frame) {
            if sp.cmd == SpinelCmd::PropValueSet && sp.prop == Some(SpinelProp::MaxChildren) {
                return;
            }
            if sp.cmd == SpinelCmd::SoftResetIid {
                let already_resetting = (self.in_flight_reset.is_some()
                    && self.control_queue.is_empty()
                    && self.hi_stream_raw.is_empty()
                    && self.lo_stream_raw.is_empty())
                    || matches!(self.control_queue.back(), Some(ControlItem::Reset(_)));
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
                if self.total_queued() >= OT_RCP_TX_QUEUE_CAP {
                    self.drop_oldest_for_capacity();
                }
                self.control_queue.push_back(ControlItem::Reset(buf));
                return;
            }
            if sp.cmd == SpinelCmd::PropValueSet && sp.prop == Some(SpinelProp::StreamRaw) {
                let mut buf = frame.to_vec();
                buf[0] &= 0xCF;
                let orig_tid = sp.header.tid;
                if orig_tid == 0 && sp.payload.len() >= 2 {
                    let psdu_len = u16::from_le_bytes([sp.payload[0], sp.payload[1]]) as usize;
                    if sp.payload.len() == 2 + psdu_len + 16 && buf.len() >= 16 {
                        let meta_offset = buf.len() - 16;
                        buf[meta_offset + 1] = 2; // max_csma_backoffs = 2
                        if buf[meta_offset + 2] > 1 {
                            buf[meta_offset + 2] = 1; // max_frame_retries = 1 (unicast)
                        }
                    }
                }
                if self.total_queued() >= OT_RCP_TX_QUEUE_CAP {
                    self.drop_oldest_for_capacity();
                }
                let item = StreamRawItem {
                    orig_tid,
                    frame: buf,
                };
                if orig_tid != 0 {
                    self.hi_stream_raw.push_back(item);
                } else {
                    self.lo_stream_raw.push_back(item);
                }
                return;
            }
        }
        let mut buf = frame.to_vec();
        buf[0] &= 0xCF;
        if self.total_queued() >= OT_RCP_TX_QUEUE_CAP {
            self.drop_oldest_for_capacity();
        }
        self.control_queue.push_back(ControlItem::Control(buf));
    }

    fn drop_oldest_for_capacity(&mut self) {
        eprintln!(
            "zigbee-ncp-host: warning: OT RCP TX queue full ({OT_RCP_TX_QUEUE_CAP} frames); dropping oldest frame"
        );
        if self.lo_stream_raw.pop_front().is_some() {
            return;
        }
        if self.hi_stream_raw.pop_front().is_some() {
            return;
        }
        let _ = self.control_queue.pop_front();
    }

    /// Process an inbound Spinel frame normalized to `Iid::Zigbee`.
    /// Returns `true` if the frame should be forwarded to `ZigbeeNcp`, or `false` if
    /// consumed/suppressed by the pacer (retrying transient TX failure, consumed
    /// `orig_tid == 0` `LastStatus`, or stale/unmatched non-reset `LastStatus`).
    fn on_rx_frame(&mut self, frame: &mut Vec<u8>, now: Instant) -> bool {
        let Ok(sp) = decode_spinel_frame(frame) else {
            return true;
        };
        if sp.cmd != SpinelCmd::PropValueIs || sp.prop != Some(SpinelProp::LastStatus) {
            return true;
        }
        let Ok((status, _)) = decode_uint21(sp.payload) else {
            return true;
        };
        if (SPINEL_STATUS_RESET_MIN..=SPINEL_STATUS_RESET_MAX).contains(&status) {
            self.in_flight_reset = None;
            self.in_flight_stream_raw = None;
            self.pending_retry = None;
            self.hi_stream_raw.clear();
            self.lo_stream_raw.clear();
            self.consecutive_hi_tx = 0;
            return true;
        }
        if let Some(inf) = self.in_flight_stream_raw.as_ref() {
            if sp.header.tid == inf.wire_tid {
                let inf = self.in_flight_stream_raw.take().unwrap();
                if matches!(
                    status,
                    SPINEL_STATUS_BUSY | SPINEL_STATUS_DROPPED | SPINEL_STATUS_CCA_FAILURE
                ) && inf.attempts < OT_RCP_MAX_RETRIES
                {
                    let backoff = if status == SPINEL_STATUS_CCA_FAILURE {
                        OT_RCP_RETRY_BACKOFF_CCA
                    } else {
                        OT_RCP_RETRY_BACKOFF_BUSY
                    };
                    self.pending_retry = Some(PendingStreamRawRetry {
                        orig_tid: inf.orig_tid,
                        frame: inf.frame,
                        attempts: inf.attempts,
                        retry_after: now + backoff,
                    });
                    return false;
                }
                if inf.orig_tid == 0 {
                    return false;
                }
                let payload_len = sp.payload.len();
                if !frame.is_empty() {
                    frame[0] = (frame[0] & 0xF0) | (inf.orig_tid & 0x0F);
                }
                // If an OT RCP returns a short 1-byte LAST_STATUS(OK) for a tracked
                // non-ACK StreamRaw TX, pad to 2 bytes so ZigbeeNcp's OT-meta TX-done filter
                // recognizes it unambiguously without weakening 1-byte control-reply filtering.
                if status == 0 && payload_len < 2 {
                    let pad = 2 - payload_len;
                    frame.extend(std::iter::repeat_n(0u8, pad));
                }
                return true;
            }
        }
        // Drop stale/unmatched non-reset LAST_STATUS with non-zero TID so it cannot
        // alias a newly allocated TID or abort an active ED scan.
        sp.header.tid == 0
    }

    fn next_retry_at(&self) -> Option<Instant> {
        let mut earliest: Option<Instant> = None;
        let mut consider = |t: Instant| {
            earliest = Some(match earliest {
                Some(cur) => cur.min(t),
                None => t,
            });
        };
        if let Some(ref r) = self.pending_retry {
            consider(r.retry_after);
        }
        if let Some(ref inf) = self.in_flight_stream_raw {
            consider(inf.sent_at + OT_RCP_STREAM_RAW_TIMEOUT);
        }
        if let Some(reset_at) = self.in_flight_reset {
            consider(reset_at + OT_RCP_RESET_TIMEOUT);
        }
        earliest
    }

    fn poll_timeouts(&mut self, now: Instant) -> Option<Vec<u8>> {
        if let Some(sent_at) = self.in_flight_reset {
            if now.saturating_duration_since(sent_at) >= OT_RCP_RESET_TIMEOUT {
                eprintln!(
                    "zigbee-ncp-host: warning: OT RCP reset ACK timed out after {}ms; resuming outbound queue",
                    OT_RCP_RESET_TIMEOUT.as_millis()
                );
                self.in_flight_reset = None;
            }
        }
        if let Some(ref inf) = self.in_flight_stream_raw {
            if now.saturating_duration_since(inf.sent_at) >= OT_RCP_STREAM_RAW_TIMEOUT {
                let inf = self.in_flight_stream_raw.take().unwrap();
                eprintln!(
                    "zigbee-ncp-host: warning: OT RCP StreamRaw TX (wire_tid={}, orig_tid={}) timed out after {}ms; releasing TX slot",
                    inf.wire_tid,
                    inf.orig_tid,
                    OT_RCP_STREAM_RAW_TIMEOUT.as_millis()
                );
                if inf.orig_tid != 0 {
                    return Some(build_synthetic_dropped_last_status(inf.orig_tid));
                }
            }
        }
        None
    }

    fn drain_ready_hdlc(&mut self, now: Instant, hdlc_batch: &mut Vec<u8>) -> PacerDrainResult {
        let synth_rx = self.poll_timeouts(now);
        let mut res = PacerDrainResult {
            synth_rx,
            dispatched_controls: Vec::new(),
            dispatched_stream_raw: false,
            dispatched_from_retry: None,
            dispatched_reset: None,
            prev_consecutive_hi_tx: self.consecutive_hi_tx,
        };
        if self.in_flight_reset.is_some() || self.in_flight_stream_raw.is_some() {
            return res;
        }

        // Drain control frames and respect Reset as a strict barrier before any StreamRaw.
        while let Some(item) = self.control_queue.pop_front() {
            match item {
                ControlItem::Reset(raw) => {
                    if let Err(err) = encode_hdlc_into(&raw, hdlc_batch) {
                        eprintln!("zigbee-ncp-host: HDLC encode error: {err}");
                        continue;
                    }
                    self.in_flight_reset = Some(now);
                    res.dispatched_reset = Some(raw);
                    return res;
                }
                ControlItem::Control(raw) => {
                    if let Err(err) = encode_hdlc_into(&raw, hdlc_batch) {
                        eprintln!("zigbee-ncp-host: HDLC encode error: {err}");
                        continue;
                    }
                    res.dispatched_controls.push(raw);
                }
            }
        }

        // Pending short-backoff retry takes priority once its backoff elapses.
        if let Some(ref retry) = self.pending_retry {
            if now < retry.retry_after {
                return res;
            }
            let retry = self.pending_retry.take().unwrap();
            let mut frame = retry.frame;
            let wire_tid = self.alloc_wire_tid();
            frame[0] = (frame[0] & 0xF0) | (wire_tid & 0x0F);
            if let Err(err) = encode_hdlc_into(&frame, hdlc_batch) {
                eprintln!("zigbee-ncp-host: HDLC encode error: {err}");
                return res;
            }
            self.in_flight_stream_raw = Some(InFlightStreamRaw {
                wire_tid,
                orig_tid: retry.orig_tid,
                frame,
                attempts: retry.attempts.saturating_add(1),
                sent_at: now,
            });
            res.dispatched_stream_raw = true;
            res.dispatched_from_retry = Some(retry.retry_after);
            return res;
        }

        // Two-tier StreamRaw priority with 4:1 anti-starvation: interactive tracked
        // (`orig_tid != 0`) drains before background (`orig_tid == 0`), yielding 1 slot
        // to `lo_stream_raw` after 4 consecutive `hi_stream_raw` transmissions when
        // background frames are waiting.
        let (next_sr, from_hi) = if self.consecutive_hi_tx >= 4 && !self.lo_stream_raw.is_empty() {
            (self.lo_stream_raw.pop_front(), false)
        } else if let Some(hi) = self.hi_stream_raw.pop_front() {
            (Some(hi), true)
        } else {
            (self.lo_stream_raw.pop_front(), false)
        };
        if let Some(StreamRawItem {
            orig_tid,
            mut frame,
        }) = next_sr
        {
            let wire_tid = self.alloc_wire_tid();
            frame[0] = (frame[0] & 0xF0) | (wire_tid & 0x0F);
            if let Err(err) = encode_hdlc_into(&frame, hdlc_batch) {
                eprintln!("zigbee-ncp-host: HDLC encode error: {err}");
                return res;
            }
            if from_hi {
                self.consecutive_hi_tx = self.consecutive_hi_tx.saturating_add(1);
            } else {
                self.consecutive_hi_tx = 0;
            }
            self.in_flight_stream_raw = Some(InFlightStreamRaw {
                wire_tid,
                orig_tid,
                frame,
                attempts: 1,
                sent_at: now,
            });
            res.dispatched_stream_raw = true;
        }
        res
    }

    /// Restore in-flight state back to the front of the queue if `spinel_tx.try_send`
    /// returns `Full` so the pacer never wedges waiting for a frame that was never sent.
    fn rollback_batch(&mut self, res: PacerDrainResult) {
        if let Some(reset_raw) = res.dispatched_reset {
            self.in_flight_reset = None;
            self.control_queue.push_front(ControlItem::Reset(reset_raw));
        }
        for ctrl_raw in res.dispatched_controls.into_iter().rev() {
            self.control_queue
                .push_front(ControlItem::Control(ctrl_raw));
        }
        if res.dispatched_stream_raw {
            if let Some(inf) = self.in_flight_stream_raw.take() {
                if let Some(retry_after) = res.dispatched_from_retry {
                    self.pending_retry = Some(PendingStreamRawRetry {
                        orig_tid: inf.orig_tid,
                        frame: inf.frame,
                        attempts: inf.attempts.saturating_sub(1),
                        retry_after,
                    });
                } else {
                    self.consecutive_hi_tx = res.prev_consecutive_hi_tx;
                    let item = StreamRawItem {
                        orig_tid: inf.orig_tid,
                        frame: inf.frame,
                    };
                    if inf.orig_tid != 0 {
                        self.hi_stream_raw.push_front(item);
                    } else {
                        self.lo_stream_raw.push_front(item);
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
    let payload: &[u8] = if !frame.is_empty() && wire_iid != (Iid::Zigbee as u8) {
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
    let tclk_seed = Zeroizing::new(load_or_create_tclk_seed(&mut nv));
    nv.flush_if_dirty();
    if nv.dirty {
        eprintln!(
            "zigbee-ncp-host: fatal: initial NV write to '{}' failed; refusing to run without persistent NV storage\n\
             hint: pass --nv-file <writable-path> (e.g. ./zigbee_ncp_nv.bin) outside HAOS",
            cfg.nv_file.display()
        );
        process::exit(1);
    }
    nv.start_background_writer();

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

    let mut ncp = ZigbeeNcp::new(nv, cfg.coordinator_ieee, Some(*tclk_seed));
    drop(tclk_seed);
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
    let mut active_client: Option<ActiveZnpClient> = None;
    let mut znp_tx_batch: Vec<u8> = Vec::with_capacity(512);
    let mut spinel_remap_buf: Vec<u8> = Vec::with_capacity(256);
    let mut spinel_hdlc_batch: Vec<u8> = Vec::with_capacity(1024);
    let mut pending_spinel_batches: VecDeque<Vec<u8>> =
        VecDeque::with_capacity(PENDING_SPINEL_BATCHES_CAP);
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
        ncp.server_mut().nv_mut().flush_and_drain();
        eprintln!("zigbee-ncp-host: received shutdown signal; flushed NV state, exiting");
        process::exit(0);
    };

    loop {
        if shutdown_requested.load(Ordering::SeqCst) {
            graceful_shutdown(&mut ncp, &spinel_tx, cfg.spinel_wire_iid, boot);
        }

        let now_before_wait = Instant::now();
        let now_us_before_wait = now_before_wait.saturating_duration_since(boot).as_micros() as u64;
        let mut wake_at = next_tick;
        if let Some(ncp_wake_us) = ncp.next_wakeup_us(now_us_before_wait) {
            let ncp_wake = boot + Duration::from_micros(ncp_wake_us);
            if ncp_wake < wake_at {
                wake_at = ncp_wake;
            }
        }
        if let Some(pacer_wake) = ot_rcp_pacer
            .as_ref()
            .and_then(OtRcpWirePacer::next_retry_at)
        {
            if pacer_wake < wake_at {
                wake_at = pacer_wake;
            }
        }
        let mut wait = wake_at
            .saturating_duration_since(now_before_wait)
            .min(TICK_INTERVAL);
        if !pending_spinel_batches.is_empty() {
            wait = wait.min(Duration::from_millis(5));
        }

        let first_event = match event_rx.recv_timeout(wait) {
            Ok(ev) => Some(ev),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => {
                let now_us = Instant::now().saturating_duration_since(boot).as_micros() as u64;
                ncp.flush_persistence(now_us);
                ncp.server_mut().nv_mut().flush_and_drain();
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
                                "zigbee-ncp-host: failed to clone ZNP client reader socket from {peer}: {err}"
                            );
                            return;
                        }
                    };
                    let writer = match stream.try_clone() {
                        Ok(w) => w,
                        Err(err) => {
                            eprintln!(
                                "zigbee-ncp-host: failed to clone ZNP client writer socket from {peer}: {err}"
                            );
                            return;
                        }
                    };
                    if let Some(old_client) = active_client.take() {
                        let _ = old_client.stream.shutdown(Shutdown::Both);
                        ncp.on_host_disconnect();
                    }
                    next_conn_id = next_conn_id.wrapping_add(1);
                    let conn_id = next_conn_id;
                    eprintln!("zigbee-ncp-host: ZNP client connected from {peer}");
                    let tx = spawn_client_writer(conn_id, writer, event_tx.clone());
                    active_client = Some(ActiveZnpClient {
                        conn_id,
                        stream,
                        tx,
                    });
                    spawn_client_reader(conn_id, reader, event_tx.clone());
                }
                DaemonEvent::ZnpBytes { conn_id, bytes } => {
                    if active_client
                        .as_ref()
                        .is_some_and(|client| client.conn_id == conn_id)
                    {
                        if cfg.verbose {
                            eprintln!("zigbee-ncp-host: ZNP RX ({} B)", bytes.len());
                        }
                        ncp.feed_znp_bytes(&bytes, now_us);
                    }
                }
                DaemonEvent::ZnpDisconnected { conn_id, error } => {
                    if active_client
                        .as_ref()
                        .is_some_and(|client| client.conn_id == conn_id)
                    {
                        match error {
                            Some(err) => eprintln!("zigbee-ncp-host: ZNP client error: {err}"),
                            None => eprintln!("zigbee-ncp-host: ZNP client disconnected"),
                        }
                        if let Some(old_client) = active_client.take() {
                            let _ = old_client.stream.shutdown(Shutdown::Both);
                        }
                        ncp.on_host_disconnect();
                    }
                }
                DaemonEvent::SpinelFrame(mut frame) => {
                    let forward = match ot_rcp_pacer.as_mut() {
                        Some(pacer) => pacer.on_rx_frame(&mut frame, now),
                        None => true,
                    };
                    if forward {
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
                }
                DaemonEvent::SpinelClosed => {
                    ncp.flush_persistence(now_us);
                    ncp.server_mut().nv_mut().flush_and_drain();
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

        // Advance NCP timers when due (dynamic `next_wakeup_us` or 20 ms periodic tick).
        let now = Instant::now();
        let now_us = now.saturating_duration_since(boot).as_micros() as u64;
        let ncp_due = ncp.next_wakeup_us(now_us).is_some_and(|due| now_us >= due);
        if now >= next_tick || ncp_due {
            ncp.tick(now_us);
            if now >= next_tick {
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
        }

        // Flush outbound ZNP frames to the active TCP client via bounded non-blocking writer
        // before disk fsync so radio/ZNP latency is never stalled behind a slow client or NV persistence.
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
            if let Some(ref client) = active_client {
                let batch = std::mem::replace(&mut znp_tx_batch, Vec::with_capacity(512));
                match client.tx.try_send(batch) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        eprintln!(
                            "zigbee-ncp-host: ZNP client TX queue full ({ZNP_TX_CHANNEL_CAP} batches); disconnecting stalled client"
                        );
                        let _ = client.stream.shutdown(Shutdown::Both);
                        active_client = None;
                        ncp.on_host_disconnect();
                    }
                    Err(TrySendError::Disconnected(_)) => {
                        eprintln!("zigbee-ncp-host: ZNP client writer disconnected");
                        let _ = client.stream.shutdown(Shutdown::Both);
                        active_client = None;
                        ncp.on_host_disconnect();
                    }
                }
            }
        }

        // Flush outbound Spinel frames to the RCP.
        // On `wire_iid == 0` (Stock OT RCP), pace through `OtRcpWirePacer` to enforce
        // strict 1-in-flight `StreamRaw` serialization, non-zero wire TIDs, and reset gating.
        spinel_hdlc_batch.clear();
        if let Some(ref mut pacer) = ot_rcp_pacer {
            ncp.drain_spinel_tx_with(|frame| pacer.enqueue_ncp_frame(frame));
            let res = pacer.drain_ready_hdlc(Instant::now(), &mut spinel_hdlc_batch);
            if let Some(ref synth) = res.synth_rx {
                let synth_now_us =
                    Instant::now().saturating_duration_since(boot).as_micros() as u64;
                let _ = ncp.feed_spinel_frame(synth, synth_now_us);
                ncp.drain_spinel_tx_with(|frame| pacer.enqueue_ncp_frame(frame));
            }
            let mut pacer_drain = Some(res);
            if !spinel_hdlc_batch.is_empty() {
                let batch = std::mem::replace(&mut spinel_hdlc_batch, Vec::with_capacity(1024));
                match spinel_tx.try_send(batch) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        if let Some(res) = pacer_drain.take() {
                            pacer.rollback_batch(res);
                        }
                        eprintln!(
                            "zigbee-ncp-host: warning: Spinel TX channel full ({SPINEL_TX_CHANNEL_CAP} batches); deferred batch to avoid stalling main loop"
                        );
                    }
                    Err(TrySendError::Disconnected(_)) => {
                        let now_us =
                            Instant::now().saturating_duration_since(boot).as_micros() as u64;
                        eprintln!(
                            "zigbee-ncp-host: Spinel TX writer exited; flushing NV state and exiting"
                        );
                        ncp.flush_persistence(now_us);
                        ncp.server_mut().nv_mut().flush_and_drain();
                        process::exit(1);
                    }
                }
            }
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
            if !spinel_hdlc_batch.is_empty() {
                let batch = std::mem::replace(&mut spinel_hdlc_batch, Vec::with_capacity(1024));
                enqueue_pending_spinel_batch(&mut pending_spinel_batches, batch);
            }
            match drain_pending_spinel_batches(&mut pending_spinel_batches, &spinel_tx) {
                Ok(false) => {}
                Ok(true) => {
                    eprintln!(
                        "zigbee-ncp-host: warning: Spinel TX channel full ({SPINEL_TX_CHANNEL_CAP} batches); queued batch ({}/{PENDING_SPINEL_BATCHES_CAP}) to retry without stalling main loop",
                        pending_spinel_batches.len()
                    );
                }
                Err(()) => {
                    let now_us = Instant::now().saturating_duration_since(boot).as_micros() as u64;
                    eprintln!(
                        "zigbee-ncp-host: Spinel TX writer exited; flushing NV state and exiting"
                    );
                    ncp.flush_persistence(now_us);
                    ncp.server_mut().nv_mut().flush_and_drain();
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
            bg_writer: None,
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
            bg_writer: None,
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
            bg_writer: None,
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

        // wire_iid == 0 (stock standalone OT RCP) routes through `OtRcpWirePacer`:
        // SoftResetIid -> Reset(SPINEL_RESET_STACK = 2) on IID 0 preserving TID,
        // and MaxChildren PropValueSet is suppressed.
        let mut pacer = OtRcpWirePacer::new();
        pacer.enqueue_ncp_frame(&soft_reset_raw[..sr_len]);
        pacer.enqueue_ncp_frame(&max_children_raw[..mc_len]);
        let mut batch = Vec::new();
        pacer.drain_ready_hdlc(Instant::now(), &mut batch);

        let mut dec: HdlcDecoder<256> = HdlcDecoder::new();
        let mut decoded = Vec::new();
        for &b in &batch {
            if let Some(Ok(frame)) = dec.push_byte(b) {
                decoded.push(frame.to_vec());
            }
        }
        assert_eq!(
            decoded.len(),
            1,
            "MaxChildren must be suppressed on wire_iid == 0"
        );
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
        .expect("preset overrides") else {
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
        last_tx_seq: Option<u8>,
        last_tx_csma_backoffs: Option<u8>,
        last_tx_frame_retries: Option<u8>,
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
                last_tx_seq: None,
                last_tx_csma_backoffs: None,
                last_tx_frame_retries: None,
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
                        assert!(
                            matches!(meta[1], 2 | 4),
                            "max_csma_backoffs must be 4 (tracked) or 2 (background), got {}",
                            meta[1]
                        );
                        let valid_retries = if ack_req {
                            matches!(meta[2], 1 | 3)
                        } else {
                            meta[2] == 0
                        };
                        assert!(
                            valid_retries,
                            "max_frame_retries must be 3/1 (unicast) or 0 (broadcast), got {}",
                            meta[2]
                        );
                        assert_eq!(meta[3], 1, "csma_ca_enabled must be 1");
                        assert_eq!(meta[4], 1, "is_header_updated must be 1");
                        assert_eq!(meta[5], 0, "is_a_retransmit must be 0");
                        assert_eq!(meta[6], 1, "is_security_processed must be 1");
                        assert_eq!(&meta[7..11], &[0, 0, 0, 0], "tx_delay must be 0");
                        assert_eq!(&meta[11..15], &[0, 0, 0, 0], "tx_delay_base_time must be 0");
                        assert_eq!(meta[15], ch, "rx_channel_after_tx_done must equal ch");

                        self.last_tx_seq = psdu.get(2).copied();
                        self.last_tx_csma_backoffs = Some(meta[1]);
                        self.last_tx_frame_retries = Some(meta[2]);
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
            let tid = self.in_flight_tx.take().expect("no StreamRaw TX in flight");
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
        frame.extend_from_slice(&[ch, 4, retries, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, ch]);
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
        assert!(pacer.on_rx_frame(&mut reset_ind, t0 + Duration::from_millis(4)));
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
        // Two-tier priority drains all tracked (`orig_tid != 0`) before untracked (`orig_tid == 0`).
        let burst: &[(u8, bool, &[u8])] = &[
            (1, true, &[0, 0, 0]),  // tracked unicast -> 3-byte OK
            (0, true, &[0, 0, 0]),  // untracked APS ACK -> suppressed by pacer
            (0, false, &[0]),       // untracked MTORR broadcast -> suppressed by pacer
            (15, true, &[17]),      // tracked TID=15 -> NO_ACK (17)
            (4, false, &[0]),       // tracked broadcast -> 1-byte OK padded to 2 bytes
            (2, true, &[0, 0]),     // tracked unicast/no-ACK -> 2-byte OK forwarded untouched
            (0, false, &[0, 0, 0]), // untracked broadcast -> suppressed by pacer
            (7, true, &[0, 0, 0]),  // tracked unicast -> OK
        ];
        for (idx, &(orig_tid, ack_req, _)) in burst.iter().enumerate() {
            let f = make_ncp_stream_raw_frame(orig_tid, 15, ack_req, idx as u8);
            pacer.enqueue_ncp_frame(&f);
        }

        // Expected drain order: 4 tracked frames, then 1 untracked (4:1 anti-starvation yield),
        // then remaining tracked frame, then remaining untracked frames.
        let tracked: Vec<(u8, bool, &[u8])> = burst
            .iter()
            .copied()
            .filter(|(tid, _, _)| *tid != 0)
            .collect();
        let untracked: Vec<(u8, bool, &[u8])> = burst
            .iter()
            .copied()
            .filter(|(tid, _, _)| *tid == 0)
            .collect();
        let expected_order: Vec<(u8, bool, &[u8])> = tracked[..4]
            .iter()
            .copied()
            .chain(untracked[..1].iter().copied())
            .chain(tracked[4..].iter().copied())
            .chain(untracked[1..].iter().copied())
            .collect();

        // Pump strictly 1-at-a-time and verify orig_tid restoration + padding + suppression.
        for (idx, &(expected_orig_tid, _, status_payload)) in expected_order.iter().enumerate() {
            let step_t = t0 + Duration::from_millis(10 + idx as u64);
            wire.clear();
            pacer.drain_ready_hdlc(step_t, &mut wire);
            sim.feed_wire_hdlc(&wire);
            assert_eq!(sim.tx_count, idx + 1);
            assert!(sim.in_flight_tx.is_some());

            // Calling drain again while TX is in flight MUST emit 0 bytes.
            wire.clear();
            pacer.drain_ready_hdlc(step_t, &mut wire);
            assert!(
                wire.is_empty(),
                "must not pipeline 2nd StreamRaw while 1st is in flight"
            );

            let mut rx_status = sim.complete_tx(status_payload);
            let forwarded = pacer.on_rx_frame(&mut rx_status, step_t);
            if expected_orig_tid == 0 {
                assert!(
                    !forwarded,
                    "orig_tid == 0 LastStatus must be suppressed by pacer at index {idx}"
                );
            } else {
                assert!(forwarded, "tracked orig_tid LastStatus must be forwarded");
                let sp = decode_spinel_frame(&rx_status).unwrap();
                assert_eq!(
                    sp.header.tid, expected_orig_tid,
                    "orig_tid mismatch at burst index {idx}"
                );
                if status_payload == [0] {
                    assert_eq!(
                        sp.payload.len(),
                        2,
                        "1-byte LAST_STATUS(OK) for tracked StreamRaw must be padded to 2 bytes"
                    );
                } else if status_payload == [0, 0] {
                    assert_eq!(
                        sp.payload.len(),
                        2,
                        "2-byte LAST_STATUS(OK) for tracked StreamRaw must be forwarded untouched"
                    );
                }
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

        // 2. StreamRaw safety timeout (800 ms) releases slot and synthesizes DROPPED (14) for
        // orig_tid != 0; late stale LastStatus with old wire_tid must be dropped and NOT clear #2!
        pacer.enqueue_ncp_frame(&make_ncp_stream_raw_frame(3, 15, true, 1));
        pacer.enqueue_ncp_frame(&make_ncp_stream_raw_frame(4, 15, true, 2));
        pacer.enqueue_ncp_frame(&make_ncp_stream_raw_frame(5, 15, true, 3));

        wire.clear();
        let t1 = t0 + Duration::from_secs(1);
        pacer.drain_ready_hdlc(t1, &mut wire);
        sim.feed_wire_hdlc(&wire);
        let stale_wire_tid = sim.in_flight_tx.take().unwrap();
        assert_eq!(sim.tx_count, 1);

        // At 799 ms still held; at 800 ms releases, synthesizes DROPPED for orig_tid=3, and sends #2.
        wire.clear();
        let pre_to = pacer.drain_ready_hdlc(t1 + Duration::from_millis(799), &mut wire);
        assert!(wire.is_empty());
        assert!(pre_to.synth_rx.is_none());

        wire.clear();
        let t2 = t1 + OT_RCP_STREAM_RAW_TIMEOUT;
        let to_res = pacer.drain_ready_hdlc(t2, &mut wire);
        let synth = to_res
            .synth_rx
            .expect("800 ms timeout must synthesize LAST_STATUS(DROPPED) for orig_tid != 0");
        let synth_sp = decode_spinel_frame(&synth).unwrap();
        assert_eq!(synth_sp.header.tid, 3);
        assert_eq!(synth_sp.prop, Some(SpinelProp::LastStatus));
        assert_eq!(synth_sp.payload, &[SPINEL_STATUS_DROPPED as u8]);
        sim.feed_wire_hdlc(&wire);
        assert_eq!(sim.tx_count, 2);
        let second_wire_tid = sim.in_flight_tx.unwrap();
        assert_ne!(second_wire_tid, stale_wire_tid);

        // Late stale LastStatus for frame #1 must be dropped and NOT release frame #2.
        let mut stale_status =
            StrictStockOtRcpSim::build_rx_last_status(stale_wire_tid, &[0, 0, 0]);
        assert!(
            !pacer.on_rx_frame(&mut stale_status, t2 + Duration::from_millis(5)),
            "stale unmatched LastStatus must be suppressed"
        );
        wire.clear();
        pacer.drain_ready_hdlc(t2 + Duration::from_millis(10), &mut wire);
        assert!(
            wire.is_empty(),
            "stale wire_tid must not clear active StreamRaw"
        );

        // 3. Unsolicited LAST_STATUS(RESET_WATCHDOG = 120) clears in-flight TX and drops stale
        // queued StreamRaw (#3), allowing fresh recovery control frames through.
        let mut watchdog = StrictStockOtRcpSim::build_rx_last_status(0, &[120]);
        assert!(pacer.on_rx_frame(&mut watchdog, t2 + Duration::from_millis(15)));
        sim.in_flight_tx = None;
        pacer.enqueue_ncp_frame(&make_ncp_control_frame(
            SpinelCmd::PropValueSet,
            Some(SpinelProp::PhyChan),
            &[15],
        ));
        wire.clear();
        pacer.drain_ready_hdlc(t2 + Duration::from_millis(20), &mut wire);
        sim.feed_wire_hdlc(&wire);
        assert_eq!(
            sim.tx_count, 2,
            "stale queued StreamRaw #3 must be dropped on RCP reset"
        );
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
        assert!(pacer.on_rx_frame(&mut reset_ind, t0 + Duration::from_millis(2)));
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
            let addr: u16 = if i == 2 {
                0xFFFD
            } else {
                0x1234 + u16::from(i)
            };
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
                let step_t = t0 + Duration::from_millis(20 + step as u64);
                let mut rx_status = sim.complete_tx(&[0, 0, 0]);
                if pacer.on_rx_frame(&mut rx_status, step_t) {
                    ncp.feed_spinel_frame(&rx_status, 60_000 + (step as u64) * 1_000)
                        .unwrap();
                }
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

    #[test]
    fn ot_rcp_pacer_auto_retries_busy_dropped_cca_up_to_3_attempts_and_suppresses_premature_status()
    {
        let mut pacer = OtRcpWirePacer::new();
        let mut sim = StrictStockOtRcpSim::new();
        let mut wire = Vec::new();
        let t0 = Instant::now();

        // Case 1: BUSY -> CCA_FAILURE -> OK succeeds on attempt 3 without exposing premature errors.
        pacer.enqueue_ncp_frame(&make_ncp_stream_raw_frame(5, 15, true, 0x41));
        pacer.drain_ready_hdlc(t0, &mut wire);
        sim.feed_wire_hdlc(&wire);
        assert_eq!(sim.tx_count, 1);

        let mut busy = sim.complete_tx(&[SPINEL_STATUS_BUSY as u8]);
        assert!(
            !pacer.on_rx_frame(&mut busy, t0 + Duration::from_millis(1)),
            "attempt 1 BUSY must be suppressed while pacer schedules retry"
        );
        assert_eq!(
            pacer.next_retry_at(),
            Some(t0 + Duration::from_millis(1) + OT_RCP_RETRY_BACKOFF_BUSY)
        );

        // Before 3 ms backoff elapses: nothing emitted.
        wire.clear();
        pacer.drain_ready_hdlc(t0 + Duration::from_millis(3), &mut wire);
        assert!(wire.is_empty());

        // At 4 ms (1 + 3 ms): attempt 2 fires.
        wire.clear();
        pacer.drain_ready_hdlc(t0 + Duration::from_millis(4), &mut wire);
        sim.feed_wire_hdlc(&wire);
        assert_eq!(sim.tx_count, 2);

        let mut cca = sim.complete_tx(&[SPINEL_STATUS_CCA_FAILURE as u8]);
        assert!(
            !pacer.on_rx_frame(&mut cca, t0 + Duration::from_millis(5)),
            "attempt 2 CCA_FAILURE must be suppressed while pacer schedules retry"
        );
        assert_eq!(
            pacer.next_retry_at(),
            Some(t0 + Duration::from_millis(5) + OT_RCP_RETRY_BACKOFF_CCA)
        );

        // Before 8 ms CCA backoff elapses: nothing emitted.
        wire.clear();
        pacer.drain_ready_hdlc(t0 + Duration::from_millis(12), &mut wire);
        assert!(wire.is_empty());

        // At 13 ms (5 + 8 ms): attempt 3 fires and succeeds.
        wire.clear();
        pacer.drain_ready_hdlc(t0 + Duration::from_millis(13), &mut wire);
        sim.feed_wire_hdlc(&wire);
        assert_eq!(sim.tx_count, 3);
        let mut ok = sim.complete_tx(&[0, 0, 0]);
        assert!(pacer.on_rx_frame(&mut ok, t0 + Duration::from_millis(14)));
        let sp = decode_spinel_frame(&ok).unwrap();
        assert_eq!(sp.header.tid, 5);
        assert_eq!(sp.payload, &[0, 0, 0]);

        // Case 2: 3 consecutive DROPPED responses exhaust retries and forward DROPPED on attempt 3.
        let t1 = t0 + Duration::from_millis(50);
        pacer.enqueue_ncp_frame(&make_ncp_stream_raw_frame(6, 15, true, 0x42));
        for attempt in 1..=3u8 {
            let at = t1 + Duration::from_millis(u64::from(attempt - 1) * 10);
            wire.clear();
            pacer.drain_ready_hdlc(at, &mut wire);
            sim.feed_wire_hdlc(&wire);
            let mut dropped = sim.complete_tx(&[SPINEL_STATUS_DROPPED as u8]);
            let forwarded = pacer.on_rx_frame(&mut dropped, at + Duration::from_millis(1));
            if attempt < 3 {
                assert!(!forwarded, "attempt {attempt} DROPPED must be suppressed");
            } else {
                assert!(
                    forwarded,
                    "attempt 3 DROPPED must be forwarded to ZigbeeNcp"
                );
                let sp = decode_spinel_frame(&dropped).unwrap();
                assert_eq!(sp.header.tid, 6);
                assert_eq!(sp.payload, &[SPINEL_STATUS_DROPPED as u8]);
            }
        }
    }

    #[test]
    fn ot_rcp_pacer_prioritizes_hi_stream_raw_and_patches_background_mac_retries() {
        let mut pacer = OtRcpWirePacer::new();
        let mut sim = StrictStockOtRcpSim::new();
        let mut wire = Vec::new();
        let t0 = Instant::now();

        // Enqueue background (orig_tid=0) unicast + broadcast FIRST, then tracked (orig_tid=9) unicast.
        pacer.enqueue_ncp_frame(&make_ncp_stream_raw_frame(0, 15, true, 0x10));
        pacer.enqueue_ncp_frame(&make_ncp_stream_raw_frame(0, 15, false, 0x11));
        pacer.enqueue_ncp_frame(&make_ncp_stream_raw_frame(9, 15, true, 0x99));

        // 1st emitted MUST be tracked orig_tid=9 (seq 0x99) with full (4, 3) MAC budget.
        pacer.drain_ready_hdlc(t0, &mut wire);
        sim.feed_wire_hdlc(&wire);
        assert_eq!(sim.last_tx_seq, Some(0x99));
        assert_eq!(sim.last_tx_csma_backoffs, Some(4));
        assert_eq!(sim.last_tx_frame_retries, Some(3));
        let mut ok1 = sim.complete_tx(&[0, 0, 0]);
        assert!(pacer.on_rx_frame(&mut ok1, t0 + Duration::from_millis(1)));

        // 2nd emitted MUST be background unicast (seq 0x10) patched to (2, 1) MAC budget.
        wire.clear();
        pacer.drain_ready_hdlc(t0 + Duration::from_millis(2), &mut wire);
        sim.feed_wire_hdlc(&wire);
        assert_eq!(sim.last_tx_seq, Some(0x10));
        assert_eq!(sim.last_tx_csma_backoffs, Some(2));
        assert_eq!(sim.last_tx_frame_retries, Some(1));
        let mut ok2 = sim.complete_tx(&[0, 0, 0]);
        assert!(
            !pacer.on_rx_frame(&mut ok2, t0 + Duration::from_millis(3)),
            "consumed orig_tid == 0 LastStatus must be suppressed"
        );

        // 3rd emitted MUST be background broadcast (seq 0x11) patched to (2, 0) MAC budget.
        wire.clear();
        pacer.drain_ready_hdlc(t0 + Duration::from_millis(4), &mut wire);
        sim.feed_wire_hdlc(&wire);
        assert_eq!(sim.last_tx_seq, Some(0x11));
        assert_eq!(sim.last_tx_csma_backoffs, Some(2));
        assert_eq!(sim.last_tx_frame_retries, Some(0));
        let mut ok3 = sim.complete_tx(&[0]);
        assert!(!pacer.on_rx_frame(&mut ok3, t0 + Duration::from_millis(5)));
    }

    #[test]
    fn ot_rcp_pacer_rollback_prevents_wedge_on_try_send_full() {
        let mut pacer = OtRcpWirePacer::new();
        let mut sim = StrictStockOtRcpSim::new();
        let mut wire = Vec::new();
        let t0 = Instant::now();

        pacer.enqueue_ncp_frame(&make_ncp_stream_raw_frame(4, 15, true, 0x55));
        let res = pacer.drain_ready_hdlc(t0, &mut wire);
        assert!(!wire.is_empty());
        assert!(pacer.in_flight_stream_raw.is_some());

        // Simulate spinel_tx.try_send() returning Full -> rollback restores item to front.
        pacer.rollback_batch(res);
        assert!(pacer.in_flight_stream_raw.is_none());

        // Subsequent drain immediately re-emits seq 0x55 without waiting for 800 ms timeout.
        wire.clear();
        pacer.drain_ready_hdlc(t0 + Duration::from_millis(1), &mut wire);
        sim.feed_wire_hdlc(&wire);
        assert_eq!(sim.last_tx_seq, Some(0x55));
        assert_eq!(sim.tx_count, 1);
    }

    #[test]
    fn ot_rcp_pacer_rollback_preserves_control_frames_and_order() {
        let mut pacer = OtRcpWirePacer::new();
        let mut sim = StrictStockOtRcpSim::new();
        let mut wire = Vec::new();
        let t0 = Instant::now();

        pacer.enqueue_ncp_frame(&make_ncp_control_frame(
            SpinelCmd::PropValueSet,
            Some(SpinelProp::PhyEnabled),
            &[1],
        ));
        pacer.enqueue_ncp_frame(&make_ncp_control_frame(
            SpinelCmd::PropValueSet,
            Some(SpinelProp::PhyChan),
            &[15],
        ));
        pacer.enqueue_ncp_frame(&make_ncp_stream_raw_frame(3, 15, true, 0x77));

        let res = pacer.drain_ready_hdlc(t0, &mut wire);
        assert!(!wire.is_empty());
        assert_eq!(res.dispatched_controls.len(), 2);
        assert!(pacer.control_queue.is_empty());

        // Simulate spinel_tx.try_send() returning Full -> rollback restores control frames in order.
        pacer.rollback_batch(res);
        assert_eq!(pacer.control_queue.len(), 2);
        assert!(pacer.in_flight_stream_raw.is_none());

        wire.clear();
        pacer.drain_ready_hdlc(t0 + Duration::from_millis(1), &mut wire);
        sim.feed_wire_hdlc(&wire);
        assert_eq!(
            sim.control_props,
            vec![SpinelProp::PhyEnabled, SpinelProp::PhyChan]
        );
        assert_eq!(sim.last_tx_seq, Some(0x77));
        assert_eq!(sim.tx_count, 1);
    }

    #[test]
    fn ot_rcp_pacer_anti_starvation_yields_after_four_hi_frames() {
        let mut pacer = OtRcpWirePacer::new();
        let mut sim = StrictStockOtRcpSim::new();
        let mut wire = Vec::new();
        let t0 = Instant::now();

        // Enqueue 6 high-priority tracked frames and 2 low-priority background frames.
        for i in 1..=6u8 {
            pacer.enqueue_ncp_frame(&make_ncp_stream_raw_frame(i, 15, true, 0xA0 + i));
        }
        pacer.enqueue_ncp_frame(&make_ncp_stream_raw_frame(0, 15, true, 0x01));
        pacer.enqueue_ncp_frame(&make_ncp_stream_raw_frame(0, 15, true, 0x02));

        let mut emitted_seqs = Vec::new();
        for step in 0..8usize {
            let at = t0 + Duration::from_millis(step as u64);
            wire.clear();
            pacer.drain_ready_hdlc(at, &mut wire);
            sim.feed_wire_hdlc(&wire);
            emitted_seqs.push(sim.last_tx_seq.expect("frame emitted"));
            let mut ok = sim.complete_tx(&[0, 0, 0]);
            let _ = pacer.on_rx_frame(&mut ok, at);
        }

        // First 4 slots: hi (0xA1..=0xA4), 5th slot yields to lo (0x01), then remaining hi (0xA5, 0xA6), then lo (0x02).
        assert_eq!(
            emitted_seqs,
            vec![0xA1, 0xA2, 0xA3, 0xA4, 0x01, 0xA5, 0xA6, 0x02]
        );
    }

    #[test]
    fn file_nv_store_flush_and_drain_waits_for_async_write_and_recovers_on_failure() {
        let dir = env::temp_dir().join(format!(
            "zigbee_ncp_host_drain_test_{}_{}",
            process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let path = dir.join("nv.bin");
        let mut store = FileNvStore::open(path.clone()).unwrap();
        store.start_background_writer();

        store.set(0x01, 0x0042, 0x0000, &[0xDE, 0xAD, 0xBE, 0xEF]);
        let due_at = Instant::now() + NV_FLUSH_DEBOUNCE + Duration::from_millis(10);
        store.flush_if_due(due_at, NV_FLUSH_DEBOUNCE);
        // Simulate an async failure flag right before clean shutdown drain.
        store
            .bg_writer
            .as_ref()
            .unwrap()
            .last_async_failed
            .store(true, Ordering::SeqCst);
        store.flush_and_drain();
        assert!(
            !store.dirty,
            "flush_and_drain must recover failed async write"
        );

        let reloaded = FileNvStore::open(path).unwrap();
        assert_eq!(
            reloaded.get(0x01, 0x0042, 0x0000),
            Some(vec![0xDE, 0xAD, 0xBE, 0xEF])
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_spinel_batch_queue_buffers_on_full_and_drains_in_fifo_order() {
        let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(1);
        let mut pending = VecDeque::with_capacity(PENDING_SPINEL_BATCHES_CAP);

        enqueue_pending_spinel_batch(&mut pending, vec![1]);
        enqueue_pending_spinel_batch(&mut pending, vec![2]);
        enqueue_pending_spinel_batch(&mut pending, vec![3]);

        // Channel holds 1 batch; batches 2 and 3 must stay queued in order.
        assert_eq!(drain_pending_spinel_batches(&mut pending, &tx), Ok(true));
        assert_eq!(rx.recv().unwrap(), vec![1]);
        assert_eq!(pending.len(), 2);

        // Once channel drains, remaining batches arrive in exact FIFO order.
        assert_eq!(drain_pending_spinel_batches(&mut pending, &tx), Ok(true));
        assert_eq!(rx.recv().unwrap(), vec![2]);
        assert_eq!(drain_pending_spinel_batches(&mut pending, &tx), Ok(false));
        assert_eq!(rx.recv().unwrap(), vec![3]);
        assert!(pending.is_empty());

        // Dropping receiver causes Err(()) on drain.
        drop(rx);
        enqueue_pending_spinel_batch(&mut pending, vec![4]);
        assert_eq!(drain_pending_spinel_batches(&mut pending, &tx), Err(()));
    }
}
