//! Minimal runnable example demonstrating how an embedded or host Rust consumer
//! wires [`zigbee_ncp::ZigbeeNcp`] in a poll-based, `#![no_std]`-compatible loop.
//!
//! Run with:
//! ```sh
//! cargo run -p zigbee-ncp --example minimal_ncp
//! ```

use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    mt_cap, sys_cmd, InMemoryNvStore, MtCmdType, MtFrameDecoder, MtSubsys, SysPingRsp,
};

fn main() {
    // 1. Construct the NCP with an in-memory NV backend (embedded targets pass a
    //    flash/NVS-backed `NvStore` implementation) and a 64-bit coordinator IEEE address.
    let coordinator_ieee: u64 = 0x0012_4B00_1234_5678;
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), coordinator_ieee, None);

    // 2. Feed a raw Z-Stack MT `SYS_PING` SREQ frame from the host serial/USB link:
    //    SOF=0xFE, LEN=0x00, CMD0=0x21 (SREQ | SYS), CMD1=0x01 (PING), FCS=0x20.
    let sys_ping_sreq: [u8; 5] = [0xFE, 0x00, 0x21, 0x01, 0x20];
    let mut now_us: u64 = 0;
    ncp.feed_znp_bytes(&sys_ping_sreq, now_us);

    // 3. Drain outbound ZNP response bytes and decode the `SYS_PING` SRSP.
    let mut decoder = MtFrameDecoder::new();
    let outbound_znp = ncp.drain_znp_tx();
    assert!(
        !outbound_znp.is_empty(),
        "SYS_PING SREQ must produce a SYS_PING SRSP"
    );

    for raw_frame in outbound_znp {
        println!(
            "Outbound ZNP frame ({} bytes): {:02X?}",
            raw_frame.len(),
            raw_frame
        );
        for byte in raw_frame {
            if let Some(frame) = decoder.push_byte(byte) {
                assert_eq!(frame.cmd_type, MtCmdType::Srsp);
                assert_eq!(frame.subsys, MtSubsys::Sys);
                assert_eq!(frame.cmd1, sys_cmd::PING);

                let rsp = SysPingRsp::decode(&frame.payload).expect("valid SYS_PING SRSP");
                assert_eq!(rsp.capabilities, mt_cap::DEFAULT);
                println!(
                    "Decoded SYS_PING SRSP capabilities: 0x{:04X} (SYS={} AF={} ZDO={} UTIL={} APP_CNF={} GP={})",
                    rsp.capabilities,
                    (rsp.capabilities & mt_cap::SYS) != 0,
                    (rsp.capabilities & mt_cap::AF) != 0,
                    (rsp.capabilities & mt_cap::ZDO) != 0,
                    (rsp.capabilities & mt_cap::UTIL) != 0,
                    (rsp.capabilities & mt_cap::APP_CNF) != 0,
                    (rsp.capabilities & mt_cap::GP) != 0,
                );
            }
        }
    }

    // 4. Advance the poll-based `no_std` event loop (monotonic clock in microseconds).
    //    In production, each tick drives Link Status, StormShaper retries, permit-join
    //    expiry, and periodic NV snapshot flushes; outbound Spinel frames are written to
    //    the OpenThread Multi-IID RCP (`IID 1`).
    for step in 1..=3 {
        now_us += 100_000; // +100 ms
        ncp.tick(now_us);
        let spinel_frames = ncp.drain_spinel_tx();
        let znp_frames = ncp.drain_znp_tx();
        println!(
            "Tick #{step} at {} ms: {} Spinel TX frame(s), {} ZNP TX frame(s)",
            now_us / 1_000,
            spinel_frames.len(),
            znp_frames.len(),
        );
    }
}
