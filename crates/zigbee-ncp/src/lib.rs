// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room `#![no_std]` + `alloc` Zigbee 3.0 Network Co-Processor (NCP)
//! wiring [`zigbee_znp::ZnpServer`] (Z-Stack 3.x.0 MT serial protocol on the
//! host side) to [`zigbee_host::ZigbeeHost`] (OpenThread Multi-IID Spinel
//! `IID 1` on the radio side).
//!
//! All core NCP logic in [`ncp`] is 100% safe Rust. Unsafe code is strictly
//! confined to the optional C ABI module [`ffi`] (enabled via the `ffi` feature).
//!
//! # Example: Handling a ZNP `SYS_PING` frame
//!
//! ```rust
//! use zigbee_ncp::ZigbeeNcp;
//! use zigbee_znp::{mt_cap, sys_cmd, InMemoryNvStore, MtCmdType, MtFrameDecoder, MtSubsys, SysPingRsp};
//!
//! let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), 0x0012_4B00_1234_5678, None);
//!
//! // Feed a Z-Stack MT `SYS_PING` SREQ (`FE 00 21 01 20`).
//! ncp.feed_znp_bytes(&[0xFE, 0x00, 0x21, 0x01, 0x20], 0);
//!
//! // Drain and decode the `SYS_PING` SRSP response.
//! let mut decoder = MtFrameDecoder::new();
//! let mut frames = Vec::new();
//! for raw in ncp.drain_znp_tx() {
//!     for byte in raw {
//!         if let Some(frame) = decoder.push_byte(byte) {
//!             frames.push(frame);
//!         }
//!     }
//! }
//! assert_eq!(frames.len(), 1);
//! assert_eq!(frames[0].cmd_type, MtCmdType::Srsp);
//! assert_eq!(frames[0].subsys, MtSubsys::Sys);
//! assert_eq!(frames[0].cmd1, sys_cmd::PING);
//!
//! let ping = SysPingRsp::decode(&frames[0].payload).unwrap();
//! assert_eq!(ping.capabilities, mt_cap::DEFAULT);
//!
//! // Advance periodic timers (monotonic clock in microseconds).
//! ncp.tick(100_000);
//! ```

#![no_std]
#![cfg_attr(not(feature = "ffi"), forbid(unsafe_code))]
#![cfg_attr(
    not(any(feature = "radio-spinel", feature = "radio-direct")),
    allow(dead_code, unused_imports)
)]
#![cfg_attr(feature = "ffi", deny(unsafe_code))]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod ncp;
pub(crate) mod zstack_mt_swra198;

#[cfg(feature = "ffi")]
#[allow(unsafe_code)]
pub mod ffi;

pub use ncp::{rssi_to_zigbee_lqi, ZigbeeNcp, NV_ITEM_HOST_FC};
