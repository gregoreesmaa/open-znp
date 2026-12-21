// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust `#![no_std]` IEEE 802.15.4-2015 MAC, AES-128-CCM*, CRC, and
//! OpenThread Multi-IID Spinel / HDLC-Lite protocol core.
//!
//! # Example: Build and parse an IEEE 802.15.4 MAC data frame
//!
//! ```rust
//! use ieee802154_core::frame::{
//!     build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType,
//!     FrameVersion, MAX_PSDU_LEN,
//! };
//!
//! let builder = FrameBuilder {
//!     fcf: FrameControl {
//!         frame_type: FrameType::Data,
//!         security_enabled: false,
//!         frame_pending: false,
//!         ack_request: true,
//!         pan_id_compression: true,
//!         seq_num_suppression: false,
//!         ie_present: false,
//!         dst_addr_mode: AddrMode::Short,
//!         frame_version: FrameVersion::Ieee2015,
//!         src_addr_mode: AddrMode::Short,
//!     },
//!     seq_num: Some(42),
//!     dst_pan_id: Some(0x1234),
//!     dst_addr: Addr::Short(0x0001),
//!     src_pan_id: None,
//!     src_addr: Addr::Short(0x0000),
//!     aux_security: None,
//!     header_ies: &[],
//!     payload: b"hello",
//! };
//!
//! let mut buf = [0u8; MAX_PSDU_LEN];
//! let len = build_frame(&builder, &mut buf).unwrap();
//! let parsed = parse_frame(&buf[..len]).unwrap();
//!
//! assert_eq!(parsed.prefix.seq_num, Some(42));
//! assert_eq!(parsed.prefix.dst_pan_id, Some(0x1234));
//! assert_eq!(parsed.payload, b"hello");
//! ```

#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(
    not(any(feature = "esp32s3-hw-aes", feature = "hw-aes-ffi")),
    forbid(unsafe_code)
)]
#![cfg_attr(
    any(feature = "esp32s3-hw-aes", feature = "hw-aes-ffi"),
    deny(unsafe_op_in_unsafe_fn)
)]

pub mod aes_ccm;
pub mod crc;
pub mod frame;
#[cfg(feature = "spinel")]
pub mod spinel;
