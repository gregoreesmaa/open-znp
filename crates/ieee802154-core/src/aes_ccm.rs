// SPDX-License-Identifier: MIT OR Apache-2.0

//! IEEE 802.15.4 / RFC 3610 AES-128-CCM* backed by audited `#![no_std]` RustCrypto `aes`.
//!
//! Supports all 8 IEEE 802.15.4 security levels (`0..=7`), MIC sizes 0/4/8/16 bytes,
//! and `L = 2` (13-byte nonces), with constant-time MIC verification (`subtle`) and
//! automatic key/plaintext zeroization (`zeroize`).

#[cfg(any(not(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi")), test))]
use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
#[cfg(any(not(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi")), test))]
use aes::Aes128Enc;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

#[cfg(feature = "aes-hw-esp32s3")]
extern "C" {
    /// Encrypt a single 16-byte block with AES-128-ECB using the ESP32-S3 hardware AES peripheral.
    ///
    /// Exact C ABI signature to implement in ESP-IDF firmware:
    /// ```c
    /// void esp32s3_hw_aes128_ecb_encrypt(
    ///     const uint8_t key[16],
    ///     const uint8_t input[16],
    ///     uint8_t output[16]);
    /// ```
    fn esp32s3_hw_aes128_ecb_encrypt(key: *const u8, input: *const u8, output: *mut u8);

    /// Encrypt `num_blocks` contiguous 16-byte blocks with AES-128-ECB under a single
    /// ESP32-S3 hardware AES lock acquisition and key load.
    ///
    /// Exact C ABI signature to implement in ESP-IDF firmware:
    /// ```c
    /// void esp32s3_hw_aes128_ecb_encrypt_blocks(
    ///     const uint8_t key[16],
    ///     const uint8_t *in_blocks,
    ///     uint8_t *out_blocks,
    ///     size_t num_blocks);
    /// ```
    fn esp32s3_hw_aes128_ecb_encrypt_blocks(
        key: *const u8,
        in_blocks: *const u8,
        out_blocks: *mut u8,
        num_blocks: usize,
    );

    /// Perform a full-frame IEEE 802.15.4 / RFC 3610 AES-128-CCM* (`L = 2`) encrypt or
    /// decrypt + MIC generation under a single ESP32-S3 hardware AES lock acquisition and
    /// key load.
    ///
    /// - `key`: 16-byte AES-128 key.
    /// - `nonce`: 13-byte CCM* nonce (`L = 2`).
    /// - `aad`/`aad_len`: additional authenticated data (`aad` must not be dereferenced when
    ///   `aad_len == 0`).
    /// - `buf`/`buf_len`: payload encrypted/decrypted in place (`buf` must not be dereferenced
    ///   when `buf_len == 0`).
    /// - `mic_len`: MIC length in bytes (`0`, `4`, `8`, or `16`).
    /// - `encrypt`: `true` to authenticate plaintext + encrypt `buf` in place and write the
    ///   encrypted MIC to `mic_out`; `false` to decrypt `buf` in place, authenticate the
    ///   recovered plaintext, and write the computed MIC to `mic_out` (caller verifies MIC in
    ///   constant time and zeroes `buf` on mismatch).
    /// - `mic_out`: writable buffer of at least `mic_len` bytes, or `NULL` when `mic_len == 0`.
    ///
    /// Exact C ABI signature to implement in ESP-IDF firmware:
    /// ```c
    /// void esp32s3_hw_aes128_ccm_star_crypt(
    ///     const uint8_t key[16],
    ///     const uint8_t nonce[13],
    ///     const uint8_t *aad,
    ///     size_t aad_len,
    ///     uint8_t *buf,
    ///     size_t buf_len,
    ///     uint8_t mic_len,
    ///     bool encrypt,
    ///     uint8_t *mic_out);
    /// ```
    fn esp32s3_hw_aes128_ccm_star_crypt(
        key: *const u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        buf: *mut u8,
        buf_len: usize,
        mic_len: u8,
        encrypt: bool,
        mic_out: *mut u8,
    );
}

#[cfg(feature = "aes-hw-esp32s3")]
use esp32s3_hw_aes128_ccm_star_crypt as hw_aes128_ccm_star_crypt;
#[cfg(feature = "aes-hw-esp32s3")]
use esp32s3_hw_aes128_ecb_encrypt as hw_aes128_ecb_encrypt;
#[cfg(feature = "aes-hw-esp32s3")]
use esp32s3_hw_aes128_ecb_encrypt_blocks as hw_aes128_ecb_encrypt_blocks;

#[cfg(all(feature = "aes-hw-ffi", not(feature = "aes-hw-esp32s3")))]
extern "C" {
    /// Encrypt a single 16-byte block with AES-128-ECB using a platform hardware AES peripheral.
    ///
    /// Exact C ABI signature to implement in platform firmware:
    /// ```c
    /// void zigbee_hw_aes128_ecb_encrypt(
    ///     const uint8_t key[16],
    ///     const uint8_t input[16],
    ///     uint8_t output[16]);
    /// ```
    fn zigbee_hw_aes128_ecb_encrypt(key: *const u8, input: *const u8, output: *mut u8);

    /// Encrypt `num_blocks` contiguous 16-byte blocks with AES-128-ECB under a single
    /// hardware AES lock acquisition and key load.
    ///
    /// Exact C ABI signature to implement in platform firmware:
    /// ```c
    /// void zigbee_hw_aes128_ecb_encrypt_blocks(
    ///     const uint8_t key[16],
    ///     const uint8_t *in_blocks,
    ///     uint8_t *out_blocks,
    ///     size_t num_blocks);
    /// ```
    fn zigbee_hw_aes128_ecb_encrypt_blocks(
        key: *const u8,
        in_blocks: *const u8,
        out_blocks: *mut u8,
        num_blocks: usize,
    );

    /// Perform a full-frame IEEE 802.15.4 / RFC 3610 AES-128-CCM* (`L = 2`) encrypt or
    /// decrypt + MIC generation under a single hardware AES lock acquisition and key load.
    ///
    /// - `key`: 16-byte AES-128 key.
    /// - `nonce`: 13-byte CCM* nonce (`L = 2`).
    /// - `aad`/`aad_len`: additional authenticated data (`aad` must not be dereferenced when
    ///   `aad_len == 0`).
    /// - `buf`/`buf_len`: payload encrypted/decrypted in place (`buf` must not be dereferenced
    ///   when `buf_len == 0`).
    /// - `mic_len`: MIC length in bytes (`0`, `4`, `8`, or `16`).
    /// - `encrypt`: `true` to authenticate plaintext + encrypt `buf` in place and write the
    ///   encrypted MIC to `mic_out`; `false` to decrypt `buf` in place, authenticate the
    ///   recovered plaintext, and write the computed MIC to `mic_out` (caller verifies MIC in
    ///   constant time and zeroes `buf` on mismatch).
    /// - `mic_out`: writable buffer of at least `mic_len` bytes, or `NULL` when `mic_len == 0`.
    ///
    /// Exact C ABI signature to implement in platform firmware:
    /// ```c
    /// void zigbee_hw_aes128_ccm_star_crypt(
    ///     const uint8_t key[16],
    ///     const uint8_t nonce[13],
    ///     const uint8_t *aad,
    ///     size_t aad_len,
    ///     uint8_t *buf,
    ///     size_t buf_len,
    ///     uint8_t mic_len,
    ///     bool encrypt,
    ///     uint8_t *mic_out);
    /// ```
    fn zigbee_hw_aes128_ccm_star_crypt(
        key: *const u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        buf: *mut u8,
        buf_len: usize,
        mic_len: u8,
        encrypt: bool,
        mic_out: *mut u8,
    );

    /// Perform a full-frame IEEE 802.15.4 / RFC 3610 AES-128-CCM* (`L = 2`) decrypt
    /// and constant-time MIC verification in a single hardware operation.
    ///
    /// Returns `true` on success; on authentication failure or hardware error, zeroes
    /// `buf` and returns `false`.
    fn zigbee_hw_aes128_ccm_star_decrypt_verify(
        key: *const u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        buf: *mut u8,
        buf_len: usize,
        expected_mic: *const u8,
        mic_len: u8,
    ) -> bool;
}

#[cfg(all(feature = "aes-hw-ffi", not(feature = "aes-hw-esp32s3")))]
use zigbee_hw_aes128_ccm_star_crypt as hw_aes128_ccm_star_crypt;
#[cfg(all(feature = "aes-hw-ffi", not(feature = "aes-hw-esp32s3")))]
use zigbee_hw_aes128_ecb_encrypt as hw_aes128_ecb_encrypt;
#[cfg(all(feature = "aes-hw-ffi", not(feature = "aes-hw-esp32s3")))]
use zigbee_hw_aes128_ecb_encrypt_blocks as hw_aes128_ecb_encrypt_blocks;

/// Abstraction over an AES-128 block cipher (encryption direction) for CCM*.
///
/// Enables plugging in hardware accelerators (such as the EFR32MG24 CRYPTOACC
/// peripheral) alongside the default RustCrypto software [`Aes128`] backend.
pub trait Aes128BlockCipher {
    /// Encrypt a single 16-byte block in place.
    fn encrypt_block(&self, block: &mut [u8; 16]);

    /// Encrypt two independent 16-byte blocks in place.
    ///
    /// Backends that support batched block encryption can override this method
    /// to amortize per-call overhead.
    #[inline]
    fn encrypt_two_blocks(&self, b0: &mut [u8; 16], b1: &mut [u8; 16]) {
        self.encrypt_block(b0);
        self.encrypt_block(b1);
    }

    /// Optionally perform an entire CCM* encrypt/authenticate operation in hardware.
    ///
    /// Returns `true` if handled (having encrypted `payload` in place and written
    /// `sec_level.mic_len()` bytes into `mic_out`), or `false` to fall back to the
    /// software CBC-MAC/CTR loop.
    #[inline]
    fn ccm_star_encrypt_hw(
        &self,
        _nonce: &[u8; 13],
        _aad: &[u8],
        _payload: &mut [u8],
        _mic_out: &mut [u8],
        _sec_level: SecurityLevel,
    ) -> bool {
        false
    }

    /// Optionally perform an entire CCM* decrypt/verify operation in hardware.
    ///
    /// Returns `Some(Ok(()))` if handled and authentication succeeded,
    /// `Some(Err(CcmError::AuthFailed))` if handled and MIC verification failed
    /// (with `payload` zeroed on encrypted levels), or `None` to fall back to the
    /// software CTR/CBC-MAC loop.
    #[inline]
    fn ccm_star_decrypt_hw(
        &self,
        _nonce: &[u8; 13],
        _aad: &[u8],
        _payload: &mut [u8],
        _mic: &[u8],
        _sec_level: SecurityLevel,
    ) -> Option<Result<(), CcmError>> {
        None
    }
}

/// Keyed AES-128 block cipher backend that can be constructed from a 128-bit key.
pub trait KeyedAes128Cipher: Aes128BlockCipher {
    /// Expand or initialize an AES-128 cipher instance from a 16-byte key.
    fn from_key(key: &[u8; 16]) -> Self;
}

/// Lightweight AES-128 encryption cipher wrapper without storing a copy of the raw key
/// (software backend) or holding only the zeroized 16-byte key for hardware AES offload
/// (`aes-hw-esp32s3` or `aes-hw-ffi`).
///
/// Retains automatic key/round-key zeroization on drop and is shared between [`Aes128`] and
/// one-shot `ccm_star_encrypt`/`ccm_star_decrypt` so CCM* backend loops monomorphize only once.
#[cfg(not(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi")))]
#[derive(Clone)]
pub(crate) struct OneshotAes128Enc(Aes128Enc);

#[cfg(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi"))]
#[derive(Clone)]
pub(crate) struct OneshotAes128Enc(Zeroizing<[u8; 16]>);

impl OneshotAes128Enc {
    #[inline]
    pub(crate) fn new(key: &[u8; 16]) -> Self {
        #[cfg(not(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi")))]
        {
            Self(Aes128Enc::new(GenericArray::from_slice(key)))
        }
        #[cfg(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi"))]
        {
            Self(Zeroizing::new(*key))
        }
    }
}

impl KeyedAes128Cipher for OneshotAes128Enc {
    #[inline]
    fn from_key(key: &[u8; 16]) -> Self {
        Self::new(key)
    }
}

impl Aes128BlockCipher for OneshotAes128Enc {
    #[inline]
    fn encrypt_block(&self, block: &mut [u8; 16]) {
        #[cfg(not(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi")))]
        {
            self.0.encrypt_block(GenericArray::from_mut_slice(block));
        }
        #[cfg(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi"))]
        {
            let mut out = [0u8; 16];
            // SAFETY: `self.0`, `block`, and `out` are valid, non-overlapping 16-byte buffers.
            unsafe {
                hw_aes128_ecb_encrypt(self.0.as_ptr(), block.as_ptr(), out.as_mut_ptr());
            }
            *block = out;
            out.zeroize();
        }
    }

    fn encrypt_two_blocks(&self, b0: &mut [u8; 16], b1: &mut [u8; 16]) {
        #[cfg(not(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi")))]
        {
            let mut blocks = [GenericArray::from(*b0), GenericArray::from(*b1)];
            self.0.encrypt_blocks(&mut blocks);
            *b0 = blocks[0].into();
            *b1 = blocks[1].into();
            blocks[0].as_mut_slice().zeroize();
            blocks[1].as_mut_slice().zeroize();
        }
        #[cfg(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi"))]
        {
            let mut in_buf = [*b0, *b1];
            let mut out_buf = [[0u8; 16]; 2];
            // SAFETY: `self.0` is a 16-byte key, and `in_buf`/`out_buf` are distinct contiguous
            // 32-byte (2 x 16-byte) buffers.
            unsafe {
                hw_aes128_ecb_encrypt_blocks(
                    self.0.as_ptr(),
                    in_buf.as_ptr().cast::<u8>(),
                    out_buf.as_mut_ptr().cast::<u8>(),
                    2,
                );
            }
            *b0 = out_buf[0];
            *b1 = out_buf[1];
            in_buf.zeroize();
            out_buf.zeroize();
        }
    }

    #[cfg(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi"))]
    fn ccm_star_encrypt_hw(
        &self,
        nonce: &[u8; 13],
        aad: &[u8],
        payload: &mut [u8],
        mic_out: &mut [u8],
        sec_level: SecurityLevel,
    ) -> bool {
        // MIC-only levels with non-empty payload authenticate `aad || payload` with `m = []`;
        // fall back to `cbc_mac_auth_only` which handles two-slice AAD without copying.
        if !sec_level.is_encrypted() && !payload.is_empty() {
            return false;
        }
        let mic_len = sec_level.mic_len();
        if mic_out.len() != mic_len || aad.len() >= 0xFF00 || payload.len() > u16::MAX as usize {
            return false;
        }
        let aad_ptr = if aad.is_empty() {
            core::ptr::null()
        } else {
            aad.as_ptr()
        };
        let payload_ptr = if payload.is_empty() {
            core::ptr::null_mut()
        } else {
            payload.as_mut_ptr()
        };
        let mic_ptr = if mic_len > 0 {
            mic_out.as_mut_ptr()
        } else {
            core::ptr::null_mut()
        };
        // SAFETY: `self.0` is a valid 16-byte key, `nonce` is 13 bytes, `aad_ptr` and
        // `payload_ptr` are valid slice pointers (or NULL when empty), `aad.len() < 0xFF00`,
        // `payload.len() <= u16::MAX`, and `mic_ptr` points to `mic_len` writable bytes
        // (or NULL when `mic_len == 0`).
        unsafe {
            hw_aes128_ccm_star_crypt(
                self.0.as_ptr(),
                nonce.as_ptr(),
                aad_ptr,
                aad.len(),
                payload_ptr,
                payload.len(),
                mic_len as u8,
                true,
                mic_ptr,
            );
        }
        true
    }

    #[cfg(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi"))]
    fn ccm_star_decrypt_hw(
        &self,
        nonce: &[u8; 13],
        aad: &[u8],
        payload: &mut [u8],
        mic: &[u8],
        sec_level: SecurityLevel,
    ) -> Option<Result<(), CcmError>> {
        // MIC-only levels with non-empty payload authenticate `aad || payload` with `m = []`;
        // fall back to `cbc_mac_auth_only` which handles two-slice AAD without copying.
        if !sec_level.is_encrypted() && !payload.is_empty() {
            return None;
        }
        let mic_len = sec_level.mic_len();
        if mic.len() != mic_len || aad.len() >= 0xFF00 || payload.len() > u16::MAX as usize {
            return None;
        }
        let aad_ptr = if aad.is_empty() {
            core::ptr::null()
        } else {
            aad.as_ptr()
        };
        let payload_ptr = if payload.is_empty() {
            core::ptr::null_mut()
        } else {
            payload.as_mut_ptr()
        };
        #[cfg(all(feature = "aes-hw-ffi", not(feature = "aes-hw-esp32s3")))]
        {
            let mic_ptr = if mic_len > 0 {
                mic.as_ptr()
            } else {
                core::ptr::null()
            };
            // SAFETY: `self.0` is a valid 16-byte key, `nonce` is 13 bytes, `aad_ptr` and
            // `payload_ptr` are valid slice pointers (or NULL when empty), `aad.len() < 0xFF00`,
            // `payload.len() <= u16::MAX`, and `mic_ptr` points to `mic_len` readable bytes
            // (or NULL when `mic_len == 0`).
            let ok = unsafe {
                zigbee_hw_aes128_ccm_star_decrypt_verify(
                    self.0.as_ptr(),
                    nonce.as_ptr(),
                    aad_ptr,
                    aad.len(),
                    payload_ptr,
                    payload.len(),
                    mic_ptr,
                    mic_len as u8,
                )
            };
            if !ok {
                if sec_level.is_encrypted() {
                    payload.zeroize();
                }
                return Some(Err(CcmError::AuthFailed));
            }
            Some(Ok(()))
        }
        #[cfg(feature = "aes-hw-esp32s3")]
        {
            let mut computed_mic = [0u8; 16];
            let mic_ptr = if mic_len > 0 {
                computed_mic.as_mut_ptr()
            } else {
                core::ptr::null_mut()
            };
            // SAFETY: `self.0` is a valid 16-byte key, `nonce` is 13 bytes, `aad_ptr` and
            // `payload_ptr` are valid slice pointers (or NULL when empty), `aad.len() < 0xFF00`,
            // `payload.len() <= u16::MAX`, and `mic_ptr` points to `mic_len <= 16` writable bytes
            // (or NULL when `mic_len == 0`).
            unsafe {
                hw_aes128_ccm_star_crypt(
                    self.0.as_ptr(),
                    nonce.as_ptr(),
                    aad_ptr,
                    aad.len(),
                    payload_ptr,
                    payload.len(),
                    mic_len as u8,
                    false,
                    mic_ptr,
                );
            }
            if mic_len > 0 {
                let ok = bool::from(computed_mic[..mic_len].ct_eq(mic));
                computed_mic.zeroize();
                if !ok {
                    if sec_level.is_encrypted() {
                        payload.zeroize();
                    }
                    return Some(Err(CcmError::AuthFailed));
                }
            }
            Some(Ok(()))
        }
    }
}

/// FIPS-197 AES-128 block cipher (encryption direction, sufficient for CCM*).
///
/// Backed by RustCrypto's [`Aes128Enc`] by default, or by a platform hardware AES
/// peripheral when `aes-hw-esp32s3` or `aes-hw-ffi` is enabled, with automatic zeroization
/// of key material on drop.
#[derive(Clone)]
pub struct Aes128 {
    cipher: OneshotAes128Enc,
    #[cfg(not(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi")))]
    raw_key: Zeroizing<[u8; 16]>,
}

impl core::fmt::Debug for Aes128 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Aes128([REDACTED])")
    }
}

impl Aes128 {
    /// Expand a 128-bit key into an AES-128 encryption cipher.
    pub fn new(key: &[u8; 16]) -> Self {
        Self {
            cipher: OneshotAes128Enc::new(key),
            #[cfg(not(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi")))]
            raw_key: Zeroizing::new(*key),
        }
    }

    /// Return the original 16-byte key.
    pub fn raw_key(&self) -> [u8; 16] {
        #[cfg(not(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi")))]
        {
            *self.raw_key
        }
        #[cfg(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi"))]
        {
            *self.cipher.0
        }
    }

    #[inline(always)]
    pub(crate) fn inner_cipher(&self) -> &OneshotAes128Enc {
        &self.cipher
    }

    /// Constant-time comparison against a 16-byte key.
    #[inline]
    pub fn matches_key(&self, key: &[u8; 16]) -> bool {
        #[cfg(not(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi")))]
        {
            bool::from(self.raw_key.ct_eq(key))
        }
        #[cfg(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi"))]
        {
            bool::from(self.cipher.0.ct_eq(key))
        }
    }

    /// Encrypt a single 16-byte block in place.
    #[inline]
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        self.cipher.encrypt_block(block);
    }

    /// Encrypt two independent 16-byte blocks in one batched backend call.
    pub fn encrypt_two_blocks(&self, b0: &mut [u8; 16], b1: &mut [u8; 16]) {
        self.cipher.encrypt_two_blocks(b0, b1);
    }

    /// Encrypt and/or authenticate `payload` in place using this pre-expanded cipher.
    pub fn ccm_star_encrypt(
        &self,
        nonce: &[u8; 13],
        aad: &[u8],
        payload: &mut [u8],
        sec_level: SecurityLevel,
        mic_out: &mut [u8],
    ) -> Result<usize, CcmError> {
        ccm_star_encrypt_with_cipher(self, nonce, aad, payload, sec_level, mic_out)
    }

    /// Decrypt and/or verify `payload` in place using this pre-expanded cipher.
    pub fn ccm_star_decrypt(
        &self,
        nonce: &[u8; 13],
        aad: &[u8],
        payload: &mut [u8],
        mic: &[u8],
        sec_level: SecurityLevel,
    ) -> Result<(), CcmError> {
        ccm_star_decrypt_with_cipher(self, nonce, aad, payload, mic, sec_level)
    }
}

impl Aes128BlockCipher for Aes128 {
    #[inline]
    fn encrypt_block(&self, block: &mut [u8; 16]) {
        Aes128::encrypt_block(self, block);
    }

    fn encrypt_two_blocks(&self, b0: &mut [u8; 16], b1: &mut [u8; 16]) {
        Aes128::encrypt_two_blocks(self, b0, b1);
    }

    #[inline]
    fn ccm_star_encrypt_hw(
        &self,
        nonce: &[u8; 13],
        aad: &[u8],
        payload: &mut [u8],
        mic_out: &mut [u8],
        sec_level: SecurityLevel,
    ) -> bool {
        self.cipher
            .ccm_star_encrypt_hw(nonce, aad, payload, mic_out, sec_level)
    }

    #[inline]
    fn ccm_star_decrypt_hw(
        &self,
        nonce: &[u8; 13],
        aad: &[u8],
        payload: &mut [u8],
        mic: &[u8],
        sec_level: SecurityLevel,
    ) -> Option<Result<(), CcmError>> {
        self.cipher
            .ccm_star_decrypt_hw(nonce, aad, payload, mic, sec_level)
    }
}

/// Encrypt a single 16-byte block in place with a one-shot AES-128 key expansion
/// (or direct hardware AES FFI call when `aes-hw-esp32s3` or `aes-hw-ffi` is enabled).
///
/// Avoids copying raw key material while preserving automatic zeroization on drop.
#[inline]
pub fn encrypt_block_oneshot(key: &[u8; 16], block: &mut [u8; 16]) {
    #[cfg(not(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi")))]
    {
        let cipher = Aes128Enc::new(GenericArray::from_slice(key));
        cipher.encrypt_block(GenericArray::from_mut_slice(block));
    }
    #[cfg(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi"))]
    {
        let mut out = [0u8; 16];
        // SAFETY: `key`, `block`, and `out` are valid, non-overlapping 16-byte buffers.
        unsafe {
            hw_aes128_ecb_encrypt(key.as_ptr(), block.as_ptr(), out.as_mut_ptr());
        }
        *block = out;
        out.zeroize();
    }
}

impl KeyedAes128Cipher for Aes128 {
    #[inline]
    fn from_key(key: &[u8; 16]) -> Self {
        Self::new(key)
    }
}

/// IEEE 802.15.4-2015 security level (`0..=7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SecurityLevel {
    /// No encryption, no MIC.
    None = 0,
    /// No encryption, 32-bit (4-byte) MIC.
    Mic32 = 1,
    /// No encryption, 64-bit (8-byte) MIC.
    Mic64 = 2,
    /// No encryption, 128-bit (16-byte) MIC.
    Mic128 = 3,
    /// Encryption only, no MIC.
    Enc = 4,
    /// Encryption + 32-bit (4-byte) MIC (Thread / Zigbee default).
    EncMic32 = 5,
    /// Encryption + 64-bit (8-byte) MIC.
    EncMic64 = 6,
    /// Encryption + 128-bit (16-byte) MIC.
    EncMic128 = 7,
}

impl SecurityLevel {
    /// Decode a 3-bit security level (`0..=7`).
    #[inline(always)]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Mic32),
            2 => Some(Self::Mic64),
            3 => Some(Self::Mic128),
            4 => Some(Self::Enc),
            5 => Some(Self::EncMic32),
            6 => Some(Self::EncMic64),
            7 => Some(Self::EncMic128),
            _ => None,
        }
    }

    /// Length of the Message Integrity Code (MIC) in bytes (`0`, `4`, `8`, or `16`).
    #[inline(always)]
    pub const fn mic_len(self) -> usize {
        // Branchless mapping for (self as u8) & 3 in {0, 1, 2, 3} -> {0, 4, 8, 16}.
        (2usize << ((self as u8) & 3)) & !3
    }

    /// Whether payload encryption is enabled.
    #[inline(always)]
    pub const fn is_encrypted(self) -> bool {
        (self as u8) >= 4
    }
}

/// Errors returned by CCM* operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CcmError {
    /// Output or MIC buffer is too small for the security level's MIC length.
    BufferTooSmall,
    /// Input data exceeds the `L = 2` (65535-byte) or AAD (`0xFEFF`-byte) limit.
    InputTooLong,
    /// MIC verification failed during decryption/authentication.
    AuthFailed,
}

impl core::fmt::Display for CcmError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BufferTooSmall => f.write_str("output or MIC buffer too small"),
            Self::InputTooLong => f.write_str("input exceeds CCM* length limit"),
            Self::AuthFailed => f.write_str("CCM* MIC authentication failed"),
        }
    }
}

impl core::error::Error for CcmError {}

/// Build an IEEE 802.15.4-2015 13-byte CCM* nonce (`L = 2`):
/// `source_ext_addr (8B BE) || frame_counter (4B BE) || sec_level (1B)`.
#[inline]
pub const fn build_nonce(
    source_ext_addr: u64,
    frame_counter: u32,
    sec_level: SecurityLevel,
) -> [u8; 13] {
    let a = source_ext_addr.to_be_bytes();
    let f = frame_counter.to_be_bytes();
    [
        a[0],
        a[1],
        a[2],
        a[3],
        a[4],
        a[5],
        a[6],
        a[7],
        f[0],
        f[1],
        f[2],
        f[3],
        sec_level as u8,
    ]
}

/// Validate `aad` and `payload` lengths against IEEE 802.15.4 CCM* (`L = 2`) limits
/// before any encryption/decryption or CBC-MAC work begins.
#[inline]
fn validate_lengths(
    aad_len: usize,
    payload_len: usize,
    sec_level: SecurityLevel,
) -> Result<(), CcmError> {
    if payload_len > u16::MAX as usize {
        return Err(CcmError::InputTooLong);
    }
    if !sec_level.is_encrypted() && sec_level.mic_len() > 0 {
        let total_aad = aad_len
            .checked_add(payload_len)
            .ok_or(CcmError::InputTooLong)?;
        if total_aad >= 0xFF00 {
            return Err(CcmError::InputTooLong);
        }
    } else if aad_len >= 0xFF00 {
        return Err(CcmError::InputTooLong);
    }
    Ok(())
}

/// Construct `A_0 = [0x01, nonce[0..13], 0x00, 0x00]`.
#[inline(always)]
const fn build_a_base(nonce: &[u8; 13]) -> [u8; 16] {
    [
        0x01, // L' = L - 1 = 1
        nonce[0], nonce[1], nonce[2], nonce[3], nonce[4], nonce[5], nonce[6], nonce[7], nonce[8],
        nonce[9], nonce[10], nonce[11], nonce[12], 0x00, 0x00,
    ]
}

/// Construct `B_0 = [flags, nonce[0..13], msg_len_be]` from `a_base`.
#[inline(always)]
const fn build_b0(a_base: &[u8; 16], has_aad: bool, mic_len: usize, msg_len: u16) -> [u8; 16] {
    let mut b0 = *a_base;
    // Branchless M' for mic_len in {0, 4, 8, 16}: saturating_sub(2) >> 1 yields {0, 1, 3, 7}.
    let m_prime = ((mic_len as u8).saturating_sub(2) >> 1) << 3;
    b0[0] = ((has_aad as u8) << 6) | m_prime | 0x01;
    let ml = msg_len.to_be_bytes();
    b0[14] = ml[0];
    b0[15] = ml[1];
    b0
}

/// Write counter block `A_counter` into `dst` from `a_base` (`L = 2`, big-endian counter).
#[inline(always)]
fn set_ctr_block(dst: &mut [u8; 16], a_base: &[u8; 16], counter: u16) {
    *dst = *a_base;
    let c = counter.to_be_bytes();
    dst[14] = c[0];
    dst[15] = c[1];
}

/// XOR 16 bytes from `src` into `dst` using 4x native-endian `u32` word operations.
#[inline(always)]
fn xor_block_u32(dst: &mut [u8; 16], src: &[u8; 16]) {
    let mut i = 0;
    while i < 16 {
        let a = u32::from_ne_bytes([dst[i], dst[i + 1], dst[i + 2], dst[i + 3]]);
        let b = u32::from_ne_bytes([src[i], src[i + 1], src[i + 2], src[i + 3]]);
        let x = (a ^ b).to_ne_bytes();
        dst[i] = x[0];
        dst[i + 1] = x[1];
        dst[i + 2] = x[2];
        dst[i + 3] = x[3];
        i += 4;
    }
}

/// Fused 4x `u32` CBC-MAC absorb + CTR encrypt for a full 16-byte block:
/// `cbc ^= chunk; chunk ^= ks;` reading `chunk` once per word.
#[inline(always)]
fn xor_cbc_encrypt_block_u32(cbc: &mut [u8; 16], chunk: &mut [u8; 16], ks: &[u8; 16]) {
    let mut i = 0;
    while i < 16 {
        let pt = u32::from_ne_bytes([chunk[i], chunk[i + 1], chunk[i + 2], chunk[i + 3]]);
        let c = u32::from_ne_bytes([cbc[i], cbc[i + 1], cbc[i + 2], cbc[i + 3]]);
        let k = u32::from_ne_bytes([ks[i], ks[i + 1], ks[i + 2], ks[i + 3]]);
        let new_c = (c ^ pt).to_ne_bytes();
        let ct = (pt ^ k).to_ne_bytes();
        cbc[i] = new_c[0];
        cbc[i + 1] = new_c[1];
        cbc[i + 2] = new_c[2];
        cbc[i + 3] = new_c[3];
        chunk[i] = ct[0];
        chunk[i + 1] = ct[1];
        chunk[i + 2] = ct[2];
        chunk[i + 3] = ct[3];
        i += 4;
    }
}

/// Fused 4x `u32` CTR decrypt + CBC-MAC absorb for a full 16-byte block:
/// `chunk ^= ks; cbc ^= chunk;` reading `chunk` once per word.
#[inline(always)]
fn xor_decrypt_cbc_block_u32(chunk: &mut [u8; 16], ks: &[u8; 16], cbc: &mut [u8; 16]) {
    let mut i = 0;
    while i < 16 {
        let ct = u32::from_ne_bytes([chunk[i], chunk[i + 1], chunk[i + 2], chunk[i + 3]]);
        let k = u32::from_ne_bytes([ks[i], ks[i + 1], ks[i + 2], ks[i + 3]]);
        let c = u32::from_ne_bytes([cbc[i], cbc[i + 1], cbc[i + 2], cbc[i + 3]]);
        let pt = ct ^ k;
        let pt_bytes = pt.to_ne_bytes();
        let new_c = (c ^ pt).to_ne_bytes();
        chunk[i] = pt_bytes[0];
        chunk[i + 1] = pt_bytes[1];
        chunk[i + 2] = pt_bytes[2];
        chunk[i + 3] = pt_bytes[3];
        cbc[i] = new_c[0];
        cbc[i + 1] = new_c[1];
        cbc[i + 2] = new_c[2];
        cbc[i + 3] = new_c[3];
        i += 4;
    }
}

/// XOR `src` into `dst` element-wise (bounded by the shorter slice).
#[inline(always)]
fn xor_slice(dst: &mut [u8], src: &[u8]) {
    for (d, &s) in dst.iter_mut().zip(src) {
        *d ^= s;
    }
}

/// Absorb non-empty single-slice `aad` (with 2-byte big-endian length prefix) into `cbc` in place,
/// leaving the **final** AAD block XORed into `cbc` but **not yet encrypted**, so the caller
/// can either encrypt it alone or pair it with `A_1` via `encrypt_two_blocks`.
#[inline]
fn cbc_absorb_aad_leave_last<C: Aes128BlockCipher>(cipher: &C, cbc: &mut [u8; 16], aad: &[u8]) {
    let la = (aad.len() as u16).to_be_bytes();
    cbc[0] ^= la[0];
    cbc[1] ^= la[1];

    let (head, rest) = aad.split_at(aad.len().min(14));
    xor_slice(&mut cbc[2..], head);
    if rest.is_empty() {
        return;
    }

    cipher.encrypt_block(cbc);
    let full_bytes = (rest.len() - 1) & !15;
    let (full_blocks, tail) = rest.split_at(full_bytes);
    let (chunks, _) = full_blocks.as_chunks::<16>();
    for chunk in chunks {
        xor_block_u32(cbc, chunk);
        cipher.encrypt_block(cbc);
    }
    xor_slice(cbc, tail);
}

/// Absorb two concatenated AAD slices (`aad1 || aad2`, total > 0) with 2-byte big-endian length
/// prefix into `cbc` in place, encrypting all blocks including the final padded block.
fn cbc_absorb_two_aad<C: Aes128BlockCipher>(
    cipher: &C,
    cbc: &mut [u8; 16],
    aad1: &[u8],
    aad2: &[u8],
) {
    let la = ((aad1.len() + aad2.len()) as u16).to_be_bytes();
    cbc[0] ^= la[0];
    cbc[1] ^= la[1];
    let mut pos = 2usize;

    for mut data in [aad1, aad2] {
        if pos > 0 && !data.is_empty() {
            let take = (16 - pos).min(data.len());
            let (head, tail) = data.split_at(take);
            if let Some(dst) = cbc.get_mut(pos..) {
                xor_slice(dst, head);
            }
            pos += take;
            data = tail;
            if pos == 16 {
                cipher.encrypt_block(cbc);
                pos = 0;
            }
        }
        if pos == 0 {
            let (chunks, rem) = data.as_chunks::<16>();
            for chunk in chunks {
                xor_block_u32(cbc, chunk);
                cipher.encrypt_block(cbc);
            }
            if !rem.is_empty() {
                xor_slice(cbc, rem);
                pos = rem.len();
            }
        }
    }
    if pos > 0 {
        cipher.encrypt_block(cbc);
    }
}

/// Compute `(cbc, s0)` in place for authenticated-only CCM* paths (`EncMic*` with empty payload,
/// e.g. Thread Enh-Ack, or MIC-only levels `Mic32`/`Mic64`/`Mic128` where `a = aad || payload`).
#[inline]
fn cbc_mac_auth_only<C: Aes128BlockCipher>(
    cipher: &C,
    a_base: &[u8; 16],
    aad: &[u8],
    payload: &[u8],
    sec_level: SecurityLevel,
    cbc: &mut [u8; 16],
    s0: &mut [u8; 16],
) {
    let mic_len = sec_level.mic_len();
    let has_aad = if sec_level.is_encrypted() {
        !aad.is_empty()
    } else {
        !aad.is_empty() || !payload.is_empty()
    };
    *cbc = build_b0(a_base, has_aad, mic_len, 0);
    *s0 = *a_base;
    cipher.encrypt_two_blocks(cbc, s0);
    if sec_level.is_encrypted() {
        if !aad.is_empty() {
            cbc_absorb_aad_leave_last(cipher, cbc, aad);
            cipher.encrypt_block(cbc);
        }
    } else if has_aad {
        if payload.is_empty() {
            cbc_absorb_aad_leave_last(cipher, cbc, aad);
            cipher.encrypt_block(cbc);
        } else {
            cbc_absorb_two_aad(cipher, cbc, aad, payload);
        }
    }
}

/// Write `mic_out.len()` (`4`, `8`, or `16`) bytes of `tag ^ s0` directly into `mic_out`.
#[inline(always)]
fn write_mic(tag: &[u8; 16], s0: &[u8; 16], mic_out: &mut [u8]) {
    for (dst, (&t, &s)) in mic_out.iter_mut().zip(tag.iter().zip(s0.iter())) {
        *dst = t ^ s;
    }
}

/// Constant-time verification of `mic.len()` (`4`, `8`, or `16`) bytes of `tag ^ s0` against `mic`.
#[inline(always)]
fn verify_mic_ct(tag: &[u8; 16], s0: &[u8; 16], mic: &[u8]) -> bool {
    let mut diff = 0u8;
    for ((&m, &t), &s) in mic.iter().zip(tag.iter()).zip(s0.iter()) {
        diff |= m ^ t ^ s;
    }
    bool::from(diff.ct_eq(&0u8))
}

/// XOR `data` in place with AES-CTR keystream starting at `counter`, batching
/// pairs of blocks via [`Aes128BlockCipher::encrypt_two_blocks`].
fn ctr_crypt_from<C: Aes128BlockCipher>(
    cipher: &C,
    a_base: &[u8; 16],
    data: &mut [u8],
    mut counter: u16,
) {
    let mut b0 = [0u8; 16];
    let mut b1 = [0u8; 16];
    let (blocks, rem) = data.as_chunks_mut::<16>();
    let (pairs, last_block) = blocks.as_chunks_mut::<2>();
    for [c0, c1] in pairs {
        set_ctr_block(&mut b0, a_base, counter);
        set_ctr_block(&mut b1, a_base, counter.wrapping_add(1));
        cipher.encrypt_two_blocks(&mut b0, &mut b1);
        xor_block_u32(c0, &b0);
        xor_block_u32(c1, &b1);
        counter = counter.wrapping_add(2);
    }
    match (last_block.first_mut(), rem.is_empty()) {
        (Some(c0), false) => {
            set_ctr_block(&mut b0, a_base, counter);
            set_ctr_block(&mut b1, a_base, counter.wrapping_add(1));
            cipher.encrypt_two_blocks(&mut b0, &mut b1);
            xor_block_u32(c0, &b0);
            for (dst, &k) in rem.iter_mut().zip(b1.iter()) {
                *dst ^= k;
            }
        }
        (Some(c0), true) => {
            set_ctr_block(&mut b0, a_base, counter);
            cipher.encrypt_block(&mut b0);
            xor_block_u32(c0, &b0);
        }
        (None, false) => {
            set_ctr_block(&mut b0, a_base, counter);
            cipher.encrypt_block(&mut b0);
            for (dst, &k) in rem.iter_mut().zip(b0.iter()) {
                *dst ^= k;
            }
        }
        (None, true) => {}
    }
    b0.zeroize();
    b1.zeroize();
}

/// Encrypt and/or authenticate `payload` in place using any [`Aes128BlockCipher`] backend
/// and IEEE 802.15.4 AES-128-CCM* (`L = 2`).
///
/// - For MIC-only levels (`Mic32`/`Mic64`/`Mic128`), `payload` is not modified and is
///   authenticated together with `aad` (`a = aad || payload`, `m = []`).
/// - For encryption levels (`Enc`/`EncMic*`), `aad` is authenticated and `payload` is
///   encrypted in place.
/// - Writes `sec_level.mic_len()` bytes into `mic_out` and returns the MIC length.
pub fn ccm_star_encrypt_with_backend<C: Aes128BlockCipher>(
    cipher: &C,
    nonce: &[u8; 13],
    aad: &[u8],
    payload: &mut [u8],
    sec_level: SecurityLevel,
    mic_out: &mut [u8],
) -> Result<usize, CcmError> {
    validate_lengths(aad.len(), payload.len(), sec_level)?;
    let mic_len = sec_level.mic_len();
    let Some(mic_out) = mic_out.get_mut(..mic_len) else {
        return Err(CcmError::BufferTooSmall);
    };
    if sec_level == SecurityLevel::None {
        return Ok(0);
    }
    ccm_star_encrypt_validated(cipher, nonce, aad, payload, sec_level, mic_out)
}

fn ccm_star_encrypt_validated<C: Aes128BlockCipher>(
    cipher: &C,
    nonce: &[u8; 13],
    aad: &[u8],
    payload: &mut [u8],
    sec_level: SecurityLevel,
    mic_out: &mut [u8],
) -> Result<usize, CcmError> {
    let mic_len = mic_out.len();
    if cipher.ccm_star_encrypt_hw(nonce, aad, payload, mic_out, sec_level) {
        return Ok(mic_len);
    }

    let a_base = build_a_base(nonce);

    // Hot path: EncMic* with non-empty payload -- pair CBC-MAC and CTR keystream blocks.
    if sec_level.is_encrypted() && mic_len > 0 && !payload.is_empty() {
        let mut cbc = build_b0(&a_base, !aad.is_empty(), mic_len, payload.len() as u16);
        let mut s0 = a_base;
        cipher.encrypt_two_blocks(&mut cbc, &mut s0);

        let mut ks = [0u8; 16];
        set_ctr_block(&mut ks, &a_base, 1);
        if !aad.is_empty() {
            cbc_absorb_aad_leave_last(cipher, &mut cbc, aad);
            cipher.encrypt_two_blocks(&mut cbc, &mut ks);
        } else {
            cipher.encrypt_block(&mut ks);
        }

        let mut counter = 2u16;
        let full_bytes = (payload.len() - 1) & !15;
        let (full_blocks, rem) = payload.split_at_mut(full_bytes);
        let (chunks, _) = full_blocks.as_chunks_mut::<16>();
        for chunk in chunks {
            xor_cbc_encrypt_block_u32(&mut cbc, chunk, &ks);
            set_ctr_block(&mut ks, &a_base, counter);
            cipher.encrypt_two_blocks(&mut cbc, &mut ks);
            counter = counter.wrapping_add(1);
        }
        for ((b, c), &k) in rem.iter_mut().zip(cbc.iter_mut()).zip(ks.iter()) {
            let pt = *b;
            *c ^= pt;
            *b = pt ^ k;
        }
        cipher.encrypt_block(&mut cbc);
        write_mic(&cbc, &s0, mic_out);
        cbc.zeroize();
        s0.zeroize();
        ks.zeroize();
        return Ok(mic_len);
    }

    // Authenticated without encrypted payload (EncMic* with empty payload, e.g. Thread Enh-Ack,
    // or MIC-only levels Mic32/Mic64/Mic128).
    if mic_len > 0 {
        let mut cbc = [0u8; 16];
        let mut s0 = [0u8; 16];
        cbc_mac_auth_only(cipher, &a_base, aad, payload, sec_level, &mut cbc, &mut s0);
        write_mic(&cbc, &s0, mic_out);
        cbc.zeroize();
        s0.zeroize();
        return Ok(mic_len);
    }

    // Enc-only (no MIC).
    if sec_level.is_encrypted() && !payload.is_empty() {
        ctr_crypt_from(cipher, &a_base, payload, 1);
    }

    Ok(mic_len)
}

/// Encrypt and/or authenticate `payload` in place using a pre-expanded [`Aes128`] cipher
/// and IEEE 802.15.4 AES-128-CCM* (`L = 2`).
///
/// - For MIC-only levels (`Mic32`/`Mic64`/`Mic128`), `payload` is not modified and is
///   authenticated together with `aad` (`a = aad || payload`, `m = []`).
/// - For encryption levels (`Enc`/`EncMic*`), `aad` is authenticated and `payload` is
///   encrypted in place.
/// - Writes `sec_level.mic_len()` bytes into `mic_out` and returns the MIC length.
pub fn ccm_star_encrypt_with_cipher(
    aes: &Aes128,
    nonce: &[u8; 13],
    aad: &[u8],
    payload: &mut [u8],
    sec_level: SecurityLevel,
    mic_out: &mut [u8],
) -> Result<usize, CcmError> {
    ccm_star_encrypt_with_backend(&aes.cipher, nonce, aad, payload, sec_level, mic_out)
}

/// Encrypt and/or authenticate `payload` in place using IEEE 802.15.4 AES-128-CCM* (`L = 2`).
///
/// - For MIC-only levels (`Mic32`/`Mic64`/`Mic128`), `payload` is not modified and is
///   authenticated together with `aad` (`a = aad || payload`, `m = []`).
/// - For encryption levels (`Enc`/`EncMic*`), `aad` is authenticated and `payload` is
///   encrypted in place.
/// - Writes `sec_level.mic_len()` bytes into `mic_out` and returns the MIC length.
pub fn ccm_star_encrypt(
    key: &[u8; 16],
    nonce: &[u8; 13],
    aad: &[u8],
    payload: &mut [u8],
    sec_level: SecurityLevel,
    mic_out: &mut [u8],
) -> Result<usize, CcmError> {
    validate_lengths(aad.len(), payload.len(), sec_level)?;
    let mic_len = sec_level.mic_len();
    let Some(mic_out) = mic_out.get_mut(..mic_len) else {
        return Err(CcmError::BufferTooSmall);
    };
    if sec_level == SecurityLevel::None {
        return Ok(0);
    }

    let cipher = OneshotAes128Enc::new(key);
    ccm_star_encrypt_validated(&cipher, nonce, aad, payload, sec_level, mic_out)
}

/// Decrypt and/or verify `payload` in place using any [`Aes128BlockCipher`] backend
/// and IEEE 802.15.4 AES-128-CCM* (`L = 2`).
///
/// Uses constant-time MIC comparison. On [`CcmError::AuthFailed`], any decrypted
/// bytes in `payload` are zeroed out so unauthenticated plaintext is never exposed.
pub fn ccm_star_decrypt_with_backend<C: Aes128BlockCipher>(
    cipher: &C,
    nonce: &[u8; 13],
    aad: &[u8],
    payload: &mut [u8],
    mic: &[u8],
    sec_level: SecurityLevel,
) -> Result<(), CcmError> {
    validate_lengths(aad.len(), payload.len(), sec_level)?;
    let mic_len = sec_level.mic_len();
    if mic.len() != mic_len {
        return Err(CcmError::AuthFailed);
    }
    if sec_level == SecurityLevel::None {
        return Ok(());
    }
    ccm_star_decrypt_validated(cipher, nonce, aad, payload, mic, sec_level)
}

fn ccm_star_decrypt_validated<C: Aes128BlockCipher>(
    cipher: &C,
    nonce: &[u8; 13],
    aad: &[u8],
    payload: &mut [u8],
    mic: &[u8],
    sec_level: SecurityLevel,
) -> Result<(), CcmError> {
    if let Some(res) = cipher.ccm_star_decrypt_hw(nonce, aad, payload, mic, sec_level) {
        return res;
    }

    let mic_len = mic.len();
    let a_base = build_a_base(nonce);

    // Hot path: EncMic* with non-empty payload -- fuse CTR decryption and CBC-MAC authentication.
    if sec_level.is_encrypted() && mic_len > 0 && !payload.is_empty() {
        let mut cbc = build_b0(&a_base, !aad.is_empty(), mic_len, payload.len() as u16);
        let mut s0 = a_base;
        cipher.encrypt_two_blocks(&mut cbc, &mut s0);

        let mut ks = [0u8; 16];
        set_ctr_block(&mut ks, &a_base, 1);
        if !aad.is_empty() {
            cbc_absorb_aad_leave_last(cipher, &mut cbc, aad);
            cipher.encrypt_two_blocks(&mut cbc, &mut ks);
        } else {
            cipher.encrypt_block(&mut ks);
        }

        let mut counter = 2u16;
        let full_bytes = (payload.len() - 1) & !15;
        let (full_blocks, rem) = payload.split_at_mut(full_bytes);
        let (chunks, _) = full_blocks.as_chunks_mut::<16>();
        for chunk in chunks {
            xor_decrypt_cbc_block_u32(chunk, &ks, &mut cbc);
            set_ctr_block(&mut ks, &a_base, counter);
            cipher.encrypt_two_blocks(&mut cbc, &mut ks);
            counter = counter.wrapping_add(1);
        }
        for ((b, c), &k) in rem.iter_mut().zip(cbc.iter_mut()).zip(ks.iter()) {
            let pt = *b ^ k;
            *c ^= pt;
            *b = pt;
        }
        cipher.encrypt_block(&mut cbc);
        let ok = verify_mic_ct(&cbc, &s0, mic);
        cbc.zeroize();
        s0.zeroize();
        ks.zeroize();
        if !ok {
            payload.zeroize();
            return Err(CcmError::AuthFailed);
        }
        return Ok(());
    }

    if mic_len > 0 {
        let mut cbc = [0u8; 16];
        let mut s0 = [0u8; 16];
        cbc_mac_auth_only(cipher, &a_base, aad, payload, sec_level, &mut cbc, &mut s0);
        let ok = verify_mic_ct(&cbc, &s0, mic);
        cbc.zeroize();
        s0.zeroize();
        if !ok {
            return Err(CcmError::AuthFailed);
        }
        return Ok(());
    }

    if sec_level.is_encrypted() && !payload.is_empty() {
        ctr_crypt_from(cipher, &a_base, payload, 1);
    }

    Ok(())
}

/// Decrypt and/or verify `payload` in place using a pre-expanded [`Aes128`] cipher
/// and IEEE 802.15.4 AES-128-CCM* (`L = 2`).
///
/// Uses constant-time MIC comparison. On [`CcmError::AuthFailed`], any decrypted
/// bytes in `payload` are zeroed out so unauthenticated plaintext is never exposed.
pub fn ccm_star_decrypt_with_cipher(
    aes: &Aes128,
    nonce: &[u8; 13],
    aad: &[u8],
    payload: &mut [u8],
    mic: &[u8],
    sec_level: SecurityLevel,
) -> Result<(), CcmError> {
    ccm_star_decrypt_with_backend(&aes.cipher, nonce, aad, payload, mic, sec_level)
}

/// Decrypt and/or verify `payload` in place using IEEE 802.15.4 AES-128-CCM* (`L = 2`).
///
/// Uses constant-time MIC comparison. On [`CcmError::AuthFailed`], any decrypted
/// bytes in `payload` are zeroed out so unauthenticated plaintext is never exposed.
pub fn ccm_star_decrypt(
    key: &[u8; 16],
    nonce: &[u8; 13],
    aad: &[u8],
    payload: &mut [u8],
    mic: &[u8],
    sec_level: SecurityLevel,
) -> Result<(), CcmError> {
    validate_lengths(aad.len(), payload.len(), sec_level)?;
    let mic_len = sec_level.mic_len();
    if mic.len() != mic_len {
        return Err(CcmError::AuthFailed);
    }
    if sec_level == SecurityLevel::None {
        return Ok(());
    }

    let cipher = OneshotAes128Enc::new(key);
    ccm_star_decrypt_validated(&cipher, nonce, aad, payload, mic, sec_level)
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn fips_197_appendix_c1_aes128() {
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let mut block: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected: [u8; 16] = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        let aes = Aes128::new(&key);
        aes.encrypt_block(&mut block);
        assert_eq!(block, expected);

        let mut oneshot_block: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        encrypt_block_oneshot(&key, &mut oneshot_block);
        assert_eq!(oneshot_block, expected);
    }

    #[test]
    fn fips_197_appendix_b_aes128() {
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let mut block: [u8; 16] = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ];
        let expected: [u8; 16] = [
            0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a,
            0x0b, 0x32,
        ];
        let aes = Aes128::new(&key);
        aes.encrypt_block(&mut block);
        assert_eq!(block, expected);

        let mut oneshot_block: [u8; 16] = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ];
        encrypt_block_oneshot(&key, &mut oneshot_block);
        assert_eq!(oneshot_block, expected);
    }

    #[test]
    fn ieee802154_annex_c211_data_enc_only() {
        // IEEE 802.15.4-2015 Annex C.2.1.1 (Data frame, ENC-only, level 4)
        let key: [u8; 16] = [
            0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd,
            0xce, 0xcf,
        ];
        let nonce = build_nonce(0xacde_4800_0000_0001, 5, SecurityLevel::Enc);
        assert_eq!(
            nonce,
            [0xac, 0xde, 0x48, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x04]
        );
        let aad = [
            0x69, 0xdc, 0x84, 0x21, 0x43, 0x02, 0x00, 0x00, 0x00, 0x00, 0x48, 0xde, 0xac, 0x01,
            0x00, 0x00, 0x00, 0x00, 0x48, 0xde, 0xac, 0x04, 0x05, 0x00, 0x00, 0x00,
        ];
        let mut payload = [0x61, 0x62, 0x63, 0x64];
        let mut mic = [0u8; 0];

        let mic_len = ccm_star_encrypt(
            &key,
            &nonce,
            &aad,
            &mut payload,
            SecurityLevel::Enc,
            &mut mic,
        )
        .unwrap();
        assert_eq!(mic_len, 0);
        assert_eq!(payload, [0xd4, 0x3e, 0x02, 0x2b]);

        ccm_star_decrypt(&key, &nonce, &aad, &mut payload, &[], SecurityLevel::Enc).unwrap();
        assert_eq!(payload, [0x61, 0x62, 0x63, 0x64]);
    }

    #[test]
    fn ieee802154_annex_c221_beacon_mic64() {
        // IEEE 802.15.4-2015 Annex C.2.2.1 (Beacon frame, MIC-64, level 2)
        let key: [u8; 16] = [
            0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd,
            0xce, 0xcf,
        ];
        let nonce = build_nonce(0xacde_4800_0000_0001, 5, SecurityLevel::Mic64);
        let aad = [
            0x08, 0xd0, 0x84, 0x21, 0x43, 0x01, 0x00, 0x00, 0x00, 0x00, 0x48, 0xde, 0xac, 0x02,
            0x05, 0x00, 0x00, 0x00,
        ];
        let mut payload = [0x55, 0xcf, 0x00, 0x00, 0x51, 0x52, 0x53, 0x54];
        let mut mic = [0u8; 8];

        let mic_len = ccm_star_encrypt(
            &key,
            &nonce,
            &aad,
            &mut payload,
            SecurityLevel::Mic64,
            &mut mic,
        )
        .unwrap();
        assert_eq!(mic_len, 8);
        assert_eq!(payload, [0x55, 0xcf, 0x00, 0x00, 0x51, 0x52, 0x53, 0x54]);
        assert_eq!(mic, [0x22, 0x3b, 0xc1, 0xec, 0x84, 0x1a, 0xb5, 0x53]);

        // Verify valid MIC
        ccm_star_decrypt(&key, &nonce, &aad, &mut payload, &mic, SecurityLevel::Mic64).unwrap();

        // Tamper 1 bit in payload -> AuthFailed
        payload[0] ^= 0x01;
        assert_eq!(
            ccm_star_decrypt(&key, &nonce, &aad, &mut payload, &mic, SecurityLevel::Mic64),
            Err(CcmError::AuthFailed)
        );
    }

    #[test]
    fn ieee802154_annex_c231_command_enc_mic64() {
        // IEEE 802.15.4-2015 Annex C.2.3.1 (MAC Command frame, ENC-MIC-64, level 6)
        let key: [u8; 16] = [
            0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd,
            0xce, 0xcf,
        ];
        let nonce = build_nonce(0xacde_4800_0000_0001, 5, SecurityLevel::EncMic64);
        let aad = [
            0x2b, 0xdc, 0x84, 0x21, 0x43, 0x02, 0x00, 0x00, 0x00, 0x00, 0x48, 0xde, 0xac, 0xff,
            0xff, 0x01, 0x00, 0x00, 0x00, 0x00, 0x48, 0xde, 0xac, 0x06, 0x05, 0x00, 0x00, 0x00,
            0x01,
        ];
        let mut payload = [0xce];
        let mut mic = [0u8; 8];

        let mic_len = ccm_star_encrypt(
            &key,
            &nonce,
            &aad,
            &mut payload,
            SecurityLevel::EncMic64,
            &mut mic,
        )
        .unwrap();
        assert_eq!(mic_len, 8);
        assert_eq!(payload, [0xd8]);
        assert_eq!(mic, [0x4f, 0xde, 0x52, 0x90, 0x61, 0xf9, 0xc6, 0xf1]);

        ccm_star_decrypt(
            &key,
            &nonce,
            &aad,
            &mut payload,
            &mic,
            SecurityLevel::EncMic64,
        )
        .unwrap();
        assert_eq!(payload, [0xce]);
    }

    #[test]
    fn ccm_star_all_levels_roundtrip_and_tamper_rejection() {
        let key = [0x5a; 16];
        let aad = b"ieee802154-header-bytes";
        let orig = *b"zigbee-and-thread-multipan-payload-data!";

        for level_raw in 0u8..=7 {
            let level = SecurityLevel::from_u8(level_raw).unwrap();
            let nonce = build_nonce(0x0012_4b00_1234_5678, 0x0000_1234, level);
            let mut buf = orig;
            let mut mic = [0u8; 16];

            let mic_len = ccm_star_encrypt(&key, &nonce, aad, &mut buf, level, &mut mic).unwrap();
            assert_eq!(mic_len, level.mic_len());

            if level.is_encrypted() {
                assert_ne!(buf, orig);
            } else {
                assert_eq!(buf, orig);
            }

            // Tamper rejection when MIC is present
            if mic_len > 0 {
                let mut bad_buf = buf;
                bad_buf[0] ^= 0x01;
                assert_eq!(
                    ccm_star_decrypt(&key, &nonce, aad, &mut bad_buf, &mic[..mic_len], level),
                    Err(CcmError::AuthFailed)
                );
                if level.is_encrypted() {
                    // Must zero out unauthenticated plaintext
                    assert!(bad_buf.iter().all(|&b| b == 0));
                }

                let mut bad_mic = mic;
                bad_mic[mic_len - 1] ^= 0x80;
                let mut copy = buf;
                assert_eq!(
                    ccm_star_decrypt(&key, &nonce, aad, &mut copy, &bad_mic[..mic_len], level),
                    Err(CcmError::AuthFailed)
                );

                let mut bad_aad = *aad;
                bad_aad[0] ^= 0x04;
                let mut copy2 = buf;
                assert_eq!(
                    ccm_star_decrypt(&key, &nonce, &bad_aad, &mut copy2, &mic[..mic_len], level),
                    Err(CcmError::AuthFailed)
                );
            }

            // Valid decrypt
            ccm_star_decrypt(&key, &nonce, aad, &mut buf, &mic[..mic_len], level).unwrap();
            assert_eq!(buf, orig);
        }
    }

    #[test]
    fn ccm_star_rejects_oversized_inputs_before_ctr_crypt() {
        extern crate alloc;
        use alloc::vec;

        let key = [0x42u8; 16];
        let nonce = build_nonce(0x0012_4b00_0000_0001, 1, SecurityLevel::Enc);

        // SecurityLevel::Enc must reject payload > u16::MAX (prevents u16 counter wrap)
        // and leave payload completely untouched.
        let mut big_payload = vec![0xA5u8; u16::MAX as usize + 1];
        let mut empty_mic = [];
        assert_eq!(
            ccm_star_encrypt(
                &key,
                &nonce,
                &[],
                &mut big_payload,
                SecurityLevel::Enc,
                &mut empty_mic,
            ),
            Err(CcmError::InputTooLong)
        );
        assert!(big_payload.iter().all(|&b| b == 0xA5));

        assert_eq!(
            ccm_star_decrypt(&key, &nonce, &[], &mut big_payload, &[], SecurityLevel::Enc),
            Err(CcmError::InputTooLong)
        );
        assert!(big_payload.iter().all(|&b| b == 0xA5));

        // SecurityLevel::EncMic32 decrypt with oversized AAD must fail BEFORE ctr_crypt
        // so ciphertext is never decrypted into plaintext on InputTooLong.
        let big_aad = vec![0x11u8; 0xFF00];
        let mut ct = [0xDE, 0xAD, 0xBE, 0xEF];
        let mic = [0u8; 4];
        assert_eq!(
            ccm_star_decrypt(
                &key,
                &nonce,
                &big_aad,
                &mut ct,
                &mic,
                SecurityLevel::EncMic32,
            ),
            Err(CcmError::InputTooLong)
        );
        assert_eq!(ct, [0xDE, 0xAD, 0xBE, 0xEF]);

        // MIC-only level with aad.len() + payload.len() >= 0xFF00 must return InputTooLong.
        let half_aad = vec![0x22u8; 0x8000];
        let mut half_payload = vec![0x33u8; 0x7F00];
        let mut mic_out = [0u8; 4];
        assert_eq!(
            ccm_star_encrypt(
                &key,
                &nonce,
                &half_aad,
                &mut half_payload,
                SecurityLevel::Mic32,
                &mut mic_out,
            ),
            Err(CcmError::InputTooLong)
        );
    }

    #[test]
    fn aes128_raw_key_and_preexpanded_ccm_star_parity() {
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let aes = Aes128::new(&key);
        assert_eq!(aes.raw_key(), key);
        assert!(aes.matches_key(&key));
        let mut wrong_key = key;
        wrong_key[15] ^= 0x01;
        assert!(!aes.matches_key(&wrong_key));

        // Exercise multi-block AAD + multi-block payload to cover CBC-MAC and CTR loops.
        let aad = [0xA1u8; 37];
        let orig = [0x5Cu8; 53];
        let nonce = build_nonce(0x0102_0304_0506_0708, 0xDEAD_BEEF, SecurityLevel::EncMic128);

        let mut ct_free = orig;
        let mut mic_free = [0u8; 16];
        let n_free = ccm_star_encrypt(
            &key,
            &nonce,
            &aad,
            &mut ct_free,
            SecurityLevel::EncMic128,
            &mut mic_free,
        )
        .unwrap();

        let mut ct_method = orig;
        let mut mic_method = [0u8; 16];
        let n_method = aes
            .ccm_star_encrypt(
                &nonce,
                &aad,
                &mut ct_method,
                SecurityLevel::EncMic128,
                &mut mic_method,
            )
            .unwrap();

        assert_eq!(n_free, 16);
        assert_eq!(n_method, 16);
        assert_eq!(ct_method, ct_free);
        assert_eq!(mic_method, mic_free);

        aes.ccm_star_decrypt(
            &nonce,
            &aad,
            &mut ct_method,
            &mic_method,
            SecurityLevel::EncMic128,
        )
        .unwrap();
        assert_eq!(ct_method, orig);
    }

    #[test]
    fn encrypt_two_blocks_matches_single_and_multiblock_ccm_star_parity() {
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let aes = Aes128::new(&key);

        let mut b0: [u8; 16] = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ];
        let mut b1: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];

        let (mut o0, mut o1) = (b0, b1);
        aes.encrypt_two_blocks(&mut o0, &mut o1);
        aes.encrypt_block(&mut b0);
        aes.encrypt_block(&mut b1);
        assert_eq!(o0, b0);
        assert_eq!(o1, b1);

        // Multi-block (>32B) and boundary-length CCM* roundtrip parity against single-block CTR.
        let aad = [0x3Au8; 29];
        let mut full_plain = [0u8; 73];
        for (i, b) in full_plain.iter_mut().enumerate() {
            *b = ((i * 37 + 11) & 0xFF) as u8;
        }

        for &len in &[0usize, 1, 15, 16, 17, 31, 32, 33, 48, 49, 64, 65, 73] {
            for level in [
                SecurityLevel::Enc,
                SecurityLevel::EncMic32,
                SecurityLevel::EncMic64,
                SecurityLevel::EncMic128,
                SecurityLevel::Mic32,
            ] {
                let nonce = build_nonce(0xAABB_CCDD_EEFF_0011, 0x1234_5678, level);
                let mut buf = [0u8; 73];
                buf[..len].copy_from_slice(&full_plain[..len]);
                let mut mic = [0u8; 16];

                let mic_len = aes
                    .ccm_star_encrypt(&nonce, &aad, &mut buf[..len], level, &mut mic)
                    .unwrap();
                assert_eq!(mic_len, level.mic_len());

                // Verify ciphertext matches reference single-block AES-CTR keystream.
                if level.is_encrypted() {
                    let mut ref_ct = [0u8; 73];
                    ref_ct[..len].copy_from_slice(&full_plain[..len]);
                    let mut counter: u16 = 1;
                    let mut off = 0;
                    while off < len {
                        let mut ctr = [0u8; 16];
                        ctr[0] = 0x01;
                        ctr[1..14].copy_from_slice(&nonce);
                        ctr[14..16].copy_from_slice(&counter.to_be_bytes());
                        aes.encrypt_block(&mut ctr);
                        let take = (len - off).min(16);
                        for j in 0..take {
                            ref_ct[off + j] ^= ctr[j];
                        }
                        off += take;
                        counter = counter.wrapping_add(1);
                    }
                    assert_eq!(&buf[..len], &ref_ct[..len]);
                }

                aes.ccm_star_decrypt(&nonce, &aad, &mut buf[..len], &mic[..mic_len], level)
                    .unwrap();
                assert_eq!(&buf[..len], &full_plain[..len]);
            }
        }
    }

    #[test]
    fn ccm_star_empty_and_boundary_aad_all_levels() {
        let key: [u8; 16] = [
            0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2,
            0xe1, 0xf0,
        ];
        let aes = Aes128::new(&key);
        let mut full_aad = [0u8; 31];
        for (i, b) in full_aad.iter_mut().enumerate() {
            *b = ((i * 19 + 7) & 0xFF) as u8;
        }
        let mut full_plain = [0u8; 145];
        for (i, b) in full_plain.iter_mut().enumerate() {
            *b = ((i * 41 + 3) & 0xFF) as u8;
        }

        for level_raw in 0u8..=7 {
            let level = SecurityLevel::from_u8(level_raw).unwrap();
            let nonce = build_nonce(0x1122_3344_5566_7788, 0x0000_0099, level);

            for &aad_len in &[0usize, 1, 14, 15, 30, 31] {
                let aad = &full_aad[..aad_len];
                for &payload_len in &[0usize, 1, 16, 17, 128, 129, 145] {
                    let mut buf = [0u8; 145];
                    buf[..payload_len].copy_from_slice(&full_plain[..payload_len]);
                    let mut mic = [0u8; 16];

                    let mic_len = aes
                        .ccm_star_encrypt(&nonce, aad, &mut buf[..payload_len], level, &mut mic)
                        .unwrap();
                    assert_eq!(mic_len, level.mic_len());

                    if level.is_encrypted() && payload_len > 0 {
                        // Verify CTR keystream against single-block reference (including >8-block batches).
                        let mut ref_ct = [0u8; 145];
                        ref_ct[..payload_len].copy_from_slice(&full_plain[..payload_len]);
                        let mut counter: u16 = 1;
                        let mut off = 0;
                        while off < payload_len {
                            let mut ctr = [0u8; 16];
                            ctr[0] = 0x01;
                            ctr[1..14].copy_from_slice(&nonce);
                            ctr[14..16].copy_from_slice(&counter.to_be_bytes());
                            aes.encrypt_block(&mut ctr);
                            let take = (payload_len - off).min(16);
                            for j in 0..take {
                                ref_ct[off + j] ^= ctr[j];
                            }
                            off += take;
                            counter = counter.wrapping_add(1);
                        }
                        assert_eq!(&buf[..payload_len], &ref_ct[..payload_len]);
                    } else {
                        assert_eq!(&buf[..payload_len], &full_plain[..payload_len]);
                    }

                    if mic_len > 0 {
                        let mut bad_mic = mic;
                        bad_mic[0] ^= 0x01;
                        let mut copy = buf;
                        assert_eq!(
                            aes.ccm_star_decrypt(
                                &nonce,
                                aad,
                                &mut copy[..payload_len],
                                &bad_mic[..mic_len],
                                level,
                            ),
                            Err(CcmError::AuthFailed)
                        );
                        if level.is_encrypted() {
                            assert!(copy[..payload_len].iter().all(|&b| b == 0));
                        }

                        if aad_len > 0 {
                            let mut bad_aad = full_aad;
                            bad_aad[aad_len - 1] ^= 0x80;
                            let mut copy2 = buf;
                            assert_eq!(
                                aes.ccm_star_decrypt(
                                    &nonce,
                                    &bad_aad[..aad_len],
                                    &mut copy2[..payload_len],
                                    &mic[..mic_len],
                                    level,
                                ),
                                Err(CcmError::AuthFailed)
                            );
                        }
                    }

                    aes.ccm_star_decrypt(
                        &nonce,
                        aad,
                        &mut buf[..payload_len],
                        &mic[..mic_len],
                        level,
                    )
                    .unwrap();
                    assert_eq!(&buf[..payload_len], &full_plain[..payload_len]);
                }
            }
        }
    }

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn fill_bytes(&mut self, dst: &mut [u8]) {
            for chunk in dst.chunks_mut(8) {
                let v = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&v[..chunk.len()]);
            }
        }
    }

    /// Textbook, unoptimized RFC 3610 / IEEE 802.15.4 Annex B.4 CCM* reference (`L = 2`).
    fn ref_ccm_star(
        key: &[u8; 16],
        nonce: &[u8; 13],
        aad: &[u8],
        plaintext: &[u8],
        sec_level: SecurityLevel,
    ) -> (Vec<u8>, Vec<u8>) {
        let aes = Aes128::new(key);
        let mic_len = sec_level.mic_len();
        let is_enc = sec_level.is_encrypted();

        if sec_level == SecurityLevel::None {
            return (plaintext.to_vec(), Vec::new());
        }

        let mut a = Vec::new();
        a.extend_from_slice(aad);
        let m: &[u8] = if is_enc {
            plaintext
        } else {
            a.extend_from_slice(plaintext);
            &[]
        };

        let mic = if mic_len > 0 {
            let mut auth = Vec::new();
            let mut b0 = [0u8; 16];
            b0[0] =
                (if !a.is_empty() { 0x40 } else { 0 }) | ((((mic_len - 2) / 2) as u8) << 3) | 0x01;
            b0[1..14].copy_from_slice(nonce);
            b0[14..16].copy_from_slice(&(m.len() as u16).to_be_bytes());
            auth.extend_from_slice(&b0);

            if !a.is_empty() {
                auth.extend_from_slice(&(a.len() as u16).to_be_bytes());
                auth.extend_from_slice(&a);
                while auth.len() % 16 != 0 {
                    auth.push(0);
                }
            }
            if !m.is_empty() {
                auth.extend_from_slice(m);
                while auth.len() % 16 != 0 {
                    auth.push(0);
                }
            }

            let mut x = [0u8; 16];
            for block in auth.as_chunks::<16>().0 {
                for i in 0..16 {
                    x[i] ^= block[i];
                }
                aes.encrypt_block(&mut x);
            }

            let mut s0 = [0u8; 16];
            s0[0] = 0x01;
            s0[1..14].copy_from_slice(nonce);
            aes.encrypt_block(&mut s0);
            (0..mic_len).map(|i| x[i] ^ s0[i]).collect()
        } else {
            Vec::new()
        };

        let mut ct = plaintext.to_vec();
        if is_enc {
            for (idx, chunk) in ct.chunks_mut(16).enumerate() {
                let mut a_i = [0u8; 16];
                a_i[0] = 0x01;
                a_i[1..14].copy_from_slice(nonce);
                a_i[14..16].copy_from_slice(&((idx + 1) as u16).to_be_bytes());
                aes.encrypt_block(&mut a_i);
                for (dst, &k) in chunk.iter_mut().zip(&a_i) {
                    *dst ^= k;
                }
            }
        }
        (ct, mic)
    }

    #[test]
    fn rfc_3610_appendix_c_vectors_1_to_3() {
        // RFC 3610 Section 8 Packet Vectors #1-#3 (L = 2, M = 8 => SecurityLevel::EncMic64).
        let key: [u8; 16] = [
            0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD,
            0xCE, 0xCF,
        ];
        let aad: [u8; 8] = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];

        struct Vector<'a> {
            nonce: [u8; 13],
            pt: &'a [u8],
            ct: &'a [u8],
            mic: [u8; 8],
        }

        let vectors = [
            // Packet Vector #1 (23B payload)
            Vector {
                nonce: [
                    0x00, 0x00, 0x00, 0x03, 0x02, 0x01, 0x00, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5,
                ],
                pt: &[
                    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14,
                    0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
                ],
                ct: &[
                    0x58, 0x8C, 0x97, 0x9A, 0x61, 0xC6, 0x63, 0xD2, 0xF0, 0x66, 0xD0, 0xC2, 0xC0,
                    0xF9, 0x89, 0x80, 0x6D, 0x5F, 0x6B, 0x61, 0xDA, 0xC3, 0x84,
                ],
                mic: [0x17, 0xE8, 0xD1, 0x2C, 0xFD, 0xF9, 0x26, 0xE0],
            },
            // Packet Vector #2 (24B payload)
            Vector {
                nonce: [
                    0x00, 0x00, 0x00, 0x04, 0x03, 0x02, 0x01, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5,
                ],
                pt: &[
                    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14,
                    0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
                ],
                ct: &[
                    0x72, 0xC9, 0x1A, 0x36, 0xE1, 0x35, 0xF8, 0xCF, 0x29, 0x1C, 0xA8, 0x94, 0x08,
                    0x5C, 0x87, 0xE3, 0xCC, 0x15, 0xC4, 0x39, 0xC9, 0xE4, 0x3A, 0x3B,
                ],
                mic: [0xA0, 0x91, 0xD5, 0x6E, 0x10, 0x40, 0x09, 0x16],
            },
            // Packet Vector #3 (25B payload)
            Vector {
                nonce: [
                    0x00, 0x00, 0x00, 0x05, 0x04, 0x03, 0x02, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5,
                ],
                pt: &[
                    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14,
                    0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
                ],
                ct: &[
                    0x51, 0xB1, 0xE5, 0xF4, 0x4A, 0x19, 0x7D, 0x1D, 0xA4, 0x6B, 0x0F, 0x8E, 0x2D,
                    0x28, 0x2A, 0xE8, 0x71, 0xE8, 0x38, 0xBB, 0x64, 0xDA, 0x85, 0x96, 0x57,
                ],
                mic: [0x4A, 0xDA, 0xA7, 0x6F, 0xBD, 0x9F, 0xB0, 0xC5],
            },
        ];

        for v in &vectors {
            let mut buf = [0u8; 32];
            buf[..v.pt.len()].copy_from_slice(v.pt);
            let mut mic = [0u8; 8];
            let mic_len = ccm_star_encrypt(
                &key,
                &v.nonce,
                &aad,
                &mut buf[..v.pt.len()],
                SecurityLevel::EncMic64,
                &mut mic,
            )
            .unwrap();
            assert_eq!(mic_len, 8);
            assert_eq!(&buf[..v.pt.len()], v.ct);
            assert_eq!(mic, v.mic);

            // Cross-check against textbook reference as well.
            let (ref_ct, ref_mic) =
                ref_ccm_star(&key, &v.nonce, &aad, v.pt, SecurityLevel::EncMic64);
            assert_eq!(ref_ct.as_slice(), v.ct);
            assert_eq!(ref_mic.as_slice(), &v.mic);

            ccm_star_decrypt(
                &key,
                &v.nonce,
                &aad,
                &mut buf[..v.pt.len()],
                &mic,
                SecurityLevel::EncMic64,
            )
            .unwrap();
            assert_eq!(&buf[..v.pt.len()], v.pt);
        }
    }

    #[test]
    fn ccm_star_differential_fuzzer_against_textbook_reference() {
        extern crate alloc;
        use alloc::vec;

        let mut rng = SplitMix64(0xCC57_A400_2026_1504);

        let verify_case = |key: &[u8; 16],
                           nonce: &[u8; 13],
                           aad: &[u8],
                           pt: &[u8],
                           level: SecurityLevel,
                           rng: &mut SplitMix64| {
            let (ref_ct, ref_mic) = ref_ccm_star(key, nonce, aad, pt, level);
            let mic_len = level.mic_len();

            let mut ct = pt.to_vec();
            let mut mic = [0u8; 16];
            let written = ccm_star_encrypt(key, nonce, aad, &mut ct, level, &mut mic).unwrap();
            assert_eq!(written, mic_len);
            assert_eq!(ct, ref_ct, "ciphertext mismatch for level={level:?}");
            assert_eq!(
                &mic[..mic_len],
                ref_mic.as_slice(),
                "MIC mismatch for level={level:?}"
            );

            // Valid decrypt roundtrip
            let mut dec = ct.clone();
            ccm_star_decrypt(key, nonce, aad, &mut dec, &mic[..mic_len], level).unwrap();
            assert_eq!(dec.as_slice(), pt);

            // Single-bit tamper rejection + plaintext zeroization on AuthFailed
            if mic_len > 0 {
                // Flip 1 bit in MIC
                let mut bad_mic = mic;
                let mic_bit_pos = (rng.next_u64() as usize) % (mic_len * 8);
                bad_mic[mic_bit_pos / 8] ^= 1 << (mic_bit_pos % 8);
                let mut tamper = ct.clone();
                assert_eq!(
                    ccm_star_decrypt(key, nonce, aad, &mut tamper, &bad_mic[..mic_len], level),
                    Err(CcmError::AuthFailed)
                );
                if level.is_encrypted() {
                    assert!(tamper.iter().all(|&b| b == 0));
                }

                // Flip 1 bit in ciphertext/payload
                if !ct.is_empty() {
                    let mut tamper_ct = ct.clone();
                    let bit_pos = (rng.next_u64() as usize) % (tamper_ct.len() * 8);
                    tamper_ct[bit_pos / 8] ^= 1 << (bit_pos % 8);
                    assert_eq!(
                        ccm_star_decrypt(key, nonce, aad, &mut tamper_ct, &mic[..mic_len], level),
                        Err(CcmError::AuthFailed)
                    );
                    if level.is_encrypted() {
                        assert!(tamper_ct.iter().all(|&b| b == 0));
                    }
                }

                // Flip 1 bit in AAD
                if !aad.is_empty() {
                    let mut bad_aad = aad.to_vec();
                    let bit_pos = (rng.next_u64() as usize) % (bad_aad.len() * 8);
                    bad_aad[bit_pos / 8] ^= 1 << (bit_pos % 8);
                    let mut tamper_aad = ct;
                    assert_eq!(
                        ccm_star_decrypt(
                            key,
                            nonce,
                            &bad_aad,
                            &mut tamper_aad,
                            &mic[..mic_len],
                            level,
                        ),
                        Err(CcmError::AuthFailed)
                    );
                    if level.is_encrypted() {
                        assert!(tamper_aad.iter().all(|&b| b == 0));
                    }
                }
            }
        };

        // 1. Exhaustive edge-length matrix across all 8 SecurityLevels.
        const EDGE_LENS: &[usize] = &[
            0, 1, 13, 14, 15, 16, 17, 30, 31, 32, 33, 47, 48, 64, 100, 127, 128, 129,
        ];
        let mut key = [0u8; 16];
        let mut nonce = [0u8; 13];
        let mut full_aad = [0u8; 129];
        let mut full_pt = [0u8; 129];
        rng.fill_bytes(&mut key);
        rng.fill_bytes(&mut nonce);
        rng.fill_bytes(&mut full_aad);
        rng.fill_bytes(&mut full_pt);

        for level_raw in 0u8..=7 {
            let level = SecurityLevel::from_u8(level_raw).unwrap();
            for &aad_len in EDGE_LENS {
                for &pt_len in EDGE_LENS {
                    verify_case(
                        &key,
                        &nonce,
                        &full_aad[..aad_len],
                        &full_pt[..pt_len],
                        level,
                        &mut rng,
                    );
                }
            }
        }

        // 2. 1,000 randomized tuples across all levels, keys, nonces, and lengths.
        for _ in 0..1_000 {
            let mut k = [0u8; 16];
            let mut n = [0u8; 13];
            rng.fill_bytes(&mut k);
            rng.fill_bytes(&mut n);
            let level = SecurityLevel::from_u8((rng.next_u64() & 7) as u8).unwrap();
            let aad_len = (rng.next_u64() as usize) % 161;
            let pt_len = (rng.next_u64() as usize) % 161;
            let mut aad = vec![0u8; aad_len];
            let mut pt = vec![0u8; pt_len];
            rng.fill_bytes(&mut aad);
            rng.fill_bytes(&mut pt);
            verify_case(&k, &n, &aad, &pt, level, &mut rng);
        }
    }

    #[test]
    fn custom_aes128_block_cipher_backend_matches_software_aes128() {
        // Mock hardware AES-128 peripheral (e.g., EFR32MG24 CRYPTOACC) that only
        // implements single-block `encrypt_block` and relies on the default
        // `encrypt_two_blocks` trait method.
        struct MockHwAes128 {
            inner: Aes128,
            block_ops: core::cell::Cell<usize>,
        }

        impl Aes128BlockCipher for MockHwAes128 {
            fn encrypt_block(&self, block: &mut [u8; 16]) {
                self.block_ops.set(self.block_ops.get() + 1);
                self.inner.encrypt_block(block);
            }
        }

        let key: [u8; 16] = [
            0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd,
            0xce, 0xcf,
        ];
        let sw = Aes128::new(&key);
        let hw = MockHwAes128 {
            inner: Aes128::new(&key),
            block_ops: core::cell::Cell::new(0),
        };

        let aad = b"ieee802154-efr32mg24-cryptoacc-aad";
        let orig = *b"0123456789abcdef-multi-block-payload-for-ctr-and-cbcmac!";

        for level_raw in 0u8..=7 {
            let level = SecurityLevel::from_u8(level_raw).unwrap();
            let nonce = build_nonce(0xacde_4800_0000_0001, 42 + u32::from(level_raw), level);

            let mut sw_buf = orig;
            let mut sw_mic = [0u8; 16];
            let sw_mic_len =
                ccm_star_encrypt_with_cipher(&sw, &nonce, aad, &mut sw_buf, level, &mut sw_mic)
                    .unwrap();

            let mut hw_buf = orig;
            let mut hw_mic = [0u8; 16];
            let hw_mic_len =
                ccm_star_encrypt_with_backend(&hw, &nonce, aad, &mut hw_buf, level, &mut hw_mic)
                    .unwrap();

            assert_eq!(hw_mic_len, sw_mic_len);
            assert_eq!(hw_buf, sw_buf);
            assert_eq!(hw_mic, sw_mic);

            ccm_star_decrypt_with_backend(
                &hw,
                &nonce,
                aad,
                &mut hw_buf,
                &hw_mic[..hw_mic_len],
                level,
            )
            .unwrap();
            assert_eq!(hw_buf, orig);
        }

        // Verify the mock backend actually executed AES block operations.
        assert!(hw.block_ops.get() > 0);
    }

    #[test]
    fn ccm_star_encrypt_hw_override_dispatch() {
        struct HwCcmBackend {
            inner: Aes128,
            hw_enabled: bool,
            hw_calls: core::cell::Cell<usize>,
            sw_block_calls: core::cell::Cell<usize>,
        }

        impl Aes128BlockCipher for HwCcmBackend {
            fn encrypt_block(&self, block: &mut [u8; 16]) {
                self.sw_block_calls.set(self.sw_block_calls.get() + 1);
                self.inner.encrypt_block(block);
            }

            fn ccm_star_encrypt_hw(
                &self,
                nonce: &[u8; 13],
                aad: &[u8],
                payload: &mut [u8],
                mic_out: &mut [u8],
                sec_level: SecurityLevel,
            ) -> bool {
                self.hw_calls.set(self.hw_calls.get() + 1);
                if !self.hw_enabled {
                    return false;
                }
                let mic_len = ccm_star_encrypt_with_cipher(
                    &self.inner,
                    nonce,
                    aad,
                    payload,
                    sec_level,
                    mic_out,
                )
                .unwrap();
                assert_eq!(mic_len, mic_out.len());
                true
            }
        }

        let key = [0x42u8; 16];
        let sw = Aes128::new(&key);
        let nonce = build_nonce(0x0102_0304_0506_0708, 99, SecurityLevel::EncMic32);
        let aad = b"enh-ack-mhr-aad";

        // 1) HW override enabled: dispatches directly to ccm_star_encrypt_hw without SW block calls.
        let hw = HwCcmBackend {
            inner: Aes128::new(&key),
            hw_enabled: true,
            hw_calls: core::cell::Cell::new(0),
            sw_block_calls: core::cell::Cell::new(0),
        };
        let mut hw_payload = *b"hello-hw-ccm-star";
        let mut hw_mic = [0xAAu8; 8];
        let mic_len = ccm_star_encrypt_with_backend(
            &hw,
            &nonce,
            aad,
            &mut hw_payload,
            SecurityLevel::EncMic32,
            &mut hw_mic,
        )
        .unwrap();
        assert_eq!(mic_len, 4);
        assert_eq!(hw.hw_calls.get(), 1);
        assert_eq!(hw.sw_block_calls.get(), 0);
        // Trailing bytes beyond mic_len must remain untouched.
        assert_eq!(&hw_mic[4..], &[0xAA; 4]);

        let mut sw_payload = *b"hello-hw-ccm-star";
        let mut sw_mic = [0u8; 4];
        ccm_star_encrypt_with_cipher(
            &sw,
            &nonce,
            aad,
            &mut sw_payload,
            SecurityLevel::EncMic32,
            &mut sw_mic,
        )
        .unwrap();
        assert_eq!(hw_payload, sw_payload);
        assert_eq!(&hw_mic[..4], &sw_mic);

        // SecurityLevel::None returns early before calling ccm_star_encrypt_hw.
        assert_eq!(
            ccm_star_encrypt_with_backend(&hw, &nonce, aad, &mut [], SecurityLevel::None, &mut []),
            Ok(0)
        );
        assert_eq!(hw.hw_calls.get(), 1);

        // BufferTooSmall returns early before calling ccm_star_encrypt_hw.
        let mut short_mic = [0u8; 3];
        assert_eq!(
            ccm_star_encrypt_with_backend(
                &hw,
                &nonce,
                aad,
                &mut [],
                SecurityLevel::EncMic32,
                &mut short_mic,
            ),
            Err(CcmError::BufferTooSmall)
        );
        assert_eq!(hw.hw_calls.get(), 1);

        // 2) HW override returns false: falls back cleanly to software CBC-MAC/CTR loop.
        let hw_fallback = HwCcmBackend {
            inner: Aes128::new(&key),
            hw_enabled: false,
            hw_calls: core::cell::Cell::new(0),
            sw_block_calls: core::cell::Cell::new(0),
        };
        let mut fb_payload = *b"hello-hw-ccm-star";
        let mut fb_mic = [0u8; 4];
        ccm_star_encrypt_with_backend(
            &hw_fallback,
            &nonce,
            aad,
            &mut fb_payload,
            SecurityLevel::EncMic32,
            &mut fb_mic,
        )
        .unwrap();
        assert_eq!(hw_fallback.hw_calls.get(), 1);
        assert!(hw_fallback.sw_block_calls.get() > 0);
        assert_eq!(fb_payload, sw_payload);
        assert_eq!(fb_mic, sw_mic);
    }

    #[test]
    fn aes128_encrypt_two_blocks_matches_single_block() {
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let mut b0: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let mut b1: [u8; 16] = [
            0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
            0x11, 0x00,
        ];
        let mut expected0 = b0;
        let mut expected1 = b1;

        let aes = Aes128::new(&key);
        aes.encrypt_block(&mut expected0);
        aes.encrypt_block(&mut expected1);

        aes.encrypt_two_blocks(&mut b0, &mut b1);
        assert_eq!(b0, expected0);
        assert_eq!(b1, expected1);
    }

    #[cfg(any(feature = "aes-hw-esp32s3", feature = "aes-hw-ffi"))]
    mod hw_aes_mock {
        use super::*;
        use core::sync::atomic::{AtomicUsize, Ordering};

        static SINGLE_CALLS: AtomicUsize = AtomicUsize::new(0);
        static BATCH_CALLS: AtomicUsize = AtomicUsize::new(0);
        static BATCH_BLOCKS: AtomicUsize = AtomicUsize::new(0);
        static CCM_STAR_CALLS: AtomicUsize = AtomicUsize::new(0);
        static NULL_AAD_CALLS: AtomicUsize = AtomicUsize::new(0);
        static NULL_BUF_CALLS: AtomicUsize = AtomicUsize::new(0);

        struct SwAes128(Aes128Enc);

        impl Aes128BlockCipher for SwAes128 {
            fn encrypt_block(&self, block: &mut [u8; 16]) {
                self.0.encrypt_block(GenericArray::from_mut_slice(block));
            }
        }

        #[cfg_attr(
            feature = "aes-hw-esp32s3",
            export_name = "esp32s3_hw_aes128_ccm_star_crypt"
        )]
        #[cfg_attr(
            all(feature = "aes-hw-ffi", not(feature = "aes-hw-esp32s3")),
            export_name = "zigbee_hw_aes128_ccm_star_crypt"
        )]
        pub unsafe extern "C" fn mock_hw_aes128_ccm_star_crypt(
            key: *const u8,
            nonce: *const u8,
            aad: *const u8,
            aad_len: usize,
            buf: *mut u8,
            buf_len: usize,
            mic_len: u8,
            encrypt: bool,
            mic_out: *mut u8,
        ) {
            CCM_STAR_CALLS.fetch_add(1, Ordering::Relaxed);
            if aad_len == 0 && aad.is_null() {
                NULL_AAD_CALLS.fetch_add(1, Ordering::Relaxed);
            }
            if buf_len == 0 && buf.is_null() {
                NULL_BUF_CALLS.fetch_add(1, Ordering::Relaxed);
            }
            // SAFETY: Caller passes valid key (16B), nonce (13B), aad/buf slices (non-deref when
            // empty), and mic_out (mic_len bytes when mic_len > 0).
            let (key_slice, nonce_arr, aad_slice, buf_slice, mic_slice) = unsafe {
                let key_slice = core::slice::from_raw_parts(key, 16);
                let mut nonce_arr = [0u8; 13];
                nonce_arr.copy_from_slice(core::slice::from_raw_parts(nonce, 13));
                let aad_slice = if aad_len == 0 {
                    &[][..]
                } else {
                    core::slice::from_raw_parts(aad, aad_len)
                };
                let buf_slice = if buf_len == 0 {
                    &mut [][..]
                } else {
                    core::slice::from_raw_parts_mut(buf, buf_len)
                };
                let mic_slice = if mic_len == 0 {
                    &mut [][..]
                } else {
                    core::slice::from_raw_parts_mut(mic_out, mic_len as usize)
                };
                (key_slice, nonce_arr, aad_slice, buf_slice, mic_slice)
            };
            let sec_level = match mic_len {
                0 => SecurityLevel::Enc,
                4 => SecurityLevel::EncMic32,
                8 => SecurityLevel::EncMic64,
                16 => SecurityLevel::EncMic128,
                other => {
                    panic!("unexpected mic_len in mock hw_aes128_ccm_star_crypt: {other}")
                }
            };
            let sw = SwAes128(Aes128Enc::new(GenericArray::from_slice(key_slice)));
            if encrypt {
                ccm_star_encrypt_with_backend(
                    &sw, &nonce_arr, aad_slice, buf_slice, sec_level, mic_slice,
                )
                .unwrap();
            } else {
                // Decrypt payload in place via CTR (Enc is symmetric), then compute MIC over
                // the recovered plaintext into `mic_slice` without modifying `buf_slice`.
                if !buf_slice.is_empty() {
                    ccm_star_encrypt_with_backend(
                        &sw,
                        &nonce_arr,
                        &[],
                        buf_slice,
                        SecurityLevel::Enc,
                        &mut [],
                    )
                    .unwrap();
                }
                if mic_len > 0 {
                    let mut tmp = buf_slice.to_vec();
                    ccm_star_encrypt_with_backend(
                        &sw, &nonce_arr, aad_slice, &mut tmp, sec_level, mic_slice,
                    )
                    .unwrap();
                }
            }
        }

        #[cfg(all(feature = "aes-hw-ffi", not(feature = "aes-hw-esp32s3")))]
        #[export_name = "zigbee_hw_aes128_ccm_star_decrypt_verify"]
        pub unsafe extern "C" fn mock_hw_aes128_ccm_star_decrypt_verify(
            key: *const u8,
            nonce: *const u8,
            aad: *const u8,
            aad_len: usize,
            buf: *mut u8,
            buf_len: usize,
            expected_mic: *const u8,
            mic_len: u8,
        ) -> bool {
            let mut computed_mic = [0u8; 16];
            let mic_n = usize::from(mic_len);
            // SAFETY: Caller passes valid buffers matching the C ABI contract.
            unsafe {
                mock_hw_aes128_ccm_star_crypt(
                    key,
                    nonce,
                    aad,
                    aad_len,
                    buf,
                    buf_len,
                    mic_len,
                    false,
                    if mic_n > 0 {
                        computed_mic.as_mut_ptr()
                    } else {
                        core::ptr::null_mut()
                    },
                );
            }
            if mic_n == 0 {
                return true;
            }
            // SAFETY: `expected_mic` is valid for `mic_n` bytes when `mic_n > 0`.
            let exp = unsafe { core::slice::from_raw_parts(expected_mic, mic_n) };
            let ok = bool::from(computed_mic[..mic_n].ct_eq(exp));
            if !ok && buf_len > 0 {
                // SAFETY: `buf` is valid for `buf_len` bytes when `buf_len > 0`.
                unsafe { core::slice::from_raw_parts_mut(buf, buf_len) }.zeroize();
            }
            ok
        }

        #[cfg_attr(
            feature = "aes-hw-esp32s3",
            export_name = "esp32s3_hw_aes128_ecb_encrypt"
        )]
        #[cfg_attr(
            all(feature = "aes-hw-ffi", not(feature = "aes-hw-esp32s3")),
            export_name = "zigbee_hw_aes128_ecb_encrypt"
        )]
        pub unsafe extern "C" fn mock_hw_aes128_ecb_encrypt(
            key: *const u8,
            input: *const u8,
            output: *mut u8,
        ) {
            SINGLE_CALLS.fetch_add(1, Ordering::Relaxed);
            // SAFETY: Caller passes valid 16-byte key, input, and output buffers.
            let (key_slice, in_slice, out_slice) = unsafe {
                (
                    core::slice::from_raw_parts(key, 16),
                    core::slice::from_raw_parts(input, 16),
                    core::slice::from_raw_parts_mut(output, 16),
                )
            };
            let cipher = Aes128Enc::new(GenericArray::from_slice(key_slice));
            let mut block = GenericArray::clone_from_slice(in_slice);
            cipher.encrypt_block(&mut block);
            out_slice.copy_from_slice(&block);
        }

        #[cfg_attr(
            feature = "aes-hw-esp32s3",
            export_name = "esp32s3_hw_aes128_ecb_encrypt_blocks"
        )]
        #[cfg_attr(
            all(feature = "aes-hw-ffi", not(feature = "aes-hw-esp32s3")),
            export_name = "zigbee_hw_aes128_ecb_encrypt_blocks"
        )]
        pub unsafe extern "C" fn mock_hw_aes128_ecb_encrypt_blocks(
            key: *const u8,
            in_blocks: *const u8,
            out_blocks: *mut u8,
            num_blocks: usize,
        ) {
            BATCH_CALLS.fetch_add(1, Ordering::Relaxed);
            BATCH_BLOCKS.fetch_add(num_blocks, Ordering::Relaxed);
            let total_bytes = num_blocks * 16;
            // SAFETY: Caller passes a valid 16-byte key and `num_blocks * 16`-byte buffers.
            let (key_slice, in_slice, out_slice) = unsafe {
                (
                    core::slice::from_raw_parts(key, 16),
                    core::slice::from_raw_parts(in_blocks, total_bytes),
                    core::slice::from_raw_parts_mut(out_blocks, total_bytes),
                )
            };
            let cipher = Aes128Enc::new(GenericArray::from_slice(key_slice));
            for (src, dst) in in_slice
                .as_chunks::<16>()
                .0
                .iter()
                .zip(out_slice.as_chunks_mut::<16>().0.iter_mut())
            {
                let mut block = GenericArray::from(*src);
                cipher.encrypt_block(&mut block);
                dst.copy_from_slice(&block);
            }
        }

        #[test]
        fn esp32s3_hw_aes_routes_single_batch_oneshot_and_ccm() {
            let key: [u8; 16] = [
                0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
                0x4f, 0x3c,
            ];
            let before_single = SINGLE_CALLS.load(Ordering::Relaxed);
            let before_batch = BATCH_CALLS.load(Ordering::Relaxed);
            let before_blocks = BATCH_BLOCKS.load(Ordering::Relaxed);

            let aes = Aes128::new(&key);
            assert_eq!(aes.raw_key(), key);
            assert!(aes.matches_key(&key));

            let mut block = [
                0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
                0x07, 0x34,
            ];
            aes.encrypt_block(&mut block);
            assert_eq!(
                block,
                [
                    0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19,
                    0x6a, 0x0b, 0x32
                ]
            );

            let mut b0 = [0x11u8; 16];
            let mut b1 = [0x22u8; 16];
            aes.encrypt_two_blocks(&mut b0, &mut b1);

            let mut oneshot = [0x33u8; 16];
            encrypt_block_oneshot(&key, &mut oneshot);

            let nonce = build_nonce(0x0102_0304_0506_0708, 42, SecurityLevel::EncMic32);
            let aad = b"zigbee-nwk-header";
            let mut payload = *b"hello esp32s3 hardware aes ccm*!";
            let orig = payload;
            let mut mic = [0u8; 4];

            let ccm_before = CCM_STAR_CALLS.load(Ordering::Relaxed);

            ccm_star_encrypt(
                &key,
                &nonce,
                aad,
                &mut payload,
                SecurityLevel::EncMic32,
                &mut mic,
            )
            .unwrap();
            assert_ne!(payload, orig);

            // Tampered MIC must fail with AuthFailed and zero out decrypted plaintext.
            let mut bad_payload = payload;
            let mut bad_mic = mic;
            bad_mic[0] ^= 0x01;
            assert_eq!(
                ccm_star_decrypt(
                    &key,
                    &nonce,
                    aad,
                    &mut bad_payload,
                    &bad_mic,
                    SecurityLevel::EncMic32,
                ),
                Err(CcmError::AuthFailed)
            );
            assert!(bad_payload.iter().all(|&b| b == 0));

            ccm_star_decrypt(
                &key,
                &nonce,
                aad,
                &mut payload,
                &mic,
                SecurityLevel::EncMic32,
            )
            .unwrap();
            assert_eq!(payload, orig);

            // Also verify pre-keyed Aes128::ccm_star_* routes through full-frame HW CCM* hook
            // with zero per-block ECB lock acquisitions.
            let mut payload2 = orig;
            let mut mic2 = [0u8; 4];
            aes.ccm_star_encrypt(
                &nonce,
                aad,
                &mut payload2,
                SecurityLevel::EncMic32,
                &mut mic2,
            )
            .unwrap();
            assert_eq!(mic2, mic);
            aes.ccm_star_decrypt(&nonce, aad, &mut payload2, &mic2, SecurityLevel::EncMic32)
                .unwrap();
            assert_eq!(payload2, orig);

            assert!(CCM_STAR_CALLS.load(Ordering::Relaxed) >= ccm_before + 5);
            assert!(SINGLE_CALLS.load(Ordering::Relaxed) >= before_single + 2);
            assert!(BATCH_CALLS.load(Ordering::Relaxed) > before_batch);
            assert!(BATCH_BLOCKS.load(Ordering::Relaxed) >= before_blocks + 2);
        }

        #[test]
        fn zh08_hw_aes_ccm_validates_lengths_and_null_empty_ptrs() {
            let key = [0x42u8; 16];
            let nonce = build_nonce(0x1122_3344_5566_7788, 7, SecurityLevel::EncMic32);
            let cipher = OneshotAes128Enc::new(&key);

            let mut payload = [1u8, 2, 3, 4];
            // Mismatched MIC length (including an invalid 3-byte MIC that would panic the mock
            // FFI if ever reached) must be rejected before calling C FFI.
            let mut wrong_mic = [0u8; 3];
            assert!(!cipher.ccm_star_encrypt_hw(
                &nonce,
                b"aad",
                &mut payload,
                &mut wrong_mic,
                SecurityLevel::EncMic32,
            ));
            assert!(cipher
                .ccm_star_decrypt_hw(
                    &nonce,
                    b"aad",
                    &mut payload,
                    &wrong_mic,
                    SecurityLevel::EncMic32,
                )
                .is_none());
            let mut wrong_mic_8 = [0u8; 8];
            assert!(!cipher.ccm_star_encrypt_hw(
                &nonce,
                b"aad",
                &mut payload,
                &mut wrong_mic_8,
                SecurityLevel::EncMic32,
            ));
            assert!(cipher
                .ccm_star_decrypt_hw(
                    &nonce,
                    b"aad",
                    &mut payload,
                    &wrong_mic_8,
                    SecurityLevel::EncMic32,
                )
                .is_none());

            // Oversized AAD (>= 0xFF00) and payload (> u16::MAX) must be rejected before FFI.
            let big_aad = alloc::vec![0xAAu8; 0xFF00];
            let mut ok_mic = [0u8; 4];
            assert!(!cipher.ccm_star_encrypt_hw(
                &nonce,
                &big_aad,
                &mut payload,
                &mut ok_mic,
                SecurityLevel::EncMic32,
            ));
            assert!(cipher
                .ccm_star_decrypt_hw(
                    &nonce,
                    &big_aad,
                    &mut payload,
                    &ok_mic,
                    SecurityLevel::EncMic32,
                )
                .is_none());

            let mut big_payload = alloc::vec![0x55u8; u16::MAX as usize + 1];
            assert!(!cipher.ccm_star_encrypt_hw(
                &nonce,
                b"aad",
                &mut big_payload,
                &mut ok_mic,
                SecurityLevel::EncMic32,
            ));
            assert!(cipher
                .ccm_star_decrypt_hw(
                    &nonce,
                    b"aad",
                    &mut big_payload,
                    &ok_mic,
                    SecurityLevel::EncMic32,
                )
                .is_none());

            // Empty AAD and empty payload must pass NULL pointers and succeed.
            let null_aad_before = NULL_AAD_CALLS.load(Ordering::Relaxed);
            let null_buf_before = NULL_BUF_CALLS.load(Ordering::Relaxed);
            let mut empty_payload: [u8; 0] = [];
            let mut mic = [0u8; 4];
            assert!(cipher.ccm_star_encrypt_hw(
                &nonce,
                &[],
                &mut empty_payload,
                &mut mic,
                SecurityLevel::EncMic32,
            ));
            assert_eq!(
                cipher.ccm_star_decrypt_hw(
                    &nonce,
                    &[],
                    &mut empty_payload,
                    &mic,
                    SecurityLevel::EncMic32,
                ),
                Some(Ok(()))
            );
            assert!(NULL_AAD_CALLS.load(Ordering::Relaxed) >= null_aad_before + 2);
            assert!(NULL_BUF_CALLS.load(Ordering::Relaxed) >= null_buf_before + 2);
        }
    }
}
