// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Hardware-accelerated AArch64 NEON + HW CRC32C primitives for `lmkd`.
//!
//! - 16-byte NEON `vceqq_u8` + `vshrn_n_u16` byte search for `/proc/meminfo`, `/proc/vmstat`,
//!   and `/proc/<pid>/*` parsing during memory-pressure storms.
//! - Zero-allocation fast ASCII integer parsing (`parse_u64_ascii`).
//! - ARMv8.1+ HW CRC32C (`yasvara_hw::simd::crc32c_hw` / `__crc32cd`) + `Crc32cBuildHasher`
//!   for O(1) `pid -> ProcEntry` lookups.

use std::hash::{BuildHasher, Hasher};

#[inline]
pub fn find_byte_scalar(haystack: &[u8], needle: u8) -> Option<usize> {
    haystack.iter().position(|&b| b == needle)
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline]
unsafe fn find_byte_neon_impl(haystack: &[u8], needle: u8) -> Option<usize> {
    use core::arch::aarch64::*;
    let len = haystack.len();
    let ptr = haystack.as_ptr();
    let vneedle = vdupq_n_u8(needle);
    let mut i = 0usize;

    while i + 16 <= len {
        let v = vld1q_u8(ptr.add(i));
        let cmp = vceqq_u8(v, vneedle);
        let narrowed = vshrn_n_u16(vreinterpretq_u16_u8(cmp), 4);
        let mask: u64 = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
        if mask != 0 {
            return Some(i + (mask.trailing_zeros() as usize >> 2));
        }
        i += 16;
    }

    while i < len {
        if *ptr.add(i) == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Finds the first occurrence of `needle` in `haystack` using 16-byte AArch64 NEON.
#[inline]
pub fn find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    unsafe {
        find_byte_neon_impl(haystack, needle)
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        find_byte_scalar(haystack, needle)
    }
}

/// Fast zero-allocation ASCII unsigned decimal integer parser.
/// Skips leading spaces/tabs and parses consecutive `'0'..='9'` digits.
#[inline]
pub fn parse_u64_ascii(bytes: &[u8]) -> Option<u64> {
    let mut i = 0usize;
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    if i >= bytes.len() || !bytes[i].is_ascii_digit() {
        return None;
    }
    let mut val = 0u64;
    while i < bytes.len() {
        let d = bytes[i].wrapping_sub(b'0');
        if d > 9 {
            break;
        }
        val = val.wrapping_mul(10).wrapping_add(d as u64);
        i += 1;
    }
    Some(val)
}

// ---------------------------------------------------------------------------
// Hardware CRC32C (Castagnoli) + Fast `HashMap` Hasher
// ---------------------------------------------------------------------------

const CRC32C_POLY: u32 = 0x82F6_3B78;

const fn make_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = make_crc32c_table();

#[inline]
pub fn crc32c_scalar(seed: u32, data: &[u8]) -> u32 {
    let mut crc = !seed;
    for &b in data {
        crc = (crc >> 8) ^ CRC32C_TABLE[((crc as u8) ^ b) as usize];
    }
    !crc
}

#[inline]
pub fn crc32c(seed: u32, data: &[u8]) -> u32 {
    #[cfg(feature = "yasvara_hw")]
    {
        yasvara_hw::simd::crc32c_hw(seed, data)
    }
    #[cfg(not(feature = "yasvara_hw"))]
    {
        #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
        unsafe {
            use core::arch::aarch64::*;
            let mut crc = !seed;
            let mut ptr = data.as_ptr();
            let mut rem = data.len();
            while rem >= 8 {
                let v = core::ptr::read_unaligned(ptr as *const u64);
                crc = __crc32cd(crc, v);
                ptr = ptr.add(8);
                rem -= 8;
            }
            if rem >= 4 {
                let v = core::ptr::read_unaligned(ptr as *const u32);
                crc = __crc32cw(crc, v);
                ptr = ptr.add(4);
                rem -= 4;
            }
            if rem >= 2 {
                let v = core::ptr::read_unaligned(ptr as *const u16);
                crc = __crc32ch(crc, v);
                ptr = ptr.add(2);
                rem -= 2;
            }
            if rem == 1 {
                crc = __crc32cb(crc, *ptr);
            }
            !crc
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
        {
            crc32c_scalar(seed, data)
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Crc32cHasher {
    lo: u32,
    hi: u32,
}

impl Default for Crc32cHasher {
    #[inline]
    fn default() -> Self {
        Self {
            lo: 0x9E37_79B9,
            hi: 0x85EB_CA6B,
        }
    }
}

impl Hasher for Crc32cHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.lo = crc32c(self.lo, bytes);
        self.hi = crc32c(self.hi ^ (bytes.len() as u32), bytes);
    }

    #[inline]
    fn write_i32(&mut self, i: i32) {
        self.lo = crc32c(self.lo, &i.to_ne_bytes());
        self.hi = self.hi.wrapping_mul(0x27D4_EB2D) ^ (i as u32);
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.lo = crc32c(self.lo, &i.to_ne_bytes());
        self.hi = self.hi.wrapping_mul(0x27D4_EB2D) ^ i;
    }

    #[inline]
    fn finish(&self) -> u64 {
        ((self.hi as u64) << 32) | (self.lo as u64)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Crc32cBuildHasher;

impl BuildHasher for Crc32cBuildHasher {
    type Hasher = Crc32cHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        Crc32cHasher::default()
    }
}
