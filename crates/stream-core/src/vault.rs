//! PixelVault: pure-Rust authenticated crypto (SHA-256, HMAC-SHA256, ChaCha20),
//! GF(256) Reed-Solomon RS(255, 223) forward error correction, resilient
//! `TIKTIKV2` PNG carriers, and invisible RGB LSB frame steganography.
//!
//! Zero external dependencies.

use crate::deflate::{gzip_compress, gzip_decompress_with_limit};
use crate::png::{
    decode_png_rgb_with_limit, encode_png_rgb, DecodeLimits, PngError, RgbImage,
    MAX_DECODED_IMAGE_BYTES,
};

pub const VAULT_MAGIC: &[u8; 8] = b"TIKTIKV3";
pub const STEGO_MAGIC: &[u8; 8] = b"STEG0002";
/// Default PBKDF2-HMAC-SHA256 iteration count (OWASP-recommended 600,000 for native;
/// stored in the envelope header so callers can tune for WASM responsiveness).
pub const DEFAULT_PBKDF2_ITERS: u32 = 600_000;
pub const WASM_PBKDF2_ITERS: u32 = 100_000;
const MIN_PBKDF2_ITERS: u32 = 10_000;
const MAX_PBKDF2_ITERS: u32 = 2_000_000;
const RS_NSYM: usize = 32; // corrects up to 16 corrupted bytes per 255-byte block
const RS_DATA_BLOCK: usize = 255 - RS_NSYM; // 223 data bytes
const RS_CODE_BLOCK: usize = 255;
const VAULT_HDR_PLAIN_LEN: usize = 64;
const VAULT_HDR_RS_LEN: usize = VAULT_HDR_PLAIN_LEN + RS_NSYM; // 96 bytes
const STEGO_HDR_LEN: usize = 61; // magic(8)+flags(1)+salt(12)+iters(4)+len(4)+tag(32)

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    Png(PngError),
    BadMagic,
    Truncated,
    UncorrectableCorruption,
    AuthFailed,
    MessageTooLarge { needed_bytes: usize, capacity_bytes: usize },
    InvalidUtf8,
}

impl core::fmt::Display for VaultError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            VaultError::Png(e) => write!(f, "PNG error: {e}"),
            VaultError::BadMagic => write!(f, "missing PixelVault / stego magic"),
            VaultError::Truncated => write!(f, "vault payload truncated"),
            VaultError::UncorrectableCorruption => {
                write!(f, "too many corrupted bytes for Reed-Solomon recovery")
            }
            VaultError::AuthFailed => {
                write!(f, "integrity / passphrase authentication failed")
            }
            VaultError::MessageTooLarge {
                needed_bytes,
                capacity_bytes,
            } => write!(
                f,
                "message needs {needed_bytes} bytes but frame LSB capacity is {capacity_bytes} bytes"
            ),
            VaultError::InvalidUtf8 => write!(f, "extracted message is not valid UTF-8"),
        }
    }
}

impl From<PngError> for VaultError {
    fn from(value: PngError) -> Self {
        VaultError::Png(value)
    }
}

// ---------------------------------------------------------------------------
// SHA-256 & HMAC-SHA256 (FIPS 180-4 / RFC 2104)
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[inline]
fn sha256_compress(h: &mut [u32; 8], chunk: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);

        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
    0x5be0cd19,
];

#[inline]
fn sha256_finalize_32(mut state: [u32; 8], msg32: &[u8; 32]) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(msg32);
    block[32] = 0x80;
    // Total length = 64 (pad block) + 32 (msg32) = 96 bytes = 768 bits.
    block[56..64].copy_from_slice(&(768u64).to_be_bytes());
    sha256_compress(&mut state, &block);
    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = SHA256_IV;
    let bit_len = (data.len() as u64) * 8;
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let block: &[u8; 64] = chunk.try_into().unwrap();
        sha256_compress(&mut h, block);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = sha256(key);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut i_pad = [0x36u8; 64];
    let mut o_pad = [0x5cu8; 64];
    for i in 0..64 {
        i_pad[i] ^= k_block[i];
        o_pad[i] ^= k_block[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&i_pad);
    inner.extend_from_slice(data);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 96];
    outer[..64].copy_from_slice(&o_pad);
    outer[64..96].copy_from_slice(&inner_hash);
    sha256(&outer)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// ---------------------------------------------------------------------------
// ChaCha20 stream cipher (RFC 8439)
// ---------------------------------------------------------------------------

#[inline]
fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
    }

    let mut work = state;
    for _ in 0..10 {
        qr(&mut work, 0, 4, 8, 12);
        qr(&mut work, 1, 5, 9, 13);
        qr(&mut work, 2, 6, 10, 14);
        qr(&mut work, 3, 7, 11, 15);
        qr(&mut work, 0, 5, 10, 15);
        qr(&mut work, 1, 6, 11, 12);
        qr(&mut work, 2, 7, 8, 13);
        qr(&mut work, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let v = work[i].wrapping_add(state[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

pub fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], counter: u32, data: &mut [u8]) {
    let mut ctr = counter;
    for chunk in data.chunks_mut(64) {
        let ks = chacha20_block(key, ctr, nonce);
        for (b, &k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= k;
        }
        ctr = ctr.wrapping_add(1);
    }
}

/// PBKDF2-HMAC-SHA256 (RFC 2898) producing 64 bytes (32B enc_key || 32B mac_key).
/// Uses precomputed HMAC inner/outer SHA-256 midstates for zero-allocation iteration.
pub fn pbkdf2_hmac_sha256_64(passphrase: &[u8], salt: &[u8], iterations: u32) -> ([u8; 32], [u8; 32]) {
    let iters = iterations.max(1);
    let mut k_block = [0u8; 64];
    if passphrase.len() > 64 {
        let kh = sha256(passphrase);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..passphrase.len()].copy_from_slice(passphrase);
    }
    let mut i_pad = [0x36u8; 64];
    let mut o_pad = [0x5cu8; 64];
    for i in 0..64 {
        i_pad[i] ^= k_block[i];
        o_pad[i] ^= k_block[i];
    }
    let mut ipad_state = SHA256_IV;
    sha256_compress(&mut ipad_state, &i_pad);
    let mut opad_state = SHA256_IV;
    sha256_compress(&mut opad_state, &o_pad);

    let derive_block = |block_index: u32| -> [u8; 32] {
        let mut s = Vec::with_capacity(salt.len() + 4);
        s.extend_from_slice(salt);
        s.extend_from_slice(&block_index.to_be_bytes());
        let mut u = hmac_sha256(passphrase, &s);
        let mut acc = u;
        for _ in 1..iters {
            let inner = sha256_finalize_32(ipad_state, &u);
            u = sha256_finalize_32(opad_state, &inner);
            for (a, &b) in acc.iter_mut().zip(u.iter()) {
                *a ^= b;
            }
        }
        acc
    };
    (derive_block(1), derive_block(2))
}

fn derive_keys(passphrase: &str, salt: &[u8; 12], iterations: u32) -> ([u8; 32], [u8; 32]) {
    let mut salted = Vec::with_capacity(28);
    salted.extend_from_slice(b"streamstitch:v3:");
    salted.extend_from_slice(salt);
    pbkdf2_hmac_sha256_64(passphrase.as_bytes(), &salted, iterations)
}

/// Fallback full-payload salt when a caller does not supply OS randomness.
/// Never includes the passphrase (no offline guess oracle) and hashes the
/// entire payload (never truncated to a prefix, preventing two-time pads).
fn full_payload_salt(domain: &[u8], payload: &[u8]) -> [u8; 12] {
    let mut buf = Vec::with_capacity(domain.len() + 8 + payload.len());
    buf.extend_from_slice(domain);
    buf.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    buf.extend_from_slice(payload);
    let h = sha256(&buf);
    let mut salt = [0u8; 12];
    salt.copy_from_slice(&h[..12]);
    salt
}

// ---------------------------------------------------------------------------
// GF(256) Reed-Solomon RS(255, 223) — primitive polynomial 0x11d (alpha = 2)
// ---------------------------------------------------------------------------

struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
}

fn gf_tables() -> GfTables {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x = 1u16;
    for i in 0..255usize {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11d;
        }
    }
    for i in 255..512 {
        exp[i] = exp[i - 255];
    }
    GfTables { exp, log }
}

impl GfTables {
    #[inline]
    fn mul(&self, a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            0
        } else {
            self.exp[usize::from(self.log[a as usize]) + usize::from(self.log[b as usize])]
        }
    }

    #[inline]
    fn div(&self, a: u8, b: u8) -> u8 {
        if a == 0 {
            0
        } else {
            let diff = usize::from(self.log[a as usize]) + 255 - usize::from(self.log[b as usize]);
            self.exp[diff % 255]
        }
    }

    #[inline]
    fn pow(&self, a: u8, power: usize) -> u8 {
        if a == 0 {
            return if power == 0 { 1 } else { 0 };
        }
        self.exp[(usize::from(self.log[a as usize]) * power) % 255]
    }

    #[inline]
    fn inv(&self, a: u8) -> u8 {
        self.exp[255 - usize::from(self.log[a as usize])]
    }

    fn poly_mul(&self, p: &[u8], q: &[u8]) -> Vec<u8> {
        let mut r = vec![0u8; p.len() + q.len() - 1];
        for (i, &pi) in p.iter().enumerate() {
            for (j, &qj) in q.iter().enumerate() {
                r[i + j] ^= self.mul(pi, qj);
            }
        }
        r
    }

    fn poly_eval(&self, poly: &[u8], x: u8) -> u8 {
        let mut y = poly[0];
        for &coeff in &poly[1..] {
            y = self.mul(y, x) ^ coeff;
        }
        y
    }

    fn generator_poly(&self, nsym: usize) -> Vec<u8> {
        let mut g = vec![1u8];
        for i in 0..nsym {
            g = self.poly_mul(&g, &[1, self.pow(2, i)]);
        }
        g
    }
}

/// Encode a single data slice (`len <= 223`) into `len + 32` systematic RS codeword bytes.
pub fn rs_encode_block(data: &[u8]) -> Vec<u8> {
    assert!(data.len() <= RS_DATA_BLOCK);
    let gf = gf_tables();
    let gen = gf.generator_poly(RS_NSYM);
    let mut out = vec![0u8; data.len() + RS_NSYM];
    out[..data.len()].copy_from_slice(data);
    for i in 0..data.len() {
        let coef = out[i];
        if coef != 0 {
            for j in 1..gen.len() {
                out[i + j] ^= gf.mul(gen[j], coef);
            }
        }
    }
    out[..data.len()].copy_from_slice(data);
    out
}

/// Decode and repair a systematic RS codeword (`len = data_len + 32`), returning
/// `(repaired_data, corrected_byte_count)`.
pub fn rs_decode_block(codeword: &[u8]) -> Result<(Vec<u8>, usize), VaultError> {
    if codeword.len() <= RS_NSYM || codeword.len() > RS_CODE_BLOCK {
        return Err(VaultError::Truncated);
    }
    let gf = gf_tables();
    let n = codeword.len();
    let data_len = n - RS_NSYM;

    // 1. Compute syndromes S_i = msg(alpha^i) for i = 0..RS_NSYM
    let mut synd = vec![0u8; RS_NSYM];
    let mut has_err = false;
    for (i, s) in synd.iter_mut().enumerate() {
        let v = gf.poly_eval(codeword, gf.pow(2, i));
        *s = v;
        if v != 0 {
            has_err = true;
        }
    }
    if !has_err {
        return Ok((codeword[..data_len].to_vec(), 0));
    }

    // 2. Berlekamp-Massey for error locator polynomial C(x) (ascending powers)
    let mut err_loc = vec![1u8];
    let mut old_loc = vec![1u8];
    for i in 0..RS_NSYM {
        let mut delta = synd[i];
        for j in 1..err_loc.len() {
            delta ^= gf.mul(err_loc[j], synd[i - j]);
        }
        old_loc.insert(0, 0);
        if delta != 0 {
            if old_loc.len() > err_loc.len() {
                let new_loc: Vec<u8> = old_loc.iter().map(|&c| gf.mul(c, delta)).collect();
                let inv_d = gf.inv(delta);
                old_loc = err_loc.iter().map(|&c| gf.mul(c, inv_d)).collect();
                err_loc = new_loc;
            }
            let len = err_loc.len().max(old_loc.len());
            err_loc.resize(len, 0);
            for j in 0..old_loc.len() {
                err_loc[j] ^= gf.mul(delta, old_loc[j]);
            }
        }
    }

    // Trim trailing zeros in ascending representation
    while err_loc.len() > 1 && *err_loc.last().unwrap() == 0 {
        err_loc.pop();
    }
    let errs = err_loc.len() - 1;
    if errs == 0 || errs * 2 > RS_NSYM {
        return Err(VaultError::UncorrectableCorruption);
    }

    // 3. Chien search: find positions j where err_loc(alpha^(-power)) == 0
    // In poly_eval convention, byte at index pos has power p = (n - 1 - pos), X_k = alpha^p.
    let mut err_pos = Vec::with_capacity(errs);
    for pos in 0..n {
        let power = n - 1 - pos;
        let x_inv = gf.inv(gf.pow(2, power));
        // Evaluate err_loc (ascending: c0 + c1*x + c2*x^2 + ...) at x_inv
        let mut val = 0u8;
        let mut x_pow = 1u8;
        for &c in &err_loc {
            val ^= gf.mul(c, x_pow);
            x_pow = gf.mul(x_pow, x_inv);
        }
        if val == 0 {
            err_pos.push(pos);
        }
    }
    if err_pos.len() != errs {
        return Err(VaultError::UncorrectableCorruption);
    }

    // 4. Forney algorithm: Omega(x) = (S(x) * err_loc(x)) mod x^RS_NSYM (ascending)
    let mut omega = vec![0u8; RS_NSYM];
    for i in 0..RS_NSYM {
        let mut acc = 0u8;
        for j in 0..err_loc.len() {
            if i >= j {
                acc ^= gf.mul(err_loc[j], synd[i - j]);
            }
        }
        omega[i] = acc;
    }

    let mut fixed = codeword.to_vec();
    for &pos in &err_pos {
        let power = n - 1 - pos;
        let x_k = gf.pow(2, power);
        let x_inv = gf.inv(x_k);

        // Evaluate Omega(x_inv) (ascending)
        let mut num = 0u8;
        let mut xp = 1u8;
        for &c in &omega {
            num ^= gf.mul(c, xp);
            xp = gf.mul(xp, x_inv);
        }

        // Formal derivative err_loc'(x_inv) in GF(2^m): odd terms c_{2k+1} * x_inv^{2k}
        let mut den = 0u8;
        let mut xp2 = 1u8;
        let x_inv_sq = gf.mul(x_inv, x_inv);
        let mut idx = 1usize;
        while idx < err_loc.len() {
            den ^= gf.mul(err_loc[idx], xp2);
            xp2 = gf.mul(xp2, x_inv_sq);
            idx += 2;
        }
        if den == 0 {
            return Err(VaultError::UncorrectableCorruption);
        }

        // First consecutive root is alpha^0 = 1, so Forney formula is Y_k = X_k * Omega(X_k^-1) / Lambda'(X_k^-1)
        let mag = gf.mul(x_k, gf.div(num, den));
        fixed[pos] ^= mag;
    }

    // 5. Re-verify all syndromes are zero after correction!
    for i in 0..RS_NSYM {
        if gf.poly_eval(&fixed, gf.pow(2, i)) != 0 {
            return Err(VaultError::UncorrectableCorruption);
        }
    }

    Ok((fixed[..data_len].to_vec(), errs))
}

/// Encode an arbitrary payload with RS(255, 223) + cross-block interleaving.
/// Interleaving spreads contiguous pixel scribbles across independent RS blocks.
pub fn rs_interleaved_encode(payload: &[u8]) -> Vec<u8> {
    let mut blocks: Vec<Vec<u8>> = if payload.is_empty() {
        vec![rs_encode_block(&[0u8; 0])] // won't happen for non-empty envelope
    } else {
        payload.chunks(RS_DATA_BLOCK).map(rs_encode_block).collect()
    };
    let n_blocks = blocks.len();
    let max_len = blocks.iter().map(Vec::len).max().unwrap_or(0);
    // Pad the last block to uniform length for clean rectangular interleaving only via tracking raw len
    let mut out = Vec::with_capacity(n_blocks * max_len);
    for col in 0..max_len {
        for b in &blocks {
            if col < b.len() {
                out.push(b[col]);
            }
        }
    }
    blocks.clear();
    out
}

/// De-interleave and RS-decode a payload whose original uncoded length is `orig_len`.
pub fn rs_interleaved_decode(encoded: &[u8], orig_len: usize) -> Result<(Vec<u8>, usize), VaultError> {
    if orig_len == 0 {
        return Err(VaultError::Truncated);
    }
    let n_blocks = orig_len.div_ceil(RS_DATA_BLOCK);
    let mut block_lens = Vec::with_capacity(n_blocks);
    let mut rem = orig_len;
    for _ in 0..n_blocks {
        let d = rem.min(RS_DATA_BLOCK);
        block_lens.push(d + RS_NSYM);
        rem -= d;
    }
    let expected_enc: usize = block_lens.iter().sum();
    if encoded.len() < expected_enc {
        return Err(VaultError::Truncated);
    }
    let max_len = *block_lens.iter().max().unwrap();
    let mut blocks: Vec<Vec<u8>> = block_lens.iter().map(|&l| Vec::with_capacity(l)).collect();
    let mut cursor = 0usize;
    for col in 0..max_len {
        for (b_idx, &blen) in block_lens.iter().enumerate() {
            if col < blen {
                blocks[b_idx].push(encoded[cursor]);
                cursor += 1;
            }
        }
    }

    let mut decoded = Vec::with_capacity(orig_len);
    let mut total_corrected = 0usize;
    for block in &blocks {
        let (data, corrected) = rs_decode_block(block)?;
        decoded.extend_from_slice(&data);
        total_corrected += corrected;
    }
    Ok((decoded, total_corrected))
}

// ---------------------------------------------------------------------------
// PixelVault v2 Resilient Authenticated Carrier (`TIKTIKV2`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultReport {
    pub payload: Vec<u8>,
    pub bytes_corrected: usize,
    pub encrypted: bool,
    pub sha256_hex: String,
}

/// Pack MPEG-TS (or any bytes) into a Reed-Solomon protected, authenticated
/// (and optionally ChaCha20 + HMAC-SHA256 + PBKDF2 encrypted) `TIKTIKV3` PNG.
///
/// Header (64 bytes, RS-encoded to 96 bytes and **triple-replicated** at the
/// start, middle, and end of the pixel buffer so obliterating any corner still
/// recovers the header cleanly):
///   0..8:   magic `TIKTIKV3`
///   8:      flags (bit 0 = encrypted)
///   9..21:  12-byte random salt/nonce
///   21..25: u32 BE uncoded body length
///   25..57: 32-byte HMAC-SHA256 (encrypted) or SHA-256 (plaintext)
///   57..61: u32 BE PBKDF2 iteration count (0 when unencrypted)
///   61..64: reserved zeros
pub fn pack_vault_v2(data: &[u8], passphrase: &str, width: u32) -> Result<Vec<u8>, VaultError> {
    pack_vault_v2_with_opts(data, passphrase, width, None, DEFAULT_PBKDF2_ITERS)
}

/// Pack `TIKTIKV3` with explicit caller-supplied 12-byte random salt and PBKDF2 iterations.
pub fn pack_vault_v2_with_opts(
    data: &[u8],
    passphrase: &str,
    width: u32,
    salt_opt: Option<[u8; 12]>,
    pbkdf2_iters: u32,
) -> Result<Vec<u8>, VaultError> {
    let mut body = gzip_compress(data);
    let encrypted = !passphrase.is_empty();
    let salt = salt_opt.unwrap_or_else(|| full_payload_salt(b"vault-v3", &body));
    let iters = if encrypted {
        pbkdf2_iters.clamp(MIN_PBKDF2_ITERS, MAX_PBKDF2_ITERS)
    } else {
        0
    };

    let tag = if encrypted {
        let (enc_key, mac_key) = derive_keys(passphrase, &salt, iters);
        chacha20_xor(&enc_key, &salt, 1, &mut body);
        let mut mac_in = Vec::with_capacity(8 + 1 + 12 + 4 + 4 + body.len());
        mac_in.extend_from_slice(VAULT_MAGIC);
        mac_in.push(1);
        mac_in.extend_from_slice(&salt);
        mac_in.extend_from_slice(&iters.to_be_bytes());
        mac_in.extend_from_slice(&(body.len() as u32).to_be_bytes());
        mac_in.extend_from_slice(&body);
        hmac_sha256(&mac_key, &mac_in)
    } else {
        sha256(&body)
    };

    let mut hdr = [0u8; VAULT_HDR_PLAIN_LEN];
    hdr[0..8].copy_from_slice(VAULT_MAGIC);
    hdr[8] = if encrypted { 1 } else { 0 };
    hdr[9..21].copy_from_slice(&salt);
    hdr[21..25].copy_from_slice(&(body.len() as u32).to_be_bytes());
    hdr[25..57].copy_from_slice(&tag);
    hdr[57..61].copy_from_slice(&iters.to_be_bytes());

    let rs_hdr = rs_encode_block(&hdr); // 96 bytes
    let rs_body = rs_interleaved_encode(&body);

    // Layout: [HDR_0 (96)] [BODY_FIRST_HALF] [HDR_1 (96)] [BODY_SECOND_HALF] [HDR_2 (96)]
    let split = rs_body.len() / 2;
    let total = VAULT_HDR_RS_LEN * 3 + rs_body.len();
    let w = width.max(64);
    let row_bytes = (w as usize) * 3;
    let h = total.div_ceil(row_bytes).max(1) as u32;
    let mut pixels = vec![0u8; (w as usize) * (h as usize) * 3];

    let mut pos = 0usize;
    pixels[pos..pos + VAULT_HDR_RS_LEN].copy_from_slice(&rs_hdr);
    pos += VAULT_HDR_RS_LEN;
    pixels[pos..pos + split].copy_from_slice(&rs_body[..split]);
    pos += split;
    pixels[pos..pos + VAULT_HDR_RS_LEN].copy_from_slice(&rs_hdr);
    pos += VAULT_HDR_RS_LEN;
    pixels[pos..pos + (rs_body.len() - split)].copy_from_slice(&rs_body[split..]);
    pos += rs_body.len() - split;
    pixels[pos..pos + VAULT_HDR_RS_LEN].copy_from_slice(&rs_hdr);

    Ok(encode_png_rgb(&RgbImage {
        width: w,
        height: h,
        pixels,
    })?)
}

fn try_decode_vault_header(slice: &[u8]) -> Option<(Vec<u8>, usize)> {
    if slice.len() < VAULT_HDR_RS_LEN {
        return None;
    }
    let (hdr, corr) = rs_decode_block(&slice[..VAULT_HDR_RS_LEN]).ok()?;
    if &hdr[0..8] != VAULT_MAGIC {
        return None;
    }
    Some((hdr, corr))
}

fn rs_encoded_len_for_body(body_len: usize) -> usize {
    let n_blocks = body_len.div_ceil(RS_DATA_BLOCK);
    body_len + n_blocks * RS_NSYM
}

/// Unpack, Reed-Solomon heal, authenticate, and decrypt a `TIKTIKV3` PNG carrier.
/// Refuses plaintext downgrade when a non-empty `passphrase` is provided.
pub fn unpack_vault_v2(png: &[u8], passphrase: &str) -> Result<VaultReport, VaultError> {
    let limits = DecodeLimits::default();
    let img = decode_png_rgb_with_limit(png, limits.max_image_bytes)?;
    if img.pixels.len() < VAULT_HDR_RS_LEN * 3 {
        return Err(VaultError::Truncated);
    }

    // Try HDR_0 at offset 0; if obliterated, check exact geometry windows for HDR_2 and HDR_1.
    let row_bytes = (img.width as usize).saturating_mul(3);
    let mut decoded_hdr = try_decode_vault_header(&img.pixels[..VAULT_HDR_RS_LEN]);
    if decoded_hdr.is_none() {
        let p_len = img.pixels.len();
        let max_pad = row_bytes.min(p_len.saturating_sub(VAULT_HDR_RS_LEN * 3) + 1);
        // Check HDR_2 at total - VAULT_HDR_RS_LEN for pad in 0..max_pad.
        for pad in 0..max_pad {
            let total = p_len - pad;
            let off = total - VAULT_HDR_RS_LEN;
            if let Some((hdr, corr)) = try_decode_vault_header(&img.pixels[off..off + VAULT_HDR_RS_LEN]) {
                let body_len = u32::from_be_bytes(hdr[21..25].try_into().unwrap()) as usize;
                let expected_total = VAULT_HDR_RS_LEN * 3 + rs_encoded_len_for_body(body_len);
                if expected_total == total {
                    decoded_hdr = Some((hdr, corr));
                    break;
                }
            }
        }
        // If both HDR_0 and HDR_2 were damaged, check HDR_1 in the center window.
        if decoded_hdr.is_none() {
            for pad in 0..max_pad {
                let total = p_len - pad;
                let rs_body_len = total - VAULT_HDR_RS_LEN * 3;
                let off = VAULT_HDR_RS_LEN + rs_body_len / 2;
                if let Some((hdr, corr)) = try_decode_vault_header(&img.pixels[off..off + VAULT_HDR_RS_LEN]) {
                    let body_len = u32::from_be_bytes(hdr[21..25].try_into().unwrap()) as usize;
                    let expected_total = VAULT_HDR_RS_LEN * 3 + rs_encoded_len_for_body(body_len);
                    if expected_total == total {
                        decoded_hdr = Some((hdr, corr));
                        break;
                    }
                }
            }
        }
    }
    let (hdr, hdr_corr) = decoded_hdr.ok_or(VaultError::UncorrectableCorruption)?;

    let encrypted = (hdr[8] & 1) != 0;
    // Prevent authentication downgrade: if caller expects encryption/passphrase, reject plaintext!
    if !passphrase.is_empty() && !encrypted {
        return Err(VaultError::AuthFailed);
    }
    if encrypted && passphrase.is_empty() {
        return Err(VaultError::AuthFailed);
    }

    let mut salt = [0u8; 12];
    salt.copy_from_slice(&hdr[9..21]);
    let body_len = u32::from_be_bytes(hdr[21..25].try_into().unwrap()) as usize;
    if body_len == 0 || body_len > limits.max_payload_bytes {
        return Err(VaultError::Truncated);
    }
    let expected_tag = &hdr[25..57];
    let iters = u32::from_be_bytes(hdr[57..61].try_into().unwrap());
    if encrypted && !(MIN_PBKDF2_ITERS..=MAX_PBKDF2_ITERS).contains(&iters) {
        return Err(VaultError::AuthFailed);
    }

    let rs_body_len = rs_encoded_len_for_body(body_len);
    let total_needed = VAULT_HDR_RS_LEN
        .checked_mul(3)
        .and_then(|v| v.checked_add(rs_body_len))
        .ok_or(VaultError::Truncated)?;
    if img.pixels.len() < total_needed {
        return Err(VaultError::Truncated);
    }
    let split = rs_body_len / 2;
    let second_len = rs_body_len - split;
    let mut rs_body = Vec::with_capacity(rs_body_len);
    rs_body.extend_from_slice(&img.pixels[VAULT_HDR_RS_LEN..VAULT_HDR_RS_LEN + split]);
    let second_start = VAULT_HDR_RS_LEN * 2 + split;
    rs_body.extend_from_slice(&img.pixels[second_start..second_start + second_len]);

    let (mut body, body_corr) = rs_interleaved_decode(&rs_body, body_len)?;

    if encrypted {
        let (enc_key, mac_key) = derive_keys(passphrase, &salt, iters);
        let mut mac_in = Vec::with_capacity(8 + 1 + 12 + 4 + 4 + body.len());
        mac_in.extend_from_slice(VAULT_MAGIC);
        mac_in.push(1);
        mac_in.extend_from_slice(&salt);
        mac_in.extend_from_slice(&iters.to_be_bytes());
        mac_in.extend_from_slice(&(body.len() as u32).to_be_bytes());
        mac_in.extend_from_slice(&body);
        let actual_tag = hmac_sha256(&mac_key, &mac_in);
        if !ct_eq(&actual_tag, expected_tag) {
            return Err(VaultError::AuthFailed);
        }
        chacha20_xor(&enc_key, &salt, 1, &mut body);
    } else {
        let actual_hash = sha256(&body);
        if !ct_eq(&actual_hash, expected_tag) {
            return Err(VaultError::AuthFailed);
        }
    }

    let plain = gzip_decompress_with_limit(&body, limits.max_segment_bytes)
        .map_err(|e| VaultError::Png(PngError::Inflate(e)))?;
    let digest = sha256(&plain);

    Ok(VaultReport {
        payload: plain,
        bytes_corrected: hdr_corr + body_corr,
        encrypted,
        sha256_hex: hex_encode(&digest),
    })
}

// ---------------------------------------------------------------------------
// Invisible RGB LSB Frame Steganography (`STEG0001`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StegoReport {
    pub message: String,
    pub encrypted: bool,
    pub authenticated: bool,
    pub bytes_hidden: usize,
    pub capacity_bytes: usize,
}

fn embed_lsb_bits(pixels: &mut [u8], payload: &[u8]) -> Result<(), VaultError> {
    let needed_bits = payload.len() * 8;
    if needed_bits > pixels.len() {
        return Err(VaultError::MessageTooLarge {
            needed_bytes: payload.len(),
            capacity_bytes: pixels.len() / 8,
        });
    }
    for (byte_idx, &b) in payload.iter().enumerate() {
        for bit in 0..8 {
            let p_idx = byte_idx * 8 + bit;
            let bit_val = (b >> (7 - bit)) & 1;
            pixels[p_idx] = (pixels[p_idx] & 0xfe) | bit_val;
        }
    }
    Ok(())
}

fn extract_lsb_bytes(pixels: &[u8], start_byte: usize, count: usize) -> Option<Vec<u8>> {
    let end_byte = start_byte.checked_add(count)?;
    let end_bit = end_byte.checked_mul(8)?;
    if end_bit > pixels.len() {
        return None;
    }
    let mut out = vec![0u8; count];
    for (i, slot) in out.iter_mut().enumerate() {
        let mut b = 0u8;
        let base = (start_byte + i) * 8;
        for bit in 0..8 {
            b = (b << 1) | (pixels[base + bit] & 1);
        }
        *slot = b;
    }
    Some(out)
}

/// Hide a secret text message (optionally encrypted + HMAC-authenticated with
/// `passphrase`) invisibly in the Least Significant Bits (1 bit/channel) of
/// an 8-bit RGB PNG image. Visually indistinguishable to the human eye.
pub fn stego_embed_png(
    cover_png: &[u8],
    message: &str,
    passphrase: &str,
) -> Result<Vec<u8>, VaultError> {
    stego_embed_png_with_opts(cover_png, message, passphrase, None, DEFAULT_PBKDF2_ITERS)
}

/// Hide a secret text message with explicit caller-supplied salt and PBKDF2 iterations.
pub fn stego_embed_png_with_opts(
    cover_png: &[u8],
    message: &str,
    passphrase: &str,
    salt_opt: Option<[u8; 12]>,
    pbkdf2_iters: u32,
) -> Result<Vec<u8>, VaultError> {
    let mut img = decode_png_rgb_with_limit(cover_png, MAX_DECODED_IMAGE_BYTES)?;
    let mut msg_bytes = message.as_bytes().to_vec();
    let encrypted = !passphrase.is_empty();
    let salt = salt_opt.unwrap_or_else(|| full_payload_salt(b"stego-v2", &msg_bytes));
    let iters = if encrypted {
        pbkdf2_iters.clamp(MIN_PBKDF2_ITERS, MAX_PBKDF2_ITERS)
    } else {
        0
    };

    let tag = if encrypted {
        let (enc_key, mac_key) = derive_keys(passphrase, &salt, iters);
        chacha20_xor(&enc_key, &salt, 1, &mut msg_bytes);
        let mut mac_in = Vec::with_capacity(8 + 1 + 12 + 4 + 4 + msg_bytes.len());
        mac_in.extend_from_slice(STEGO_MAGIC);
        mac_in.push(1);
        mac_in.extend_from_slice(&salt);
        mac_in.extend_from_slice(&iters.to_be_bytes());
        mac_in.extend_from_slice(&(msg_bytes.len() as u32).to_be_bytes());
        mac_in.extend_from_slice(&msg_bytes);
        hmac_sha256(&mac_key, &mac_in)
    } else {
        sha256(&msg_bytes)
    };

    // Envelope: magic(8) + flags(1) + salt(12) + iters(4) + len(4) + tag(32) + body
    let mut env = Vec::with_capacity(STEGO_HDR_LEN + msg_bytes.len());
    env.extend_from_slice(STEGO_MAGIC);
    env.push(if encrypted { 1 } else { 0 });
    env.extend_from_slice(&salt);
    env.extend_from_slice(&iters.to_be_bytes());
    env.extend_from_slice(&(msg_bytes.len() as u32).to_be_bytes());
    env.extend_from_slice(&tag);
    env.extend_from_slice(&msg_bytes);

    embed_lsb_bits(&mut img.pixels, &env)?;
    Ok(encode_png_rgb(&img)?)
}

/// Extract and verify an invisible `STEG0002` LSB message from an 8-bit RGB PNG.
/// Refuses plaintext downgrade when `passphrase` is provided; `authenticated` is
/// `true` only when cryptographically verified via HMAC-SHA256.
pub fn stego_extract_png(stego_png: &[u8], passphrase: &str) -> Result<StegoReport, VaultError> {
    let img = decode_png_rgb_with_limit(stego_png, MAX_DECODED_IMAGE_BYTES)?;
    let capacity_bytes = img.pixels.len() / 8;
    let hdr = extract_lsb_bytes(&img.pixels, 0, STEGO_HDR_LEN).ok_or(VaultError::Truncated)?;
    if &hdr[0..8] != STEGO_MAGIC {
        return Err(VaultError::BadMagic);
    }
    let encrypted = (hdr[8] & 1) != 0;
    if !passphrase.is_empty() && !encrypted {
        return Err(VaultError::AuthFailed);
    }
    if encrypted && passphrase.is_empty() {
        return Err(VaultError::AuthFailed);
    }

    let mut salt = [0u8; 12];
    salt.copy_from_slice(&hdr[9..21]);
    let iters = u32::from_be_bytes(hdr[21..25].try_into().unwrap());
    if encrypted && !(MIN_PBKDF2_ITERS..=MAX_PBKDF2_ITERS).contains(&iters) {
        return Err(VaultError::AuthFailed);
    }
    let msg_len = u32::from_be_bytes(hdr[25..29].try_into().unwrap()) as usize;
    if msg_len > capacity_bytes.saturating_sub(STEGO_HDR_LEN) {
        return Err(VaultError::Truncated);
    }
    let expected_tag = &hdr[29..61];

    let mut body = extract_lsb_bytes(&img.pixels, STEGO_HDR_LEN, msg_len)
        .ok_or(VaultError::Truncated)?;
    if encrypted {
        let (enc_key, mac_key) = derive_keys(passphrase, &salt, iters);
        let mut mac_in = Vec::with_capacity(8 + 1 + 12 + 4 + 4 + body.len());
        mac_in.extend_from_slice(STEGO_MAGIC);
        mac_in.push(1);
        mac_in.extend_from_slice(&salt);
        mac_in.extend_from_slice(&iters.to_be_bytes());
        mac_in.extend_from_slice(&(body.len() as u32).to_be_bytes());
        mac_in.extend_from_slice(&body);
        let actual_tag = hmac_sha256(&mac_key, &mac_in);
        if !ct_eq(&actual_tag, expected_tag) {
            return Err(VaultError::AuthFailed);
        }
        chacha20_xor(&enc_key, &salt, 1, &mut body);
    } else {
        let actual_hash = sha256(&body);
        if !ct_eq(&actual_hash, expected_tag) {
            return Err(VaultError::AuthFailed);
        }
    }

    let message = String::from_utf8(body).map_err(|_| VaultError::InvalidUtf8)?;
    Ok(StegoReport {
        bytes_hidden: message.len(),
        capacity_bytes,
        message,
        encrypted,
        authenticated: encrypted,
    })
}

/// Build an amplified (`×255`) pixel-difference RGB PNG between two same-size PNGs
/// so invisible LSB edits light up visually for demonstrations.
pub fn stego_diff_png(orig_png: &[u8], stego_png: &[u8]) -> Result<Vec<u8>, VaultError> {
    let a = decode_png_rgb_with_limit(orig_png, MAX_DECODED_IMAGE_BYTES)?;
    let b = decode_png_rgb_with_limit(stego_png, MAX_DECODED_IMAGE_BYTES)?;
    if a.width != b.width || a.height != b.height || a.pixels.len() != b.pixels.len() {
        return Err(VaultError::Truncated);
    }
    let diff: Vec<u8> = a
        .pixels
        .iter()
        .zip(b.pixels.iter())
        .map(|(&x, &y)| if x == y { 0 } else { 255 })
        .collect();
    Ok(encode_png_rgb(&RgbImage {
        width: a.width,
        height: a.height,
        pixels: diff,
    })?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_and_hmac_match_standard_vectors() {
        // NIST SHA-256("abc")
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // RFC 4231 Test Case 2: HMAC-SHA256("Jefe", "what do ya want for nothing?")
        assert_eq!(
            hex_encode(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // PBKDF2-HMAC-SHA256 standard vector: ("password", "salt", c=2) -> first 32B
        let (dk1, _) = pbkdf2_hmac_sha256_64(b"password", b"salt", 2);
        assert_eq!(
            hex_encode(&dk1),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
    }

    #[test]
    fn chacha20_matches_rfc8439_vector() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 12] = [0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00];
        let block = chacha20_block(&key, 1, &nonce);
        // First 4 bytes of RFC 8439 §2.3.2 keystream block: 10 f1 e7 e4
        assert_eq!(&block[0..4], &[0x10, 0xf1, 0xe7, 0xe4]);
    }

    #[test]
    fn reed_solomon_corrects_up_to_16_corrupted_bytes_per_block() {
        let data: Vec<u8> = (0..223u8).map(|i| i.wrapping_mul(37).wrapping_add(11)).collect();
        let mut cw = rs_encode_block(&data);
        // Corrupt 16 distinct bytes (maximum theoretical capacity for 32 parity bytes!)
        for k in 0..16 {
            cw[k * 15] ^= 0xa5 ^ (k as u8);
        }
        let (repaired, corrected) = rs_decode_block(&cw).unwrap();
        assert_eq!(corrected, 16);
        assert_eq!(repaired, data);

        // 17 errors must be rejected cleanly (never silently return garbage).
        cw[250] ^= 0x55;
        assert_eq!(rs_decode_block(&cw), Err(VaultError::UncorrectableCorruption));
    }

    #[test]
    fn vault_v2_survives_pixel_scribble_and_obliterated_top_left_header() {
        let ts: Vec<u8> = (0..188 * 16).map(|i| ((i * 29 + 7) & 0xff) as u8).collect();
        // Use 10_000 iterations in unit test for fast execution while exercising real PBKDF2.
        let png = pack_vault_v2_with_opts(
            &ts,
            "secret-broadcast-key",
            120,
            Some([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]),
            10_000,
        )
        .unwrap();

        let mut img = decode_png_rgb_with_limit(&png, MAX_DECODED_IMAGE_BYTES).unwrap();
        // Completely obliterate the entire first 96-byte header copy (top-left)!
        for b in &mut img.pixels[0..96] {
            *b ^= 0xff;
        }
        // Also scribble a contiguous 120-byte stripe across the body!
        let mid = img.pixels.len() / 3;
        for b in &mut img.pixels[mid..mid + 120] {
            *b ^= 0xff;
        }
        let damaged_png = encode_png_rgb(&img).unwrap();

        assert_eq!(
            unpack_vault_v2(&damaged_png, "wrong-key"),
            Err(VaultError::AuthFailed)
        );
        let report = unpack_vault_v2(&damaged_png, "secret-broadcast-key").unwrap();
        assert_eq!(report.payload, ts);
        assert!(report.encrypted);
        assert!(report.bytes_corrected >= 120);

        // Auth downgrade rejected: plaintext vault must fail when passphrase is supplied!
        let plain_png = pack_vault_v2_with_opts(&ts, "", 120, None, 0).unwrap();
        assert_eq!(
            unpack_vault_v2(&plain_png, "expected-key"),
            Err(VaultError::AuthFailed)
        );
    }

    #[test]
    fn lsb_stego_hides_extracts_blocks_downgrade_and_crafted_len() {
        let mut pixels = Vec::with_capacity(64 * 64 * 3);
        for y in 0..64u8 {
            for x in 0..64u8 {
                pixels.push(x * 4);
                pixels.push(y * 4);
                pixels.push(((x as u16 + y as u16) * 2) as u8);
            }
        }
        let cover = encode_png_rgb(&RgbImage {
            width: 64,
            height: 64,
            pixels: pixels.clone(),
        })
        .unwrap();

        let secret = "Streamstitch provenance: authentic 25fps capture, 0 splices detected.";
        let stego = stego_embed_png_with_opts(
            &cover,
            secret,
            "frame-key-42",
            Some([9; 12]),
            10_000,
        )
        .unwrap();

        let stego_img = decode_png_rgb_with_limit(&stego, MAX_DECODED_IMAGE_BYTES).unwrap();
        for (&a, &b) in pixels.iter().zip(stego_img.pixels.iter()) {
            assert!(a.abs_diff(b) <= 1);
        }
        assert_eq!(
            stego_extract_png(&stego, "wrong-key"),
            Err(VaultError::AuthFailed)
        );

        let rep = stego_extract_png(&stego, "frame-key-42").unwrap();
        assert_eq!(rep.message, secret);
        assert!(rep.encrypted);
        assert!(rep.authenticated);

        // Plaintext stego: authenticated must be false, and supplying a passphrase must reject!
        let plain_stego = stego_embed_png_with_opts(&cover, secret, "", None, 0).unwrap();
        let plain_rep = stego_extract_png(&plain_stego, "").unwrap();
        assert!(!plain_rep.authenticated);
        assert_eq!(
            stego_extract_png(&plain_stego, "expected-key"),
            Err(VaultError::AuthFailed)
        );

        // Crafted msg_len = 0xFFFFFFFF must return Err(Truncated), NEVER overflow/panic!
        let mut crafted_pixels = pixels.clone();
        let mut bad_hdr = [0u8; STEGO_HDR_LEN];
        bad_hdr[0..8].copy_from_slice(STEGO_MAGIC);
        bad_hdr[25..29].copy_from_slice(&0xffff_ffffu32.to_be_bytes());
        embed_lsb_bits(&mut crafted_pixels, &bad_hdr).unwrap();
        let crafted_png = encode_png_rgb(&RgbImage {
            width: 64,
            height: 64,
            pixels: crafted_pixels,
        })
        .unwrap();
        assert_eq!(stego_extract_png(&crafted_png, ""), Err(VaultError::Truncated));

        let diff = stego_diff_png(&cover, &stego).unwrap();
        let diff_img = decode_png_rgb_with_limit(&diff, MAX_DECODED_IMAGE_BYTES).unwrap();
        assert!(diff_img.pixels.iter().any(|&v| v == 255));
    }
}
