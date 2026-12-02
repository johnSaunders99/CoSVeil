//! The vault's private crypto boundary. IETF ChaCha20-Poly1305 (RFC 8439),
//! PBKDF2-HMAC-SHA256 (RFC 8018), and OS entropy. No configurable cipher
//! modes, nonce truncation, unauthenticated decrypt API, or RNG fallback.

use crate::types::{CosveilError, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::io;
use std::sync::atomic::{compiler_fence, Ordering};

pub(crate) const ITERATIONS: u32 = 200_000;

fn wipe<T: Copy + Default>(words: &mut [T]) {
    for word in words {
        // SAFETY: each pointer denotes one exclusively borrowed scalar.
        unsafe { std::ptr::write_volatile(word, T::default()) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Owned secret byte buffers have no Debug/Display/Clone. Wipe even on errors.
/// This cannot erase the caller's environment, an OS swap file, or registers.
pub(crate) struct Secret<T: AsMut<[u8]>>(pub(crate) T);

impl<T: AsMut<[u8]>> Drop for Secret<T> {
    fn drop(&mut self) {
        wipe(self.0.as_mut());
    }
}

#[cfg(windows)]
pub(crate) fn random(bytes: &mut [u8]) -> io::Result<()> {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            algorithm: *mut std::ffi::c_void,
            out: *mut u8,
            len: u32,
            flags: u32,
        ) -> i32;
    }
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 2;
    for chunk in bytes.chunks_mut(u32::MAX as usize) {
        // SAFETY: the system-preferred RNG takes a null algorithm handle and
        // writes at most len bytes to this live, exclusively borrowed slice.
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status < 0 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("BCryptGenRandom failed (NTSTATUS {:#x})", status),
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn random(bytes: &mut [u8]) -> io::Result<()> {
    use std::io::Read;
    loop {
        match std::fs::File::open("/dev/urandom") {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            // read_exact retries interrupted and short reads and rejects EOF.
            file => return file?.read_exact(bytes),
        }
    }
}

#[cfg(not(any(windows, unix)))]
pub(crate) fn random(_: &mut [u8]) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "no OS randomness provider on this platform",
    ))
}

/// T_i = U_1 xor ... xor U_c. The block number is big-endian (unlike
/// ChaCha's counters). Clone the pre-keyed HMAC state, not the passphrase.
fn pbkdf2(passphrase: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) -> Result<()> {
    if iterations == 0 || out.is_empty() || (out.len() - 1) / 32 >= u32::MAX as usize {
        return Err(CosveilError::Vault("invalid PBKDF2 parameters".into()));
    }
    let mac = Hmac::<Sha256>::new_from_slice(passphrase).expect("HMAC permits any key length");
    for (i, dst) in out.chunks_mut(32).enumerate() {
        let first = mac
            .clone()
            .chain_update(salt)
            .chain_update(((i + 1) as u32).to_be_bytes());
        let mut u = Secret(first.finalize().into_bytes());
        dst.copy_from_slice(&u.0[..dst.len()]);
        for _ in 1..iterations {
            u.0 = mac.clone().chain_update(&u.0).finalize().into_bytes();
            for (d, b) in dst.iter_mut().zip(u.0.iter()) {
                *d ^= *b;
            }
        }
    }
    Ok(())
}

pub(crate) fn derive_key(passphrase: &[u8], salt: &[u8; 16], key: &mut [u8; 32]) -> Result<()> {
    pbkdf2(passphrase, salt, ITERATIONS, key)
}

fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn chacha_block(key: &[u8; 32], nonce: &[u8; 12], counter: u32, out: &mut [u8; 64]) {
    let mut input = [0u32; 16];
    input[..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    for (word, bytes) in input[4..12].iter_mut().zip(key.chunks_exact(4)) {
        *word = u32::from_le_bytes(bytes.try_into().unwrap());
    }
    input[12] = counter;
    for (word, bytes) in input[13..].iter_mut().zip(nonce.chunks_exact(4)) {
        *word = u32::from_le_bytes(bytes.try_into().unwrap());
    }
    let mut s = input;
    for _ in 0..10 {
        quarter(&mut s, 0, 4, 8, 12);
        quarter(&mut s, 1, 5, 9, 13);
        quarter(&mut s, 2, 6, 10, 14);
        quarter(&mut s, 3, 7, 11, 15);
        quarter(&mut s, 0, 5, 10, 15);
        quarter(&mut s, 1, 6, 11, 12);
        quarter(&mut s, 2, 7, 8, 13);
        quarter(&mut s, 3, 4, 9, 14);
    }
    for (i, bytes) in out.chunks_exact_mut(4).enumerate() {
        bytes.copy_from_slice(&s[i].wrapping_add(input[i]).to_le_bytes());
    }
    wipe(&mut s);
    wipe(&mut input);
}

fn xor_stream(key: &[u8; 32], nonce: &[u8; 12], data: &mut [u8]) -> Result<()> {
    // Counter zero is reserved for the one-time authenticator key.
    if data.len() as u64 > u64::from(u32::MAX) * 64 {
        return Err(CosveilError::Vault(
            "vault exceeds the ChaCha20 block counter limit".into(),
        ));
    }
    let mut block = Secret([0u8; 64]);
    for (i, chunk) in data.chunks_mut(64).enumerate() {
        chacha_block(key, nonce, i as u32 + 1, &mut block.0);
        for (b, k) in chunk.iter_mut().zip(block.0.iter()) {
            *b ^= *k;
        }
    }
    Ok(())
}

const MASK: u64 = (1 << 26) - 1;

fn limbs(n: u128) -> [u64; 5] {
    let mut v = [0; 5];
    for (i, x) in v.iter_mut().enumerate() {
        *x = (n >> (26 * i)) as u64 & MASK;
    }
    v
}

/// Base 2^26: B^5 = 2^130 = 5 mod p. Multiplication, carry propagation and
/// conditional reduction have a fixed schedule. No secret indexes or division.
struct Poly1305 {
    r: [u64; 5],
    h: [u64; 5],
    pad: u128,
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let r = u128::from_le_bytes(key[..16].try_into().unwrap())
            & 0x0fff_fffc_0fff_fffc_0fff_fffc_0fff_ffff;
        Self {
            r: limbs(r),
            h: [0; 5],
            pad: u128::from_le_bytes(key[16..].try_into().unwrap()),
        }
    }

    fn block(&mut self, bytes: &[u8; 16], high_bit: u64) {
        let mut m = limbs(u128::from_le_bytes(*bytes));
        m[4] += high_bit; // the appended 1 at bit 128 for a full 16-byte block
        for (h, n) in self.h.iter_mut().zip(&m) {
            *h += *n;
        }
        // h_i < 2^28 after adding the block; r_j < 2^26. Even with
        // all five products multiplied by 5, each sum stays below 2^59.
        let mut d = [0u64; 5];
        for i in 0..5 {
            for j in 0..5 {
                let k = i + j;
                d[k % 5] += self.h[i] * self.r[j] * if k >= 5 { 5 } else { 1 };
            }
        }
        for i in 0..4 {
            d[i + 1] += d[i] >> 26;
            self.h[i] = d[i] & MASK;
        }
        self.h[4] = d[4] & MASK;
        self.h[0] += 5 * (d[4] >> 26);
        self.h[1] += self.h[0] >> 26;
        self.h[0] &= MASK;
        wipe(&mut d);
    }

    /// RFC 8439 pads each AEAD field to a whole block. For a standalone
    /// Poly1305 short block, the 1 instead follows the last actual byte.
    fn field(&mut self, bytes: &[u8], pad16: bool) {
        let mut chunks = bytes.chunks_exact(16);
        for full in &mut chunks {
            self.block(full.try_into().unwrap(), 1 << 24);
        }
        let tail = chunks.remainder();
        if !tail.is_empty() {
            let mut last = [0u8; 16];
            last[..tail.len()].copy_from_slice(tail);
            if !pad16 {
                last[tail.len()] = 1;
            }
            self.block(&last, if pad16 { 1 << 24 } else { 0 });
        }
    }

    fn finish(mut self) -> [u8; 16] {
        let h = &mut self.h;
        for i in 1..4 {
            h[i + 1] += h[i] >> 26;
            h[i] &= MASK;
        }
        h[0] += 5 * (h[4] >> 26);
        h[4] &= MASK;
        h[1] += h[0] >> 26;
        h[0] &= MASK;

        // h >= p iff adding 5 carries out of bit 129. Select h-p without
        // branching, then retain just the low 128 bits for addition of s.
        let mut reduced = [0u64; 5];
        let mut carry = 5;
        for i in 0..5 {
            let sum = h[i] + carry;
            reduced[i] = sum & MASK;
            carry = sum >> 26;
        }
        let select = 0u64.wrapping_sub(carry);
        let mut low = 0u128;
        for i in 0..5 {
            let v = (h[i] & !select) | (reduced[i] & select);
            low |= u128::from(v) << (26 * i);
        }
        wipe(&mut reduced);
        low.wrapping_add(self.pad).to_le_bytes()
    }
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        wipe(&mut self.r);
        wipe(&mut self.h);
        wipe(std::slice::from_mut(&mut self.pad));
    }
}

fn aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut first = Secret([0u8; 64]);
    chacha_block(key, nonce, 0, &mut first.0);
    let mut mac = Poly1305::new(first.0[..32].try_into().unwrap());
    mac.field(aad, true);
    mac.field(ciphertext, true);
    let mut lengths = [0; 16];
    lengths[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lengths[8..].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac.block(&lengths, 1 << 24);
    mac.finish()
}

fn tags_equal(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        // SAFETY: diff is initialized and live. The volatile accumulator
        // forces all 16 steps even in an optimized build (no early memcmp).
        diff = unsafe { std::ptr::read_volatile(&diff) } | (a[i] ^ b[i]);
    }
    diff == 0
}

pub(crate) fn seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
) -> Result<[u8; 16]> {
    xor_stream(key, nonce, data)?;
    Ok(aead_tag(key, nonce, aad, data))
}

/// Authentication failure leaves the ciphertext buffer unchanged.
pub(crate) fn open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8; 16],
) -> Result<()> {
    if !tags_equal(&aead_tag(key, nonce, aad, data), tag) {
        return Err(CosveilError::Vault(
            "authentication failed: incorrect passphrase or modified vault".into(),
        ));
    }
    xor_stream(key, nonce, data)
}

#[cfg(test)]
#[path = "../tests/support/stress_aead.rs"]
mod stress_aead;

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes<const N: usize>(s: &str) -> [u8; N] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    #[test]
    fn secret_drop_wipes_the_borrowed_backing_bytes() {
        let mut backing = [0xa5; 32];
        drop(Secret(&mut backing[..]));
        assert_eq!(backing, [0; 32]);
    }

    #[test]
    fn rfc8439_2_3_2_chacha20_block() {
        let key = bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let mut out = [0u8; 64];
        chacha_block(&key, &bytes("000000090000004a00000000"), 1, &mut out);
        assert_eq!(
            out,
            bytes(concat!(
                "10f1e7e4d13b5915500fdd1fa32071c4",
                "c7d1f4c733c068030422aa9ac3d46c4e",
                "d2826446079faa0914c2d705d98b02a2",
                "b5129cd1de164eb9cbd083e8a2503c4e"
            ))
        );
    }

    fn poly(key: [u8; 32], data: &[u8]) -> [u8; 16] {
        let mut mac = Poly1305::new(&key);
        mac.field(data, false);
        mac.finish()
    }

    #[test]
    fn rfc8439_2_5_2_poly1305_mac() {
        let key = bytes("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        assert_eq!(
            poly(key, b"Cryptographic Forum Research Group"),
            bytes("a8061dc1305136c6c22b8baf0c0127a9")
        );
    }

    #[test]
    fn rfc8439_appendix_a3_poly1305_reduction_boundaries() {
        // A.3 #7-10: carry into a full limb, exactly p, p-1, 131-bit intermediate.
        let mut key = [0; 32];
        key[0] = 1;
        let mut data = vec![0xff; 48];
        data[16] = 0xf0;
        data[32..].fill(0);
        data[32] = 0x11;
        assert_eq!(poly(key, &data), 5u128.to_le_bytes());
        data[16] = 0xfb;
        data[17..32].fill(0xfe);
        data[32..].fill(1);
        assert_eq!(poly(key, &data), [0; 16]);
        key[0] = 2;
        let data = bytes::<16>("fdffffffffffffffffffffffffffffff");
        assert_eq!(poly(key, &data), bytes("faffffffffffffffffffffffffffffff"));
        key[0] = 1;
        key[8] = 4;
        let data = bytes::<64>(concat!(
            "e33594d7505e43b90000000000000000",
            "3394d7505e4379cd0100000000000000",
            "00000000000000000000000000000000",
            "01000000000000000000000000000000"
        ));
        assert_eq!(poly(key, &data), bytes("14000000000000005500000000000000"));
    }

    #[test]
    fn rfc8439_2_8_2_aead_encrypt_tag_decrypt() {
        let key = bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce = bytes("070000004041424344454647");
        let aad = bytes::<12>("50515253c0c1c2c3c4c5c6c7");
        let plain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut data = plain.to_vec();
        let tag = seal(&key, &nonce, &aad, &mut data).unwrap();
        assert_eq!(
            hex::encode(&data),
            concat!(
                "d31a8d34648e60db7b86afbc53ef7ec2",
                "a4aded51296e08fea9e2b5a736ee62d6",
                "3dbea45e8ca9671282fafb69da92728b",
                "1a71de0a9e060b2905d6a5b67ecd3b36",
                "92ddbd7f2d778b8c9803aee328091b58",
                "fab324e4fad675945585808b4831d7bc",
                "3ff4def08e4b7a9de576d26586cec64b",
                "6116"
            )
        );
        assert_eq!(tag, bytes("1ae10b594f09e26a7e902ecbd0600691"));
        open(&key, &nonce, &aad, &mut data, &tag).unwrap();
        assert_eq!(data, plain);
    }

    #[test]
    fn independent_aead_padding_and_block_boundary_vectors() {
        // Frozen with OpenSSL's ChaCha20-Poly1305 (via Node crypto), not
        // generated by the code under test. In particular, aligned and empty
        // fields must NOT get an extra 16-byte padding block.
        let seq = |n, step| (0..n).map(|i| (i * step + 5) as u8).collect::<Vec<_>>();
        let key = seq(32, 7).try_into().unwrap();
        let nonce = seq(12, 9).try_into().unwrap();
        for (ad, n, expected) in [
            (0, 0, "3e71e4adc14ef9f3ca60f6bb402ae59e"),
            (0, 16, "380b79f2f1b3272367f121dd901b1a78"),
            (16, 0, "f4c55a94309b81a8c9574e54f6e27666"),
            (15, 15, "4010ae3b2581f1522e831929744d8784"),
            (16, 16, "95eb756dbd9972bd43d1f386a16f4a39"),
            (17, 17, "d8c661fdabbf2ed568d548e8d4e6d1ca"),
            (32, 63, "d507c9cc06710e6d7e925f2865d7b2d0"),
            (32, 64, "de6fa62e0b1b4d6a3abdf8655df569b0"),
            (0, 65, "3749d68b8bfef8e65efd34539509ca64"),
            (65, 129, "025be49fb077cd310c99e13008efdabc"),
        ] {
            assert_eq!(
                seal(&key, &nonce, &seq(ad, 3), &mut seq(n, 11)).unwrap(),
                bytes(expected)
            );
        }
    }

    #[test]
    fn rfc7914_section_11_pbkdf2_hmac_sha256() {
        // RFC 6070's vectors are SHA-1; these are *both* official SHA-256 vectors.
        let mut dk = [0; 64];
        pbkdf2(b"passwd", b"salt", 1, &mut dk).unwrap();
        assert_eq!(
            dk,
            bytes(concat!(
                "55ac046e56e3089fec1691c22544b605",
                "f94185216dde0465e68b9d57c20dacbc",
                "49ca9cccf179b645991664b39d77ef31",
                "7c71b845b1e30bd509112041d3a19783"
            ))
        );
        pbkdf2(b"Password", b"NaCl", 80_000, &mut dk).unwrap();
        assert_eq!(
            dk,
            bytes(concat!(
                "4ddcd8f60b98be21830cee5ef22701f9",
                "641a4418d04c0414aeff08876b34ab56",
                "a1d425a1225833549adb841b51c9b317",
                "6a272bdebba1d078478f62b397f33c8d"
            ))
        );
        assert!(pbkdf2(b"", b"", 0, &mut dk).is_err());
    }

    #[test]
    fn rejects_changed_ciphertext_aad_every_tag_byte_and_wrong_passphrase_before_decrypting() {
        let mut key = [0; 32];
        let mut wrong = [0; 32];
        pbkdf2(b"one", b"salt", 3, &mut key).unwrap();
        pbkdf2(b"two", b"salt", 3, &mut wrong).unwrap();
        let nonce = [5; 12];
        let aad = b"context";
        let mut ct = b"private vault".to_vec();
        let tag = seal(&key, &nonce, aad, &mut ct).unwrap();
        let reject = |key: &[u8; 32], aad: &[u8], ciphertext: &[u8], tag: &[u8; 16]| {
            let mut buf = ciphertext.to_vec();
            assert!(open(key, &nonce, aad, &mut buf, tag).is_err());
            assert_eq!(buf, ciphertext, "must not release any plaintext on failure");
        };
        reject(&wrong, aad, &ct, &tag);
        reject(&key, b"Context", &ct, &tag);
        for i in 0..16 {
            let mut bad = tag;
            bad[i] ^= 1;
            reject(&key, aad, &ct, &bad);
        }
        ct[0] ^= 1;
        reject(&key, aad, &ct, &tag);
    }
}
