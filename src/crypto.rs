//! Private v1 vault primitives. The on-disk algorithm, work factor and AAD
//! are fixed; no unauthenticated decrypt API or entropy fallback.
use crate::types::{CosveilError, Result};
use chacha20poly1305::{AeadInPlace, ChaCha20Poly1305, KeyInit};
use sha2::Sha256;
use std::io;
use zeroize::Zeroize;

pub(crate) const ITERATIONS: u32 = 200_000;

/// No Debug/Display/Clone. This wipes the owned buffer, not its source,
/// registers, the environment, parsed Vault mappings or a provider's memory.
pub(crate) struct Secret<T: Zeroize>(pub(crate) T);

impl<T: Zeroize> Drop for Secret<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

pub(crate) fn random(bytes: &mut [u8]) -> io::Result<()> {
    getrandom::getrandom(bytes).map_err(|e| match e.raw_os_error() {
        Some(code) => io::Error::from_raw_os_error(code),
        None => io::Error::new(io::ErrorKind::Other, e.to_string()),
    })
}

fn pbkdf2(passphrase: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) -> Result<()> {
    if iterations == 0 || out.is_empty() || (out.len() - 1) / 32 >= u32::MAX as usize {
        return Err(CosveilError::Vault("invalid PBKDF2 parameters".into()));
    }
    pbkdf2::pbkdf2_hmac::<Sha256>(passphrase, salt, iterations, out);
    Ok(())
}

pub(crate) fn derive_key(passphrase: &[u8], salt: &[u8; 16], key: &mut [u8; 32]) -> Result<()> {
    pbkdf2(passphrase, salt, ITERATIONS, key)
}

fn check_length(len: u64) -> Result<()> {
    // Block zero derives the MAC key. The pinned stream backend also needs
    // the next counter to remain representable after the last data block.
    if len > u64::from(u32::MAX - 1) * 64 {
        return Err(CosveilError::Vault(
            "vault exceeds the ChaCha20 block counter limit".into(),
        ));
    }
    Ok(())
}

pub(crate) fn seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
) -> Result<[u8; 16]> {
    check_length(data.len() as u64)?;
    ChaCha20Poly1305::new(key.into())
        .encrypt_in_place_detached(nonce.into(), aad, data)
        .map(Into::into)
        .map_err(|_| CosveilError::Vault("vault encryption failed".into()))
}

/// In 0.10.1 the detached decrypt verifies the MAC before applying the
/// keystream. A rejected tag must leave every byte of ciphertext untouched.
pub(crate) fn open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8; 16],
) -> Result<()> {
    check_length(data.len() as u64)?;
    ChaCha20Poly1305::new(key.into())
        .decrypt_in_place_detached(nonce.into(), aad, data, tag.into())
        .map_err(|_| {
            CosveilError::Vault(
                "authentication failed: incorrect passphrase or modified vault".into(),
            )
        })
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
        drop(Secret(backing.iter_mut()));
        assert_eq!(backing, [0; 32]);
    }

    #[test]
    fn counter_limit_is_checked_without_allocating_a_giant_vault() {
        let backend_limit = u64::from(u32::MAX - 1) * 64;
        assert!(check_length(backend_limit).is_ok());
        assert!(check_length(backend_limit + 1).is_err());
        assert!(check_length(u64::MAX).is_err());
    }

    #[test]
    fn rfc8439_2_3_2_chacha20_block() {
        let key = bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let mut out = [0u8; 64];
        // AEAD encrypts at counter 1; sealing zeros yields this keystream block.
        seal(&key, &bytes("000000090000004a00000000"), &[], &mut out).unwrap();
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
        poly1305::Poly1305::new((&key).into())
            .compute_unpadded(data)
            .into()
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
