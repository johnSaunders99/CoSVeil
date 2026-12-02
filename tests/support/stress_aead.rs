// Compiled *inside* the private crypto module, alongside the RFC vectors.
// The integration suite shares the generator, not a new public cipher API.
#[path = "stress_rng.rs"]
mod prng;
use super::{open, seal};

#[test]
fn seeded_aead_round_trip_and_single_bit_authentication() {
    let mut r = prng::Rng::new(3);
    let edges = [
        0, 1, 15, 16, 17, 31, 32, 63, 64, 65, 127, 128, 129, 255, 256, 257,
    ];
    for case in 0..512 {
        let n = if case < edges.len() {
            edges[case]
        } else {
            r.index(2049)
        };
        let a = if case < edges.len() {
            edges[edges.len() - 1 - case]
        } else {
            r.index(129)
        };
        let key: [u8; 32] = r.bytes(32).try_into().unwrap();
        let nonce: [u8; 12] = r.bytes(12).try_into().unwrap();
        let aad = r.bytes(a);
        let plain = r.bytes(n);
        let mut ct = plain.clone();
        let tag = seal(&key, &nonce, &aad, &mut ct).unwrap();
        let mut decoded = ct.clone();
        open(&key, &nonce, &aad, &mut decoded, &tag).unwrap();
        assert_eq!(decoded, plain, "round trip: case {}", case);

        let reject = |k, iv, ad: &[u8], input: &[u8], mac| {
            let mut output = input.to_vec();
            assert!(open(k, iv, ad, &mut output, mac).is_err(), "case {}", case);
            assert_eq!(
                output, input,
                "failure must not release plaintext: case {}",
                case
            );
        };
        let mut flip = |buf: &mut [u8]| {
            let i = r.index(buf.len());
            buf[i] ^= 1 << r.index(8);
        };
        let mut bad_tag = tag;
        flip(&mut bad_tag);
        reject(&key, &nonce, &aad, &ct, &bad_tag);
        let mut bad_key = key;
        flip(&mut bad_key);
        reject(&bad_key, &nonce, &aad, &ct, &tag);
        let mut bad_nonce = nonce;
        flip(&mut bad_nonce);
        reject(&key, &bad_nonce, &aad, &ct, &tag);
        if !aad.is_empty() {
            let mut bad = aad.clone();
            flip(&mut bad);
            reject(&key, &nonce, &bad, &ct, &tag);
        }
        if !ct.is_empty() {
            let mut bad = ct.clone();
            flip(&mut bad);
            reject(&key, &nonce, &aad, &bad, &tag);
        }
    }
}
