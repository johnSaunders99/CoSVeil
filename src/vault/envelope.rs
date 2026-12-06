//! Untrusted on-disk data: v1 fixes the suite and KDF cost. V2 contains
//! opaque provider bytes and optional display metadata, never an executable.
use crate::crypto::{self, Secret, ITERATIONS};
use crate::types::{CosveilError, Result};
use serde::{Deserialize, Deserializer, Serialize};

pub(super) const VERSION: u32 = 1;
pub(super) const EXTERNAL_VERSION: u32 = 2;
pub(super) const MAX_PAYLOAD: usize = 64 * 1024 * 1024;
pub(super) const KDF: &str = "pbkdf2-hmac-sha256";
pub(super) const CIPHER: &str = "chacha20-poly1305";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Builtin<'a> {
    cosveil_vault_encrypted: bool,
    format_version: u32,
    kdf: &'a str,
    iterations: u32,
    salt_hex: &'a str,
    cipher: &'a str,
    nonce_hex: &'a str,
    ciphertext_hex: &'a str,
    tag_hex: &'a str,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct External<'a> {
    cosveil_vault_encrypted: bool,
    format_version: u32,
    provider: &'a str,
    #[serde(
        default,
        deserialize_with = "label",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) provider_label: Option<String>,
    payload_hex: &'a str,
}

pub(super) enum Envelope<'a> {
    Builtin(Builtin<'a>),
    External(External<'a>),
}

pub(super) fn validate_label(label: &str) -> Result<()> {
    if (1..=64).contains(&label.len())
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        Ok(())
    } else {
        Err(CosveilError::Vault(
            "provider label must be 1-64 ASCII letters, digits, '.', '_' or '-'".into(),
        ))
    }
}

// Optional means absent, not null. Do not reflect untrusted text in errors.
fn label<'de, D: Deserializer<'de>>(de: D) -> std::result::Result<Option<String>, D::Error> {
    let value = String::deserialize(de)?;
    validate_label(&value).map_err(serde::de::Error::custom)?;
    Ok(Some(value))
}

fn lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn invalid() -> CosveilError {
    CosveilError::Vault("invalid or unsupported encrypted vault envelope".into())
}

fn marker<'de, D: Deserializer<'de>>(de: D) -> std::result::Result<bool, D::Error> {
    if bool::deserialize(de)? {
        Ok(true)
    } else {
        Err(serde::de::Error::custom(
            "encrypted vault marker must be true",
        ))
    }
}

fn present<'de, D: Deserializer<'de>>(de: D) -> std::result::Result<bool, D::Error> {
    serde::de::IgnoredAny::deserialize(de).map(|_| true)
}

#[derive(Deserialize)]
struct Probe {
    // Absent means legacy plaintext. A present but malformed marker is never plaintext.
    #[serde(default, deserialize_with = "marker")]
    cosveil_vault_encrypted: bool,
    #[serde(default, deserialize_with = "present")]
    ciphertext_hex: bool,
    #[serde(default, deserialize_with = "present")]
    tag_hex: bool,
    #[serde(default, deserialize_with = "present")]
    provider: bool,
    #[serde(default, deserialize_with = "present")]
    payload_hex: bool,
    #[serde(default, deserialize_with = "present")]
    provider_label: bool,
    #[serde(default, deserialize_with = "present")]
    format_version: bool,
    #[serde(default, deserialize_with = "present")]
    schema_version: bool,
}

pub(super) fn inspect(raw: &[u8]) -> Result<Option<Envelope<'_>>> {
    inspect_inner(raw, false)
}

/// Legacy save_to_path and init --force can replace an empty/preallocated
/// destination or repair broken plaintext JSON. Do not extend that permission
/// to a recognizably damaged envelope or a present-but-invalid marker.
pub(super) fn destination(raw: &[u8]) -> Result<Option<Envelope<'_>>> {
    inspect_inner(raw, true)
}

// If an object was torn during the first member name, or used Unicode
// escapes in malformed JSON, its missing marker is not proof of plaintext.
// Keep the legacy repair of empty/preallocated files and broken plain JSON
// (e.g. an unfinished seed_hex field) when it is distinguishable.
fn resembles_envelope(raw: &[u8]) -> bool {
    const FIELDS: &[&[u8]] = &[
        b"cosveil_vault_encrypted",
        b"ciphertext_hex",
        b"tag_hex",
        b"provider",
        b"provider_label",
        b"payload_hex",
        b"format_version",
    ];
    if raw.windows(2).any(|w| w == br"\u")
        || FIELDS.iter().any(|f| raw.windows(f.len()).any(|w| w == *f))
    {
        return true;
    }
    let trim_start = |s: &[u8]| {
        s.iter()
            .position(|b| !b.is_ascii_whitespace())
            .unwrap_or(s.len())
    };
    let raw = &raw[trim_start(raw)..];
    if let Some(body) = raw.strip_prefix(b"{") {
        let body = &body[trim_start(body)..];
        return body.is_empty()
            || body.strip_prefix(b"\"").map_or(false, |key| {
                FIELDS.iter().any(|field| field.starts_with(key))
            });
    }
    false
}

fn inspect_inner(raw: &[u8], replacing: bool) -> Result<Option<Envelope<'_>>> {
    let probe = match serde_json::from_slice::<Probe>(raw) {
        // A damaged envelope with a missing discriminator is not permission
        // for init --force to replace it with an unencrypted empty vault.
        Ok(p)
            if !p.cosveil_vault_encrypted
                && (p.provider
                    || p.payload_hex
                    || (!p.schema_version
                        && (p.provider_label
                            || p.format_version
                            || (p.ciphertext_hex && p.tag_hex)))) =>
        {
            return Err(invalid())
        }
        Ok(probe) => probe,
        Err(e) if replacing && (e.is_syntax() || e.is_eof()) && !resembles_envelope(raw) => {
            return Ok(None)
        }
        Err(_) => {
            return Err(CosveilError::Vault(
                "invalid vault JSON or encryption marker".into(),
            ))
        }
    };
    if !probe.cosveil_vault_encrypted {
        return Ok(None);
    }
    if probe.provider || probe.payload_hex {
        let e: External<'_> = serde_json::from_slice(raw).map_err(|_| invalid())?;
        if e.format_version != EXTERNAL_VERSION
            || e.provider != "external"
            || e.payload_hex.is_empty()
            || e.payload_hex.len() > MAX_PAYLOAD * 2
            || e.payload_hex.len() % 2 != 0
            || !lower_hex(e.payload_hex)
        {
            return Err(invalid());
        }
        return Ok(Some(Envelope::External(e)));
    }
    let e: Builtin<'_> = serde_json::from_slice(raw).map_err(|_| invalid())?;
    if e.format_version != VERSION
        || e.kdf != KDF
        || e.cipher != CIPHER
        || e.iterations != ITERATIONS
        || e.salt_hex.len() != 32
        || e.nonce_hex.len() != 24
        || e.tag_hex.len() != 32
        || e.ciphertext_hex.len() % 2 != 0
        || e.ciphertext_hex.len() as u64 / 2 > u64::from(u32::MAX) * 64
        || ![e.salt_hex, e.nonce_hex, e.tag_hex, e.ciphertext_hex]
            .iter()
            .all(|s| lower_hex(s))
    {
        return Err(invalid());
    }
    Ok(Some(Envelope::Builtin(e)))
}

// The marker, version and cipher are fixed by strict parsing. Bind all
// variable header values as canonical ASCII (not JSON whitespace/key order).
fn aad(salt_hex: &str, nonce_hex: &str) -> String {
    format!(
        "cosveil-vault-v1|{}|{}|{}|{}",
        KDF, ITERATIONS, salt_hex, nonce_hex
    )
}

impl Builtin<'_> {
    pub(super) fn decrypt(&self, passphrase: &[u8]) -> Result<Secret<Vec<u8>>> {
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 12];
        let mut tag = [0u8; 16];
        hex::decode_to_slice(self.salt_hex, &mut salt).map_err(|_| invalid())?;
        hex::decode_to_slice(self.nonce_hex, &mut nonce).map_err(|_| invalid())?;
        hex::decode_to_slice(self.tag_hex, &mut tag).map_err(|_| invalid())?;
        let mut data = Secret(hex::decode(self.ciphertext_hex).map_err(|_| invalid())?);
        let mut key = Secret([0u8; 32]);
        crypto::derive_key(passphrase, &salt, &mut key.0)?;
        crypto::open(
            &key.0,
            &nonce,
            aad(self.salt_hex, self.nonce_hex).as_bytes(),
            &mut data.0,
            &tag,
        )?;
        Ok(data)
    }
}

pub(super) fn encrypt(data: &mut [u8], passphrase: &[u8]) -> Result<Vec<u8>> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    crypto::random(&mut salt)?;
    crypto::random(&mut nonce)?;
    let mut key = Secret([0u8; 32]);
    crypto::derive_key(passphrase, &salt, &mut key.0)?;
    let (salt_hex, nonce_hex) = (hex::encode(salt), hex::encode(nonce));
    let tag = crypto::seal(&key.0, &nonce, aad(&salt_hex, &nonce_hex).as_bytes(), data)?;
    serde_json::to_vec_pretty(&Builtin {
        cosveil_vault_encrypted: true,
        format_version: VERSION,
        kdf: KDF,
        iterations: ITERATIONS,
        salt_hex: &salt_hex,
        cipher: CIPHER,
        nonce_hex: &nonce_hex,
        ciphertext_hex: &hex::encode(data),
        tag_hex: &hex::encode(tag),
    })
    .map_err(|_| CosveilError::Vault("could not serialize encrypted vault".into()))
}

impl External<'_> {
    pub(super) fn payload(&self) -> Result<Vec<u8>> {
        hex::decode(self.payload_hex).map_err(|_| invalid())
    }
}

pub(super) fn external(payload: &[u8], provider_label: Option<String>) -> Result<Vec<u8>> {
    if let Some(label) = &provider_label {
        validate_label(label)?;
    }
    if payload.is_empty() || payload.len() > MAX_PAYLOAD {
        return Err(invalid());
    }
    serde_json::to_vec_pretty(&External {
        cosveil_vault_encrypted: true,
        format_version: EXTERNAL_VERSION,
        provider: "external",
        provider_label,
        payload_hex: &hex::encode(payload),
    })
    .map_err(|_| CosveilError::Vault("could not serialize external vault".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacement_distinguishes_legacy_destinations_from_damaged_envelopes() {
        for raw in [&b""[..], br#"{"seed_hex": "#, br#"{"schema_version":1}"#] {
            assert!(destination(raw).unwrap().is_none());
        }
        for raw in [
            &br#"{"ciphertext_hex":"1234","tag_hex":"abcd"}"#[..],
            br#"{"cosveil_vault_encrypted":true,"ciphertext_hex":"truncated"#,
            br#"{"cosveil_vault_encrypted":null}"#,
            br#"{"cosveil_vault_encrypted":true,"cosveil_vault_encrypted":false}"#,
            br#"{"payl"#,
            br#"{"prov"#,
            br#"{"format_version":2}"#,
            br#"{"provider_label":"metadata"}"#,
            br#"{"p\u0061yload_hex":"00"#,
        ] {
            assert!(inspect(raw).is_err());
            assert!(destination(raw).is_err());
        }
    }
}
