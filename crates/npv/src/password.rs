//! Creator-password envelopes only. Authentication failures never return partial plaintext.
use super::{Envelope, Error, Result, Value, json};
use base64::prelude::*;
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use zeroize::Zeroizing;

const ROUNDS: u32 = 600_000;

fn derive(password: &[u8], salt: &[u8], rounds: u32) -> Result<Zeroizing<[u8; 32]>> {
    if !(1..=2_000_000).contains(&rounds) {
        return Err(Error::UnsupportedKdf);
    }
    if password.is_empty() {
        return Err(Error::Password);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha256>(password, salt, rounds, &mut key[..]);
    Ok(key)
}

pub fn unseal(key: &[u8], nonce: &[u8], msg: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Damaged)?;
    let nonce = Nonce::try_from(nonce).map_err(|_| Error::Damaged)?;
    cipher
        .decrypt(&nonce, Payload { msg, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::Authentication)
}
fn seal(key: &[u8], nonce: &[u8], msg: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Entropy)?;
    let nonce = Nonce::try_from(nonce).map_err(|_| Error::Entropy)?;
    cipher
        .encrypt(&nonce, Payload { msg, aad })
        .map_err(|_| Error::Size)
}
pub fn unwrap(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    wrapped: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if salt.len() != 16 || wrapped.len() != 60 {
        return Err(Error::Damaged);
    }
    let key = derive(password, salt, rounds)?;
    unseal(&key[..], &wrapped[..12], &wrapped[12..], salt)
}
pub fn read(env: &Envelope, password: &[u8]) -> Result<Value> {
    let header = json::parse(env.header)?;
    if !header.is_object() {
        return Err(Error::Damaged);
    }
    let Some(block) = header.get("passphrase").filter(|b| !b.is_null()) else {
        return Err(if header.get("appKey").is_some_and(|k| !k.is_null()) {
            Error::AppKey
        } else if header["recipients"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
        {
            Error::RecipientKey
        } else {
            Error::Damaged
        });
    };
    if block["kdf"] != "pbkdf2-hmac-sha256" {
        return Err(Error::UnsupportedKdf);
    }
    let rounds = block["iters"]
        .as_u64()
        .and_then(|n| n.try_into().ok())
        .ok_or(Error::UnsupportedKdf)?;
    let field = |name: &str| json::base64_bytes(block[name].as_str().ok_or(Error::Damaged)?);
    let key = unwrap(password, &field("salt")?, rounds, &field("wrap")?)?;
    let bytes = unseal(&key, env.nonce, env.body, env.header)?;
    json::parse(&bytes)
}

pub fn write(plain: &[u8], password: &[u8], random: &[u8]) -> Result<Vec<u8>> {
    // The worker obtains a fresh buffer from crypto.getRandomValues for each export.
    if random.len() != 72 {
        return Err(Error::Entropy);
    }
    let (salt, rest) = random.split_at(16);
    let (dek, nonces) = rest.split_at(32);
    let (wrap_nonce, nonce) = nonces.split_at(12);
    let key = derive(password, salt, ROUNDS)?;
    let mut wrapped = wrap_nonce.to_vec();
    wrapped.extend(seal(&key[..], wrap_nonce, dek, salt)?);
    let header = serde_json::to_vec(&serde_json::json!({
        "v":1, "passphrase": {
            "kdf":"pbkdf2-hmac-sha256","iters":ROUNDS,
            "salt":BASE64_URL_SAFE_NO_PAD.encode(salt),
            "wrap":BASE64_URL_SAFE_NO_PAD.encode(&wrapped)
        }
    }))
    .map_err(|_| Error::Json)?;
    let sealed = seal(dek, nonce, plain, &header)?;
    let mut out = b"NPVS\x01".to_vec();
    out.extend((header.len() as u32).to_be_bytes());
    out.extend(header);
    out.extend(nonce);
    out.extend((sealed.len() as u32).to_be_bytes());
    out.extend(sealed);
    // The public v1 interchange fixture reserves an empty signature slot.
    // This writer is explicitly unsigned, never impersonating a creator.
    out.extend([0; 64]);
    Ok(out)
}
