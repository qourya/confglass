//! P-256 recipients for signed NPVS v1 and compact v5 (see docs/REFERENCES.md).
//! Only the user supplies a private key. No application keys or issuer requests.
use super::{Envelope, Error, Result, Value, json, password, v1_frame};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload, consts::U12},
};
use base64::prelude::*;
use hkdf::Hkdf;
use p256::{
    PublicKey, SecretKey,
    ecdh::diffie_hellman,
    ecdsa::{
        Signature, SigningKey, VerifyingKey,
        signature::{Signer, Verifier},
    },
    elliptic_curve::sec1::ToSec1Point,
    pkcs8::DecodePrivateKey,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

fn field<const N: usize>(value: &Value) -> Result<[u8; N]> {
    let s = value.as_str().ok_or(Error::Damaged)?;
    if s.len() != (8 * N).div_ceil(6) {
        return Err(Error::Damaged);
    }
    BASE64_URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| Error::Encoding)?
        .try_into()
        .map_err(|_| Error::Damaged)
}

fn key_bytes(input: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if input.len() > 4096 {
        return Err(Error::Encoding);
    }
    let text = std::str::from_utf8(input).map_err(|_| Error::Encoding)?;
    json::base64_bytes(text.trim()).map(Zeroizing::new)
}

fn private(input: &[u8]) -> Result<SecretKey> {
    if input.len() > 4096 {
        return Err(Error::PrivateKey);
    }
    let input = input.trim_ascii();
    if let Some(pem) = input.strip_prefix(b"-----BEGIN PRIVATE KEY-----") {
        let body = pem
            .strip_suffix(b"-----END PRIVATE KEY-----")
            .ok_or(Error::PrivateKey)?;
        let token = Zeroizing::new(
            body.iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect::<Vec<_>>(),
        );
        let der = key_bytes(&token).map_err(|_| Error::PrivateKey)?;
        return SecretKey::from_pkcs8_der(&der).map_err(|_| Error::PrivateKey);
    }
    let bytes = key_bytes(input).map_err(|_| Error::PrivateKey)?;
    if bytes.len() == 32 {
        SecretKey::from_slice(&bytes).map_err(|_| Error::PrivateKey)
    } else {
        SecretKey::from_pkcs8_der(&bytes).map_err(|_| Error::PrivateKey)
    }
}

fn wrapper(
    secret: &SecretKey,
    peer: &PublicKey,
    fp: &[u8; 32],
    id: &[u8; 16],
) -> Result<Aes256Gcm> {
    let shared = diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(fp), shared.raw_secret_bytes())
        .expand_multi_info(&[b"NPVS-v1-wrap", id], &mut key[..])
        .map_err(|_| Error::Damaged)?;
    Aes256Gcm::new_from_slice(&key[..]).map_err(|_| Error::Damaged)
}

pub fn read(frame: &[u8], env: &Envelope, header: &Value, key: Option<&[u8]>) -> Result<Value> {
    if header["v"].as_u64() != Some(1) {
        return Err(Error::Version);
    }
    let id = field::<16>(&header["configId"])?;
    let creator = &header["creator"];
    let pk = field::<33>(&creator["pk"])?;
    if field::<32>(&creator["fp"])? != <[u8; 32]>::from(Sha256::digest(pk)) {
        return Err(Error::Signature);
    }
    // Envelope::parse has already checked framing and the exact signature length.
    let (signed, sig) = frame.split_at(frame.len() - 64);
    let sig = Signature::from_slice(sig).map_err(|_| Error::Signature)?;
    VerifyingKey::from_sec1_bytes(&pk)
        .and_then(|vk| vk.verify(signed, &sig))
        .map_err(|_| Error::Signature)?;

    check_policy(&header["policy"])?;
    let entries = header["recipients"].as_array().ok_or(Error::Damaged)?;
    if !(1..=1024).contains(&entries.len()) {
        return Err(Error::Damaged);
    }
    let mut wraps = Wraps::new();
    for entry in entries {
        let fp = field::<32>(&entry["fp"])?;
        if wraps.insert(fp, field::<93>(&entry["wrap"])?).is_some() {
            return Err(Error::Damaged);
        }
    }
    let dek = unwrap(&id, &wraps, key)?;
    let body = password::unseal(&dek, env.nonce, env.body, env.header)
        .map_err(|_| Error::RecipientAuth)?;
    json::parse(&body)
}

pub fn check_policy(policy: &Value) -> Result<()> {
    // An offline page cannot attest a device, network or trusted clock.
    if policy["onlyMobileNetwork"] != false
        || policy["attestationLevel"] != "NONE"
        || policy.get("expiresAt") != Some(&Value::Null)
        || policy.as_object().is_none_or(|fields| {
            fields.keys().any(|name| {
                !matches!(
                    name.as_str(),
                    "onlyMobileNetwork"
                        | "attestationLevel"
                        | "expiresAt"
                        | "displayMessage"
                        | "customServerMessage"
                )
            })
        })
    {
        return Err(Error::Policy);
    }
    Ok(())
}

pub type Wraps = BTreeMap<[u8; 32], [u8; 93]>;

pub fn unwrap(id: &[u8; 16], wraps: &Wraps, key: Option<&[u8]>) -> Result<Zeroizing<Vec<u8>>> {
    let secret = private(key.ok_or(Error::RecipientKey)?)?;
    let fp: [u8; 32] = Sha256::digest(secret.public_key().to_sec1_point(true).as_bytes()).into();
    let wrap = wraps.get(&fp).ok_or(Error::KeyMismatch)?;
    let peer = PublicKey::from_sec1_bytes(&wrap[..33]).map_err(|_| Error::Damaged)?;
    let nonce = Nonce::<U12>::try_from(&wrap[33..45]).map_err(|_| Error::Damaged)?;
    wrapper(&secret, &peer, &fp, id)?
        .decrypt(
            &nonce,
            Payload {
                msg: &wrap[45..],
                aad: &fp,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::RecipientAuth)
}

// Each export gets a new ephemeral agreement key and an independent one-file
// signing key. Neither is an identity credential or saved by Confglass.
pub fn write(plain: &[u8], public: &[u8], entropy: &[u8], issued_at: &str) -> Result<Vec<u8>> {
    // The worker provides Date.toISOString(). Keep this field fixed-width
    // even if another caller uses the public Wasm binding directly.
    let iso = b"0000-00-00T00:00:00.000Z";
    if issued_at.len() != iso.len()
        || !issued_at.bytes().zip(iso).all(|(byte, &pattern)| {
            if pattern == b'0' {
                byte.is_ascii_digit()
            } else {
                byte == pattern
            }
        })
    {
        return Err(Error::Damaged);
    }
    let bytes = key_bytes(public).map_err(|_| Error::PublicKey)?;
    let recipient = PublicKey::from_sec1_bytes(&bytes).map_err(|_| Error::PublicKey)?;
    let fp: [u8; 32] = Sha256::digest(recipient.to_sec1_point(true).as_bytes()).into();
    if entropy.len() != 136 {
        return Err(Error::Entropy);
    }
    let mut random = super::Cursor(entropy);
    let id = <[u8; 16]>::try_from(random.take(16)?).map_err(|_| Error::Entropy)?;
    let dek = random.take(32)?;
    let nonce = random.take(12)?;
    let iv = random.take(12)?;
    let ephemeral = SecretKey::from_slice(random.take(32)?).map_err(|_| Error::Entropy)?;
    let signing = SigningKey::from_slice(random.take(32)?).map_err(|_| Error::Entropy)?;
    let pk = signing.verifying_key().to_sec1_point(true);
    let mut wrap = ephemeral
        .public_key()
        .to_sec1_point(true)
        .as_bytes()
        .to_vec();
    wrap.extend(iv);
    wrap.extend(
        wrapper(&ephemeral, &recipient, &fp, &id)?
            .encrypt(
                &Nonce::<U12>::try_from(iv).map_err(|_| Error::Entropy)?,
                Payload { msg: dek, aad: &fp },
            )
            .map_err(|_| Error::Entropy)?,
    );
    let b64 = BASE64_URL_SAFE_NO_PAD;
    let header = serde_json::to_vec(&serde_json::json!({
        "v": 1, "configId": b64.encode(id), "issuedAt": issued_at,
        "creator": {"fp": b64.encode(Sha256::digest(pk.as_bytes())), "pk": b64.encode(pk.as_bytes())},
        "policy": {"onlyMobileNetwork": false, "attestationLevel": "NONE", "expiresAt": null,
            "displayMessage": "", "customServerMessage": ""},
        "recipients": [{"fp": b64.encode(fp), "wrap": b64.encode(wrap)}]
    })).map_err(|_| Error::Json)?;
    let mut frame = v1_frame(&header, nonce, &password::seal(dek, nonce, plain, &header)?);
    let signature: Signature = signing.try_sign(&frame).map_err(|_| Error::Entropy)?;
    frame.extend(signature.to_bytes());
    Ok(frame)
}
