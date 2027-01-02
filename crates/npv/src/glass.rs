//! Confglass sharing format. The fixed application material is deliberately
//! PUBLIC. This is an interoperable container, not a confidentiality boundary.
//! No code or key material from NPV is used here.
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload, consts::U12},
};
use base64::prelude::*;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"CGLASS\0\x01";
const TAG: usize = 16;
const HEADER: usize = 8 + 1 + 32 + 12;
const MAX: usize = 16 * 1024 * 1024;
const PREFIX: &[u8] = b"cg1.";

fn cipher(salt: &[u8]) -> Result<Aes256Gcm, &'static str> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), b"Confglass public sharing format")
        .expand(b"Confglass/v1/AES-256-GCM", &mut key[..])
        .map_err(|_| "GlassInvalid")?;
    Aes256Gcm::new_from_slice(&key[..]).map_err(|_| "GlassInvalid")
}

// Text tokens and files are disjoint. Bind the version, mode, salt and IV
// to the authentication tag. Never release any bytes after an error.
pub fn transform(
    input: &[u8],
    encrypt: bool,
    text: bool,
    random: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let limit = if text { 1 << 20 } else { MAX };
    if encrypt {
        if input.len() > limit {
            return Err("GlassSize");
        }
        if random.len() != 44 {
            return Err("Entropy");
        }
        if text && std::str::from_utf8(input).is_err() {
            return Err("GlassInvalid");
        }
        let mut frame = Vec::with_capacity(HEADER + input.len() + TAG);
        frame.extend(MAGIC);
        frame.push(u8::from(text));
        frame.extend(random);
        let nonce = Nonce::<U12>::try_from(&random[32..]).map_err(|_| "Entropy")?;
        let body = cipher(&random[..32])?
            .encrypt(
                &nonce,
                Payload {
                    msg: input,
                    aad: &frame,
                },
            )
            .map_err(|_| "GlassInvalid")?;
        frame.extend(body);
        return if text {
            let mut token = PREFIX.to_vec();
            token.extend(BASE64_URL_SAFE_NO_PAD.encode(frame).bytes());
            Ok(token)
        } else {
            Ok(frame)
        };
    }
    let decoded;
    let frame = if text {
        if input.len() > 2 * limit {
            return Err("GlassSize");
        }
        let encoded = input
            .trim_ascii()
            .strip_prefix(PREFIX)
            .ok_or("GlassFormat")?;
        decoded = BASE64_URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| "GlassInvalid")?;
        decoded.as_slice()
    } else {
        input
    };
    if !frame.starts_with(&MAGIC[..7]) {
        return Err("GlassFormat");
    }
    if !frame.starts_with(MAGIC) {
        return Err("GlassVersion");
    }
    if frame.len() < HEADER + TAG || frame[8] != u8::from(text) {
        return Err("GlassInvalid");
    }
    if frame.len() > limit + HEADER + TAG {
        return Err("GlassSize");
    }
    let nonce = Nonce::<U12>::try_from(&frame[41..HEADER]).map_err(|_| "GlassInvalid")?;
    let body = cipher(&frame[9..41])?
        .decrypt(
            &nonce,
            Payload {
                msg: &frame[HEADER..],
                aad: &frame[..HEADER],
            },
        )
        .map_err(|_| "GlassInvalid")?;
    if text && std::str::from_utf8(&body).is_err() {
        return Err("GlassInvalid");
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_modes_and_strict_frames() {
        let random = [1; 44];
        for source in [b"".as_slice(), b"\x00\xff\x00\x01", b"line 1\r\nline 2"] {
            let frame = transform(source, true, false, &random).unwrap();
            assert_eq!(transform(&frame, false, false, &[]).unwrap(), source);
            assert_ne!(frame, transform(source, true, false, &[2; 44]).unwrap());
            assert!(transform(&frame, false, true, &[]).is_err());
            for n in 0..frame.len() {
                assert!(transform(&frame[..n], false, false, &[]).is_err());
                let mut bad = frame.clone();
                bad[n] ^= 1;
                assert!(transform(&bad, false, false, &[]).is_err());
            }
            let mut appended = frame;
            appended.push(1);
            assert!(transform(&appended, false, false, &[]).is_err());
        }
        assert_eq!(
            transform(b"NPVS\x05", false, false, &[]),
            Err("GlassFormat")
        );
        assert_eq!(transform(b"x", true, true, &[]), Err("Entropy"));
    }

    #[test]
    fn text_tokens_are_utf8_and_size_limited() {
        let plain = "سلام 🌱\n  ".as_bytes();
        let token = transform(plain, true, true, &[3; 44]).unwrap();
        assert!(token.starts_with(PREFIX));
        assert_eq!(transform(&token, false, true, &[]).unwrap(), plain);
        assert!(transform(&token, false, false, &[]).is_err());
        assert_eq!(transform(&[255], true, true, &[3; 44]), Err("GlassInvalid"));
        assert_eq!(
            transform(&vec![0; (1 << 20) + 1], true, true, &[3; 44]),
            Err("GlassSize")
        );
    }
}
