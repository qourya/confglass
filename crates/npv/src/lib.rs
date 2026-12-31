//! Stateless NPV codec. No file system, network, logging or ambient randomness.
#![forbid(unsafe_code)]
mod json;
mod password;
mod records;
use serde_json::Value;
use zeroize::Zeroizing;

pub const LIMIT: usize = 1 << 20;
type Result<T> = std::result::Result<T, Error>;
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Size,
    Json,
    Profiles,
    Encoding,
    Format,
    LegacyKey,
    AppKey,
    RecipientKey,
    Version,
    Damaged,
    Password,
    PasswordSize,
    Authentication,
    UnsupportedKdf,
    Entropy,
}
pub struct Opened {
    pub format: &'static str,
    pub count: usize,
    pub text: String,
    pub references: Option<String>,
}

pub fn open(input: &[u8], password: &[u8]) -> Result<Opened> {
    if input.len() > LIMIT {
        return Err(Error::Size);
    }
    if password.len() > 1024 {
        return Err(Error::PasswordSize);
    }
    let input = input.strip_prefix(b"\xef\xbb\xbf").unwrap_or(input);
    let mut references = None;
    let (format, doc) = if let Some(bytes) = input.strip_prefix(b"NPVO1") {
        if !matches!(bytes.first(), Some(b'{' | b' ' | b'\t' | b'\n' | b'\r')) {
            return Err(Error::Version);
        }
        ("NPVO1", json::read_open(bytes)?)
    } else if input.starts_with(b"NPVT1") || input.starts_with(b"NPVTSUB1") {
        return Err(Error::LegacyKey);
    } else if let Some(bytes) = input.strip_prefix(b"NPVS") {
        match bytes.split_first().ok_or(Error::Damaged)? {
            (&v @ (0 | 1), body) => {
                let env = Envelope::parse(body)?;
                (
                    if v == 0 { "NPVS v0" } else { "NPVS v1" },
                    password::read(&env, password)?,
                )
            }
            (5, body) => {
                let (doc, original) = records::read(&Envelope::parse(body)?, password)?;
                references = Some(original);
                ("NPVS v5", doc)
            }
            _ => return Err(Error::Version),
        }
    } else if input.starts_with(b"NPV") {
        return Err(Error::Version);
    } else {
        return Err(Error::Format);
    };
    let count = json::profile_count(&doc)?;
    let mut text = serde_json::to_string_pretty(&doc).map_err(|_| Error::Json)?;
    if text.len() > LIMIT {
        text = serde_json::to_string(&doc).map_err(|_| Error::Json)?;
    }
    if text.len() > LIMIT {
        return Err(Error::Size);
    }
    Ok(Opened {
        format,
        count,
        text,
        references,
    })
}

pub fn create(input: &[u8], password: Option<&[u8]>, entropy: &[u8]) -> Result<Vec<u8>> {
    if input.len() > LIMIT {
        return Err(Error::Size);
    }
    let doc = json::parse(input)?;
    json::profile_count(&doc)?;
    let bytes = match password {
        None => json::write_open(doc)?,
        Some(secret) => {
            if secret.is_empty() {
                return Err(Error::Password);
            }
            if secret.len() > 1024 {
                return Err(Error::PasswordSize);
            }
            let plain = Zeroizing::new(serde_json::to_vec(&doc).map_err(|_| Error::Json)?);
            password::write(&plain, secret, entropy)?
        }
    };
    if bytes.len() > LIMIT {
        return Err(Error::Size);
    }
    Ok(bytes)
}

// Every offset is checked even when usize is 32 bits on wasm.
struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (chunk, tail) = self.0.split_at_checked(n).ok_or(Error::Damaged)?;
        self.0 = tail;
        Ok(chunk)
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn block(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()?;
        self.take(n as usize)
    }
}
struct Envelope<'a> {
    header: &'a [u8],
    nonce: &'a [u8],
    body: &'a [u8],
}
impl<'a> Envelope<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self> {
        let mut c = Cursor(bytes);
        let header = c.block()?;
        let nonce = c.take(12)?;
        let body = c.block()?;
        // Creator signature is outside the AEAD. Never present it as verified.
        if c.0.len() != 64 || body.len() < 16 || header.is_empty() {
            return Err(Error::Damaged);
        }
        Ok(Self {
            header,
            nonce,
            body,
        })
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use super::*;
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen]
    pub fn decode(input: Vec<u8>, secret: Vec<u8>) -> std::result::Result<String, String> {
        let file = Zeroizing::new(input);
        let secret = Zeroizing::new(secret);
        let data = open(&file, &secret).map_err(|e| format!("{e:?}"))?;
        Ok(serde_json::json!({
            "format":data.format, "count":data.count, "text":data.text,
            "references":data.references
        })
        .to_string())
    }

    #[wasm_bindgen]
    pub fn encode(
        input: Vec<u8>,
        protect: bool,
        secret: Vec<u8>,
        random: Vec<u8>,
    ) -> std::result::Result<Vec<u8>, String> {
        let plain = Zeroizing::new(input);
        let secret = Zeroizing::new(secret);
        let entropy = Zeroizing::new(random);
        create(&plain, protect.then_some(secret.as_slice()), &entropy).map_err(|e| format!("{e:?}"))
    }
}
