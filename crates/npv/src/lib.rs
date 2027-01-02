//! Stateless NPV codec. No file system, network, logging or ambient randomness.
#![forbid(unsafe_code)]
pub mod glass;
mod json;
mod password;
mod recipient;
mod records;
pub mod share;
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
    LegacySubscriptionKey,
    AppKey,
    RecipientKey,
    RecipientV0,
    MixedMode,
    PrivateKey,
    PublicKey,
    KeyMismatch,
    Signature,
    RecipientAuth,
    Policy,
    Issuer,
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
    pub recipient: bool,
    pub count: usize,
    pub text: String,
    pub references: Option<String>,
}

pub fn open(input: &[u8], password: &[u8]) -> Result<Opened> {
    if password.len() > 1024 {
        return Err(Error::PasswordSize);
    }
    read(input, password, None)
}

pub fn open_recipient(input: &[u8], key: &[u8]) -> Result<Opened> {
    read(input, &[], Some(key))
}

fn read(input: &[u8], password: &[u8], key: Option<&[u8]>) -> Result<Opened> {
    if input.len() > LIMIT {
        return Err(Error::Size);
    }
    let input = input.strip_prefix(b"\xef\xbb\xbf").unwrap_or(input);
    // Accept one transport layer only, and only around a recognizable NPV frame.
    let decoded;
    let input = if input
        .iter()
        .filter(|b| !b.is_ascii_whitespace())
        .take(4)
        .eq(b"TlBW")
    {
        let token = Zeroizing::new(
            input
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect::<Vec<_>>(),
        );
        decoded = Zeroizing::new(json::base64_bytes(
            std::str::from_utf8(&token).map_err(|_| Error::Encoding)?,
        )?);
        decoded.as_slice()
    } else {
        input
    };
    if key.is_some() && !matches!(input, [b'N', b'P', b'V', b'S', 1 | 5, ..]) {
        return Err(Error::Version);
    }
    let mut references = None;
    let (format, doc) = if let Some(bytes) = input.strip_prefix(b"NPVO1") {
        if !matches!(bytes.first(), Some(b'{' | b' ' | b'\t' | b'\n' | b'\r')) {
            return Err(Error::Version);
        }
        ("NPVO1", json::read_open(bytes)?)
    } else if input.trim_ascii_start().starts_with(b"NPVTSUB1") {
        return Err(Error::LegacySubscriptionKey);
    } else if input.trim_ascii_start().starts_with(b"NPVT1") {
        return Err(Error::LegacyKey);
    } else if let Some(bytes) = input.strip_prefix(b"NPVS") {
        match bytes.split_first().ok_or(Error::Damaged)? {
            (&v @ (0 | 1), body) => {
                let env = Envelope::parse(body)?;
                let header = json::parse(env.header)?;
                if !header.is_object() {
                    return Err(Error::Damaged);
                }
                if header
                    .get("v")
                    .is_some_and(|hv| hv.as_u64() != Some(v.into()))
                {
                    return Err(Error::Version);
                }
                let pass = &header["passphrase"];
                let recipients = match &header["recipients"] {
                    Value::Null => false,
                    Value::Array(entries) => !entries.is_empty(),
                    _ => return Err(Error::Damaged),
                };
                let app = !header["appKey"].is_null();
                if [!pass.is_null(), recipients, app]
                    .into_iter()
                    .filter(|b| *b)
                    .count()
                    > 1
                {
                    return Err(Error::MixedMode);
                }
                if !pass.is_null() && key.is_none() {
                    (
                        if v == 0 { "NPVS v0" } else { "NPVS v1" },
                        password::read(&env, pass, password)?,
                    )
                } else if app {
                    return Err(Error::AppKey);
                } else if recipients {
                    if v == 0 {
                        return Err(Error::RecipientV0);
                    }
                    ("NPVS v1", recipient::read(input, &env, &header, key)?)
                } else {
                    return Err(Error::Damaged);
                }
            }
            (5, body) => {
                let (doc, original) = records::read(&Envelope::parse(body)?, password, key)
                    .map_err(|e| {
                        if key.is_some() && e == Error::Authentication {
                            Error::RecipientAuth
                        } else {
                            e
                        }
                    })?;
                references = Some(original);
                ("NPVS v5", doc)
            }
            _ => return Err(Error::Version),
        }
    } else if matches!(input.trim_ascii_start().first(), Some(b'{' | b'[')) {
        ("Profile JSON", json::read_plain(input)?)
    } else if input.starts_with(b"NPV") {
        return Err(Error::Version);
    } else {
        return Err(Error::Format);
    };
    if doc["kind"] == "v2-issuer" {
        return Err(Error::Issuer);
    }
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
        recipient: key.is_some(),
        count,
        text,
        references,
    })
}

pub fn create(input: &[u8], password: Option<&[u8]>, entropy: &[u8]) -> Result<Vec<u8>> {
    export(input, |doc| match password {
        None => json::write_open(doc),
        Some(secret) => {
            if secret.is_empty() {
                return Err(Error::Password);
            }
            if secret.len() > 1024 {
                return Err(Error::PasswordSize);
            }
            let plain = Zeroizing::new(serde_json::to_vec(&doc).map_err(|_| Error::Json)?);
            password::write(&plain, secret, entropy)
        }
    })
}

pub fn create_recipient(
    input: &[u8],
    public: &[u8],
    entropy: &[u8],
    issued_at: &str,
) -> Result<Vec<u8>> {
    export(input, |doc| {
        let plain = Zeroizing::new(serde_json::to_vec(&doc).map_err(|_| Error::Json)?);
        recipient::write(&plain, public, entropy, issued_at)
    })
}

fn export(input: &[u8], write: impl FnOnce(Value) -> Result<Vec<u8>>) -> Result<Vec<u8>> {
    if input.len() > LIMIT {
        return Err(Error::Size);
    }
    let doc = json::parse(input)?;
    if doc["kind"] == "v2-issuer" {
        return Err(Error::Issuer);
    }
    json::profile_count(&doc)?;
    let bytes = write(doc)?;
    if bytes.len() > LIMIT {
        return Err(Error::Size);
    }
    Ok(bytes)
}

fn v1_frame(header: &[u8], nonce: &[u8], sealed: &[u8]) -> Vec<u8> {
    let mut out = b"NPVS\x01".to_vec();
    out.extend((header.len() as u32).to_be_bytes());
    out.extend(header);
    out.extend(nonce);
    out.extend((sealed.len() as u32).to_be_bytes());
    out.extend(sealed);
    out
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
        // Only the signed recipient profile verifies the final 64 bytes.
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
    pub fn share_links(input: Vec<u8>) -> std::result::Result<String, String> {
        share::links(&Zeroizing::new(input))
            .map(|v| v.to_string())
            .map_err(|e| format!("{e:?}"))
    }

    #[wasm_bindgen]
    pub fn glass_transform(
        input: Vec<u8>,
        encrypt: bool,
        text: bool,
        random: Vec<u8>,
    ) -> std::result::Result<Vec<u8>, String> {
        glass::transform(
            &Zeroizing::new(input),
            encrypt,
            text,
            &Zeroizing::new(random),
        )
        .map_err(str::to_owned)
    }

    #[wasm_bindgen]
    pub fn decode(input: Vec<u8>, secret: Vec<u8>) -> std::result::Result<String, String> {
        let file = Zeroizing::new(input);
        let secret = Zeroizing::new(secret);
        result(open(&file, &secret))
    }

    #[wasm_bindgen]
    pub fn decode_recipient(input: Vec<u8>, key: Vec<u8>) -> std::result::Result<String, String> {
        result(open_recipient(&Zeroizing::new(input), &Zeroizing::new(key)))
    }

    fn result(data: Result<Opened>) -> std::result::Result<String, String> {
        let data = data.map_err(|e| format!("{e:?}"))?;
        Ok(serde_json::json!({
            "format":data.format, "count":data.count, "text":data.text,
            "references":data.references,"recipient":data.recipient
        })
        .to_string())
    }

    #[wasm_bindgen]
    pub fn encode_recipient(
        input: Vec<u8>,
        public: Vec<u8>,
        random: Vec<u8>,
        issued_at: &str,
    ) -> std::result::Result<Vec<u8>, String> {
        create_recipient(
            &Zeroizing::new(input),
            &Zeroizing::new(public),
            &Zeroizing::new(random),
            issued_at,
        )
        .map_err(|e| format!("{e:?}"))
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
