//! NPVS v5 creator-password and recipient import.
use super::{Cursor, Envelope, Error, LIMIT, Result, Value, json, password, recipient};
use hkdf::Hkdf;
use sha2::Sha256;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

fn subkey(key: &[u8], salt: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(salt), key)
        .expand(info, &mut out[..])
        .map_err(|_| Error::Damaged)?;
    Ok(out)
}

pub fn read(env: &Envelope, password: &[u8], private: Option<&[u8]>) -> Result<(Value, String)> {
    let mut header = Cursor(env.header);
    if header.take(1)? != [1] {
        return Err(Error::Version);
    }
    let config_id: &[u8; 16] = header.take(16)?.try_into().unwrap();
    header.take(33)?;
    let method = header.take(1)?[0];
    let entries = header.u16()? as usize;
    if entries > 1024 {
        return Err(Error::Damaged);
    }
    let mut wraps = recipient::Wraps::new();
    for _ in 0..entries {
        let fp = header.take(32)?.try_into().unwrap();
        let wrap = header.take(93)?.try_into().unwrap();
        if wraps.insert(fp, wrap).is_some() {
            return Err(Error::Damaged);
        }
    }
    let passphrase = match method {
        0 if wraps.is_empty() => return Err(Error::Damaged),
        0 => None,
        1 if !wraps.is_empty() => return Err(Error::MixedMode),
        1 if private.is_some() => return Err(Error::Damaged),
        1 => Some((header.u32()?, header.take(16)?, header.take(60)?)),
        2 => return Err(Error::AppKey),
        _ => return Err(Error::Version),
    };
    let prefix = &env.header[..env.header.len() - header.0.len()];
    let metadata = header.block()?;
    if !header.0.is_empty() || metadata.len() < 16 {
        return Err(Error::Damaged);
    }

    let mut body = Cursor(env.body);
    if body.take(4)? != b"NPF\x01" {
        return Err(Error::Version);
    }
    let id = body.take(32)?;
    let mut records = BTreeMap::new();
    for _ in 0..body.u16()? {
        let seq = body.u16()?;
        body.take(2)?;
        let len = body.u16()? as usize;
        if len < 16 || records.insert(seq, body.take(len)?).is_some() {
            return Err(Error::Damaged);
        }
    }
    if !matches!(body.0.len(), 0 | 32) || !records.contains_key(&u16::MAX) {
        return Err(Error::Damaged);
    }

    let dek = match passphrase {
        Some((rounds, salt, wrapped)) => password::unwrap(password, salt, rounds, wrapped)?,
        None => recipient::unwrap(config_id, &wraps, private)?,
    };
    let key = subkey(&dek, env.nonce, b"NPVS-v5/metadata")?;
    let meta = password::unseal(&key[..], env.nonce, metadata, prefix)?;
    let metadata = json::parse(&meta)?;
    if private.is_some() {
        recipient::check_policy(&metadata["policy"])?;
    }

    let mut fields = BTreeMap::new();
    for (seq, record) in records {
        let mut info = b"NPV-fields-v1/field/".to_vec();
        info.extend(seq.to_be_bytes());
        let key = subkey(&dek, id, &info)?;
        let mut aad = b"NPV-fields-v1/record/".to_vec();
        aad.extend(id);
        aad.extend(seq.to_be_bytes());
        aad.extend(((record.len() - 16) as u32).to_be_bytes());
        // Each sequence has its own derived key. Duplicate sequence numbers were rejected above.
        fields.insert(seq, password::unseal(&key[..], &[0; 12], record, &aad)?);
    }
    let mut doc = json::parse(&fields.remove(&u16::MAX).ok_or(Error::Damaged)?)?;
    if doc["kind"] == "v2-issuer" {
        return Err(Error::Issuer);
    }
    // Keep the authenticated source available for comparison. In v5 a numeric
    // literal and a reference can be indistinguishable without a profile schema.
    let original = serde_json::to_string_pretty(&doc).map_err(|_| Error::Json)?;
    let configs = doc
        .get_mut("configs")
        .and_then(Value::as_array_mut)
        .ok_or(Error::Profiles)?;
    let mut remaining = LIMIT;
    for config in configs {
        reconstruct(config, &fields, &mut remaining, false)?;
    }
    Ok((doc, original))
}

// A record ID alone has no type information. Only expand integers at known
// string positions. Unknown subtrees, ports, enums, IDs and counters are data.
fn reconstruct(
    node: &mut Value,
    fields: &BTreeMap<u16, Zeroizing<Vec<u8>>>,
    remaining: &mut usize,
    text_field: bool,
) -> Result<()> {
    match node {
        Value::Array(values) => {
            for value in values {
                reconstruct(value, fields, remaining, text_field)?;
            }
        }
        Value::Object(object) => {
            for (field, value) in object {
                let text = matches!(
                    field.as_str(),
                    "name"
                        | "remarks"
                        | "remark"
                        | "ps"
                        | "server"
                        | "address"
                        | "host"
                        | "password"
                        | "username"
                        | "uuid"
                        | "method"
                        | "network"
                        | "headerType"
                        | "path"
                        | "security"
                        | "sni"
                        | "serverName"
                        | "alpn"
                        | "fingerPrint"
                        | "fingerprint"
                        | "flow"
                        | "publicKey"
                        | "shortId"
                        | "spiderX"
                        | "mode"
                        | "serviceName"
                        | "authority"
                        | "xhttpMode"
                        | "xhttpExtra"
                        | "pinnedPeerCertSha256"
                        | "verifyPeerCertByName"
                        | "plugin"
                        | "pluginOpts"
                        | "obfs"
                        | "obfsParam"
                        | "obfsPassword"
                        | "protocolParam"
                        | "congestionControl"
                        | "udpRelayMode"
                        | "customConfig"
                        | "configJson"
                );
                let profile = matches!(
                    field.as_str(),
                    "v2rayProfile"
                        | "hysteria2Profile"
                        | "tuicProfile"
                        | "ssrProfile"
                        | "shadowsocksProfile"
                        | "sshProfile"
                        | "socksProfile"
                        | "httpProfile"
                );
                if text || profile {
                    reconstruct(value, fields, remaining, text)?;
                } else {
                    // Inline markers carry their own type even in a future schema.
                    json::visit(value, &mut decode_marker)?;
                }
            }
        }
        value => {
            if text_field
                && let Some(id) = value.as_u64().and_then(|n| u16::try_from(n).ok())
                && let Some(bytes) = fields.get(&id)
            {
                *remaining = remaining.checked_sub(bytes.len()).ok_or(Error::Size)?;
                let raw = std::str::from_utf8(bytes).map_err(|_| Error::Encoding)?;
                let text = raw.trim();
                *value = Value::String(if text.starts_with('"') && text.ends_with('"') {
                    serde_json::from_str::<String>(text).map_err(|_| Error::Encoding)?
                } else {
                    raw.into()
                });
            }
            decode_marker(value)?;
        }
    }
    Ok(())
}

fn decode_marker(item: &mut Value) -> Result<()> {
    if let Value::String(s) = item
        && s.starts_with("npvs1:")
    {
        *s = json::marker(s)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_expand_known_strings_and_decode_once() {
        let map = BTreeMap::from([
            (1, Zeroizing::new(b"  sample  ".to_vec())),
            (2, Zeroizing::new(br#""npvs1:Y2FmZQ==""#.to_vec())),
        ]);
        let mut config = json!({"name":1,"v2rayProfile":{"configType":1,"port":2,"serverPort":1,
            "alterId":1,"host":2,"server":2,"alpn":[1,2],"insecure":1,"id":2,"extension":{"name":1}},
            "other":[1,2,{"host":2}],"future":"npvs1:Y2FmZQ==","password":"npvs1:bnB2czE6WVE9PQ=="});
        reconstruct(&mut config, &map, &mut LIMIT.clone(), false).unwrap();
        assert_eq!(
            config,
            json!({"name":"  sample  ","v2rayProfile":{"configType":1,"port":2,"serverPort":1,
            "alterId":1,"host":"cafe","server":"cafe","alpn":["  sample  ","cafe"],"insecure":1,"id":2,"extension":{"name":1}},
            "other":[1,2,{"host":2}],"future":"cafe","password":"npvs1:YQ=="})
        );
    }

    #[test]
    fn record_limits_apply_to_every_use() {
        let fields = BTreeMap::from([
            (0, Zeroizing::new(b"long".to_vec())),
            (1, Zeroizing::new(vec![255])),
        ]);
        assert_eq!(
            reconstruct(&mut json!({"host":0,"server":0}), &fields, &mut 7, false),
            Err(Error::Size)
        );
        assert_eq!(
            reconstruct(&mut json!({"host":1}), &fields, &mut 10, false),
            Err(Error::Encoding)
        );
        let mut config = json!({"server":65535,"port":1,"configType":0,"enabled":false});
        let original = config.clone();
        reconstruct(&mut config, &fields, &mut 10, false).unwrap();
        assert_eq!(config, original);
    }
}
