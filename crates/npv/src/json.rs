use crate::{Error, LIMIT, Result};
use base64::prelude::*;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

pub fn base64_bytes(text: &str) -> Result<Vec<u8>> {
    [
        BASE64_URL_SAFE_NO_PAD,
        BASE64_URL_SAFE,
        BASE64_STANDARD_NO_PAD,
        BASE64_STANDARD,
    ]
    .iter()
    .find_map(|e| e.decode(text).ok())
    .ok_or(Error::Encoding)
}

// Reject duplicate keys before a JSON map can silently discard an earlier value.
struct Budget<'b> {
    depth: u8,
    nodes: &'b mut usize,
}
impl<'de> DeserializeSeed<'de> for Budget<'_> {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Value, D::Error> {
        if self.depth > 32 || *self.nodes == 0 {
            return Err(de::Error::custom("structure limit"));
        }
        *self.nodes -= 1;
        deserializer.deserialize_any(self)
    }
}
impl Budget<'_> {
    fn child(&mut self) -> Budget<'_> {
        Budget {
            depth: self.depth + 1,
            nodes: self.nodes,
        }
    }
}
impl<'de> Visitor<'de> for Budget<'_> {
    type Value = Value;
    fn expecting(&self, out: &mut fmt::Formatter) -> fmt::Result {
        out.write_str("a JSON value")
    }
    fn visit_unit<E>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E>(self, v: bool) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E>(self, v: i64) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E>(self, v: u64) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Value, E> {
        // serde_json falls back to f64 on integer overflow. Never silently round such an ID.
        if v.abs() >= (1_u64 << 53) as f64 {
            return Err(de::Error::custom("number out of range"));
        }
        Ok(v.into())
    }
    fn visit_str<E>(self, v: &str) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_seq<S: SeqAccess<'de>>(mut self, mut seq: S) -> std::result::Result<Value, S::Error> {
        let mut out = vec![];
        while let Some(item) = seq.next_element_seed(self.child())? {
            out.push(item);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<M: MapAccess<'de>>(mut self, mut map: M) -> std::result::Result<Value, M::Error> {
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key)
                || matches!(key.as_str(), "__proto__" | "constructor" | "prototype")
            {
                return Err(de::Error::custom("ambiguous key"));
            }
            out.insert(key, map.next_value_seed(self.child())?);
        }
        Ok(Value::Object(out))
    }
}

pub fn parse(bytes: &[u8]) -> Result<Value> {
    let mut reader = serde_json::Deserializer::from_slice(bytes);
    let value = Budget {
        depth: 0,
        nodes: &mut 50_000,
    }
    .deserialize(&mut reader)
    .map_err(|_| Error::Json)?;
    reader.end().map_err(|_| Error::Json)?;
    Ok(value)
}

pub fn profile_count(doc: &Value) -> Result<usize> {
    let items = doc
        .get("configs")
        .and_then(Value::as_array)
        .ok_or(Error::Profiles)?;
    if !(1..=2000).contains(&items.len())
        || items
            .iter()
            .any(|v| v.as_object().is_none_or(|o| o.is_empty()))
    {
        return Err(Error::Profiles);
    }
    Ok(items.len())
}

pub fn visit(doc: &mut Value, f: &mut impl FnMut(&mut Value) -> Result<()>) -> Result<()> {
    match doc {
        Value::Array(a) => {
            for item in a {
                visit(item, f)?;
            }
        }
        Value::Object(o) => {
            for item in o.values_mut() {
                visit(item, f)?;
            }
        }
        item => f(item)?,
    }
    Ok(())
}

pub fn marker(text: &str) -> Result<String> {
    let Some(token) = text.strip_prefix("npvs1:") else {
        return Ok(text.into());
    };
    if token.is_empty() || token.len() > LIMIT {
        return Err(Error::Encoding);
    }
    String::from_utf8(base64_bytes(token)?).map_err(|_| Error::Encoding)
}
pub fn read_open(bytes: &[u8]) -> Result<Value> {
    let mut doc = parse(bytes)?;
    visit(&mut doc, &mut |item| {
        if let Value::String(s) = item
            && s.starts_with("npvs1:")
        {
            *s = marker(s)?;
        }
        Ok(())
    })?;
    Ok(doc)
}
pub fn write_open(mut doc: Value) -> Result<Vec<u8>> {
    // An input string that literally starts with the reserved prefix must survive another read.
    visit(&mut doc, &mut |item| {
        if let Value::String(s) = item
            && s.starts_with("npvs1:")
        {
            *s = format!("npvs1:{}", BASE64_URL_SAFE_NO_PAD.encode(s.as_bytes()));
        }
        Ok(())
    })?;
    let mut out = b"NPVO1\n".to_vec();
    serde_json::to_writer(&mut out, &doc).map_err(|_| Error::Json)?;
    Ok(out)
}

// Plain JSON exported by other readers can contain an already decoded legacy
// profile, a list, or the complete configs object. Never interpret a protected
// frame or an envelope header as a cleartext export.
pub fn read_plain(bytes: &[u8]) -> Result<Value> {
    let doc = parse(bytes)?;
    fn protected(value: &Value) -> bool {
        ["passphrase", "appKey", "recipients", "wrap", "ciphertext"]
            .iter()
            .any(|key| value.get(key).is_some())
    }
    fn profile(value: &Value) -> bool {
        value.is_object()
            && !protected(value)
            && (value.get("outbounds").is_some_and(Value::is_array)
                || value
                    .as_object()
                    .is_some_and(|o| o.keys().any(|k| k.ends_with("Profile")))
                || value.get("configType").is_some()
                || value.get("protocol").is_some()
                || value.get("server").is_some())
    }
    let wrapped = match doc {
        Value::Object(ref obj) if obj.contains_key("configs") => {
            if protected(&doc)
                || doc["configs"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(protected))
            {
                return Err(Error::Format);
            }
            return Ok(doc);
        }
        Value::Array(ref values) if values.iter().all(profile) => {
            serde_json::json!({"configs":doc})
        }
        _ if profile(&doc) => serde_json::json!({"configs":[doc]}),
        _ => return Err(Error::Format),
    };
    parse(&serde_json::to_vec(&wrapped).map_err(|_| Error::Json)?)
}
