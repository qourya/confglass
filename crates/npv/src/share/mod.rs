//! Local, fail-closed translation of already readable profiles to share URIs.
//! Every nonempty field must either be consumed or identified to the user.
mod protocols;
mod xray;
use super::{Error, LIMIT, Result, json};
use base64::prelude::*;
use serde_json::{Map, Value, json as object};
use std::net::{Ipv4Addr, Ipv6Addr};

type Object = Map<String, Value>;

fn present(v: &Value) -> bool {
    !v.is_null() && v.as_str() != Some("")
}

#[derive(Default)]
struct Profile {
    rest: Object,
    errors: Vec<String>,
    notes: Vec<String>,
}

impl Profile {
    fn add(&mut self, name: &str, value: Value) {
        if !present(&value) {
            return;
        }
        if let Some(old) = self.rest.get(name) {
            if old != &value {
                self.errors.push(format!("Conflicting {name}"));
            }
        } else {
            self.rest.insert(name.into(), value);
        }
    }

    fn new(item: &Value) -> Self {
        let mut p = Self::default();
        // Do not join a credential from one object to a host from another.
        let keys = item
            .as_object()
            .unwrap()
            .iter()
            .filter(|(_, value)| present(value))
            .map(|(k, _)| k.as_str());
        if keys
            .clone()
            .any(|k| k.ends_with("Profile") || k == "outbounds")
        {
            let sources = keys
                .filter(|k| {
                    !matches!(
                        *k,
                        "name"
                            | "remarks"
                            | "remark"
                            | "ps"
                            | "tag"
                            | "configVersion"
                            | "subscriptionId"
                            | "addedTime"
                            | "createdAt"
                            | "updatedAt"
                            | "lastUsed"
                    )
                })
                .collect::<Vec<_>>();
            if sources.len() != 1 {
                p.errors.push(format!(
                    "Mixed or unsupported profile sources — {}",
                    sources.join(", ")
                ));
                return p;
            }
        }
        for (key, value) in item.as_object().unwrap() {
            if !present(value) {
                continue;
            }
            let wrapper = match key.as_str() {
                "v2rayProfile" => Some(""),
                "hysteria2Profile" => Some("hysteria2"),
                "tuicProfile" => Some("tuic"),
                "ssrProfile" => Some("ssr"),
                "sshProfile" => Some("ssh"),
                "shadowsocksProfile" => Some("ss"),
                "socksProfile" => Some("socks"),
                "httpProfile" => Some("http"),
                _ => None,
            };
            if let Some(proto) = wrapper {
                if !proto.is_empty() {
                    p.add("protocol", Value::from(proto));
                }
                if let Some(inner) = value.as_object() {
                    for (k, v) in inner {
                        let name = if proto == "ssr" && k == "protocol" && v != "ssr" {
                            "ssrProtocol"
                        } else {
                            k
                        };
                        p.add(name, v.clone());
                    }
                } else {
                    p.errors.push(format!("Invalid {key}"));
                }
            } else {
                p.add(key, value.clone());
            }
        }
        p.flatten_outbound();
        if p.rest.contains_key("name") {
            for k in ["remarks", "remark", "ps", "tag"] {
                if let Some(v) = p.rest.remove(k)
                    && Some(&v) != p.rest.get("name")
                {
                    p.notes
                        .push(format!("Using name for the link label instead of {k}"));
                }
            }
        }
        for key in [
            "configVersion",
            "subscriptionId",
            "addedTime",
            "createdAt",
            "updatedAt",
            "lastUsed",
        ] {
            if p.rest.remove(key).is_some() {
                p.notes.push(format!("{key} is local metadata"));
            }
        }
        p
    }

    fn take(&mut self, names: &str) -> Option<Value> {
        let mut found = None;
        for name in names.split('|') {
            if let Some(v) = self.rest.remove(name) {
                if let Some(old) = &found {
                    if old != &v {
                        self.errors.push(format!("Conflicting {names}"));
                    }
                } else {
                    found = Some(v);
                }
            }
        }
        found
    }
    fn text(&mut self, names: &str) -> String {
        match self.take(names) {
            Some(Value::String(s)) => s,
            None => String::new(),
            _ => {
                self.errors.push(format!("Expected text for {names}"));
                String::new()
            }
        }
    }
    fn scalar(&mut self, names: &str) -> String {
        match self.take(names) {
            Some(Value::String(s)) => s,
            Some(Value::Number(v)) if v.is_u64() => v.to_string(),
            None => String::new(),
            _ => {
                self.errors.push(format!("Invalid {names}"));
                String::new()
            }
        }
    }
    fn list(&mut self, names: &str) -> String {
        match self.take(names) {
            Some(Value::Array(values)) if values.iter().all(Value::is_string) => values
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect::<Vec<_>>()
                .join(","),
            Some(Value::String(s)) => s,
            None => String::new(),
            _ => {
                self.errors.push(format!("Invalid {names}"));
                String::new()
            }
        }
    }
    fn flag(&mut self, names: &str) -> String {
        match self.take(names) {
            None => String::new(),
            Some(v) => match v
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| v.to_string())
                .as_str()
            {
                "true" | "1" => "1".into(),
                "false" | "0" => "0".into(),
                _ => {
                    self.errors.push(format!("Invalid {names}"));
                    String::new()
                }
            },
        }
    }
    fn required(&mut self, names: &str) -> String {
        let s = self.text(names);
        if s.is_empty() {
            self.errors
                .push(format!("Missing {}", names.split('|').next().unwrap()));
        }
        s
    }

    fn scheme(&mut self) -> String {
        if self
            .rest
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|s| matches!(s, "ssr" | "shadowsocksr"))
            && self
                .rest
                .get("protocol")
                .and_then(Value::as_str)
                .is_some_and(|s| !matches!(s, "ssr" | "shadowsocksr"))
        {
            let value = self.rest.remove("protocol").unwrap();
            self.add("ssrProtocol", value);
        }
        let kind = self.scalar("configType");
        let explicit = self.text("protocol|scheme|protocolName");
        let named = if !explicit.is_empty() {
            explicit
        } else if !kind.is_empty() {
            kind.clone()
        } else {
            self.text("type")
        };
        let canonical = |s: &str| match s.to_lowercase().as_str() {
            "1" | "vmess" => "vmess",
            "3" | "ss" | "shadowsocks" => "ss",
            "5" | "vless" => "vless",
            "6" | "trojan" => "trojan",
            "shadowsocksr" | "ssr" => "ssr",
            "hy2" | "hysteria2" => "hysteria2",
            "tuic" => "tuic",
            "socks" | "socks5" => "socks",
            "http" => "http",
            "https" => "https",
            "ssh" => "ssh",
            "anytls" => "anytls",
            "wireguard" | "wg" => "wireguard",
            _ => "",
        };
        let proto = canonical(&named);
        if proto.is_empty() {
            self.errors.push("Unknown protocol or configType".into());
        }
        if !kind.is_empty() && canonical(&kind) != proto {
            self.errors
                .push("Conflicting configType and protocol".into());
        }
        proto.into()
    }
}

fn pct(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 15) as usize] as char);
        }
    }
    out
}

#[derive(Default)]
struct Query(String);
impl Query {
    fn put(&mut self, k: &str, v: &str) {
        if v.is_empty() {
            return;
        }
        self.0.push(if self.0.is_empty() { '?' } else { '&' });
        self.0.push_str(k);
        self.0.push('=');
        self.0.push_str(&pct(v));
    }
}

fn endpoint(server: &str) -> Option<String> {
    let ip = server
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(server);
    if ip.parse::<Ipv6Addr>().is_ok() {
        return Some(format!("[{ip}]"));
    }
    if server.parse::<Ipv4Addr>().is_ok() {
        return Some(server.into());
    }
    let host = server.strip_suffix('.').unwrap_or(server);
    let last = host.rsplit('.').next().unwrap_or("");
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .to_ascii_lowercase()
            .strip_prefix("0x")
            .is_some_and(|n| n.bytes().all(|b| b.is_ascii_hexdigit()))
        || host.len() > 253
        || host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || !host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    Some(server.into())
}

fn render(item: &Value, index: usize) -> Value {
    let mut profile = Profile::new(item);
    let scheme = profile.scheme();
    let name = profile.text("name|remarks|remark|ps|tag");
    let host = profile.required("server|address|add|serverAddress");
    let port = profile.scalar("serverPort|port|server_port");
    let Some(server) = endpoint(&host) else {
        profile
            .errors
            .push("Invalid server address or missing ASCII hostname".into());
        return finish(profile, index, &name, &scheme, String::new());
    };
    if port.parse::<u16>().is_err()
        || port == "0"
        || !port.bytes().all(|c| c.is_ascii_digit())
        || port.starts_with('0')
    {
        profile.errors.push("Invalid server port".into());
    }
    let link = protocols::encode(&mut profile, &scheme, &server, &port, &name);
    finish(profile, index, &name, &scheme, link)
}

fn finish(mut p: Profile, index: usize, name: &str, kind: &str, link: String) -> Value {
    if !p.rest.is_empty() {
        let keys = p
            .rest
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        p.errors.push(format!("No lossless mapping for {keys}"));
    }
    let uri = if p.errors.is_empty() && !link.is_empty() {
        Some(link)
    } else {
        None
    };
    object!({"index":index,"name":name,"scheme":kind,"uri":uri,"errors":p.errors,"notes":p.notes})
}

pub fn links(input: &[u8]) -> Result<Value> {
    if input.len() > LIMIT {
        return Err(Error::Size);
    }
    let mut doc = json::read_plain(input)?;
    json::profile_count(&doc)?;
    let configs = doc["configs"].take();
    let global = doc
        .as_object()
        .unwrap()
        .iter()
        .filter(|(k, v)| k.as_str() != "configs" && present(v))
        .map(|(k, _)| k)
        .collect::<Vec<_>>();
    let items = configs
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(i, v)| render(v, i + 1))
        .collect::<Vec<_>>();
    let lines = items
        .iter()
        .filter_map(|o| o["uri"].as_str())
        .collect::<Vec<_>>();
    let plain = lines.join("\n");
    let encoded = BASE64_STANDARD.encode(&plain);
    Ok(object!({"items":items,"plain":plain,"encoded":encoded,"omitted":global}))
}
