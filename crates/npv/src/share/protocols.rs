use super::{Profile, Query, pct};
use base64::prelude::*;
use serde_json::{Value, json};

fn default(s: &str, fallback: &'static str) -> String {
    if s.is_empty() {
        fallback.to_owned()
    } else {
        s.to_owned()
    }
}

fn uuid(p: &mut Profile, alias: &str) -> String {
    let id = p.required(alias);
    if id.len() != 36
        || !id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
    {
        p.errors.push("Invalid UUID".into());
    }
    id
}

const INSECURE: &str = "allowInsecure|tlsAllowInsecure|insecure|allow_insecure|skipCertVerify";
const SNI: &str = "sni|serverName|server_name|tlsServerName";
const FP: &str = "fingerPrint|fingerprint|fp";

fn tls(p: &mut Profile, q: &mut Query, insecure: &str) {
    q.put("sni", &p.text(SNI));
    q.put("alpn", &p.list("alpn"));
    q.put("fp", &p.text(FP));
    q.put(insecure, &p.flag(INSECURE));
    q.put("ech", &p.text("ech|echConfigList"));
}

fn network(p: &mut Profile) -> String {
    let network = p.text("network|net|transport|type");
    match network.to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" => "tcp".to_owned(),
        "websocket" => "ws".into(),
        "h2" => "http".into(),
        "splithttp" => "xhttp".into(),
        "ws" | "grpc" | "http" | "httpupgrade" | "xhttp" | "kcp" | "quic" => {
            network.to_ascii_lowercase()
        }
        _ => {
            p.errors.push("Unsupported network".into());
            String::new()
        }
    }
}

fn security(p: &mut Profile, proto: &str) -> String {
    let mode = p.text("security|streamSecurity").to_ascii_lowercase();
    let tls = match p.take("tls") {
        Some(Value::Bool(true)) => "tls".to_owned(),
        Some(Value::Bool(false)) => "none".to_owned(),
        Some(Value::String(s)) => s.to_ascii_lowercase(),
        Some(_) => {
            p.errors.push("Unsupported tls object".into());
            String::new()
        }
        None => String::new(),
    };
    if !tls.is_empty() && !mode.is_empty() && tls != mode {
        p.errors.push("Conflicting security and tls".into());
    }
    let value = if mode.is_empty() { tls } else { mode };
    let value = default(&value, if proto == "trojan" { "tls" } else { "none" });
    if !matches!(value.as_str(), "none" | "tls" | "reality") {
        p.errors.push("Unsupported security".into());
    }
    value
}
fn key32(p: &mut Profile, names: &str, required: bool) -> String {
    let value = p.text(names);
    if (!value.is_empty() || required)
        && !crate::json::base64_bytes(&value).is_ok_and(|bytes| bytes.len() == 32)
    {
        p.errors.push(format!("Invalid 32-byte key for {names}"));
    }
    value
}

fn xray(p: &mut Profile, proto: &str, q: &mut Query) -> String {
    let user = if proto == "vless" {
        q.put("encryption", &default(&p.text("method|encryption"), "none"));
        uuid(p, "password|uuid|id")
    } else {
        p.required("password|pass")
    };
    let sec = security(p, proto);
    q.put("security", &sec);
    if sec == "reality" {
        q.put("sni", &p.required(SNI));
        q.put("pbk", &key32(p, "publicKey|pbk|realityPublicKey", true));
        let short = p.text("shortId|sid|realityShortId");
        if short.len() > 16
            || !short.len().is_multiple_of(2)
            || !short.bytes().all(|c| c.is_ascii_hexdigit())
        {
            p.errors.push("Invalid REALITY shortId".into());
        }
        q.put("sid", &short);
        q.put("fp", &p.text(FP));
        q.put("spx", &p.text("spiderX|spx"));
        q.put("pqv", &p.text("mldsa65Verify|pqv"));
        q.put("alpn", &p.list("alpn"));
    } else if sec == "tls" {
        tls(p, q, "allowInsecure");
        q.put("pcs", &p.text("pinnedPeerCertSha256|pcs"));
        q.put("vcn", &p.text("verifyPeerCertByName|vcn"));
    }
    if proto == "vless" {
        q.put("flow", &p.text("flow"));
    }
    let net = network(p);
    q.put("type", &net);
    match net.as_str() {
        "grpc" => {
            q.put("serviceName", &p.text("serviceName|path"));
            q.put("authority", &p.text("authority|host"));
            q.put("mode", &p.text("mode"));
        }
        "quic" => {
            q.put("quicSecurity", &p.text("quicSecurity"));
            q.put("key", &p.text("key"));
        }
        "kcp" => q.put("seed", &p.text("seed")),
        _ => {
            q.put("host", &p.text("host|wsHost"));
            q.put("path", &p.text("path|wsPath"));
            if net == "xhttp" {
                q.put("mode", &p.text("mode|xhttpMode"));
                if let Some(extra) = p.take("xhttpExtra|extra") {
                    let value = if let Some(s) = extra.as_str() {
                        s.into()
                    } else {
                        extra.to_string()
                    };
                    q.put("extra", &value);
                }
            }
            if net == "ws" {
                q.put("ed", &p.scalar("maxEarlyData|ed"));
                q.put("eh", &p.text("earlyDataHeaderName|eh"));
            }
        }
    }
    q.put("headerType", &p.text("headerType"));
    q.put("fm", &p.text("finalmask|fm"));
    pct(&user)
}

fn vmess(p: &mut Profile, server: &str, port: &str, name: &str) -> String {
    let net = network(p);
    let tls = security(p, "vmess");
    if tls == "reality" {
        p.errors
            .push("VMess v2 JSON cannot represent REALITY".into());
    }
    let aid = default(&p.scalar("alterId|aid"), "0");
    if aid.parse::<u16>().is_err() {
        p.errors.push("Invalid alterId".into());
    }
    let (host, path, kind) = match net.as_str() {
        "grpc" => (
            p.text("authority|host"),
            p.text("serviceName|path"),
            p.text("mode|headerType"),
        ),
        "xhttp" => (
            p.text("host"),
            p.text("path"),
            p.text("xhttpMode|mode|headerType"),
        ),
        _ => (
            p.text("host|wsHost"),
            p.text("path|wsPath"),
            p.text("headerType"),
        ),
    };
    let mut obj = json!({"v":"2","ps":name,"add":server.trim_matches(['[',']']),"port":port,
        "id":uuid(p,"password|uuid|id"),"aid":aid,"scy":default(&p.text("method|cipher|scy|encryption"),"auto"),
        "net":net,"type":default(&kind,"none"),"host":host,"path":path,
        "tls":if tls=="none"{""}else{"tls"},"sni":p.text(SNI),"alpn":p.list("alpn"),"fp":p.text(FP)});
    let insecure = p.flag(INSECURE);
    if !insecure.is_empty() {
        obj["allowInsecure"] = Value::Bool(insecure == "1");
        p.notes
            .push("VMess allowInsecure support depends on the client".into());
    }
    format!("vmess://{}", BASE64_STANDARD.encode(obj.to_string()))
}

fn ssr(p: &mut Profile, server: &str, port: &str, name: &str) -> String {
    let b64 = BASE64_URL_SAFE_NO_PAD;
    let protocol = default(
        &p.text("ssrProtocol|protocolNameSSR|protocolType"),
        "origin",
    );
    let method = p.required("method|cipher");
    let obfs = default(&p.text("obfs"), "plain");
    if [&protocol, &method, &obfs].into_iter().any(|s| {
        !s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
    }) {
        p.errors.push("Invalid SSR method, protocol or obfs".into());
    }
    let secret = b64.encode(p.required("password|pass"));
    let mut q = Query::default();
    q.put("remarks", &b64.encode(name));
    for (param, alias) in [
        ("protoparam", "protocolParam|protoparam|protocol_param"),
        ("obfsparam", "obfsParam|obfsparam|obfs_param"),
        ("group", "group"),
    ] {
        q.put(param, &b64.encode(p.text(alias)));
    }
    let fields = format!(
        "{server}:{port}:{protocol}:{method}:{obfs}:{secret}/{}",
        q.0
    );
    format!("ssr://{}", b64.encode(fields))
}

pub(super) fn encode(p: &mut Profile, proto: &str, server: &str, port: &str, name: &str) -> String {
    if p.rest
        .get("path")
        .or_else(|| p.rest.get("wsPath"))
        .and_then(Value::as_str)
        .is_some_and(|path| path.contains('#'))
    {
        p.notes.push(
            "Hiddify may truncate a path containing #. Check the imported path before use".into(),
        );
    }
    let mut q = Query::default();
    let mut slash = "";
    let auth = match proto {
        "vmess" => return vmess(p, server, port, name),
        "ssr" => return ssr(p, server, port, name),
        "vless" | "trojan" => xray(p, proto, &mut q),
        "ss" => {
            let method = p.required("method|cipher");
            if !method
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            {
                p.errors.push("Invalid Shadowsocks method".into());
            }
            let password = p.required("password|pass");
            let plugin = p.text("plugin");
            if !plugin.is_empty() {
                slash = "/";
                let opts = p.text("pluginOpts|pluginOptions|plugin_opts");
                q.put(
                    "plugin",
                    &if opts.is_empty() {
                        plugin
                    } else {
                        format!("{plugin};{opts}")
                    },
                );
            }
            if p.rest.contains_key("network") && network(p) != "tcp" {
                p.errors
                    .push("Shadowsocks network requires a plugin".into());
            }
            if p.rest.contains_key("security") && security(p, proto) != "none" {
                p.errors
                    .push("Shadowsocks security requires a plugin".into());
            }
            if method.starts_with("2022-") {
                format!("{}:{}", pct(&method), pct(&password))
            } else {
                BASE64_URL_SAFE_NO_PAD.encode(format!("{method}:{password}"))
            }
        }
        "hysteria2" | "tuic" | "anytls" => {
            let tuic = proto == "tuic";
            tls(p, &mut q, if tuic { "allow_insecure" } else { "insecure" });
            if (p.rest.contains_key("security") || p.rest.contains_key("tls"))
                && security(p, proto) != "tls"
            {
                p.errors.push("This protocol requires TLS".into());
            }
            if tuic {
                q.put(
                    "congestion_control",
                    &p.text("congestionControl|congestion_control|congestion"),
                );
                let relay = p.text("udpRelayMode|udp_relay_mode");
                if !relay.is_empty() {
                    p.notes.push("v2rayN may ignore udp_relay_mode".into());
                }
                q.put("udp_relay_mode", &relay);
                q.put(
                    "zero_rtt_handshake",
                    &p.flag("zeroRttHandshake|zero_rtt_handshake"),
                );
                q.put("disable_sni", &p.flag("disableSni|disable_sni"));
                q.put("heartbeat", &p.scalar("heartbeat"));
                format!(
                    "{}:{}",
                    uuid(p, "uuid|id|username"),
                    pct(&p.required("password|pass"))
                )
            } else {
                if proto == "hysteria2" {
                    q.put("obfs", &p.text("obfs|obfsType"));
                    q.put(
                        "obfs-password",
                        &p.text("obfsPassword|obfs-password|obfs_password"),
                    );
                    q.put("pinSHA256", &p.text("pinSHA256|pinSha256"));
                    q.put("mport", &p.list("mport|ports"));
                    q.put("upmbps", &p.scalar("upmbps|upMbps"));
                    q.put("downmbps", &p.scalar("downmbps|downMbps"));
                }
                pct(&p.required("password|auth|pass"))
            }
        }
        "socks" | "http" | "https" | "ssh" => {
            let user = p.text("username|user");
            let password = p.text("password|pass");
            if user.is_empty() && !password.is_empty() {
                p.errors.push("Missing username".into());
            }
            if user.is_empty() {
                String::new()
            } else if password.is_empty() {
                pct(&user)
            } else {
                format!("{}:{}", pct(&user), pct(&password))
            }
        }
        "wireguard" => {
            q.put("publickey", &key32(p, "publicKey|publickey", true));
            q.put(
                "presharedkey",
                &key32(p, "preSharedKey|presharedKey|presharedkey", false),
            );
            q.put("address", &p.list("localAddress|localAddresses|ip"));
            q.put("dns", &p.list("dns"));
            q.put("mtu", &p.scalar("mtu"));
            q.put("reserved", &p.list("reserved"));
            pct(&key32(p, "privateKey|secretKey", true))
        }
        _ => return String::new(),
    };
    let at = if auth.is_empty() { "" } else { "@" };
    let label = if name.is_empty() {
        String::new()
    } else {
        format!("#{}", pct(name))
    };
    format!("{proto}://{auth}{at}{server}:{port}{slash}{}{label}", q.0)
}
