//! Map a single standalone Xray outbound without silently dropping routing,
//! extra users, transport extensions, or unrecognized nested options.
use super::{Profile, Value, present};

impl Profile {
    pub(super) fn flatten_outbound(&mut self) {
        if let Some(outbounds) = self.rest.remove("outbounds") {
            match outbounds.as_array().map(Vec::as_slice) {
                Some([one]) if one.is_object() => {
                    for (k, v) in one.as_object().unwrap() {
                        self.add(k, v.clone());
                    }
                }
                _ => self
                    .errors
                    .push("outbounds requires exactly one standalone proxy".into()),
            }
        }
        if let Some(settings) = self.rest.remove("settings") {
            for k in self.rest.keys() {
                if !matches!(
                    k.as_str(),
                    "protocol" | "tag" | "name" | "remarks" | "streamSettings"
                ) {
                    self.errors
                        .push(format!("Field {k} conflicts with Xray settings"));
                }
            }
            self.fields("settings", &settings);
        }
        if let Some(stream) = self.rest.remove("streamSettings") {
            self.fields("streamSettings", &stream);
        }
    }

    fn fields(&mut self, path: &str, node: &Value) {
        let Some(obj) = node.as_object() else {
            self.errors.push(format!("Invalid {path}"));
            return;
        };
        for (k, v) in obj {
            if !present(v) {
                continue;
            }
            let label = format!("{path}.{k}");
            if path == "streamSettings"
                && let Some(expected) = k.strip_suffix("Settings")
            {
                let selector = if matches!(expected, "tls" | "reality") {
                    "security"
                } else {
                    "network"
                };
                if node[selector] != expected {
                    self.errors.push(format!("Inactive or conflicting {label}"));
                    continue;
                }
            }
            if path == "settings" && matches!(k.as_str(), "vnext" | "servers") {
                let proto = self.rest.get("protocol").and_then(Value::as_str);
                let valid = matches!(
                    (k.as_str(), proto),
                    ("vnext", Some("vmess" | "vless"))
                        | (
                            "servers",
                            Some("shadowsocks" | "ss" | "trojan" | "socks" | "http")
                        )
                );
                if !valid {
                    self.errors.push(format!("Conflicting {label}"));
                    continue;
                }
            }
            let key = match (path, k.as_str()) {
                ("settings", "vnext" | "servers") | ("settings.vnext", "users") => {
                    match v.as_array().map(Vec::as_slice) {
                        Some([one]) => self.fields(&label, one),
                        _ => self.errors.push(format!("{label} requires one entry")),
                    }
                    continue;
                }
                (
                    "settings.vnext" | "settings.servers",
                    "address" | "port" | "password" | "method",
                ) => k,
                ("settings.vnext.users", "id" | "flow" | "encryption" | "alterId") => k,
                ("settings.vnext.users", "security") => "method",
                ("settings.vnext.users", "email") => {
                    self.notes.push(format!("{label} is local metadata"));
                    continue;
                }
                ("streamSettings", "network" | "security") => k,
                (
                    "streamSettings",
                    "tlsSettings"
                    | "realitySettings"
                    | "wsSettings"
                    | "httpupgradeSettings"
                    | "grpcSettings"
                    | "xhttpSettings",
                )
                | ("streamSettings.wsSettings", "headers") => {
                    self.fields(&label, v);
                    continue;
                }
                ("streamSettings.wsSettings.headers", "Host" | "host") => "host",
                (
                    "streamSettings.wsSettings" | "streamSettings.httpupgradeSettings",
                    "host" | "path" | "maxEarlyData" | "earlyDataHeaderName",
                ) => k,
                ("streamSettings.grpcSettings", "authority" | "serviceName") => k,
                ("streamSettings.grpcSettings", "multiMode") if v.is_boolean() => {
                    self.add("mode", if v == true { "multi" } else { "gun" }.into());
                    continue;
                }
                ("streamSettings.xhttpSettings", "host" | "path" | "mode" | "extra") => k,
                ("streamSettings.realitySettings", "password") => "publicKey",
                (
                    "streamSettings.realitySettings" | "streamSettings.tlsSettings",
                    "serverName"
                    | "fingerprint"
                    | "publicKey"
                    | "shortId"
                    | "spiderX"
                    | "alpn"
                    | "allowInsecure"
                    | "pinnedPeerCertSha256"
                    | "verifyPeerCertByName"
                    | "mldsa65Verify",
                ) => k,
                _ => {
                    self.errors.push(format!("No lossless mapping for {label}"));
                    continue;
                }
            };
            self.add(key, v.clone());
        }
    }
}
