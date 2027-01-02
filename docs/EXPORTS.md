# Share links and subscriptions

Open a supported file using its required credentials, or paste readable JSON in **Create file**. Select **Generate share links**. Each eligible profile gets a copy action. **Copy all links**, **Plain text** and **Base64** include only the rows marked ready, in their original order. The two files contain the same UTF-8 list, one URI per line, with standard Base64 applied to the second file.

These links contain credentials. A WireGuard link can contain a private key. Clipboard sync and downloaded files can outlive this tab. Encoding a subscription in Base64 provides no secrecy. Treat the result like the underlying configuration.

## What maps to a link

- A profile, an array of profiles, or a document with a `configs` array. Known NPV `v2rayProfile.configType` values are 1 for VMess, 3 for Shadowsocks, 5 for VLESS and 6 for Trojan. Explicit protocol names, selected nested profiles and single Xray outbounds are also recognized.
- VLESS, VMess, Trojan, Shadowsocks, ShadowsocksR, Hysteria2 and TUIC have dedicated encoders. Additional schemes include SOCKS, HTTP, HTTPS, SSH, AnyTLS and WireGuard. Client handling of these schemes varies.
- Links describe individual proxies. Confglass reports document settings such as routing separately. Local identifiers, timestamps and alternate display names may produce notes. Unsupported connection fields or conflicting sources block that row. Inspect the diagnostics and keep the original JSON for settings that a link cannot carry.
- Plain URIs use escaped query values and bracketed IPv6 host literals. VMess uses Base64 JSON. SSR uses a Base64url payload. A link that carries the right value can still lose it during import if a client implements different conventions.

## Import checks

The following checks used disposable synthetic profiles, reserved endpoints, Unicode labels, reserved characters and generated credentials. No VPN connections were made. Results describe parser acceptance. They do not establish exact fidelity for every field, usability in a graphical client or end-to-end connectivity.

| Test case | v2rayN 7.25.6 | v2rayNG 2.3.15 | Hiddify Core 6.4.0 |
| --- | --- | --- | --- |
| VLESS TCP REALITY | Accepted | Accepted | Accepted |
| VMess WebSocket TLS | Accepted | Accepted | Accepted |
| Trojan WebSocket TLS | Accepted | Accepted | Path changed |
| Shadowsocks | Accepted | Accepted | Accepted |
| ShadowsocksR | — | — | Skipped |
| Hysteria2 with obfuscation | Accepted | Accepted | Accepted |
| TUIC | Relay mode unconfirmed | — | Accepted |
| SOCKS | Accepted | Accepted | Accepted |
| HTTP | — | — | Accepted |
| SSH | — | — | Accepted |
| AnyTLS | Accepted | — | Accepted |
| WireGuard | Accepted | Accepted | Accepted |
| IPv6 VLESS gRPC TLS | Accepted | Accepted | Accepted |

A dash means no corresponding parser was exercised in that harness. It gives no verdict about other import paths. HTTPS did not have a separate native test case.

- [v2rayN](https://github.com/2dust/v2rayN/releases/tag/7.25.6) accepted 10 cases through the Linux release's ServiceLib format resolvers. The TUIC result did not expose the supplied `udp_relay_mode`. Check this setting manually.
- [v2rayNG](https://github.com/2dust/v2rayNG/releases/tag/2.3.15) accepted 8 cases through its Kotlin format parsers compiled on the JVM with Android Base64 and platform stubs. No Android device was exercised.
- [Hiddify Core](https://github.com/hiddify/hiddify-core/releases/tag/v6.4.0) returned 11 outbounds and a WireGuard endpoint for both the plain and encoded lists. The results matched each other. It skipped SSR and changed the Trojan WebSocket path containing Unicode and a literal `#`. Verify paths after import.
- V2Box remains unverified. No installed client or independently verifiable import parser was available for this environment. Import on a supported device and compare the fields before connecting.

## Reproduce the inputs

After installing the [build dependencies](../README.md#build-from-source), run the following commands from the repository root.

```sh
pnpm wasm
dir=$(mktemp -d)
node scripts/client-fixtures.mjs "$dir"
```

The [fixture list](../tests/share-fixtures.ts) generates a new set each time. Compare imports of `uris.txt` and `subscription.txt` with `expected.json` in that directory. With Hiddify Core installed, run `hiddify-core parse "$dir/uris.txt" -o "$dir/plain.json"` and repeat for `subscription.txt` with a different output file. Compare the server, port, credentials, TLS, transport, path, label and protocol settings. For mobile clients, import synthetic links from the clipboard, check the saved profile, then delete it. Do not publish logs, real configurations or exported links.
