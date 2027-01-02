# Engineering decisions

## Browser

Use prerendered SvelteKit with the static adapter, TypeScript in strict mode and native scoped CSS with shared tokens. Build with Vite and pnpm. Ship the opener independently within the same app. Disable link preloading and require a fresh document at a change of privacy boundary. Serve all assets locally, apply CSP to both document and worker, and finish initialization before accepting a file. No service worker or telemetry.

Rust owns format handling. Build one WebAssembly module per tool from reusable crates, load it in a dedicated worker and keep file handling independent of Svelte. Use maintained implementations of standard cryptography. A TypeScript format implementation needs a concrete compatibility blocker recorded here. Keep unneeded algorithms and protocol parsers out of the opener.

Verify release and maintenance status at installation. Commit dependency locks. Exercise Rust with proptest and cargo-fuzz, use Vitest for browser-side logic and Playwright for end-to-end checks. Compare supported variants with independent fixtures when available. Also require an offline round trip and an online check for attempted network requests. An internal round trip alone cannot demonstrate NPV Tunnel compatibility.

## Future services

- Axum in one Rust application with SQLite, WAL and SQLx. Keep the database local to the host. Provide Docker Compose and Caddy for self-hosting.
- Run Xray-core separately in disposable Firecracker microVMs. Allow explicitly configured gVisor deployments. Disable the debugger if isolation fails. Enforce destination restrictions and quotas outside the guest.
- Use licensed local IPinfo Lite or GeoLite2 data, dated CDN ranges and explicit opt-in to Check-Host. Keep external providers replaceable.
- Use fixed-point money calculations with explicit rounding and load ECharts only for financial views.
- For 3x-ui, verify permissions against the deployed version and required endpoints. Monitor access alone may not cover client traffic. Treat node-sync as write-capable, disclose that scope before connection and require endpoint coverage. Prefer scoped expiring tokens, encrypt at rest with keys outside SQLite and support revocation. Reject private, local and reserved destinations for user-supplied panel URLs, including after DNS resolution and redirects. Consider an outbound seller agent for private panels.

## Opener build

The prerendered page disables SvelteKit client routing. SvelteKit 3 can request version information when the tab regains focus even with polling disabled. A small Vite entry mounts the Svelte UI without that runtime. Vite embeds one classic blob worker so the same bundle also runs from a local document. The worker inherits the page CSP, which disallows connections and permits Wasm compilation. The portable build hashes its inline script and stylesheet.

RustCrypto provides PBKDF2-HMAC-SHA256, ChaCha20-Poly1305, SHA-256 and HKDF. The v1 password writer uses 600,000 rounds, fresh randomness from the browser for every export and an explicit unsigned layout. The parser limits work before derivation and releases no configuration until the required authentication checks pass. The worker clears transferred buffers and Rust uses zeroizing key buffers. JavaScript strings and all browser-managed copies cannot be reliably erased.

Release metadata was checked at installation. The initial build uses Rust 1.101.0, wasm-bindgen 0.2.132, Node 26.15.1, Svelte 5.64.0, SvelteKit 3.7.1, adapter-static 4.0.3, Vite 8.4.6 and TypeScript 7.1.2. The lockfiles are authoritative.


The recipient profile uses RustCrypto p256 0.14.0 for ECDH and ECDSA and aes-gcm 0.11.1 for the standard recipient wrap. Both were the latest non-yanked stable crates at installation. No ambient random generator or issuer client is compiled into the Wasm module. The worker supplies fresh randomness for the content key, nonces, configuration ID, ephemeral key and independent one-file signing key. Recipient and password operations use separate entry points. See [the interoperability review](NPV-COMPATIBILITY.md) for what each reader authenticates.

## Single-file distribution

The offline build packages both pages in one HTML document. To avoid embedding two copies of the shared cryptography and Wasm runtime, this build uses one compiled module with separate Rust entry points for NPV, share export and the independent [Confglass format](GLASS.md). Each page owns a worker that terminates when switching tools. The encryption tool uses RustCrypto AES-GCM and HKDF with public application material. It offers broad access and no sender authentication. Future independently delivered tools can load separate modules.
