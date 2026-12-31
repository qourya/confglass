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
