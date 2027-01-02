# Confglass

[NPV opener](https://qourya.github.io/confglass/) · [Encryption](https://qourya.github.io/confglass/seal/) · [Download both in one HTML file](https://qourya.github.io/confglass/Confglass.html)

Open supported NPV Tunnel files, create exports, generate share links and exchange Confglass text or files offline. Save the single HTML before losing connectivity. Both tools run from that file, including when you switch between them.

**Privacy · Browser only.** The hosted page downloads static assets on startup. Files, passwords and recipient keys are processed in a local Web Worker. There is no upload API, analytics, service worker, remote font or application storage of inputs. Downloads and clipboard writes require a user action. Clipboard history or sync may copy data beyond this device. The GitHub link leaves the app when clicked.

## Use without a server

1. Choose **Save offline** on the website, or from a successful **NPV opener** run in GitHub Actions, download the **confglass-static** artifact and unzip it. You can also use a trusted copy of the standalone **Confglass.html**.
2. Open **Confglass.html** in a modern browser with JavaScript and WebAssembly enabled. It works without an internet connection. For managed browsers that block local HTML, use the hosted version below.
3. In **Open file**, drop a file or select **Choose file**. If prompted, supply the exact creator password or your own matching recipient private key. Inspect the result before exporting. **Download JSON** writes unencrypted data that may contain credentials.
4. Select **Edit & export** to start from the result, or **Create file** to paste an NPV JSON object. **Use example** inserts a deliberately non-routable profile. A document must include a `configs` array of nonempty profile objects. Confglass checks the container structure and preserves unknown fields. It does not validate connectivity.
5. Select **Open** for plaintext, **Protect with a password** for a new strong password, or **Recipient key** for experimental public-key export. **Download .npvs** saves the file. Keep the original until the new export imports successfully.
6. Clear the file or close the tab when finished. The app clears working buffers where possible. Browser extensions, password managers, downloaded copies and a compromised host are outside this guarantee. Use a trusted build and device.

## Share links and subscriptions

Open an authenticated or cleartext profile and choose **Generate share links**. You can also paste configuration JSON on **Create file**. The generator accepts a single profile, an array, or a document with `configs`. It supports common NPV `v2rayProfile` fields and selected single Xray outbounds. A decoded legacy JSON document can use the .npvt extension. Encrypted NPVT1 and NPVTSUB1 containers still require a compatible legacy decoder.

Inspect each row before using **Copy**, **Copy all links**, **Plain text** or **Base64**. Files contain UTF-8 links separated by LF. Base64 encodes the same list. Links expose credentials including private keys. No upload or proxy connection is required. Incompatible profiles are skipped with field names, and file-level settings such as routing are listed separately. A link cannot reproduce a whole routing policy. See [client validation and limits](docs/EXPORTS.md).

## Encryption

Choose **Encryption** on the same page. In **Text** mode encrypt a message and copy the complete `cg1.` token. Paste it into **Decrypt → Text** on any copy. In **File** mode encrypt one file and transfer the resulting .cglass file, then use **Decrypt → File**. The original extension is restored from the filename, so choose files from trusted senders. The sender and recipient need no account, server or password.

**Shared access only.** Every copy contains the same public application material. Anyone can read, change and create valid messages. This feature cannot guarantee confidentiality or sender identity. It accepts its own versioned format only and does not provide NPV application-key compatibility. Keep sensitive information out. See [the format and limitations](docs/GLASS.md).

## Compatibility

The file header determines the format. The reader also accepts one Base64 or Base64url layer around an NPV file. Renaming a file cannot convert it.

| Format | Open | Create |
| --- | --- | --- |
| Open NPVO1 JSON, commonly named .npvs | Yes, including encoded string fields | Yes, unencrypted .npvs |
| NPVS v0 or v1, creator password | Yes | v1 only, unsigned |
| NPVS v5, creator password | Yes, with reconstructed fields | No v5 writer |
| Encrypted NPVT1 and NPVTSUB1 | Detected individually, requires an unavailable application key | No |
| NPVS v1 signed recipient | Matching P-256 private key and supported policy | Experimental, one recipient |
| NPVS v5 compact recipient | Matching P-256 private key and supported policy | No |
| NPVS v0 recipient | No verified recipient contract | No |
| Application-key NPVS, including “Anyone with the app” | Reports the missing application key | No |
| Unknown version | Reports unsupported version | No |

**NPV Tunnel accepted both demo exports** in a user import test, one open NPVO1 file and one password-protected NPVS v1 file. The app version and platform were not recorded. Other versions and profiles still need testing. Confglass authenticates the encrypted payload with the supplied password. The password paths do not verify creator identity, the outer creator signature or the optional v5 trailer. The v1 password writer follows the public synthetic interchange layout with an empty signature slot. Other app versions may require a signed export. Never assume an export preserves publisher policies or permissions.

### Using recipient keys

- **Open** a signed v1 or compact v5 file and enter the matching P-256 private key. Use a Base64 or Base64url encoded 32-byte scalar, or unencrypted PKCS#8 in PEM or Base64 DER. Only use a key you are authorized to use. A device-bound non-exportable key must stay on the original device.
- **Create** an experimental signed v1 export with the recipient’s SEC1 public key, compressed or uncompressed, in Base64 or Base64url. Verify that key with the recipient first. The writer uses a fresh signing key for each file. Keep your original until you verify import.
- The v1 reader checks the signature against the embedded key. The creator’s identity remains unconfirmed. The v5 reader authenticates metadata and records and leaves the outer signature and optional trailer unverified. Only recognized unrestricted recipient policies are supported. Issuer pointers are reported without contacting a server.
- The reference v1 envelope and synthetic v1/v5 tests pass. NPV Tunnel acceptance of recipient exports remains unconfirmed. See the [version and license review](docs/NPV-COMPATIBILITY.md) for sources, exact limitations and how to reproduce the public fixture check.

### Why an application-only file stays locked

An application-key export can open in NPV Tunnel without prompting for a password because the application supplies the key. That key is unavailable to Confglass. Matching the filename, user interface or app identifier does not supply it. If you control the original configuration, use NPV Tunnel’s supported export options to make a new copy with a creator password. Otherwise ask the creator for a password-protected export. Do not share the configuration or the password in a support issue.

In v5, references are resolved only at recognized text fields. Numeric ports, IDs, flags and unfamiliar fields remain intact. Unknown fields can still contain unresolved references. Compare **Original field references** with the result before using it. Exporting creates a new document from the displayed JSON. It does not preserve the original encrypted container. No password guessing, application keys, proprietary lookup tables or private fixtures are included.

One file at a time, at most 1 MiB including container overhead, 2,000 profiles, 32 nesting levels, 50,000 JSON values, 1,024 UTF-8 password bytes, 4,096 encoded key bytes, 1,024 recipient entries and 2,000,000 password derivation rounds. Duplicate field names, reserved prototype keys and out-of-range integers are rejected.

## GitHub Pages

The `gh-pages` release branch serves the standalone build as `index.html`. It has no dependency on a server root, so the GitHub project path works unchanged. Publish identical copies as `index.html`, `Confglass.html` and `seal/index.html` plus an empty `.nojekyll` marker. The shell selects Encryption at /seal/ and supports #seal and #npv offline. GitHub receives ordinary page requests. The opener processes your configuration in the browser.

1. Open the repository on GitHub and choose **Settings → Pages**. Under **Build and deployment**, set **Source** to **Deploy from a branch**.
2. Choose **gh-pages** and **/ (root)**, then select **Save**. Use **Visit site** after deployment finishes. The site is normally public even when the source repository is private. A private personal repository needs GitHub Pro or another [eligible plan](https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages).
3. To update the release, download the tested static artifact, then use **Add file → Upload files** on the **gh-pages** branch to update all three HTML paths with identical standalone bytes. A release stays pinned until you update it. Never upload samples to the branch.

## Self-host

Serve the complete contents of the built `build/` directory or the extracted artifact as static files over HTTPS. Keep the file names intact and serve JavaScript, CSS and fonts with their normal MIME types. No runtime Node, Rust, database or API is required. A single-file deployment can instead serve `Confglass.html` as the index. Avoid third-party script injection, HTML rewriting and automatic minification because they can break CSP hashes or expose inputs.

For Caddy, point the root at the unpacked files and replace the example domain with yours.

```caddyfile
confglass.example {
    root * /srv/confglass
    encode zstd gzip
    header {
        X-Content-Type-Options nosniff
        Referrer-Policy no-referrer
        Content-Security-Policy "frame-ancestors 'none'"
        X-DNS-Prefetch-Control off
    }
    file_server
}
```

The HTML supplies the other CSP directives. The inline worker inherits them. Blocking blob workers or WebAssembly compilation prevents the tool from starting. Wait for **Offline ready** before disconnecting a hosted page. Reloading the hosted page needs the host again.

## Build from source

Use Node 26 LTS, pnpm 12.31.0, Rust via rustup and a C/C++ build toolchain. The Rust toolchain file selects the compiler and Wasm target. Run these commands from the repository root.

```sh
npm install --global pnpm@12.31.0
pnpm install --frozen-lockfile
cargo install wasm-bindgen-cli --version 0.2.132 --locked
pnpm build
node scripts/serve.mjs
```

Open http://127.0.0.1:4173 while the loopback server runs. The portable build is at `build/Confglass.html`. The development command `pnpm dev` uses Vite hot reload and its network connection. Use synthetic files during development and the production build for privacy checks.

## Verification

```sh
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
pnpm check
pnpm test
pnpm exec playwright install --with-deps chromium firefox webkit
pnpm test:e2e
rustup toolchain install nightly-2026-12-31 --profile minimal
cargo install cargo-fuzz --version 0.13.2 --locked
node scripts/seed-fuzz.mjs
cargo +nightly-2026-12-31 fuzz run formats -- -runs=100000 -max_len=8192
```

The native fuzzer exercises file framing, signed headers, share serialization, Confglass envelope decoding and open JSON, stopping before password derivation or private-key use. Independent Node crypto fixtures check the compiled Rust module, including both credential types, corruption and truncation. Playwright checks the production files online, offline after startup and as a portable document. It fails on unexpected requests, sockets, browser errors or CSP violations during the tested operations. Set `CHROMIUM_PATH` to use system Chromium. Set `PORTABLE_IN_MEMORY=1` on managed browsers that block file navigation to load the same standalone bytes into an offline page.

For an app compatibility report, use disposable exports with dummy settings only. Include the app version, platform, export type and whether import succeeded. Keep private files, keys, passwords and server details out of GitHub.

See [vision](docs/VISION.md), [engineering decisions](docs/STACK.md) and [source credits and licenses](docs/REFERENCES.md).
