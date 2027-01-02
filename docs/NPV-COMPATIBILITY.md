# NPV interoperability review

## What the linked reader handles

The [AminBaghaeiDev project at 94934a8](https://github.com/aminbaghaeidev/NPVT-NPVS-Decrypter/tree/94934a8c9aebb5b24212e43327d79f7fa44cb986) is a reader and proxy-link converter. This matrix describes the source at that revision. We did not run its decrypter or give it user files.

| Family | Reference reader | Confglass |
| --- | --- | --- |
| Legacy NPVT1 and NPVTSUB1 | Reads tokens with bundled application-specific lookup data. No separate supplied-password path identified. | Distinguish encrypted profiles and subscriptions. Accept already decoded legacy JSON. |
| NPVO1 | Open JSON and encoded `npvs1:` values | Open and create |
| NPVS v0 and v1 | Creator password or application key. No recipient private-key input. | Read password files, write v1. Read signed v1 recipients and experimentally write a one-recipient v1 file. |
| NPVS v5, compact header revision 1 | Creator password or application key. Counts recipient entries but stops on the private-key mode. | Read password and supported recipient files. No v5 writer. |
| Other binary versions including v2–v4 and v6 | No reader in that dispatch | Unsupported |

The reference accepts Base64 text and also has a plain JSON fallback. Confglass recognizes one Base64 or Base64url layer around an NPV file. A decoded JSON file can be opened directly or pasted into **Create file**. Confglass preserves configuration objects for inspection and editing.

Evidence includes the [README](https://github.com/aminbaghaeidev/NPVT-NPVS-Decrypter/blob/94934a8c9aebb5b24212e43327d79f7fa44cb986/README.md#L10-L19), [NPVT dispatch](https://github.com/aminbaghaeidev/NPVT-NPVS-Decrypter/blob/94934a8c9aebb5b24212e43327d79f7fa44cb986/src/UI/processing.py#L32-L58), [NPVS version checks](https://github.com/aminbaghaeidev/NPVT-NPVS-Decrypter/blob/94934a8c9aebb5b24212e43327d79f7fa44cb986/src/npvt_decrypter/npvs_decrypter.py#L130-L166), [first-generation modes](https://github.com/aminbaghaeidev/NPVT-NPVS-Decrypter/blob/94934a8c9aebb5b24212e43327d79f7fa44cb986/src/npvt_decrypter/npvs_decrypter.py#L263-L306) and [compact modes](https://github.com/aminbaghaeidev/NPVT-NPVS-Decrypter/blob/94934a8c9aebb5b24212e43327d79f7fa44cb986/src/npvt_decrypter/npvs_decrypter.py#L350-L374).

**Reuse decision.** No license grant was found in the repository tree or README. GitHub returned no identified license. [Public access alone does not grant redistribution rights](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/licensing-a-repository). Confglass does not copy, bundle or run that code or its assets. Permission to distribute software and authorization to use an application's cryptographic material are separate questions.

## Anyone with the app

**Open compatibility requirement.** Broad distribution is explicitly documented. Implementation remains unresolved. No conclusion about an individual user’s authorization follows from the missing interface or from a repository license.

The [NpvTunnel creator-server retirement notice](https://github.com/mukswilly/npvtunnel-creator-server/blob/c777a8a823c9c4b42135c597e155e7ab64e9681a/README.md) directs recipients to a compatible NpvTunnel installation. The app seals and signs exports. A distribution server delivers the bytes unchanged. The retired issuer service cannot turn this mode into an offline configuration reader.

The missing capability is an **authorized, version-compatible application-key operation** to open the protected file key, and the corresponding sealing and signing operations for export. A password or recipient private key only works when the creator actually provided that corresponding access method. The public cipher implementations alone cannot supply an application credential. Legacy NPVT requires its own compatible authorized decoder and encoder.

We found no vendor-authorized offline SDK, browser API, distributable application credential or compatibility library with that authorization in the reviewed sources. A remote API that needs file data would violate the browser-only promise. A future adapter would require documented local interfaces, explicit usage and distribution terms, and vendor test vectors. Confglass never impersonates the app, extracts keys, or loads proprietary lookup data. Use the original file in NPV Tunnel or request a new creator-password export.

## Recipient keys

The archived [Go envelope contract](https://github.com/mukswilly/npvtunnel-creator-server/blob/c777a8a823c9c4b42135c597e155e7ab64e9681a/envelope.go#L21-L101) describes a signed v1 container. Its published test payload is a retired issuer pointer. Confglass authenticates the envelope using the embedded creator key, selects the entry matching the user-supplied P-256 private key and authenticates the body. A valid signature proves consistency with that embedded key. It gives no independent assurance of who created the file.

The [separate v5 compatibility project](https://github.com/theneet0/npv-v2ray-extractor/tree/51f34248fbaa49cc947862a45542eca88f10af10) documents a supplied P-256 key option and shows the same recipient wrap in compact v5. We used that observation to connect the independently implemented v1 key handling to the existing Rust record reader. No code or application assets from that project are distributed. Compact v5 metadata and all field records must authenticate. The outer creator signature and optional trailer remain unverified. Keep the original file and check reconstructed fields.

Only unambiguous single-method envelopes are supported. The recipient reader requires a known unrestricted policy with mobile-only disabled, attestation set to NONE and an explicit null expiry. It rejects missing or unknown restrictions, mixed protection modes and duplicate recipients. It never follows issuer links. No verified v0 recipient contract or conformance vector was found. Other versions need their own documented credential, authentication and payload rules.

**Interoperability limits.** The independent v1 writer uses an inline `configs` document and a new signing identity per file. The archived reference only wrote issuer pointers. Native NPV Tunnel acceptance of inline recipient exports remains unverified. The v5 writer would need a verified field schema, signing and trailer contract, and an app import test.

## Reproducing the checks

Use the commands in the [README](../README.md#verification). The Node fixtures generate disposable keys and test both directions for v1 and imports for v5. Browser tests cover incorrect credentials, offline use, issuer rejection, explicit downloads and attempted network requests.

To reproduce the separate public reference check, download the unchanged [cross-language fixture](https://github.com/mukswilly/npvtunnel-creator-server/blob/c777a8a823c9c4b42135c597e155e7ab64e9681a/testdata/cross-lang-fixture.json) outside this repository. After `pnpm wasm`, run `node scripts/check-recipient-fixture.mjs /path/to/cross-lang-fixture.json`. This offline command checks the pinned file digest and verifies that the reader first requests the recipient key and then recognizes an authenticated issuer pointer. No third-party test keys are included in Confglass.


## Compatibility sources and dependencies

| Pinned reference | Scope reviewed | Dependencies and reuse terms |
| --- | --- | --- |
| [TheLouisMahdi, 7c2c374](https://github.com/TheLouisMahdi/npvt-terminal-converter/tree/7c2c37460eef62aa3ead5c8b5025eb577d816be4) | NPVT1, NPVTSUB1, NPVO1, generation 1 v0/v1 and compact v5. Includes share conversion for representable profiles. | Standalone embedded JS without npm runtime dependencies. Developer checks use Node and Playwright. MIT requires preserving the copyright and permission notice in copies or substantial portions. See the bundled notice. |
| [FrontierTM/Pantegnos, 54870c2](https://github.com/FrontierTM/Pantegnos/tree/54870c22f327623bef83b5d7bfd676476970e52e) | Legacy NPVT, open NPVO1, first-generation NPVS and compact v5. Previously checked password v1 and v5 synthetic samples with the published CLI. No separate claim of v0 conformance. | AGPL-3.0. Go 1.26.3 module, x/crypto, x/term, msgpack/v5, colorgrad and termenv. No binary or Go source incorporated. |
| [theneet0, 51f3424](https://github.com/theneet0/npv-v2ray-extractor/tree/51f34248fbaa49cc947862a45542eca88f10af10) | README names NPVT and compact NPVS v5, including supplied P-256 keys. A v6 parser branch exists. No independent v6 validation. | AGPL-3.0. Browser cryptography, fflate, esbuild and terser for the packaged build. No code or data incorporated. |
| [Original creator server, c777a8a](https://github.com/mukswilly/npvtunnel-creator-server/tree/c777a8a823c9c4b42135c597e155e7ab64e9681a) | Archived v1 recipient specification, cross-language fixture and retirement notice. | Go and x/crypto. Apache-2.0 license and NOTICE. No server component is needed or included. |

AGPL permits reuse with conditions. When distributing a covered combined or modified program, preserve notices, comply with licensing and corresponding-source obligations, and for modified network-interactive versions provide the source offer required by section 13 where applicable. Check asset provenance separately. The third-party licenses do not select a license for Confglass.

The reviewed vendor instructions describe a distribution host and compatible NPV installations. We found no supported offline browser SDK, local application-key service or portable credential with applicable redistribution terms in the reviewed material. That is an integration gap. A future interface must work without sending files or keys off-device and must support each relevant version's open operation, plus sealing and signing for creation. A remote issuer or CDN-bound runtime would not meet this project's requirements.
