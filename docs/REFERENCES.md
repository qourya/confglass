# Interoperability and attribution

The [compatibility review](NPV-COMPATIBILITY.md) records format coverage, licensing decisions and outstanding requirements.

- Mahdi Gh, [NPV Tunnel NPVT Converter](https://thelouismahdi.github.io/npvt-terminal-converter/Index.html), [revision 7c2c374](https://github.com/TheLouisMahdi/npvt-terminal-converter/tree/7c2c37460eef62aa3ead5c8b5025eb577d816be4). The [format guide](https://github.com/TheLouisMahdi/npvt-terminal-converter/blob/7c2c37460eef62aa3ead5c8b5025eb577d816be4/docs/NPVS.md), open and creator-password readers, and synthetic test structure informed the Rust implementation and independent test vectors. See the [MIT notice](../static/npv-reference-license.txt). The [signature limitations](https://github.com/TheLouisMahdi/npvt-terminal-converter/blob/7c2c37460eef62aa3ead5c8b5025eb577d816be4/docs/NPVS_SIGNATURE_STATUS.md) apply to our password and compact v5 paths.
- [FrontierTM/Pantegnos](https://github.com/FrontierTM/Pantegnos/tree/54870c22f327623bef83b5d7bfd676476970e52e) documents the legacy and encrypted families. Current release line under AGPL-3.0. Documentation consulted. The standalone v9.4.7-fix CLI was used as an independent reader on synthetic password fixtures only. No Pantegnos code is bundled.
- [AminBaghaeiDev/NPVT-NPVS-Decrypter](https://github.com/aminbaghaeidev/NPVT-NPVS-Decrypter/tree/94934a8c9aebb5b24212e43327d79f7fa44cb986) was reviewed for format dispatch and credential coverage. No license grant was found. No code or assets were incorporated.
- Willy Mukama and the NpvTunnel contributors, [archived creator server](https://github.com/mukswilly/npvtunnel-creator-server/tree/c777a8a823c9c4b42135c597e155e7ab64e9681a). See the [Apache-2.0 license](https://github.com/mukswilly/npvtunnel-creator-server/blob/c777a8a823c9c4b42135c597e155e7ab64e9681a/LICENSE) and [NOTICE](https://github.com/mukswilly/npvtunnel-creator-server/blob/c777a8a823c9c4b42135c597e155e7ab64e9681a/NOTICE). The published v1 protocol informed our independent Rust implementation. The public conformance vector was tested outside the repository. No Go code, certificates or issuer service are bundled.
- [theneet0/npv-v2ray-extractor](https://github.com/theneet0/npv-v2ray-extractor/tree/51f34248fbaa49cc947862a45542eca88f10af10), AGPL-3.0. Reviewed for compact v5 supplied-recipient-key compatibility. No implementation or binary assets reused.

Confglass bundles no third-party application keys, proprietary tables or private samples. The local Geist variable font is distributed with its [OFL notice](../static/geist-license.txt).

## Independent checks

The stock Pantegnos v9.4.7-fix Linux CLI, checked against its published SHA-256 checksum, opened a Confglass-generated NPVS v1 test export with its known synthetic password and returned the expected JSON. It also read the independently generated password v5 sample and returned the expected dummy host and name. No private data was supplied. Confglass preserves spaces in unquoted field values that this CLI trims for display. These checks do not establish NPV Tunnel acceptance.

The static build packages third-party notices in `THIRD-PARTY.txt`. The portable HTML includes those notices in the file.
