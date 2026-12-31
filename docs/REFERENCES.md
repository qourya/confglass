# Interoperability and attribution

We consulted three public projects before writing the opener.

- Mahdi Gh, [NPV Tunnel NPVT Converter](https://thelouismahdi.github.io/npvt-terminal-converter/Index.html), [revision 7c2c374](https://github.com/TheLouisMahdi/npvt-terminal-converter/tree/7c2c37460eef62aa3ead5c8b5025eb577d816be4). The [format guide](https://github.com/TheLouisMahdi/npvt-terminal-converter/blob/7c2c37460eef62aa3ead5c8b5025eb577d816be4/docs/NPVS.md), open and creator-password readers, and synthetic test structure informed the Rust implementation and independent test vectors. See the [MIT notice](../static/npv-reference-license.txt). The [signature limitations](https://github.com/TheLouisMahdi/npvt-terminal-converter/blob/7c2c37460eef62aa3ead5c8b5025eb577d816be4/docs/NPVS_SIGNATURE_STATUS.md) apply here too.
- [FrontierTM/Pantegnos](https://github.com/FrontierTM/Pantegnos/tree/54870c22f327623bef83b5d7bfd676476970e52e) documents the legacy and encrypted families. Current release line under AGPL-3.0. Documentation consulted. The standalone v9.4.7-fix CLI was used as an independent reader on synthetic password fixtures only. No Pantegnos code is bundled.
- [AminBaghaeiDev/NPVT-NPVS-Decrypter](https://github.com/AminBaghaeiDev/NPVT-NPVS-Decrypter/tree/7cf40d4a8fad92d2c1ab34b4fad202311befd832) describes the open and encrypted variants. The linked Pages site returned HTTP 404. No license found in the repository root. Consulted README only.

Confglass bundles no third-party application keys, proprietary tables or private samples. The local Geist variable font is distributed with its [OFL notice](../static/geist-license.txt).

## Independent checks

The stock Pantegnos v9.4.7-fix Linux CLI, checked against its published SHA-256 checksum, opened a Confglass-generated NPVS v1 test export with its known synthetic password and returned the expected JSON. It also read the independently generated password v5 sample and returned the expected dummy host and name. No private data was supplied. Confglass preserves spaces in unquoted field values that this CLI trims for display. These checks do not establish NPV Tunnel acceptance.

The static build packages third-party notices in `THIRD-PARTY.txt`. The portable HTML includes those notices in the file.
