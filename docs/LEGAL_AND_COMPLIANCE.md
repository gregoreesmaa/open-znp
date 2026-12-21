# Legal & Commercial Compliance Guide

`open-znp` is an open-source, community-maintained, **uncertified** Zigbee 3.0-compatible coordinator stack dual-licensed under `MIT OR Apache-2.0`. While hobbyists and researchers can run the stack directly, **commercial adopters** shipping hardware or firmware products built on `open-znp` must complete their own regulatory, alliance, and product-compliance steps.

> **Disclaimer:** This document is a plain-English engineering roadmap for commercial integrators and is **not** legal advice. Consult qualified regulatory and intellectual-property counsel before placing a product on the market.

---

## 4-Step Commercial Adoption Roadmap

### 1. CSA / Thread Membership, Certification & RAND-Z Patents
- **Zigbee Certification & Trademarks:** Using the *Zigbee* wordmark or logo on a commercial product requires Connectivity Standards Alliance (CSA) membership and passing CSA Zigbee 3.0 certification testing. `open-znp` is uncertified and grants no CSA trademark rights.
- **Standard Essential Patents (RAND-Z):** `MIT` and `Apache-2.0` cover only copyright and contributor-owned patent claims. Commercial Zigbee implementers should review CSA IPR policies (including RAND-Z licensing commitments available to CSA members) and IEEE 802.15.4 SEP obligations.
- **Thread MultiPAN:** If shipping a combined Thread + Zigbee product, Thread Group membership and Thread certification apply independently.

### 2. FCC / CE / RED RF Lab Certification & Regional TX Power
- **Original Module Grants Are Voided:** Flashing custom radio firmware onto a pre-certified stick or module (such as ZBT-1, ZBT-2, or an ESP32/EFR32 board) voids its original FCC, CE/RED, ISED, or MIC radio grant.
- **Accredited RF Testing:** Commercial products must undergo accredited lab testing (e.g., FCC Part 15.247, EU RED / ETSI EN 300 328, ISED RSS-247) covering spurious emissions, power spectral density, band-edge compliance, and antenna gain.
- **Regional TX Power Tables:** Adopters must enforce country-specific 2.4 GHz transmit power limits and channel masks in their own board support package and radio configuration.

### 3. Silicon Labs MSLA vs. Blob-Free Rust Crates & Host Daemon
- **Blob-Free Core (`MIT OR Apache-2.0`):** All Rust crates under `crates/*`, the C static libraries (`libzigbee_ncp.a`), and the host daemon (`zigbee-ncp-host`) contain **zero proprietary vendor blobs** and have only permissive open-source dependencies (see [THIRD_PARTY_LICENSES.md](../THIRD_PARTY_LICENSES.md) and [NOTICE](../NOTICE)).
- **Optional EFR32 `.gbl` Builds (Silicon Labs MSLA):** Prebuilt or locally linked EFR32 `.gbl` firmware images (`firmware/efr32-zigbee-ncp/`) statically link Silicon Labs Simplicity SDK components (`rail_lib`, `sli_protocol_crypto`, `nvm3_default`, `emlib`) under the [Silicon Labs MSLA](https://www.silabs.com/about-us/legal/master-software-license-agreement). Those binaries are licensed strictly for execution on genuine Silicon Labs EFR32 hardware, cannot be sublicensed under MIT/Apache-2.0, and require adopters to comply with Silicon Labs MSLA redistribution terms.

### 4. EU Cyber Resilience Act (CRA) & Product Liability Directive (PLD)
- **Upstream Open-Source Exemption:** `open-znp` is developed and published as non-commercial open-source software without monetization; under EU CRA recitals and Article 2(5), non-commercial upstream maintainers are outside commercial manufacturer obligations.
- **Commercial Manufacturer Obligations:** Any business that places a product incorporating `open-znp` on the EU market becomes the statutory **manufacturer** under the EU CRA and revised PLD. You are solely responsible for:
  - Conformity assessment, CE marking, and EU Declaration of Conformity.
  - Maintaining a Software Bill of Materials (SBOM), vulnerability handling / PSIRT, and coordinated security updates for the product support period.
  - Securing default deployments (provisioning hardware CSPRNG `tclk_seed` and random network keys, and restricting `zigbee-ncp-host` network bindings; see [SECURITY.md](../SECURITY.md)).

## Cryptography & Export Control
- **Open-Source Exemption:** `open-znp` implements publicly available, standard IEEE 802.15.4 / Zigbee 3.0 AES-128 cryptography (AES-128-CCM* and AES-MMO-128), which is exempt from dual-use export controls under **EU Dual-Use Regulation (EU) 2021/821** (General Software Note) and the **Wassenaar Arrangement General Software Note**.
- **Commercial Re-Exporters:** Commercial adopters integrating `open-znp` into proprietary products or hardware remain solely responsible for their own local, EU, or U.S. export-control classification and compliance.

---

## Compliance Ownership Summary

| Area | Upstream (`open-znp`) | Commercial Adopter |
| :--- | :--- | :--- |
| **Source Licensing (`crates/*`, `zigbee-ncp-host`)** | `MIT OR Apache-2.0`, automated license gate in CI | Comply with MIT/Apache-2.0 + retain `NOTICE` |
| **Optional EFR32 `.gbl` SDK Linking** | Documented MSLA boundary; no SDK blobs in git | Comply with Silicon Labs MSLA on genuine EFR32 silicon |
| **CSA / Thread Certification & SEPs** | Uncertified; no trademark or third-party SEP grant | Obtain CSA/Thread membership, certification, & SEP review |
| **RF Regulatory (FCC / CE / RED / ISED)** | No RF certification | Run accredited RF lab tests & enforce regional TX limits |
| **EU CRA / PLD & Field Security** | Non-commercial OSS; best-effort CVD ([SECURITY.md](../SECURITY.md)) | Full manufacturer liability, SBOM, PSIRT, & security updates |
