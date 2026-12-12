# Copyleft & Non-Permissive License Notes — SentinelIQ NIDS

**Project:** SentinelIQ Network Intrusion Detection System (NIDS)  
**Scope:** Factual inventory of every copyleft (`GPL`, `LGPL`, `AGPL`, `MPL`) and notable non-permissive/source-available dependency identified from verified package metadata and official project pages.  
**Disclaimer:** This document records factual license metadata and usage patterns only; it does not constitute legal advice or legal conclusions.

---

## Summary of Findings

- **AGPL packages found:** `0` (None)
- **GPL packages/tools found:** `4` (`scapy`, `Suricata`, `hping3`, `iptables`), plus `1` wheel-bundled GCC runtime library (`libgfortran` inside `scipy` wheels under `GPL-3.0-or-later WITH GCC-exception-3.1`)
- **LGPL packages found:** `1` (`psycopg2-binary`)
- **MPL-2.0 packages found:** `4` (`certifi`, `tqdm`, `lightningcss`, `lightningcss-win32-x64-msvc`)
- **Other non-permissive / source-available / commercial-tier items:** `2` (`nmap` under `NPSL-0.95`; earlier Windows snapshot used `Docker Desktop` under `Docker Subscription Service Agreement`, while Ubuntu 26.04 host uses `Docker Engine` under `Apache-2.0`)

---

## 1. Strong Copyleft (GPL)

### 1.1 `scapy` (`2.8.0` in `~/nids-venv`; installed in sensor image)
- **License (from metadata):** `GPL-2.0-only` (verified via `~/nids-venv` `pip show` / `importlib.metadata` `License-Expression`).
- **What it is:** Python packet manipulation and network sniffing library.
- **How this project uses it:** **Imported / linked directly** in the sensor container (`MachineLearningCVE/Dockerfile.sensor` installs `scapy` via `pip`, and `live_feature_extractor.py` imports it in-process to capture live packets and compute flow features). It is **not** installed in `auth-service`, `alert-service`, `analytics-service`, or `frontend`.
- **Factual license obligations:** Under GPL-2.0-only, if a work incorporating or derived from Scapy is distributed to third parties, the complete corresponding source code of that distributed work must be made available under GPL-2.0-only along with the license text and copyright notices. Internal/private execution without distribution does not trigger source-distribution obligations under GPL-2.0.

### 1.2 `Suricata` (`8.0.3`, `69,637` rules, host system tool)
- **License (official source):** `GPL-2.0-only` (verified via https://suricata.io/about/).
- **What it is:** Open-source network IDS/IPS engine maintained by the Open Information Security Foundation (OISF).
- **How this project uses it:** **Executed as a separate host process.** SentinelIQ does not link against Suricata source code or binaries; the sensor container mounts `/var/log/suricata` read-only and reads `eve.json` output via `suricata_forwarder.py`.
- **Factual license obligations:** Running Suricata as an unmodified standalone process and reading its JSON log file does not combine Suricata into SentinelIQ's codebase. If Suricata itself is redistributed (e.g., bundled into a VM or container image), GPL-2.0-only source-offer and notice requirements apply to Suricata.

### 1.3 `hping3` (Host / testing tool)
- **License (official source):** `GPL-2.0-only` (verified via https://wiki.hping.org/ and Alpine/Debian package metadata).
- **What it is:** Command-line TCP/IP packet assembler and analyzer.
- **How this project uses it:** **Executed as a separate external CLI tool** during lab testing to generate SYN floods and crafted packets for validating NIDS detection. It is not bundled, imported, or shipped with SentinelIQ.
- **Factual license obligations:** No distribution of `hping3` occurs with SentinelIQ. Standard GPL-2.0-only terms apply only if `hping3` itself is modified or redistributed.

### 1.4 `iptables` (Host Linux utility)
- **License (official source):** `GPL-2.0-only` (verified via https://www.netfilter.org/).
- **What it is:** Userspace CLI utility from the Netfilter project for configuring Linux kernel packet-filtering rules.
- **How this project uses it:** **Executed as a separate host OS utility** for firewall/IP blocking operations. It is not linked into SentinelIQ's Python or Node codebases.
- **Factual license obligations:** Standard GPL-2.0-only terms apply only if `iptables` itself is modified or redistributed; invoking the host OS binary does not bundle it.

### 1.5 `scipy` (`1.18.1`, transitive ML dependency — GCC Runtime Exception note)
- **License (from metadata):** Core package is `BSD-3-Clause`, but prebuilt binary wheels bundle `libgfortran` (`libscipy_openblas*`) under `GPL-3.0-or-later WITH GCC-exception-3.1` (verified in `scipy` `METADATA` license text).
- **What it is:** Scientific computing library required transitively by `scikit-learn` and `shap` in `alert-service`.
- **How this project uses it:** **Imported transitively** inside `alert-service` via `scikit-learn` / `shap`.
- **Factual license obligations:** The GCC Runtime Library Exception 3.1 explicitly permits linking and redistributing the GCC runtime libraries with independent programs under compatible or other licenses, provided the runtime library itself is unmodified and its license notices are preserved.

---

## 2. Lesser Copyleft (LGPL)

### 2.1 `psycopg2-binary` (`2.9.13`)
- **License (from metadata):** `LGPL with exceptions` (`LGPL-3.0-or-later` with OpenSSL linking exception; verified via `importlib.metadata` in `alert-service`, `auth-service`, `analytics-service`, and `~/nids-venv` / tests).
- **What it is:** Precompiled PostgreSQL database adapter for Python (bundles `libpq` and OpenSSL binaries in the wheel).
- **How this project uses it:** **Imported / dynamically loaded** as a Python extension module by `auth-service`, `alert-service`, `analytics-service`, and `tests`.
- **Factual license obligations:** Under LGPL-3.0, if distributed, users must receive copyright/LGPL notices, any modifications to `psycopg2` itself must be released under LGPL-3.0, and recipients must be able to relink or replace the LGPL library (which standard Python package installation / dynamic import supports).

---

## 3. Weak File-Level Copyleft (MPL-2.0)

### 3.1 `certifi` (`2026.11.20` in containers; `2026.7.22` in `~/nids-venv` / earlier snapshot)
- **License (from metadata):** `MPL-2.0` (verified via `importlib.metadata` in `alert-service`, `auth-service`, and `~/nids-venv`).
- **What it is:** Curated root CA certificate bundle extracted from Mozilla.
- **How this project uses it:** **Transitive runtime dependency** imported via `requests`. Unmodified.
- **Factual license obligations:** MPL-2.0 is file-level weak copyleft: unmodified MPL-2.0 files may be combined with code under other licenses; only modifications to the MPL-2.0-covered files themselves must be disclosed under MPL-2.0, and the MPL-2.0 license notice must be retained.

### 3.2 `tqdm` (`4.70.1`)
- **License (from metadata):** `MPL-2.0 AND MIT` (verified via `importlib.metadata` in `alert-service`).
- **What it is:** Python progress bar library.
- **How this project uses it:** **Transitive runtime dependency** of `shap` in `alert-service`. Unmodified.
- **Factual license obligations:** File-level weak copyleft for MPL-2.0-covered files (and MIT attribution for MIT-covered files). Unmodified use requires retaining copyright and license notices; any edits to MPL-2.0 files must be shared under MPL-2.0.

### 3.3 `lightningcss` (`1.33.0`) & `lightningcss-win32-x64-msvc` (`1.33.0`, from an earlier Windows build snapshot, not present on the Ubuntu host)
- **License (from metadata):** `MPL-2.0` (verified via `frontend/node_modules/lightningcss/package.json` and `frontend/node_modules/lightningcss-win32-x64-msvc/package.json`).
- **What it is:** Fast CSS parser, transformer, and minifier written in Rust.
- **How this project uses it:** **Transitive build-time tool** invoked by `vite` during `npm run build`. Its binary is **not** shipped into the compiled frontend bundle served by Nginx.
- **Factual license obligations:** File-level weak copyleft applies only if `lightningcss` source files are modified and distributed. Because it is used unmodified at build time only, no SentinelIQ application source files are affected.

---

## 4. Other Non-Permissive / Source-Available / Commercial-Tier Items

### 4.1 `nmap` (`7.99` via Termux on phone)
- **License (official source):** `NPSL-0.95` (Nmap Public Source License, verified via https://nmap.org/npsl/).
- **What it is:** Network discovery and security auditing scanner.
- **How this project uses it:** **Executed as a separate external CLI tool** during lab validation to simulate port scans. It is not bundled, embedded, or redistributed with SentinelIQ.
- **Factual license obligations:** NPSL is a custom source-available license derived from GPLv2 that prohibits embedding or redistributing Nmap inside proprietary commercial software/hardware without an Nmap OEM license. Standalone end-user execution for testing is permitted.

### 4.2 `Docker Engine` (`29.10.1` on Ubuntu 26.04 host) / `Docker Desktop` (earlier Windows snapshot)
- **License (official source):** `Apache-2.0` for `Docker Engine` on Linux (`Ubuntu 26.04` host); `Docker Subscription Service Agreement` applies only to `Docker Desktop` (`29.8.1` in an earlier Windows host snapshot, verified via https://docs.docker.com/subscription/desktop-license/).
- **What it is:** Container runtime and Compose engine used to run `docker-compose.yml` locally.
- **How this project uses it:** **Host container runtime** on Ubuntu 26.04 (`Docker Engine 29.10.1`).
- **Factual license obligations:** `Docker Engine` on Linux is licensed under `Apache-2.0`. (For earlier Windows/macOS `Docker Desktop` use, personal/educational coursework is covered under the free tier; larger commercial enterprises require a paid subscription.)
