# Third-Party Libraries & Licenses — SentinelIQ NIDS

Verified against `MachineLearningCVE/Dockerfile.sensor`, `nids-platform/*/requirements.txt`, `nids-platform/tests/requirements-test.txt`, `nids-platform/frontend/package.json`, `~/nids-venv` `pip show` metadata, host CLI outputs, and `nids-platform/docs/compliance/licenses_full.csv` (209 total entries in the full inventory).

> **Note:** `requirements.txt` files do not pin package versions except `scikit-learn==1.9.1`. Packages not installed in `~/nids-venv` (backend container-only packages and frontend npm packages) show license values recorded in `licenses_full.csv` marked `verify` until inspected inside the running containers / Linux `node_modules`.

---

## 1. Python Direct Dependencies (Requirements, Sensor & Venv)

| Name | Version (pinned / verified) | Purpose | License |
|---|---|---|---|
| `scikit-learn` | `==1.9.1` (verified `1.9.1` in `~/nids-venv`) | Random Forest intrusion detection inference | `BSD-3-Clause` (`pip show`) |
| `scapy` | unpinned in `Dockerfile.sensor` (verified `2.8.0` in `~/nids-venv`) | Live packet capture and flow feature extraction | `GPL-2.0-only` (`pip show`) |
| `pandas` | offline ML scripts (verified `3.1.2` in `~/nids-venv`) | Dataset cleaning and training data preparation | `BSD-3-Clause` (`pip show`) |
| `numpy` | unpinned (verified `2.5.5` in `~/nids-venv`) | Numerical feature arrays for ML inference | `BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0` (`pip show`) |
| `joblib` | unpinned (verified `1.6.0` in `~/nids-venv`) | Serializing/loading `.pkl` model artifacts | `BSD-3-Clause` (`pip show`) |
| `pytest` | unpinned (verified `9.2.0` in `~/nids-venv`) | Unit and platform test runner | `MIT` (`pip show`) |
| `flask` | unpinned (`auth`, `alert`, `analytics`, `tests`) | Web API framework for backend microservices | `BSD-3-Clause` (per `licenses_full.csv`; verify) |
| `PyJWT` | unpinned (`auth`, `alert`, `analytics`, `tests`) | JWT signing and verification | `MIT` (per `licenses_full.csv`; verify) |
| `gunicorn` | unpinned (`auth`, `alert`, `analytics`) | WSGI HTTP server for Flask services | `MIT` (per `licenses_full.csv`; verify) |
| `psycopg2-binary` | unpinned (`auth`, `alert`, `analytics`, `tests`) | PostgreSQL database adapter | `LGPL-3.0-or-later WITH OpenSSL exception` (per `licenses_full.csv`; verify) |
| `google-auth` | unpinned (`auth`, `tests`) | Google OAuth2 ID token verification | `Apache-2.0` (per `licenses_full.csv`; verify) |
| `requests` | unpinned (`auth`, `alert`, `tests`) | HTTP client for LLM APIs and service requests | `Apache-2.0` (per `licenses_full.csv`; verify) |
| `shap` | unpinned (`alert`) | TreeSHAP alert explainability | `MIT` (per `licenses_full.csv`; verify) |
| `reportlab` | unpinned (`analytics`, `tests`) | PDF analytics report generation | `BSD` (per `licenses_full.csv`; verify) |
| `tzdata` | unpinned (`analytics`, `tests`) | IANA timezone database (`Asia/Dhaka`) | `Apache-2.0` (per `licenses_full.csv`; verify) |

---

## 2. Frontend Direct Dependencies (`nids-platform/frontend/package.json`)

| Name | Version (as pinned in `package.json`) | Purpose | License |
|---|---|---|---|
| `react` | `^19.2.8` | Core UI component library | `MIT` (per `licenses_full.csv`; verify) |
| `react-dom` | `^19.2.8` | React DOM renderer | `MIT` (per `licenses_full.csv`; verify) |
| `react-router-dom` | `^7.18.4` | Client-side SPA routing | `MIT` (per `licenses_full.csv`; verify) |
| `@fontsource/poppins` | `^5.3.0` | Self-hosted Poppins UI typeface | `OFL-1.1` (per `licenses_full.csv`; verify) |
| `vite` | `^8.3.0` (dev) | Frontend dev server and bundler | `MIT` (per `licenses_full.csv`; verify) |
| `@vitejs/plugin-react` | `^6.1.1` (dev) | Vite React Refresh / JSX plugin | `MIT` (per `licenses_full.csv`; verify) |
| `eslint` | `^10.10.0` (dev) | JavaScript/JSX linter | `MIT` (per `licenses_full.csv`; verify) |
| `@eslint/js` | `^10.0.1` (dev) | ESLint JS rule configurations | `MIT` (per `licenses_full.csv`; verify) |
| `eslint-plugin-react-hooks` | `^7.1.1` (dev) | ESLint React Hooks rules | `MIT` (per `licenses_full.csv`; verify) |
| `eslint-plugin-react-refresh` | `^0.5.6` (dev) | ESLint Vite Fast Refresh rule | `MIT` (per `licenses_full.csv`; verify) |
| `globals` | `^17.12.0` (dev) | Global definitions for ESLint | `MIT` (per `licenses_full.csv`; verify) |
| `@types/react` | `^19.2.18` (dev) | TypeScript definitions for React | `MIT` (per `licenses_full.csv`; verify) |
| `@types/react-dom` | `^19.2.7` (dev) | TypeScript definitions for React DOM | `MIT` (per `licenses_full.csv`; verify) |

*Note on Windows-only entries in `licenses_full.csv`:* `@rolldown/binding-win32-x64-msvc` (`1.2.19`, `MIT`) and `lightningcss-win32-x64-msvc` (`1.33.0`, `MPL-2.0`) appear in `licenses_full.csv` **from an earlier Windows build snapshot, not present on the Ubuntu host**.

---

## 3. Infrastructure, Host Tools & External Data

| Name | Version (verified / pinned) | Purpose | License |
|---|---|---|---|
| `Docker` | `29.10.1` (`docker --version`) | Container runtime and Compose orchestration | `Apache-2.0` (Docker Engine on Linux; verify) |
| `Suricata` | `8.0.3` (`suricata --build-info`) | Host signature-based IDS (`69,637` rules) | `GPL-2.0-only` |
| `nmap` | `7.99` (Termux on test phone) | External TCP connect (`-sT`) scan testing tool | `NPSL-0.95` (verify) |
| `hping3` | pending operator check | SYN flood / packet testing tool (listed in `licenses_full.csv`) | `GPL-2.0-only` (pending operator check) |
| `iptables` | pending operator check | Linux firewall CLI (`pi_enforcer.py` tested via mocks only) | `GPL-2.0-only` (pending operator check) |
| `libpcap0.8` | apt package in `Dockerfile.sensor` | Packet capture library for Scapy | `BSD-3-Clause` (per `licenses_full.csv`; verify) |
| `python:3.11-slim` | `Dockerfile.sensor` base image | Sensor container OS + Python runtime | `PSF-2.0` / Debian mixed (verify) |
| `python:3.12-slim` | backend service base image | Backend services runtime | `PSF-2.0` / Debian mixed (verify) |
| `node:22-slim` | frontend build stage image | Frontend build container | `MIT` / Debian mixed (verify) |
| `postgres:16-alpine` | `docker-compose.yml` | Relational database (`auth_db`, `alerts_db`) | `PostgreSQL License` / Alpine mixed (verify) |
| `nginx:alpine` | `docker-compose.yml` | Reverse proxy gateway and static web server | `BSD-2-Clause` / Alpine mixed (verify) |
| `CICIDS2017` | 2017 release | Offline ML training & evaluation dataset | UNB CIC Academic/Research Terms (citation required) |
| `Emerging Threats (ET) Open Ruleset` | Rolling / `suricata-update` | Suricata community IDS ruleset | BSD-style / Open-Source (verify) |
| `hero-bg.jpg / hero.png` | N/A | Unused asset files listed in `licenses_full.csv` | `verify` |

---

## 4. GPL / AGPL / LGPL Notes
- **AGPL packages:** `0` found.
- **`scapy` (`2.8.0`, `GPL-2.0-only`) and `Suricata` (`8.0.3`, `GPL-2.0-only`):** Used as a separate Python library (`scapy` imported in the sensor) and a separate host process (`Suricata` writing `/var/log/suricata/eve.json`). We did **not** copy or modify their source code.
- **`psycopg2-binary` (`LGPL-3.0-or-later WITH OpenSSL exception` per `licenses_full.csv`):** Used via normal dynamic Python `import` in backend services.
- **`scipy` (`1.18.1` in `~/nids-venv`, transitive dependency of `scikit-learn` and `shap`):** Core package is `BSD-3-Clause`, and its prebuilt wheel bundles `libgfortran` under `GPL-3.0-or-later WITH GCC-exception-3.1` (per `licenses_full.csv`).
- **`hping3` and `iptables` (`GPL-2.0-only`):** Pending operator check (`pi_enforcer.py` `iptables` integration was tested with mocked unit tests only; no Raspberry Pi hardware was available).
