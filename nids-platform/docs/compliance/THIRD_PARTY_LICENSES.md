# Third-Party Libraries & Licenses — SentinelIQ NIDS

**Project:** SentinelIQ Network Intrusion Detection System (NIDS)  
**Deliverable:** KUET CSE 3200 Third-Party Compliance Inventory  
**Full Machine-Readable Inventory:** [`licenses_full.csv`](./licenses_full.csv) (209 total entries, including all transitive dependencies)

> **Verification Policy:** Every license below was extracted from installed package metadata (`importlib.metadata` inside running Docker containers and `~/nids-venv`, or `frontend/node_modules/*/package.json`) or verified from official project websites. Items without verifiable metadata are explicitly marked `UNVERIFIED`.

---

## Backend (Python)

| Name | Version | License | Purpose in this project | Direct or transitive |
| :--- | :--- | :--- | :--- | :--- |
| Flask | 3.1.3 | BSD-3-Clause | HTTP web framework for auth, alert, and analytics microservices | Direct |
| PyJWT | 2.15.1 | MIT | JWT signing and verification for API authentication | Direct |
| gunicorn | 27.0.1 | MIT | WSGI HTTP production server for Flask microservices | Direct |
| psycopg2-binary | 2.9.13 | LGPL with exceptions (LGPL-3.0-or-later WITH OpenSSL exception) | PostgreSQL database adapter for auth, alert, and analytics services | Direct |
| google-auth | 2.63.1 | Apache-2.0 | Google OAuth2 ID token verification in auth-service | Direct |
| requests | 2.34.2 | Apache-2.0 | HTTP client for LLM API calls (Groq/Anthropic) and service requests | Direct |
| reportlab | 5.1.0 | BSD | PDF incident/analytics report generation in analytics-service | Direct |
| tzdata | 2026.6 | Apache-2.0 | IANA timezone database for Asia/Dhaka timestamp formatting | Direct |
| pytest | 9.2.0 | MIT | Automated unit and integration test runner | Direct (test) |

## ML/Data

| Name | Version | License | Purpose in this project | Direct or transitive |
| :--- | :--- | :--- | :--- | :--- |
| scikit-learn | 1.9.1 | BSD-3-Clause | Random Forest intrusion detection inference (23-feature live sensor) | Direct |
| shap | 0.54.1 | MIT | TreeSHAP explainability for ML intrusion alerts | Direct |
| joblib | 1.6.0 | BSD-3-Clause | Loading serialized scikit-learn model artifacts (.pkl) | Direct |
| numpy | 2.5.5 | BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0 | Numerical feature vector arrays for ML inference and SHAP | Direct |

## Frontend (Node)

| Name | Version | License | Purpose in this project | Direct or transitive |
| :--- | :--- | :--- | :--- | :--- |
| @eslint/js | 10.0.1 | MIT | Official ESLint JavaScript rule configurations | Direct (dev) |
| @types/react | 19.3.0 | MIT | TypeScript type definitions for React (IDE/tooling) | Direct (dev) |
| @types/react-dom | 19.3.0 | MIT | TypeScript type definitions for React DOM (IDE/tooling) | Direct (dev) |
| @vitejs/plugin-react | 6.1.1 | MIT | React Fast Refresh and JSX transform plugin for Vite | Direct (dev) |
| eslint | 10.15.0 | MIT | JavaScript/JSX static linter | Direct (dev) |
| eslint-plugin-react-hooks | 7.1.1 | MIT | ESLint rules for React Hooks | Direct (dev) |
| eslint-plugin-react-refresh | 0.5.7 | MIT | ESLint rule for Vite React Fast Refresh | Direct (dev) |
| globals | 17.13.0 | MIT | Global identifier definitions for ESLint | Direct (dev) |
| react | 19.3.0 | MIT | Core UI component library for SentinelIQ web dashboard | Direct |
| react-dom | 19.3.0 | MIT | React DOM renderer for web browser | Direct |
| react-router-dom | 7.18.4 | MIT | Client-side SPA routing for dashboard pages | Direct |
| vite | 8.3.8 | MIT | Frontend dev server and production bundler | Direct (dev) |
| swagger-ui-dist | 5.17.14 | Apache-2.0 | Interactive OpenAPI/Swagger API documentation viewer (frontend/public/docs/index.html) | Direct (CDN) |

## Infrastructure (Docker/DB/Nginx)

| Name | Version | License | Purpose in this project | Direct or transitive |
| :--- | :--- | :--- | :--- | :--- |
| python:3.12-slim | Python 3.12.16 (Debian slim) | PSF-2.0 (Python); Debian DFSG/mixed OS packages | Base container image for auth-service, alert-service, and analytics-service | Direct |
| python:3.11-slim | 3.11-slim (Debian slim) | PSF-2.0 (Python); Debian DFSG/mixed OS packages | Base container image for live sensor (MachineLearningCVE/Dockerfile.sensor) | Direct |
| node:22-slim | 22-slim (Debian slim) | MIT (Node.js); Debian DFSG/mixed OS packages | Multi-stage frontend build container (frontend/Dockerfile) | Direct (build stage) |
| postgres:16-alpine | PostgreSQL 16.15 (Alpine) | PostgreSQL License (PostgreSQL); MIT/GPL/mixed (Alpine) | Relational database for auth_db and alerts_db | Direct |
| nginx:alpine | Nginx 1.31.6 (Alpine) | BSD-2-Clause (Nginx); MIT/GPL/mixed (Alpine) | Reverse proxy API gateway and static frontend web server | Direct |
| libpcap0.8 | Debian apt package | BSD-3-Clause | Packet capture C library installed in sensor container for Scapy | Direct (container apt) |
| Docker Engine | 29.10.1 | Apache-2.0 (Ubuntu 26.04 host) | Container runtime and Compose orchestration for SentinelIQ services | Direct (Host) |

## Security Tools (Scapy, Suricata, Testing & Rules)

| Name | Version | License | Purpose in this project | Direct or transitive |
| :--- | :--- | :--- | :--- | :--- |
| scapy | 2.8.0 | GPL-2.0-only | Live packet sniffing and flow feature extraction in sensor container | Direct |
| Suricata | 8.0.3 (69,637 rules) | GPL-2.0-only | Signature-based network IDS engine generating eve.json alerts | Direct (External tool) |
| nmap | 7.99 (Termux `-sT` test tool) | NPSL-0.95 (Nmap Public Source License) | Port-scan and reconnaissance traffic generation for NIDS validation | Direct (Testing tool) |
| hping3 | Host/test tool (version UNVERIFIED on host) | GPL-2.0-only | SYN flood / crafted packet generation for DoS detection testing | Direct (Testing tool) |
| iptables | Host Linux utility (version UNVERIFIED on host) | GPL-2.0-only | Linux kernel firewall packet filtering / IP blocking enforcement | Direct (External tool) |
| Emerging Threats (ET) Open Ruleset | Rolling / suricata-update | BSD-style / Open-Source (Proofpoint ET Open) | Signature-based intrusion detection rules consumed by Suricata | Direct |

## Dataset

| Name | Version | License | Purpose in this project | Direct or transitive |
| :--- | :--- | :--- | :--- | :--- |
| CICIDS2017 | 2017 release | UNB CIC Academic/Research Terms (Attribution/Citation Required) | Labeled network flow dataset used for training and evaluating ML models | Direct |

## Fonts & Assets

| Name | Version | License | Purpose in this project | Direct or transitive |
| :--- | :--- | :--- | :--- | :--- |
| @fontsource/poppins | 5.3.0 | OFL-1.1 | Self-hosted Poppins UI typeface | Direct |
| JetBrains Mono | Google Fonts (latest) | OFL-1.1 | Monospace typeface for IPs, logs, and technical metrics (frontend/src/index.css) | Direct (CDN) |
| hero-bg.jpg / hero.png (unused) | N/A | UNVERIFIED | Unreferenced image files in frontend/src/assets/ without embedded license metadata | Direct (Asset) |

---

## Transitive Dependencies (Collapsed)

All transitive packages (30 Python + 136 Node = 166 transitive packages) are also exported with full license metadata sources in [`licenses_full.csv`](./licenses_full.csv).

<details>
<summary><strong>Python Transitive Dependencies (30 packages)</strong></summary>

| Name | Version | License | Purpose in this project | Direct or transitive |
| :--- | :--- | :--- | :--- | :--- |
| blinker | 1.9.0 | MIT | Signal dispatching (dependency of Flask) | Transitive |
| certifi | 2026.11.20 | MPL-2.0 | Mozilla CA certificate bundle (dependency of requests) | Transitive |
| cffi | 2.1.1 | MIT-0 | C Foreign Function Interface (dependency of cryptography) | Transitive |
| charset-normalizer | 3.5.3 | MIT | Character encoding detection (dependency of requests/reportlab) | Transitive |
| click | 8.5.1 | BSD-3-Clause | CLI utilities (dependency of Flask) | Transitive |
| cloudpickle | 3.1.3 | BSD-3-Clause | Serialization support (dependency of shap) | Transitive |
| colorama | 0.4.6 | BSD | Cross-platform terminal colors on Windows (dependency of pytest) | Transitive (test) |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause | Cryptographic primitives (dependency of google-auth/PyJWT) | Transitive |
| idna | 3.20 | BSD-3-Clause | Internationalized Domain Names (dependency of requests) | Transitive |
| iniconfig | 2.3.1 | MIT | INI config parser (dependency of pytest) | Transitive (test) |
| itsdangerous | 2.2.0 | BSD | Cryptographic signing for sessions (dependency of Flask) | Transitive |
| Jinja2 | 3.1.6 | BSD | Template engine (dependency of Flask) | Transitive |
| MarkupSafe | 3.0.4 | BSD-3-Clause | HTML/XML escaping (dependency of Jinja2) | Transitive |
| narwhals | 2.29.0 | MIT | DataFrame compatibility layer (dependency of shap/pandas ecosystem) | Transitive |
| packaging | 26.4 | Apache-2.0 OR BSD-2-Clause | Version parsing utilities (dependency of shap/pytest) | Transitive |
| pandas | 3.1.2 | BSD-3-Clause | Tabular data structures (dependency of shap; also used in offline ML training) | Transitive |
| pillow | 13.0.0 | MIT-CMU | Image processing for PDF generation (dependency of reportlab) | Transitive |
| pip | 25.0.1 | MIT | Python package installer bundled in base image | Transitive (runtime) |
| pluggy | 1.6.0 | MIT | Plugin management (dependency of pytest) | Transitive (test) |
| pyasn1 | 0.6.5 | BSD-2-Clause | ASN.1 types and codecs (dependency of google-auth) | Transitive |
| pyasn1_modules | 0.4.2 | BSD | ASN.1 protocol modules (dependency of google-auth) | Transitive |
| pycparser | 3.12 | BSD-3-Clause | C parser in Python (dependency of cffi) | Transitive |
| Pygments | 2.21.0 | BSD-2-Clause | Syntax highlighter for tracebacks (dependency of pytest) | Transitive (test) |
| python-dateutil | 4.0.0 | BSD-3-Clause | Date parsing utilities (dependency of pandas) | Transitive |
| scipy | 1.18.1 | BSD-3-Clause (wheels bundle libgfortran under GPL-3.0-or-later WITH GCC-exception-3.1) | Scientific computing routines (dependency of scikit-learn and shap) | Transitive |
| slicer | 0.0.8 | MIT | Tensor/data slicing helper (dependency of shap) | Transitive |
| threadpoolctl | 3.8.0 | BSD-3-Clause | BLAS/OpenMP threadpool control (dependency of scikit-learn) | Transitive |
| tqdm | 4.70.1 | MPL-2.0 AND MIT | Progress bar utility (dependency of shap) | Transitive |
| urllib3 | 2.8.0 | MIT | HTTP connection pooling (dependency of requests) | Transitive |
| Werkzeug | 3.1.9 | BSD-3-Clause | WSGI utility library (dependency of Flask) | Transitive |

</details>

<details>
<summary><strong>Node / Frontend Transitive Dependencies (136 packages)</strong></summary>

| Name | Version | License | Purpose in this project | Direct or transitive |
| :--- | :--- | :--- | :--- | :--- |
| @babel/code-frame | 7.29.7 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @babel/compat-data | 7.29.7 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @babel/core | 7.29.7 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @babel/generator | 7.29.8 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @babel/helper-compilation-targets | 7.29.7 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @babel/helper-globals | 7.29.7 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @babel/helper-module-imports | 7.29.7 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @babel/helper-module-transforms | 7.29.7 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @babel/helper-string-parser | 7.29.7 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @babel/helper-validator-identifier | 7.29.7 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @babel/helper-validator-option | 7.29.7 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @babel/helpers | 7.29.7 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @babel/parser | 7.29.9 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @babel/template | 7.29.7 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @babel/traverse | 7.29.8 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @babel/types | 7.29.8 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @cacheable/memory | 2.2.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @cacheable/utils | 2.5.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @eslint-community/eslint-utils | 4.10.1 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @eslint-community/regexpp | 4.12.2 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @eslint/config-array | 0.23.6 | Apache-2.0 | Transitive frontend build/runtime dependency | Transitive |
| @eslint/config-helpers | 0.7.0 | Apache-2.0 | Transitive frontend build/runtime dependency | Transitive |
| @eslint/core | 1.2.1 | Apache-2.0 | Transitive frontend build/runtime dependency | Transitive |
| @eslint/object-schema | 3.0.5 | Apache-2.0 | Transitive frontend build/runtime dependency | Transitive |
| @eslint/plugin-kit | 0.7.3 | Apache-2.0 | Transitive frontend build/runtime dependency | Transitive |
| @humanfs/core | 0.19.2 | Apache-2.0 | Transitive frontend build/runtime dependency | Transitive |
| @humanfs/node | 0.16.8 | Apache-2.0 | Transitive frontend build/runtime dependency | Transitive |
| @humanfs/types | 0.15.0 | Apache-2.0 | Transitive frontend build/runtime dependency | Transitive |
| @humanwhocodes/module-importer | 1.0.1 | Apache-2.0 | Transitive frontend build/runtime dependency | Transitive |
| @humanwhocodes/retry | 0.4.3 | Apache-2.0 | Transitive frontend build/runtime dependency | Transitive |
| @isaacs/nonrecursive-glob-match | 1.1.0 | BlueOak-1.0.0 | Transitive frontend build/runtime dependency | Transitive |
| @jridgewell/gen-mapping | 0.3.13 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @jridgewell/remapping | 2.3.5 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @jridgewell/resolve-uri | 3.1.2 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @jridgewell/sourcemap-codec | 1.6.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @jridgewell/trace-mapping | 0.3.31 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @keyv/bigmap | 1.3.1 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @keyv/serialize | 1.1.1 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @oxc-project/types | 0.156.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @rolldown/binding-win32-x64-msvc | 1.2.19 | MIT | Transitive frontend build/runtime dependency (from an earlier Windows build snapshot, not present on the Ubuntu host) | Transitive |
| @rolldown/pluginutils | 1.0.1 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @types/esrecurse | 4.3.1 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @types/estree | 1.0.9 | MIT | Transitive frontend build/runtime dependency | Transitive |
| @types/json-schema | 7.0.15 | MIT | Transitive frontend build/runtime dependency | Transitive |
| acorn | 8.18.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| acorn-jsx | 5.3.2 | MIT | Transitive frontend build/runtime dependency | Transitive |
| ajv | 6.15.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| balanced-match | 4.0.4 | MIT | Transitive frontend build/runtime dependency | Transitive |
| baseline-browser-mapping | 2.11.27 | Apache-2.0 | Transitive frontend build/runtime dependency | Transitive |
| brace-expansion | 5.1.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| browserslist | 4.29.3 | MIT | Transitive frontend build/runtime dependency | Transitive |
| cacheable | 2.5.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| caniuse-lite | 1.0.30001814 | CC-BY-4.0 | Transitive frontend build/runtime dependency | Transitive |
| convert-source-map | 2.0.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| cookie | 1.1.1 | MIT | Transitive frontend build/runtime dependency | Transitive |
| cross-spawn | 7.0.6 | MIT | Transitive frontend build/runtime dependency | Transitive |
| csstype | 3.2.3 | MIT | Transitive frontend build/runtime dependency | Transitive |
| debug | 4.4.3 | MIT | Transitive frontend build/runtime dependency | Transitive |
| deep-is | 0.1.4 | MIT | Transitive frontend build/runtime dependency | Transitive |
| detect-libc | 2.1.2 | Apache-2.0 | Transitive frontend build/runtime dependency | Transitive |
| electron-to-chromium | 1.5.444 | ISC | Transitive frontend build/runtime dependency | Transitive |
| escalade | 3.2.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| escape-string-regexp | 4.0.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| eslint-scope | 9.1.2 | BSD-2-Clause | Transitive frontend build/runtime dependency | Transitive |
| eslint-visitor-keys | 3.4.3 | Apache-2.0 | Transitive frontend build/runtime dependency | Transitive |
| eslint-visitor-keys | 5.0.1 | Apache-2.0 | Transitive frontend build/runtime dependency | Transitive |
| espree | 11.2.0 | BSD-2-Clause | Transitive frontend build/runtime dependency | Transitive |
| esquery | 1.7.0 | BSD-3-Clause | Transitive frontend build/runtime dependency | Transitive |
| esrecurse | 4.3.0 | BSD-2-Clause | Transitive frontend build/runtime dependency | Transitive |
| estraverse | 5.3.0 | BSD-2-Clause | Transitive frontend build/runtime dependency | Transitive |
| esutils | 2.0.3 | BSD-2-Clause | Transitive frontend build/runtime dependency | Transitive |
| fast-deep-equal | 3.1.3 | MIT | Transitive frontend build/runtime dependency | Transitive |
| fast-json-stable-stringify | 2.1.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| fast-levenshtein | 2.0.6 | MIT | Transitive frontend build/runtime dependency | Transitive |
| fdir | 6.5.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| file-entry-cache | 11.1.5 | MIT | Transitive frontend build/runtime dependency | Transitive |
| find-up | 5.0.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| flat-cache | 6.1.23 | MIT | Transitive frontend build/runtime dependency | Transitive |
| flatted | 3.4.4 | ISC | Transitive frontend build/runtime dependency | Transitive |
| gensync | 1.0.0-beta.2 | MIT | Transitive frontend build/runtime dependency | Transitive |
| glob-parent | 6.0.2 | ISC | Transitive frontend build/runtime dependency | Transitive |
| hashery | 1.5.1 | MIT | Transitive frontend build/runtime dependency | Transitive |
| hermes-estree | 0.25.1 | MIT | Transitive frontend build/runtime dependency | Transitive |
| hermes-parser | 0.25.1 | MIT | Transitive frontend build/runtime dependency | Transitive |
| hookified | 1.15.1 | MIT | Transitive frontend build/runtime dependency | Transitive |
| hookified | 2.2.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| ignore | 5.3.2 | MIT | Transitive frontend build/runtime dependency | Transitive |
| imurmurhash | 0.1.4 | MIT | Transitive frontend build/runtime dependency | Transitive |
| is-extglob | 2.1.1 | MIT | Transitive frontend build/runtime dependency | Transitive |
| is-glob | 4.0.3 | MIT | Transitive frontend build/runtime dependency | Transitive |
| isexe | 2.0.0 | ISC | Transitive frontend build/runtime dependency | Transitive |
| js-tokens | 4.0.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| jsesc | 3.1.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| json-schema-traverse | 0.4.1 | MIT | Transitive frontend build/runtime dependency | Transitive |
| json-stable-stringify-without-jsonify | 1.0.1 | MIT | Transitive frontend build/runtime dependency | Transitive |
| json5 | 2.2.3 | MIT | Transitive frontend build/runtime dependency | Transitive |
| keyv | 5.6.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| levn | 0.4.1 | MIT | Transitive frontend build/runtime dependency | Transitive |
| lightningcss | 1.33.0 | MPL-2.0 | Transitive frontend build/runtime dependency | Transitive |
| lightningcss-win32-x64-msvc | 1.33.0 | MPL-2.0 | Transitive frontend build/runtime dependency (from an earlier Windows build snapshot, not present on the Ubuntu host) | Transitive |
| locate-path | 6.0.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| lru-cache | 5.1.1 | ISC | Transitive frontend build/runtime dependency | Transitive |
| minimatch | 11.0.9 | BlueOak-1.0.0 | Transitive frontend build/runtime dependency | Transitive |
| ms | 2.1.3 | MIT | Transitive frontend build/runtime dependency | Transitive |
| nanoid | 3.3.20 | MIT | Transitive frontend build/runtime dependency | Transitive |
| natural-compare | 1.4.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| node-releases | 2.0.57 | MIT | Transitive frontend build/runtime dependency | Transitive |
| optionator | 0.9.4 | MIT | Transitive frontend build/runtime dependency | Transitive |
| p-limit | 3.1.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| p-locate | 5.0.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| path-exists | 4.0.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| path-key | 3.1.1 | MIT | Transitive frontend build/runtime dependency | Transitive |
| picocolors | 1.1.1 | ISC | Transitive frontend build/runtime dependency | Transitive |
| picomatch | 4.0.7 | MIT | Transitive frontend build/runtime dependency | Transitive |
| postcss | 8.5.33 | MIT | Transitive frontend build/runtime dependency | Transitive |
| prelude-ls | 1.2.1 | MIT | Transitive frontend build/runtime dependency | Transitive |
| punycode | 2.3.1 | MIT | Transitive frontend build/runtime dependency | Transitive |
| qified | 0.10.1 | MIT | Transitive frontend build/runtime dependency | Transitive |
| react-router | 7.18.4 | MIT | Transitive frontend build/runtime dependency | Transitive |
| rolldown | 1.2.19 | MIT | Transitive frontend build/runtime dependency | Transitive |
| scheduler | 0.28.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| semver | 6.3.1 | ISC | Transitive frontend build/runtime dependency | Transitive |
| set-cookie-parser | 2.7.2 | MIT | Transitive frontend build/runtime dependency | Transitive |
| shebang-command | 2.0.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| shebang-regex | 3.0.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| source-map-js | 1.2.4 | BSD-3-Clause | Transitive frontend build/runtime dependency | Transitive |
| tinyglobby | 0.2.17 | MIT | Transitive frontend build/runtime dependency | Transitive |
| type-check | 0.4.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| update-browserslist-db | 1.3.3 | MIT | Transitive frontend build/runtime dependency | Transitive |
| uri-js | 4.4.1 | BSD-2-Clause | Transitive frontend build/runtime dependency | Transitive |
| which | 2.0.2 | ISC | Transitive frontend build/runtime dependency | Transitive |
| word-wrap | 1.2.5 | MIT | Transitive frontend build/runtime dependency | Transitive |
| yallist | 3.1.1 | ISC | Transitive frontend build/runtime dependency | Transitive |
| yocto-queue | 0.1.0 | MIT | Transitive frontend build/runtime dependency | Transitive |
| zod | 4.6.7 | MIT | Transitive frontend build/runtime dependency | Transitive |
| zod-validation-error | 4.0.2 | MIT | Transitive frontend build/runtime dependency | Transitive |

</details>
