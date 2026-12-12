# SentinelIQ — Real-Time AI-Assisted Windows Laptop Intrusion Detection & Prevention Platform

[![SentinelIQ CI](https://github.com/imtiaz2207015/SentinelIQ-Laptop-NIDS/actions/workflows/ci.yml/badge.svg)](https://github.com/imtiaz2207015/SentinelIQ-Laptop-NIDS/actions/workflows/ci.yml)

**Author:** Tahani Imtiaz (`imtiaz2207015`) — Dept. of Computer Science & Engineering, KUET  
**Platform:** Windows 10/11 (24/7 Host Protection) + Dockerized Microservice Dashboard  

SentinelIQ is a real-time **Windows Laptop Host Intrusion Detection & Prevention System (HIDS/HIPS)** featuring a 1-click 24/7 background service installer, a native **Windows System Tray Shield** icon with desktop toast notifications, a **GlassWire-style Live Apps Monitor**, and automated **Windows Defender Firewall (`netsh`)** enforcement with lockout safeguards.

It combines a **23-feature Random Forest ML classifier** with **7 real-time rule detectors** (PortScan, BruteForce, DoS/SYN Flood, UDP Flood, ICMP Flood, **Wi-Fi ARP Spoofing / MITM**, and **DNS Tunneling / Exfiltration**), **local `.exe` process mapping (`psutil`)**, **IP Threat Intelligence (GeoIP / AbuseIPDB)**, **TreeSHAP explainability**, **LLM plain-English incident guidance (Claude + Groq)**, **Custom Trusted IP Allowlists**, **Discord / Slack / Telegram Webhooks**, **Executive PDF Reports**, and a built-in **PostgreSQL Database Studio**.

---

## Quick Links & Interfaces (After Starting Docker Compose)

| Interface | URL (Local) | Description |
| :--- | :--- | :--- |
| **SentinelIQ Web Dashboard** | http://localhost:8088 | Main React SPA: Dashboard, Alerts (with IP Intel & `.exe` process details), Blocked IPs, **Live Apps**, Analytics & PDF Reports, AI Assistant, Security Chat, and Settings |
| **SentinelIQ Database Studio** | http://localhost:8089 | Professional PostgreSQL 16 Web UI: KPIs, sortable Data Grid, Row Inspector (pretty JSON), Schema Viewer, Read-Only SQL Console, and CSV Export |
| **REST API Docs (Swagger UI)** | http://localhost:8088/docs/index.html | Interactive OpenAPI 3.0 documentation backed by [`openapi.yaml`](nids-platform/frontend/public/docs/openapi.yaml) |
| **ML Model Benchmark UI** | http://localhost:8088/docs/model-performance.html | Interactive model evaluation dashboard (78-feature binary RF, 23-feature live RF, 11-class classifier, confusion matrices, Precision/Recall/F1) |

---

## Key Capabilities

- **1-Click 24/7 Windows Protection:** Download `Install_SentinelIQ_Protection.bat` from **Settings → Network Sensor** and double-click — automatically bootstraps the Python `venv`, installs dependencies on fresh clones, registers a silent `SYSTEM` background Scheduled Task (auto-starts at boot), and enables the System Tray Shield icon.
- **Native Windows System Tray & Toast Alerts:** Live teal/red Shield icon in the Windows taskbar showing protection status and active block count, with 1-click shortcuts to Dashboard, Alerts, and Blocked IPs plus instant Windows desktop notifications.
- **Live Apps Monitor (`/apps`):** GlassWire-style live table showing every Windows `.exe` application (PID, protocol, remote IP:port, connection state) with 1-click **Trust IP** and **Block IP** actions.
- **Wi-Fi ARP Spoofing (MITM) & DNS Tunneling Defense:** Detects Layer-2 MAC address spoofing on shared campus/café Wi-Fi and high-entropy/oversized DNS tunneling or data exfiltration queries.
- **Process-Aware Detection & IP Threat Intel:** Maps alerts to the exact local `.exe` process & PID via `psutil` and enriches source IPs with live Country, City, ISP, Proxy/VPN, Cloud/Hosting, and optional AbuseIPDB risk scores.
- **Automated Windows Defender Firewall Blocking:** Enforces inbound & outbound `SentinelIQ_Block_<IP>_IN/_OUT` rules via `netsh` with strict IPv4 validation and automatic lockout safeguards (never blocks loopback, local host IPs, auto-detected router/gateway IPs, or user-trusted IPs).
- **Custom Trusted IPs (Allowlist):** Trust any IP in 1 click from Alert Details, Live Apps, or Settings to immediately release blocks and prevent future auto-blocking.
- **Instant Notifications:** Email alerts (with 10-minute burst grouping) + **Discord / Slack / Telegram Webhooks** with built-in 1-click webhook testing.
- **AI Incident Triage & Executive PDF Reports:** TreeSHAP feature attributions, plain-English Claude explanations, Groq Security Chat, and 2-page executive PDF exports.

---

## System Architecture

```mermaid
flowchart LR
    subgraph HOST["Windows Laptop — 24/7 Background Service & Tray"]
        SCAPY["live_feature_extractor.py<br/>(Scapy + 23-feature RF + 7 Rules + ARP MITM + DNS Tunneling + psutil)"]
        ENF["windows_enforcer.py<br/>(SYSTEM Scheduled Task)"]
        FW["Windows Defender Firewall<br/>(SentinelIQ_Block_*_IN/_OUT)"]
        TRAY["tray_monitor.py<br/>(System Tray Shield + Toast Alerts)"]
        ENF --> FW
    end

    subgraph SERVER["Platform Server — Docker Compose (7 Containers)"]
        GW["Nginx API Gateway<br/>(:8088 / rate limits & headers)"]
        FE["React + Vite Frontend<br/>(Nginx static + /docs/)"]
        AUTH["auth-service<br/>(Flask :5001)"]
        ALERT["alert-service<br/>(Flask :5002 + TreeSHAP + IP Intel + Webhooks)"]
        ANA["analytics-service<br/>(Flask :5003 + ReportLab PDF)"]
        DBV["Database Studio<br/>(:8089 / Read-Only SQL & Inspector)"]
        DB[("PostgreSQL 16<br/>auth_db & alerts_db")]

        GW --> FE
        GW --> AUTH
        GW --> ALERT
        GW --> ANA
        AUTH --> DB
        ALERT --> DB
        ANA --> DB
        DBV --> DB
    end

    subgraph EXT["External Integrations (Optional)"]
        CLAUDE["Anthropic Claude API<br/>(Alert Explanations)"]
        GROQ["Groq API<br/>(Security Chat)"]
        INTEL["GeoIP / AbuseIPDB<br/>(IP Threat Intel)"]
        WH["Discord / Slack / Telegram<br/>(Instant Webhooks)"]
        GOAUTH["Google OAuth2 &<br/>Gmail SMTP"]
    end

    SCAPY -- "HTTP/HTTPS + X-Sensor-Key" --> GW
    ENF -- "Poll & ACK /api/alerts/sensor/blocked-ips" --> GW
    TRAY --> GW
    ALERT --> CLAUDE
    ALERT --> GROQ
    ALERT --> INTEL
    ALERT --> WH
    AUTH --> GOAUTH
    ALERT --> GOAUTH
```

---

## Detection & Active Response Workflow

```mermaid
sequenceDiagram
    participant Threat as Suspicious Source / Local App
    participant Sensor as Windows Sensor (ML + 7 Rules + psutil)
    participant API as alert-service (TreeSHAP + Policy + Webhooks)
    participant DB as PostgreSQL (alerts_db)
    participant Enforcer as Windows Firewall Enforcer (netsh)
    participant UI as Dashboard & System Tray

    Threat->>Sensor: Network traffic (scan / flood / MITM / DNS tunnel)
    Sensor->>Sensor: 23-feature flow extraction, rule checks & .exe process lookup
    Sensor->>API: POST /api/ingest/alerts (X-Sensor-Key)
    API->>API: Compute TreeSHAP attributions & evaluate Auto-Block / Allowlist
    API->>DB: Store alert (per-user isolated)
    API-->>UI: Dispatch Email / Discord / Slack / Telegram alert
    alt Automatic or Manual Block
        API->>DB: Insert blocked_ips + firewall_commands
        Enforcer->>API: GET /api/alerts/sensor/blocked-ips
        Enforcer->>Enforcer: Apply Windows Defender Firewall IN/OUT block rules
        Enforcer->>API: POST /api/alerts/sensor/blocked-ips/ack
        API->>DB: Mark block active / resolved
    end
    UI->>API: Poll alerts, Live Apps, IP Intel & Claude explanation
```

---

## Detection Layers & Model Performance

### 1. Machine Learning Models (CICIDS2017, 80/20 Stratified Split, `random_state=42`)

| Model | Features | Task | Test Rows | Accuracy | Precision | Recall | F1 |
| :--- | ---: | :--- | ---: | ---: | ---: | ---: | ---: |
| **Random Forest (benchmark)** | 78 | Binary (`ATTACK`) | 565,576 | 99.89% | 99.49% | 99.94% | 99.72% |
| **Random Forest (live sensor)** | 23 | Binary (`ATTACK`) | 565,576 | 99.71% | 98.62% | 99.95% | 99.28% |
| **Random Forest (attack family)** | 78 | 11-class (attacks) | 111,312 | 99.85% | 99.84% | 99.85% | 99.84% (weighted) |
| **Isolation Forest** | 78 | Unsupervised anomaly | 565,576 | — | — | — | Baseline |

*(Note: If `selected_features_model.pkl` is not present on a fresh clone, the sensor automatically runs in full rule-based detection mode without errors.)*

### 2. Live Rule-Based Detectors (`MachineLearningCVE/live_feature_extractor.py`)
- **PortScan:** ≥ 10 distinct destination ports within 5 s from one source
- **DoS / SYN Flood:** ≥ 100 pure SYN packets within 5 s from one source
- **BruteForce:** ≥ 8 connection attempts within 10 s on login/service ports (`21, 22, 23, 3389, 9999`)
- **UDP Flood:** ≥ 100 unsolicited UDP packets within 5 s (automatically excluding HTTP/3 QUIC `80/443`, DNS, NTP, STUN/WebRTC, multicast, and outbound replies)
- **ICMP Flood:** ≥ 100 ICMP packets within 5 s
- **Wi-Fi ARP Spoofing (MITM):** Detects Layer-2 ARP replies where an existing LAN/router IP suddenly changes its hardware MAC address
- **DNS Tunneling / Exfiltration:** Detects oversized labels (≥ 50 chars), high-entropy subdomains (≥ 3.85 bits/char), and high-rate unique subdomain bursts

---

## Independent Quick Start (Any Windows 10/11 Laptop)

### Prerequisites
- **Docker Desktop** (for the web dashboard, microservices, and PostgreSQL)
- **Python 3.10+** and **[Npcap](https://npcap.com/)** (with WinPcap API-compatible mode checked, for live packet capture on Windows)

### Step 1 — Clone & Start the Platform
```powershell
git clone https://github.com/imtiaz2207015/SentinelIQ-Laptop-NIDS.git
cd SentinelIQ-Laptop-NIDS\nids-platform
copy .env.example .env
```
Edit `nids-platform\.env` and set `POSTGRES_USER`, `POSTGRES_PASSWORD`, and a strong `JWT_SECRET` (generate one via `python -c "import secrets; print(secrets.token_hex(32))"`). Optional keys: `ANTHROPIC_API_KEY`, `GROQ_API_KEY`, `ABUSEIPDB_API_KEY`, `GOOGLE_CLIENT_ID`, `SMTP_USER`, `SMTP_APP_PASSWORD`.

Then start all services:
```powershell
docker compose up -d --build
```

### Step 2 — Enable 1-Click 24/7 Laptop Protection (Zero Commands)
1. Open **http://localhost:8088** and create/sign in to your account.
2. Go to **Settings → Network Sensor** and click **Install Protection**.
3. Double-click the downloaded **`Install_SentinelIQ_Protection.bat`** → click **Yes** on the Windows UAC prompt.
4. That's it! SentinelIQ creates its local Python `venv` (if needed), starts 24/7 background detection + Windows Defender Firewall enforcement, and launches the green **SentinelIQ Shield** icon in your taskbar.

*(To uninstall anytime, double-click `MachineLearningCVE\Uninstall_SentinelIQ_Protection.bat`.)*

### Optional — Build Standalone Windows `.exe` Binaries
To package the Firewall Enforcer and System Tray into standalone `.exe` executables (no Python required on target PCs):
```powershell
cd MachineLearningCVE
.\build_windows_exe.ps1
```
Outputs `dist_exe\SentinelIQ-Enforcer.exe` and `dist_exe\SentinelIQ-Tray.exe`.

---

## Database Access & Studio

- **Web Studio:** http://localhost:8089 *(browse `auth_db` and `alerts_db`, inspect JSON fields, view schemas, run read-only SQL, and export CSV)*
- **Direct PostgreSQL Connection** (pgAdmin / DBeaver / `psql`):
  - **Host:** `127.0.0.1` *(or `db` inside Docker)*
  - **Port:** `5433` *(or `5432` inside Docker)*
  - **Username:** value of `POSTGRES_USER` in `nids-platform/.env` (default `nids`)
  - **Password:** value of `POSTGRES_PASSWORD` in `nids-platform/.env` *(never committed to Git)*
  - **Databases:** `auth_db` (`users`, `login_log`, ...) and `alerts_db` (`alerts`, `blocked_ips`, `allowlist`, `sensors`, `sensor_status`, `ai_explanations`, `chat_messages`, ...)

---

## Repository Structure

```text
.
├── .github/workflows/ci.yml                # GitHub Actions CI (sensor tests + frontend build)
├── README.md                               # Project documentation
├── MachineLearningCVE/                     # ML pipeline, Windows sensor, firewall enforcer & tray
│   ├── live_feature_extractor.py           # Live Scapy sensor (23-feature RF + 7 rules + psutil + Live Apps)
│   ├── windows_enforcer.py                 # Standalone Windows Defender Firewall (netsh) enforcer
│   ├── tray_monitor.py                     # Windows System Tray Shield icon + desktop toast alerts
│   ├── Start_SentinelIQ_Tray.vbs           # Silent windowless launcher for System Tray
│   ├── start_laptop_nids.ps1               # Manual launcher, -Status & -Cleanup helper
│   ├── install_laptop_service.ps1          # 24/7 SYSTEM Scheduled Task & Startup installer
│   ├── Install_SentinelIQ_Protection.bat   # Auto-elevating 1-click installer
│   ├── Uninstall_SentinelIQ_Protection.bat # Auto-elevating 1-click uninstaller
│   ├── build_windows_exe.ps1               # PyInstaller standalone .exe builder
│   ├── requirements.txt                    # Python dependencies for fresh clones
│   ├── train_selected_features.py          # 23-feature live Random Forest trainer
│   ├── evaluate_models.py                  # Confusion matrices & benchmark metrics generator
│   └── tests/                              # 17 pytest unit tests (endpoint, ARP, DNS, firewall)
└── nids-platform/                          # Dockerized web platform & microservices
    ├── docker-compose.yml                  # Full local stack (port 8088 + DB Studio 8089)
    ├── docker-compose.server.yml           # Cloud/server deployment stack (port 80)
    ├── .env.example                        # Environment template (no secrets)
    ├── db/init.sql                         # PostgreSQL schema (auth_db & alerts_db)
    ├── db-viewer/                          # SentinelIQ Database Studio (port 8089)
    ├── gateway/nginx.conf                  # Nginx reverse proxy, rate limiting & security headers
    ├── auth-service/                       # Flask auth, JWT, email OTP, Google OAuth
    ├── alert-service/                      # Flask alerts, TreeSHAP, IP Intel, Webhooks, Allowlist, Live Apps
    ├── analytics-service/                  # Flask analytics & 2-page ReportLab executive PDF export
    ├── frontend/                           # React 19 + Vite 8 dashboard SPA
    ├── docs/compliance/                    # Third-party licences, CSV & dataset declarations
    └── tests/                              # 143 pytest unit & integration tests (12 modules)
```

---

## Automated Tests & CI (160 Tests Total)

- **Sensor, Endpoint Detection & Windows Firewall Enforcer (17 tests):**
  ```powershell
  pytest MachineLearningCVE/tests -q
  ```
- **Platform Microservices & Security Isolation (143 tests — requires PostgreSQL on port `5433`):**
  ```powershell
  cd nids-platform
  pytest -q
  ```

---

## Dataset Citation & Compliance

- **CICIDS2017 Dataset:** [Canadian Institute for Cybersecurity (UNB)](https://www.unb.ca/cic/datasets/ids-2017.html).  
  *Citation:* I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, *"Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization,"* Proc. 4th ICISSP, 2018.
- **Third-Party Licences & Compliance:** See [`nids-platform/docs/compliance/THIRD_PARTY_LICENSES.md`](nids-platform/docs/compliance/THIRD_PARTY_LICENSES.md) and [`licenses_full.csv`](nids-platform/docs/compliance/licenses_full.csv).
