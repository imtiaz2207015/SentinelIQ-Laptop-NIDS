# SentinelIQ — Real-Time AI-Assisted Windows Laptop Intrusion Detection & Prevention Platform

**Course:** CSE 3200: System Development Project — Department of Computer Science and Engineering, Khulna University of Engineering & Technology (KUET)  
**Team:** Tahani Imtiaz (Roll: 2207015) & Sanzida Alam Jerin (Roll: 2207010)  
**Supervisor:** Subah Nawar, Lecturer, Dept. of CSE, KUET  

SentinelIQ is a real-time **Windows Laptop Host Intrusion Detection and Prevention System (HIDS/HIPS)** with a 1-click 24/7 background installer, native Windows System Tray Shield icon, and desktop toast notifications. A native Windows sensor captures live network packets and combines **machine learning (23-feature Random Forest)** with **deterministic threat rules** (PortScan, BruteForce, DoS/SYN/UDP/ICMP Flood, **Wi-Fi ARP Spoofing / MITM**, and **DNS Tunneling**), **local `.exe` process mapping (`psutil`)**, **IP Threat Intelligence / GeoIP**, **TreeSHAP explainability**, **LLM plain-English incident guidance**, and automated **Windows Defender Firewall (`netsh`)** blocking with lockout safeguards.

### 1-Click 24/7 Laptop Protection Setup
1. Start the platform: `docker compose up -d` inside `nids-platform/`
2. Open **http://localhost:8088** → **Settings → Network Sensor** → click **Install Protection**
3. Double-click the downloaded `Install_SentinelIQ_Protection.bat` → click **Yes** on Windows UAC — protection starts immediately and auto-starts on every reboot, with a live **SentinelIQ Shield** icon in your Windows System Tray!

---

## Quick Links & Endpoints

### Live Web Interfaces (after starting Docker Compose)

| Interface | URL (Local) | Description |
| :--- | :--- | :--- |
| **SentinelIQ Web Dashboard** | http://localhost:8088 | Main React SPA: Dashboard, Alerts (with 10-min burst grouping), Blocked IPs (live countdown), Analytics & PDF Reports, AI Incident Assistant, Security Chat, and Settings |
| **REST API Docs (Swagger UI)** | http://localhost:8088/docs/index.html | Standalone interactive OpenAPI 3.0 documentation viewer backed by [`openapi.yaml`](nids-platform/frontend/public/docs/openapi.yaml) |
| **ML Model Benchmark UI** | http://localhost:8088/docs/model-performance.html | Standalone interactive model evaluation dashboard (78-feature binary RF, 23-feature live RF, 11-class attack classifier, confusion matrices, per-class Precision/Recall/F1) |

### Project Documentation & Compliance Files

| Document | Path | Description |
| :--- | :--- | :--- |
| **Authors & Ownership** | [`AUTHORS.md`](AUTHORS.md) | Team member roles, contribution summary, libraries, and external sources |
| **Third-Party Licences** | [`nids-platform/docs/compliance/THIRD_PARTY_LICENSES.md`](nids-platform/docs/compliance/THIRD_PARTY_LICENSES.md) | Verified direct & transitive library licences across Python, Node, Docker, tools, and fonts |
| **Full Licence CSV (209 entries)** | [`nids-platform/docs/compliance/licenses_full.csv`](nids-platform/docs/compliance/licenses_full.csv) | Machine-readable compliance export with exact metadata/URL sources |
| **Data & Rule Sources** | [`nids-platform/docs/compliance/DATA_SOURCE_DECLARATION.md`](nids-platform/docs/compliance/DATA_SOURCE_DECLARATION.md) | CICIDS2017 dataset declaration & mandatory citation + Suricata ET Open ruleset |
| **Copyleft & Non-Permissive Notes** | [`nids-platform/docs/compliance/LICENSE_NOTES.md`](nids-platform/docs/compliance/LICENSE_NOTES.md) | Factual notes on GPL, LGPL, MPL-2.0, NPSL-0.95, and Docker Desktop usage |
| **OpenAPI Specification** | [`nids-platform/frontend/public/docs/openapi.yaml`](nids-platform/frontend/public/docs/openapi.yaml) | Machine-readable REST API schema |
| **Environment Template** | [`nids-platform/.env.example`](nids-platform/.env.example) | Full list of required and optional environment variables (placeholder values only) |

---

## System Architecture

```mermaid
flowchart LR
    subgraph HOST["Windows Laptop — 24/7 Background Service & Tray"]
        SCAPY["live_feature_extractor.py<br/>(Scapy + 23-feature RF + Rules + ARP MITM + DNS Tunneling + psutil)"]
        ENF["windows_enforcer.py<br/>(SYSTEM Scheduled Task)"]
        FW["Windows Defender Firewall<br/>(SentinelIQ_Block_*_IN/_OUT)"]
        TRAY["tray_monitor.py<br/>(System Tray Shield + Toast Alerts)"]
        ENF --> FW
    end

    subgraph SERVER["Platform Server — Docker Compose"]
        GW["Nginx API Gateway<br/>(:8088 / rate limits & headers)"]
        FE["React + Vite Frontend<br/>(Nginx static + /docs/)"]
        AUTH["auth-service<br/>(Flask :5001)"]
        ALERT["alert-service<br/>(Flask :5002 + TreeSHAP + IP Intel)"]
        ANA["analytics-service<br/>(Flask :5003 + ReportLab)"]
        DB[("PostgreSQL 16<br/>auth_db & alerts_db")]

        GW --> FE
        GW --> AUTH
        GW --> ALERT
        GW --> ANA
        AUTH --> DB
        ALERT --> DB
        ANA --> DB
    end

    subgraph EXT["External Services (Optional)"]
        CLAUDE["Anthropic Claude API<br/>(Alert Explanations)"]
        GROQ["Groq API<br/>(Security Chat)"]
        INTEL["GeoIP / AbuseIPDB<br/>(IP Threat Intel)"]
        GOAUTH["Google OAuth2 &<br/>Gmail SMTP"]
    end

    SCAPY -- "HTTP/HTTPS + X-Sensor-Key" --> GW
    ENF -- "Poll & ACK /api/alerts/sensor/blocked-ips" --> GW
    TRAY --> GW
    ALERT --> CLAUDE
    ALERT --> GROQ
    ALERT --> INTEL
    AUTH --> GOAUTH
    ALERT --> GOAUTH
```

---

## Detection & Active Response Workflow

```mermaid
sequenceDiagram
    participant Attacker as Lab Attacker
    participant Sensor as Pi 5 Sensor (ML/Rules/Suricata)
    participant API as alert-service (TreeSHAP + Policy)
    participant DB as PostgreSQL (alerts_db)
    participant Enforcer as Pi 5 Enforcer (iptables)
    participant UI as Web Dashboard

    Attacker->>Sensor: Network traffic (scan / flood / brute force)
    Sensor->>Sensor: Flow extraction (23 features), rules, or Suricata match
    Sensor->>API: POST /api/ingest/alerts (X-Sensor-Key)
    API->>API: Compute top-5 TreeSHAP attributions (ML alerts)
    API->>DB: Store alert (scoped to owner_user_id)
    API->>API: Policy Engine evaluates auto-block & allowlist
    alt Automatic or Manual Block
        API->>DB: Insert blocked_ips + firewall_commands (pending_apply if offline)
        Enforcer->>API: GET /api/sensor/blocked-ips
        Enforcer->>Enforcer: Apply rule in NIDS_BLOCK chain
        Enforcer->>API: POST /api/sensor/blocked-ips/ack
        API->>DB: Mark block active / resolved
    end
    UI->>API: Poll alerts & blocked IPs (JWT)
    UI->>API: GET /api/alerts/<id>/explain (cached Claude / playbook)
```

---

## Detection Layers & Model Performance

### 1. Offline Machine Learning Models (CICIDS2017, 80/20 Stratified Split, `random_state=42`)

| Model | Features | Task | Test Rows | Accuracy | Precision | Recall | F1 |
| :--- | ---: | :--- | ---: | ---: | ---: | ---: | ---: |
| **Random Forest (benchmark)** | 78 | Binary (`ATTACK`) | 565,576 | 99.89% | 99.49% | 99.94% | 99.72% (binary) |
| **Random Forest (live sensor)** | 23 | Binary (`ATTACK`) | 565,576 | 99.71% | 98.62% | 99.95% | 99.28% (binary) |
| **Random Forest (attack family)** | 78 | 11-class (attacks) | 111,312 | 99.85% | 99.84% | 99.85% | 99.84% (weighted) / 94.29% (macro) |
| **Isolation Forest** | 78 | Unsupervised anomaly | 565,576 | — | — | — | Comparison baseline |

### 2. Live Rule-Based Detectors (`live_feature_extractor.py`)
- **PortScan:** ≥ 10 distinct destination ports within 5 s from one source
- **DoS / SYN Flood:** ≥ 100 SYN packets within 5 s from one source
- **BruteForce:** ≥ 8 connection attempts within 10 s on login/service ports (`21, 22, 23, 3389, 9999`)
- **UDP Flood:** ≥ 100 UDP packets within 5 s (ignoring DNS/NTP/multicast/outbound replies)
- **ICMP Flood:** ≥ 100 ICMP packets within 5 s

### 3. Signature Detection (`Suricata 7.0.10` + `suricata_forwarder.py`)
- Consumes Proofpoint **Emerging Threats (ET) Open** ruleset via `suricata-update`, deduplicates bursts over a 60 s window, and forwards alerts with a dedicated Suricata badge.

---

## Repository Structure

```text
.
├── AUTHORS.md                              # Code ownership & team contribution declaration
├── README.md                               # This file
├── MachineLearningCVE/                     # ML pipeline, live sensor, forwarder & Pi enforcer
│   ├── Dockerfile.sensor                   # Container image for live sensor + Suricata forwarder
│   ├── explore_data.py                     # Combines 8 CICIDS2017 CSVs (2,830,743 rows)
│   ├── preprocess.py                       # Cleans NaN/inf -> cleaned_dataset.csv (2,827,876 rows)
│   ├── train_rf_model.py                   # 78-feature binary Random Forest
│   ├── train_selected_features.py          # 23-feature live Random Forest (deployed)
│   ├── train_multiclass_model.py           # 11-class attack-type Random Forest
│   ├── train_model.py                      # Isolation Forest anomaly baseline
│   ├── evaluate_models.py                  # Generates metrics_out/ CSV & confusion matrices
│   ├── export_metrics_json.py              # Exports metrics JSON for frontend & /docs/
│   ├── live_feature_extractor.py           # Scapy live packet capture, ML + 5 rule detectors
│   ├── suricata_forwarder.py               # Tails /var/log/suricata/eve.json -> alert-service
│   ├── suricata-forwarder.service          # systemd unit for Suricata forwarder
│   ├── pi_enforcer.py                      # Host iptables NIDS_BLOCK enforcer + offline ACK
│   ├── flood_attack.py                     # Lab-only SYN/UDP/ICMP flood test script
│   ├── simulate_bruteforce.py              # Lab-only brute-force test script
│   ├── spoof_scan.py                       # Lab-only spoofed-source scan test script
│   ├── metrics_out/                        # Confusion matrix PNGs & metrics_summary.csv
│   ├── legacy/                             # Archived early prototype scripts
│   └── tests/                              # 17 pytest unit tests (brute-force & Pi enforcer)
└── nids-platform/                          # Dockerized web platform & microservices
    ├── docker-compose.yml                  # Local development stack (port 8088)
    ├── docker-compose.server.yml           # Server deployment stack (port 80)
    ├── docker-compose.sensor.yml           # Raspberry Pi sensor container stack
    ├── .env.example                        # Environment variable template (no secrets)
    ├── db/init.sql                         # PostgreSQL schema (auth_db & alerts_db)
    ├── gateway/nginx.conf                  # Nginx reverse proxy, rate limiting & headers
    ├── auth-service/                       # Flask auth, JWT, OTP email verify, Google OAuth
    ├── alert-service/                      # Flask alerts, TreeSHAP, policy engine, AI explain/chat
    ├── analytics-service/                  # Flask aggregated analytics & ReportLab PDF export
    ├── frontend/                           # React 19 + Vite 8 dashboard SPA
    │   └── public/docs/                    # Standalone /docs/index.html & model-performance.html
    ├── docs/compliance/                    # Verified third-party licences, CSV & data declarations
    └── tests/                              # 143 pytest unit & integration tests (12 modules)
```

---

## Setup & Deployment

### 1. Platform Server (Docker Compose)

1. Copy the environment template and fill in your own secrets (`.env` is gitignored):
   ```bash
   cd nids-platform
   cp .env.example .env
   ```
   Generate a strong `JWT_SECRET`:
   ```bash
   python -c "import secrets; print(secrets.token_hex(32))"
   ```
   Set `POSTGRES_USER`, `POSTGRES_PASSWORD`, `JWT_SECRET`, and (optionally) `GOOGLE_CLIENT_ID`, `SMTP_USER`, `SMTP_APP_PASSWORD`, `ANTHROPIC_API_KEY`, and `GROQ_API_KEY`.

2. Build and start all 6 containers:
   ```bash
   docker compose up -d --build
   ```

3. Open the interfaces in your browser:
   - **Dashboard:** http://localhost:8088
   - **Database Explorer (PostgreSQL Web UI):** http://localhost:8089 *(browse `auth_db` and `alerts_db` live)*
   - **Swagger API Docs:** http://localhost:8088/docs/index.html
   - **Model Performance Benchmark:** http://localhost:8088/docs/model-performance.html

   **Direct PostgreSQL Connection Details** (for external tools like pgAdmin, DBeaver, or `psql`):
   - **Host:** `127.0.0.1` *(or `db` inside Docker)*
   - **Port:** `5433` *(or `5432` inside Docker)*
   - **Username:** `nids` *(value of `POSTGRES_USER` in `nids-platform/.env`)*
   - **Password:** value of `POSTGRES_PASSWORD` in `nids-platform/.env` *(never committed to Git)*
   - **Databases:** `auth_db` (`users`, `login_log`, `pending_registrations`, ...) and `alerts_db` (`alerts`, `blocked_ips`, `ai_explanations`, `sensors`, `chat_messages`, ...)

### 2. Raspberry Pi Sensor Container

Copy your personal `X-Sensor-Key` from **Settings → Sensor** in the dashboard, set `SERVER_URL` and `SENSOR_KEY` in `.env`, and run on the Pi:
```bash
docker compose -f docker-compose.sensor.yml up -d --build
```

### 3. Suricata Alert Forwarder (Standalone systemd Service on Raspberry Pi)

`MachineLearningCVE/suricata_forwarder.py` tails `/var/log/suricata/eve.json` on the Raspberry Pi and forwards Suricata alerts to `POST /api/alerts/ingest` using your `SENSOR_KEY`.

```bash
# 1. Copy files to the Pi
scp MachineLearningCVE/suricata_forwarder.py MachineLearningCVE/suricata-forwarder.service pi@<PI_IP>:/tmp/

# 2. Create /etc/nids-sensor.env on the Pi (root-only permissions)
sudo tee /etc/nids-sensor.env > /dev/null <<'EOF'
PLATFORM_URL=http://<PLATFORM_HOST_IP>:8088
SENSOR_KEY=<YOUR_SENSOR_KEY_FROM_SETTINGS>
EVE_PATH=/var/log/suricata/eve.json
EOF
sudo chmod 600 /etc/nids-sensor.env

# 3. Install and enable the systemd service
sudo mkdir -p /opt/nids-sensor
sudo cp /tmp/suricata_forwarder.py /opt/nids-sensor/suricata_forwarder.py
sudo chmod 755 /opt/nids-sensor/suricata_forwarder.py
sudo cp /tmp/suricata-forwarder.service /etc/systemd/system/suricata-forwarder.service
sudo systemctl daemon-reload
sudo systemctl enable --now suricata-forwarder.service

# 4. Check status and logs
sudo systemctl status suricata-forwarder.service
sudo journalctl -u suricata-forwarder.service -f
```

Optional flags in `/etc/nids-sensor.env`:
- `FORWARD_DECODER_EVENTS=1` — forward `SURICATA ` decoder/protocol events (ignored by default)
- `FORWARD_TEST_RULE=1` — forward SID `1000001` test alerts (ignored by default)

### 4. Firewall Enforcer (`pi_enforcer.py`)
Run `MachineLearningCVE/pi_enforcer.py` on the Raspberry Pi host (with root privileges for `iptables`) so active and queued blocks are enforced in the isolated `NIDS_BLOCK` chain.

---

## Running Automated Tests (160 Tests Total)

- **Platform tests (143 tests across 12 files — requires PostgreSQL container on port `5433`):**
  ```bash
  cd nids-platform
  python -m pytest -q
  ```
- **Sensor & Enforcer tests (17 tests across 2 files):**
  ```bash
  cd MachineLearningCVE
  python -m pytest -q
  ```

---

## Dataset & Signature Ruleset

- **CICIDS2017 Dataset:** Download the 8 `MachineLearningCVE` CSV files from the [Canadian Institute for Cybersecurity (UNB)](https://www.unb.ca/cic/datasets/ids-2017.html) and place them inside `MachineLearningCVE/`.  
  *Citation:* I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, *"Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization,"* Proc. 4th ICISSP, 2018.
- **Suricata ET Open Ruleset:** Community open-source signatures maintained by Proofpoint at https://rules.emergingthreats.net/open/ (fetched directly on the sensor via `suricata-update`).

---

## Lab Testing Scripts (Defensive Use Only)
The helper scripts in `MachineLearningCVE/` (`flood_attack.py`, `simulate_bruteforce.py`, and `spoof_scan.py`) are strictly for controlled testing against your own lab devices on an isolated network. Do not run them against any external, departmental, or unauthorised systems.

Run from `MachineLearningCVE/` (use **Administrator PowerShell** on Windows for `flood_attack.py`, replacing `<PI_IP>` with your Raspberry Pi's current IP):

```powershell
cd MachineLearningCVE

# 1. PortScan
nmap -Pn -p 1-100 <PI_IP>

# 2. DoS / SYN Flood
python flood_attack.py syn <PI_IP>

# 3. UDP Flood
python flood_attack.py udp <PI_IP>

# 4. ICMP Flood
python flood_attack.py icmp <PI_IP>

# 5. BruteForce
python simulate_bruteforce.py <PI_IP>
```

## Local Linux Laptop Deployment Notes (Added by S. Alam)

## Rebuilding the ML Model
Trained `.pkl` files are gitignored and **not stored in Git**. To rebuild `MachineLearningCVE/selected_features_model.pkl` from the CICIDS2017 CSVs:
1. Combine the 8 CICIDS2017 `MachineLearningCVE` CSV files.
2. Run preprocessing: `python preprocess.py` (produces `cleaned_dataset.csv`).
3. Train the low-memory model: `python train_lowmem.py` (saves `selected_features_model.pkl`).

> **Memory note:** Full-dataset training was killed by out-of-memory (OOM) on a 5.1 GB RAM laptop, so `train_lowmem.py` uses a **25% stratified training sample** (`706,969` train rows, `141,394` test rows, `60` trees, `max_depth=20`, `min_samples_leaf=3`, `n_jobs=2`, `scikit-learn 1.9.1`).
> - Held-out CICIDS2017 test results: accuracy `~99.68%`, ATTACK precision `0.98`, recall `~1.00 (rounded; 30 attacks missed)`, `424` false alarms.


## Suricata Configuration Note
- Suricata (`8.0.3`, `69,637` rules) runs on the host and writes JSON logs to `/var/log/suricata/eve.json`, mounted read-only into the sensor container.
- **Interface match required:** In `/etc/suricata/suricata.yaml`, set the capture interface to match your machine's active interface (e.g., `wlo1` instead of the default `eth0`).
- Observed limitation: in local hotspot testing, Suricata ran without errors but produced no new `fast.log` alerts for `nmap -sT` TCP connect scans.

## Raspberry Pi Notes (Unverified on Hardware)
- **Unverified on hardware:** No Raspberry Pi was available during evaluation, so `MachineLearningCVE/pi_enforcer.py` (`iptables`, `DRY_RUN=1` default) was verified only with mocked unit tests, not on real `iptables` or Pi hardware.
- `MachineLearningCVE/suricata_forwarder.py` is designed to forward `/var/log/suricata/eve.json` events to `/api/ingest/alerts` using `SENSOR_KEY` (unverified on Pi hardware).

## Verification Summary
- **Sensor unit tests:** `cd MachineLearningCVE && pytest tests -q` → `17 passed, 0 failed` (`5.22 s`, `scapy 2.8.0` in `~/nids-venv`).
- **Live hotspot test:** Detected real `PortScan` alerts (`[ATTACK - PortScan]`) from a phone running Termux `nmap 7.99` (`nmap -sT`, no root) on a personal hotspot.

## Authorship & Third-Party Compliance
- See [`AUTHORS.md`](AUTHORS.md) for team member contributions and code ownership.
- See [`nids-platform/docs/compliance/`](nids-platform/docs/compliance/THIRD_PARTY_LICENSES.md) for the verified third-party library licence inventory, full CSV export, CICIDS2017/ET Open data source declaration, and copyleft notes.
