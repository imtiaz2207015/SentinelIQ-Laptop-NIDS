# Author & Code Ownership Declaration

**Project:** SentinelIQ — Real-Time AI-Assisted Windows Laptop Intrusion Detection & Prevention Platform  
**Repository:** https://github.com/imtiaz2207015/SentinelIQ-Laptop-NIDS  
**Author:** Tahani Imtiaz (`imtiaz2207015`) — Dept. of Computer Science & Engineering, Khulna University of Engineering & Technology (KUET)

---

## Author & Contributions

| Name | GitHub | Scope |
| :--- | :--- | :--- |
| **Tahani Imtiaz** | `@imtiaz2207015` | Sole author and end-to-end developer: system architecture, CICIDS2017 ML pipeline (23-feature Random Forest), native Windows live Scapy sensor (7 real-time rules including Wi-Fi ARP Spoofing/MITM & DNS Tunneling, `.exe` process mapping via `psutil`, and Live Apps telemetry), standalone Windows Defender Firewall (`netsh`) enforcer with lockout safeguards, 1-click 24/7 `SYSTEM` background installer & Windows System Tray Shield app, Dockerized Flask microservices (`auth-service`, `alert-service`, `analytics-service`), Nginx gateway, PostgreSQL schema & SentinelIQ Database Studio, TreeSHAP + Claude/Groq AI Assistant, GeoIP/AbuseIPDB IP Threat Intelligence, Discord/Slack/Telegram Webhooks, Custom Trusted IPs allowlist, React/Vite frontend dashboard, executive PDF reports, 160 automated `pytest` tests, and GitHub Actions CI. |

---

## Third-Party Libraries & Tools Used

See [`nids-platform/docs/compliance/THIRD_PARTY_LICENSES.md`](nids-platform/docs/compliance/THIRD_PARTY_LICENSES.md) and [`nids-platform/docs/compliance/licenses_full.csv`](nids-platform/docs/compliance/licenses_full.csv) for the full library licence inventory.

- **Backend (Python):** Flask, PyJWT, gunicorn, psycopg2-binary, google-auth, requests, reportlab, tzdata, pytest.
- **ML, Sensor & Windows Desktop:** scikit-learn, shap, joblib, NumPy, pandas, Scapy, psutil, pystray, Pillow, Npcap.
- **Frontend (Node):** React, React Router, Vite, ESLint, @fontsource/poppins, JetBrains Mono, swagger-ui-dist.
- **Infrastructure:** Docker Desktop, PostgreSQL 16, Nginx, Windows Defender Firewall (`netsh`).

---

## External Datasets

- **CICIDS2017 Dataset:** Canadian Institute for Cybersecurity (CIC), University of New Brunswick — https://www.unb.ca/cic/datasets/ids-2017.html (Sharafaldin, Lashkari & Ghorbani, ICISSP 2018).
