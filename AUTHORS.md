# Authors & Code Ownership Declaration

**Project:** SentinelIQ — Real-Time AI-Assisted Network Intrusion Detection and Prevention Platform  
**Course:** CSE 3200: System Development Project  
**Department:** Department of Computer Science and Engineering, Khulna University of Engineering & Technology (KUET)  
**Supervisor:** Subah Nawar, Lecturer, Dept. of CSE, KUET  

---

## Group Members & Contribution Summary

| Name | Roll No. | Primary Contributions |
| :--- | :--- | :--- |
| **Tahani Imtiaz** | 2207015 | End-to-end system design and implementation: system architecture, CICIDS2017 dataset preprocessing & ML model training/evaluation (Random Forest & Isolation Forest), live Scapy sensor & Suricata forwarder, Raspberry Pi 5 deployment & `iptables` enforcer (`pi_enforcer.py`), Docker Compose stack & Nginx gateway, Flask microservices (`auth-service`, `alert-service`, `analytics-service`), PostgreSQL schema & multi-tenant isolation, TreeSHAP & AI Assistant/Chat integration, React/Vite frontend dashboard UI & responsive theming, executive PDF reporting, live attack testing, automated `pytest` suites, and compliance documentation. |
| **Sanzida Alam Jerin** | 2207010 | Secondary Linux (Ubuntu) deployment verification and project report documentation. |

---

## Third-Party Libraries & Tools Used

All third-party libraries and tools were verified against installed package metadata and official project pages. See `nids-platform/docs/compliance/THIRD_PARTY_LICENSES.md` and `nids-platform/docs/compliance/licenses_full.csv` for the complete 209-entry inventory (including transitive dependencies and copyleft notes).

- **Backend (Python):** Flask (BSD-3-Clause), PyJWT (MIT), gunicorn (MIT), psycopg2-binary (LGPL with exceptions), google-auth (Apache-2.0), requests (Apache-2.0), reportlab (BSD), tzdata (Apache-2.0), pytest (MIT).
- **ML & Sensor:** scikit-learn (BSD-3-Clause), shap (MIT), joblib (BSD-3-Clause), NumPy (BSD-3-Clause), pandas (BSD-3-Clause), Scapy (GPL-2.0-only), libpcap0.8 (BSD-3-Clause).
- **Frontend (Node & CDN):** React / React DOM / React Router (MIT), Vite & ESLint (MIT), @fontsource/poppins (OFL-1.1), JetBrains Mono (OFL-1.1), swagger-ui-dist (Apache-2.0).
- **Infrastructure & Security Tools:** Docker Engine (Apache-2.0) / Docker Desktop (Docker Subscription Service Agreement, education tier), PostgreSQL (PostgreSQL License), Nginx (BSD-2-Clause), Suricata (GPL-2.0-only), iptables (GPL-2.0-only), hping3 (GPL-2.0-only), nmap (NPSL-0.95).

---

## External Datasets & Rule Sources

- **CICIDS2017 Dataset:** Canadian Institute for Cybersecurity (CIC), University of New Brunswick — https://www.unb.ca/cic/datasets/ids-2017.html (Sharafaldin, Lashkari & Ghorbani, ICISSP 2018).
- **Emerging Threats (ET) Open Ruleset:** Proofpoint / Emerging Threats — https://rules.emergingthreats.net/open/ (BSD-style open-source ruleset for Suricata).
- **External Code Sources:** None copied from external project templates or third-party repositories; all application modules were written specifically for this course project.
