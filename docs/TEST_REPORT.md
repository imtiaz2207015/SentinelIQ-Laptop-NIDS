# SentinelIQ Test Report

**Course:** CSE 3200 — System Development Project (KUET)  
**System:** SentinelIQ AI-Based Network Intrusion Detection System  
**Status:** Draft (Phase A verified results; live multi-attack benchmarks marked `TODO: Phase B`)

---

## 1. Dataset Description
- **Source:** CICIDS2017 (`MachineLearningCVE` CSV files, Canadian Institute for Cybersecurity, University of New Brunswick)
- **Raw combined size (8 CSVs):** `2,830,743` rows × `79` columns
- **Cleaned dataset (`cleaned_dataset.csv`):** `2,827,876` rows (`2,271,320` BENIGN, `556,556` ATTACK)

## 2. Environment Configuration
- **Host machine:** Lenovo IdeaPad Gaming 3, Ubuntu `26.04` (dual boot), `5.1 GiB` RAM (`4.0 GiB` swap), single Wi-Fi interface (`wlo1`)
- **Docker:** `29.10.1` (build `c48360f`)
- **Python environment (`~/nids-venv`):** `scikit-learn 1.9.1`, `scapy 2.8.0`, `pandas 3.1.2`, `numpy 2.5.5`, `joblib 1.6.0`, `pytest 9.2.0`
- **Host IDS:** Suricata `8.0.3` (`69,637` rules; `/etc/suricata/suricata.yaml` interface set from `eth0` to `wlo1`)
- **External scan client:** Phone (Termux, non-root) running `nmap 7.99` on personal phone hotspot network
- **Firewall hardware:** No Raspberry Pi available (`pi_enforcer.py` tested via mocks only)

## 3. Test Methodology
1. **Offline ML Evaluation:** Stratified hold-out split evaluation in `MachineLearningCVE/train_lowmem.py` on the cleaned CICIDS2017 dataset.
2. **Automated Sensor Unit Tests:** `pytest tests -q` inside `MachineLearningCVE/` using `~/nids-venv` (with mocked `iptables` subprocess/HTTP for `pi_enforcer.py` and mocked `log_alert` / synthetic Scapy packets for `live_feature_extractor.py`).
3. **Live Detection Testing:** Non-root `nmap -sT` TCP connect scan from a phone (Termux) targeting the laptop over a personal phone hotspot.
4. **Idle Resource Measurement:** `docker stats --no-stream` and `free -h` captured while the platform and sensor containers were idle.
5. **Remaining Live & Platform Tests:** Marked `TODO: Phase B` until executed by the operator on the isolated hotspot.

---

## A. Model Evaluation (25% Stratified Sample)
Full-dataset training was killed by out-of-memory (OOM) on the `5.1 GB` RAM laptop, so `train_lowmem.py` trained on a **25% stratified sample**:

| Parameter / Metric | Value |
|---|---|
| Algorithm | Random Forest (`scikit-learn 1.9.1`) |
| Feature count | `23` live flow features |
| Hyperparameters | `60` trees, `max_depth=20`, `min_samples_leaf=3`, `n_jobs=2` |
| Training rows (25% sample) | `706,969` |
| Held-out test rows | `141,394` |
| Test accuracy | `~99.68%` |
| ATTACK precision | `0.98` |
| ATTACK recall | `~1.00` (rounded; `30` attacks missed) |
| False alarms (BENIGN flagged as ATTACK) | `424` |

*(Note: Original model `.pkl` files were lost and the deployed model was retrained from the CSVs on this machine.)*

---

## B. Sensor Unit Tests (`MachineLearningCVE/tests`)
- **Command:** `cd MachineLearningCVE && pytest tests -q` (in `~/nids-venv`, `scapy 2.8.0`)
- **Result:** **17 passed, 0 failed** (`5.22 s`)
- **Test files covered:**
  - `tests/test_bruteforce_detection.py` (synthetic Scapy TCP/IP packets, mocked `log_alert`)
  - `tests/test_pi_enforcer.py` (mocked `iptables` subprocess runner and mocked HTTP fetcher/acker)

---

## C. Live Detection Test (Personal Hotspot)
| Test Case | Tool / Setup | Observed Result | Notes |
|---|---|---|---|
| PortScan (TCP connect scan) | Phone Termux `nmap 7.99` (`nmap -sT`, non-root) on personal hotspot | **Detected:** Sensor logged `[ATTACK - PortScan]`; web dashboard showed real `PortScan` alerts | source IPs `192.168.43.21` and `192.168.43.1`, date `2026-12-05`, detected by the ML sensor; `-sS` SYN scan not used (Termux has no root) |
| Suricata signature alerting during `nmap -sT` | Host Suricata `8.0.3` (`69,637` rules, interface `wlo1`) | **0 new `fast.log` alerts** for `nmap -sT` | Suricata ran normally; cause not confirmed |
| Detection delay (seconds) | End-to-end attack-to-dashboard latency | `TODO: Phase B` | — |

---

## D. Resource Usage (IDLE Measurements Only)

> **Important:** All numbers below were captured via `docker stats --no-stream` and `free -h` while the system was **IDLE** (not under scan or flood load).

### Container Stats (`docker stats --no-stream`, IDLE)
| Container | CPU % | MEM Usage / Limit | MEM % |
|---|---:|---|---:|
| `nids-platform-sensor-1` | `0.26%` | `121.3MiB / 5.133GiB` | `2.31%` |
| `nids-platform-alert-1` | `0.02%` | `26.02MiB / 5.133GiB` | `0.50%` |
| `nids-platform-auth-1` | `0.01%` | `4.949MiB / 5.133GiB` | `0.09%` |
| `nids-platform-gateway-1` | `0.00%` | `1.242MiB / 5.133GiB` | `0.02%` |
| `nids-platform-analytics-1` | `0.01%` | `5.383MiB / 5.133GiB` | `0.10%` |
| `nids-platform-db-1` | `8.72%` | `21.58MiB / 5.133GiB` | `0.41%` |
| `nids-platform-frontend-1` | `0.00%` | `4.344MiB / 5.133GiB` | `0.08%` |

### Host Memory (`free -h`, IDLE)
| Type | Total | Used | Free | Shared | Buff/Cache | Available |
|---|---:|---:|---:|---:|---:|---:|
| RAM (`Mem`) | `5.1Gi` | `3.5Gi` | `159Mi` | `38Mi` | `1.8Gi` | `1.7Gi` |
| Swap | `4.0Gi` | `2.3Gi` | `1.7Gi` | — | — | — |

---

## E. Not Yet Measured (`TODO: Phase B`)
| Test / Metric | Status |
|---|---|
| Live UDP Flood detection test | `TODO: Phase B` |
| Live DoS / SYN Flood detection test | `TODO: Phase B` |
| Live BruteForce detection test | `TODO: Phase B` |
| Live ICMP Flood detection test | `TODO: Phase B` |
| Normal browsing false-positive rate (5–10 min baseline) | `TODO: Phase B` |
| Detection delay (seconds from traffic start to alert) | `TODO: Phase B` |
| Resource usage under active scan / attack load (`docker stats`) | `TODO: Phase B` |
| Larger `nids-platform/tests` suite (not run on this machine; it truncates tables and needs a separate throwaway database) | `TODO: Phase B` |

---

## F. Limitations
1. **25% training subsample:** Full-dataset training was OOM-killed on `5.1 GB` RAM; the deployed 23-feature model was trained on a `25%` stratified sample (`706,969` rows). The `~99.68%` accuracy comes from a held-out CICIDS2017 split (`141,394` rows), not live traffic.
2. **Home Wi-Fi false positives observed:** During home Wi-Fi use, the sensor raised false `UDP Flood` alerts on normal QUIC/UDP 443 traffic and a `PortScan` false positive on the router.
3. **Suricata behavior on `-sT` scans:** After updating `/etc/suricata/suricata.yaml` from `eth0` to `wlo1`, Suricata `8.0.3` (`69,637` rules) ran without error but produced no new `fast.log` alerts for `nmap -sT` scans (cause unconfirmed).
4. **Raspberry Pi / `iptables` not tested on hardware:** No Raspberry Pi was available, so `pi_enforcer.py` was tested only via mocked unit tests (`test_pi_enforcer.py`), not against real `iptables`.
5. **Non-root scan limitation:** Termux on the test phone has no root privileges, so only `nmap -sT` (TCP connect) was run, not `-sS` (SYN scan).
6. **Small-scale local test scope:** Evaluated on a single laptop and personal hotspot only; no public deployment.
7. **Dataset domain gap:** Offline accuracy is measured on 2017 CICIDS2017 traffic; live traffic differs, so it does not guarantee live accuracy.
