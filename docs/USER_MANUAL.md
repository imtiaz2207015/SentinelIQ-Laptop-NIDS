# SentinelIQ User Manual

This guide describes the SentinelIQ web interface based on the React frontend (`nids-platform/frontend/src/pages/`).

> **Verification note:** In live testing so far, **login/OTP, Dashboard, and live PortScan detection** have been verified. Other features described below reflect the implemented UI; items marked *requires configuration* depend on external API keys or SMTP credentials in `nids-platform/.env`. Sections 3-10 describe the implemented UI from the source code and were not each tested end to end.

---

## 1. Register, Login, OTP Verification & Google Sign-In

### Register (`/register`)
1. Open `http://localhost:8088/register` (or click **Create one** from the Login page).
2. Enter:
   - **Username:** 3–20 letters, numbers, or `_` (no spaces, `@`, or `.`).
   - **Email:** valid email address.
   - **Password:** at least 8 characters with letters and numbers (an inline strength meter shows **Weak**, **Fair**, **Good**, or **Strong**; a **Show/Hide** toggle reveals typed characters).
3. Click **Create account**.

### Email OTP Verification
- When email verification is enabled, registration (or signing in with an unverified account) opens the **Verify your email** screen.
- Enter the **6-digit numeric code** sent to your email (codes expire in **10 minutes**; pasting all 6 digits is supported).
- Click **Verify** to activate your session. If needed, use **Resend code** (60-second cooldown) or **Use a different email**.
- *Note: Sending verification emails requires configuration (`SMTP_USER` and `SMTP_APP_PASSWORD` in `nids-platform/.env`).*

### Login (`/login`) & Password Reset (`/forgot-password`)
- Sign in with your **Email** and **Password** and click **Sign in**.
- **Google Sign-In:** Both Login and Register display a **Sign in with Google** button when configured (*requires configuration* of `GOOGLE_CLIENT_ID`).
- **Forgot password:** Click **Forgot password?** on `/login` to request a password reset link by email (reset links expire in **15 minutes** per Help FAQ; *requires configuration* of SMTP email).

`TODO: screenshot — Login / OTP verification page`

---

## 2. Dashboard (`/`)

After signing in, SentinelIQ opens the **Overview** dashboard:
1. **Status Banner:** Shows one of three states:
   - **Your network is protected** (sensor online, no unresolved Critical/High alerts in the last hour).
   - **N threat(s) need attention** (unresolved Critical/High alert(s) in the last hour, with a **Review now** link to `/alerts`).
   - **Start your sensor to begin monitoring** (sensor offline, with **Show setup steps**, **Check Sensor Now**, **Settings > My sensor**, and **More Help** actions).
2. **KPI Cards (4 cards):** **Total Alerts**, **Critical Alerts**, **Last Hour**, and **Most Common Alert** (each links to `/alerts` with relevant filters).
3. **Alerts per hour (last 12 hours):** Interactive bar chart showing hourly alert volume.
4. **Recent Alerts:** Lists up to 8 recent alerts. Clicking any row expands plain-English **WHAT HAPPENED**, **WHY IT MATTERS**, **WHAT TO DO**, and an **Explain with AI →** link.
5. **Blocked IPs (compact view):** Shows currently blocked IPs and links to full history in `/analytics` and `/blocked`.

`TODO: screenshot — Dashboard Overview`

---

## 3. Alerts & Alert Details (`/alerts`)

The **Intrusion Alerts** page lists detections in real time (polling according to your refresh speed in Settings):
- **Header:** Shows total matching alerts and a **Blocked IPs (N)** button.
- **Filters:**
  - Search box (by IP, port, or threat).
  - Dropdowns: **Attack type** (`PortScan`, `BruteForce`, `DoS`, `Web Attack`, `Malware`, `UDP Flood`, `ICMP Flood`), **Source** (`Suricata` or `ML/Rules`), and **Status** (`New`, `Investigating`, `Resolved`), plus a **Reset** button when filters are active.
  - Severity filter pills: **All**, **Critical**, **High**, **Medium** with counts for the current page.
- **Grouping & Pagination:** Repeated alerts with the same signature/type, source IP, and destination IP within 10 minutes are grouped (`×N` badge). Results paginate at **20 alerts per page** (**Previous** / **Next**).

### Alert Details Modal
Clicking any alert row or **Details** opens the **Alert Details** dialog containing:
- **Confidence & Risk Verdict:** *How sure we are* (rule/Suricata confirmation or ML confidence %), *How risky it is*, and a *Recommended* action.
- **Summary & Details Grid:** Plain-English summary, **Detection source** (`Suricata` or `ML/Rules`), **Time**, **Protocol**, **Source IP** (with active-block chip if blocked), and **Destination IP:port**.
- **Signature:** Raw signature/SID with a **Copy** button.
- **Related Detections & ML Model Info:** Lists grouped/merged detections if present, and for ML alerts displays `Live Binary RF (23 features)` and top features.
- **What to do & Actions:** Step-by-step mitigation list plus:
  - **Block this IP** (enabled in **Manual** protection mode; disabled in **Auto** mode or shown as **Already blocked**).
  - **Mark investigated** (hidden for `viewer` role).
  - **Explain with AI** (opens `/assistant?alert=<id>`).
  - **Copy details** (copies a plain-text summary to clipboard).

`TODO: screenshot — Alerts table and Alert Details modal`

---

## 4. Blocked IPs (`/blocked`)

Manages firewall block records:
- **Active blocks:** Lists currently blocked IPs with **Reason** (linked to `Alert #<id>`), **Blocked by** actor and timestamp, **Time Left** live countdown (or a pending badge if queued while the sensor is offline), and an **Unblock** button.
- **History:** Shows past blocks with **All**, **Expired**, and **Unblocked** filter chips and **Show more** pagination (10 rows at a time).

> *Note: On this laptop evaluation, no Raspberry Pi was connected, so host `iptables` enforcement (`pi_enforcer.py`) has not been verified on hardware.*

`TODO: screenshot — Blocked IPs page`

---

## 5. Analytics (`/analytics`)

The **Security Analytics** page visualizes alert trends over a selectable window (**Last hour / 1h**, **6h**, **24h**, **7d**, **30d**):
- **Download PDF Report:** Generates and downloads a PDF summary for the selected time range.
- **KPI Cards:** **Total Alerts**, **Attack Signatures**, **Unique Sources**, and **Unique Targets**.
- **Alerts over time:** Area/line chart per minute/hour/day with **Peak** and **Avg** badges and hover tooltips.
- **Severity breakdown:** Donut chart and percentage bars by severity level.
- **Ranked Lists:** **Attack signatures**, **Top attacker IPs**, and **Targeted ports** (annotated with common service names such as FTP, SSH, HTTP, HTTPS, MySQL, RDP, PostgreSQL).

`TODO: screenshot — Security Analytics page`

---

## 6. AI Incident Assistant (`/assistant`)

Provides per-alert plain-English incident triage:
- **Search & Filter:** Search alerts by IP, port, or threat name, and filter by severity (**All**, **Critical**, **High**, **Medium**).
- **Daily Grouping:** Alerts are grouped by day (**Today**, **Yesterday**, or date) in collapsible sections.
- **Explanation Modal:** Clicking an alert or **Explain** shows **What happened**, **How serious**, and **What to do**.
  - When configured (*requires configuration* of `ANTHROPIC_API_KEY`), displays **Explained by Claude AI** with an **↻ Ask Claude again** button.
  - Otherwise (or if the API is unavailable), falls back to the **Built-in Security Playbook**.

`TODO: screenshot — AI Incident Assistant modal`

---

## 7. AI Chat (`/chat`)

A general-purpose defensive security Q&A advisor:
- Displays starter questions (e.g., *How do I spot a brute-force attack?*, *What is a SYN flood?*, *How do I secure SSH?*, *What does PortScan mean?*) when the chat is empty.
- Supports up to **500 characters** per message, markdown-formatted responses, **Copy response**, **Regenerate response**, and **New conversation** (`+` button, which clears chat history).
- **Daily Quota:** Enforces a **20-message/day** quota (shown as `used/20` in the composer bar; input disables when the daily limit is reached).
- **Scope Limitation:** AI Chat is a general security advisor and **does not receive your live alert data** from the database (use **AI Incident Assistant** on `/assistant` to inspect specific alerts).
- **API Requirement:** Generating replies *requires configuration* of the chat LLM backend (`GROQ_API_KEY` / AI settings in `nids-platform/.env`).

`TODO: screenshot — AI Chat page`

---

## 8. Settings (`/settings`)

Settings are organized into five tabs:

1. **Notifications:**
   - **Email alerts:** `Critical only`, `Critical and High`, or `Off` (*requires configuration* of `SMTP_USER` / `SMTP_APP_PASSWORD`).
   - **Pop-up alerts:** `Critical only`, `Critical and High`, or `Off`.
   - **Alert sound chime:** `On` or `Off`.
   - **Pop-up preview:** **Send test pop-up** button to preview toast appearance and chime.
2. **Protection:**
   - Toggle between **Auto** (recommended: 1st offense 1 hour, 2nd offense 24 hours, repeat offender 7 days; per the implementation, protects your own device, router/gateway, and local loopback) and **Manual** (review alerts and click **Block this IP** manually).
3. **Sensor (`#my-sensor`):**
   - Shows sensor **Status** (`Online` / `Offline`), **Last seen**, and **Sensor key** prefix with a **Regenerate** button (confirmation modal; newly generated keys appear once to copy).
   - Displays **Quick connect** environment variable examples (`NIDS_SERVER_URL`, `SENSOR_KEY`) for Linux / Raspberry Pi and Windows PowerShell, plus a **Detection engine** summary (`23 live flow features · 99.68% test accuracy, 25% training sample`) and a **View ML benchmark →** link to `/models`.
   - *(Security reminder: do not share screenshots of this tab while a full sensor key is visible.)*
4. **Preferences:**
   - **Theme:** `Dark`, `Light`, or `System`.
   - **Time format:** `12-hour` or `24-hour`.
   - **Live refresh speed:** `5s (Live)`, `15s`, `30s`, or `Paused`.
5. **Account:**
   - Upload, change, or remove profile photo (JPG, PNG, WebP, or GIF; max **2 MB**).
   - Change password (requires current password; new password minimum **8 characters**).

`TODO: screenshot — Settings tabs (do not capture any visible Sensor Key)`

---

## 9. Help (`/help`)

- **Frequently Asked Questions:** Expandable accordion covering *Sensor shows Offline*, *No alerts are showing*, *AI explanation does not load*, *I forgot my password*, and *What do alert colors mean?*.
- **Report a problem:** Collapsible support form with **Subject** (3–100 chars), **Message** (10–1000 chars), and optional **Related alert or IP** (max 200 chars). Submitting reports *requires configuration* of SMTP email on the backend.

`TODO: screenshot — Help & Support page`

---

## 10. Model Performance (`/models`)

Accessible from **Settings → Sensor → View ML benchmark →**:
- Shows an informational note explaining that the comparison table (`Binary Random Forest (78 features)`, `Live Binary Model (23 features)`, and `Attack-Type Classifier (11 classes)`) comes from an earlier full-dataset 80/20 evaluation (`modelMetrics.json`), whereas the deployed 23-feature live-sensor model was retrained on a **25% stratified sample** (`141,394` test rows, `99.68%` accuracy, ATTACK precision `0.98`, recall `~1.00 (rounded)`, `30` missed, `424` false alarms).
- Clicking any model row updates the **Accuracy / Precision / Recall / F1** cards, **Confusion matrix**, **Per-class results** bars, and model **Notes**.

`TODO: screenshot — Model Performance page`
