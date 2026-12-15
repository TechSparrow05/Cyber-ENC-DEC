<div align="center">

<!-- Optional: Replace with your uploaded logo path -->
<!-- <img src="./public/logo.png" alt="CYBER ENC-DEC Logo" width="180" /> -->

```text
╔══════════════════════════════════════════════════════════════════════════╗
║                [ CYBER ENC-DEC // SEC_ARCH v4.2 ]                        ║
║     Active Defense Gateway • 3D SOC Command • Zero-Trust Endpoint Agent  ║
╚══════════════════════════════════════════════════════════════════════════╝
```

<h3>Real-Time Threat Detection, 3D Active Defense Visualization & Zero-Trust File Integrity Monitoring</h3>

<p>
  <img src="https://img.shields.io/badge/STATUS-OPERATIONAL-10B981?style=for-the-badge&logo=statuspage&logoColor=white" alt="Status Operational" />
  <img src="https://img.shields.io/badge/SEC__ARCH-v4.2-06B6D4?style=for-the-badge&logo=shield&logoColor=white" alt="SEC_ARCH v4.2" />
  <img src="https://img.shields.io/badge/REACT_3D-R3F_+_TAILWIND-3B82F6?style=for-the-badge&logo=react&logoColor=white" alt="React 3D" />
  <img src="https://img.shields.io/badge/NODE.JS-GATEWAY_+_AGENT-22C55E?style=for-the-badge&logo=nodedotjs&logoColor=white" alt="Node.js" />
  <img src="https://img.shields.io/badge/SUPABASE-POSTGRESQL-3ECF8E?style=for-the-badge&logo=supabase&logoColor=white" alt="Supabase" />
  <img src="https://img.shields.io/badge/PLAYWRIGHT-5%2F5_E2E_PASSED-EF4444?style=for-the-badge&logo=playwright&logoColor=white" alt="Playwright E2E" />
</p>

<p>
  <a href="#-purpose">Purpose</a> •
  <a href="#-key-features">Features</a> •
  <a href="#-system-architecture">Architecture</a> •
  <a href="#-tech-stack">Tech Stack</a> •
  <a href="#-quick-start--setup">Setup Guide</a> •
  <a href="#-endpoint-agent-v42">Endpoint Agent</a> •
  <a href="#-end-to-end-testing">E2E Testing</a>
</p>

</div>

---

## 🎯 Purpose

**[CYBER ENC-DEC]** is a full-stack **Active Defense Gateway and Security Operations Center (SOC)** designed to simulate, detect, isolate, and report cyber threats in real time.

Instead of relying on static logs, it connects a **3D Dark-HUD Web Interface**, a **Node.js Security Gateway**, and a **Zero-Trust Desktop Endpoint Agent (`.exe` / CLI)** over live Server-Sent Events (SSE). Whenever an attack hits—whether a web exploit like SQL Injection or a local ransomware burst on a client PC—the system immediately flips from **Signal Emerald (`SECURE`)** to **Alert Crimson (`ISOLATED`)**, quarantines the threat, logs forensic hashes, and enables one-click email incident reporting.

---

## ⚡ Key Features

### 🛡️ 1. Interactive 3D Active Defense Vault & Attack Lab
* **Live Security State Machine:** Visualizes system health in real time across three states:
  * 🟢 **`SECURE` (`#10B981`):** Normal operational baseline.
  * 🟡 **`WARN` (`#F59E0B`):** Suspicious reconnaissance or revoked token replay.
  * 🔴 **`ISOLATED` (`#EF4444`):** Active attack detected; source quarantined with HTTP `403 ISOLATED`.
* **Built-In Attack Sandbox:** Safely simulate **SQL Injection**, **XSS**, **Rate Burst Floods**, and **Revoked JWT Replays**, then release quarantines to verify live recovery back to green.

### 🔥 2. Burn-After-Reading Encrypted Secrets
* Create one-time encrypted secret links (`/secret/:id`).
* Once decrypted by the recipient, the payload is permanently purged—subsequent reloads return **HTTP `410 Gone`**.

### 🖥️ 3. Real-Time SOC Command Dashboard (`/soc`)
* **Zero-Refresh SSE Telemetry:** Streams live `1-second` endpoint CPU/RAM ticks, attack alerts, and node status updates.
* **Forensics & Attack Logs:** Inspect exact file paths, SHA-256 hash diffs, and attack phases with one-click row removal and quarantine controls.
* **Automated Security Report Dispatch:** Users can request incident log reports; SOC admins can review and dispatch formatted email reports via **Resend API**.

### 🕵️ 4. Zero-Trust Endpoint Agent (`v4.2`)
* **Privacy-First Architecture:** Collects hardware telemetry and **SHA-256 file hashes only**—zero raw file contents or secrets are ever uploaded.
* **4-Phase Attack Finder:** Monitors any scoped folder in the background (`.exe` or CLI) and detects:

| Attack Phase | Severity | Trigger Condition |
| :--- | :---: | :--- |
| **`RECON_EXPOSURE`** | 🟡 `WARN` | Sensitive secret files dropped (`.env`, `.pem`, `.key`, `id_rsa`) |
| **`TAMPER_EXECUTION`** | 🔴 `ISOLATED` | File hash tampered or suspicious scripts dropped (`.ps1`, `.bat`, `.exe`, `.sh`) |
| **`RANSOMWARE_BURST`** | 🔴 `ISOLATED` | 5+ rapid file modifications in 3s or ransomware extensions (`.locked`, `.enc`, `.crypt`) |
| **`RESOURCE_ANOMALY`** | 🟡 `WARN` | Sustained CPU spike (`> 90%` for 5s) or critical RAM exhaustion (`> 95%`) |

---

## 🏗️ System Architecture

```mermaid
flowchart LR
    subgraph ClientPC["💻 Client Endpoint (Windows / CLI)"]
        A[Endpoint Agent v4.2\n1s Telemetry + Chokidar FIM\nSHA-256 Hasher]
    end

    subgraph Gateway["🛡️ Security Gateway (Node.js :4000)"]
        B[WAF & SecurityGuard\nSQLi / XSS / Rate Limiter / JWT]
        C[Attack Phase Engine\n& Quarantine Manager]
        D[SSE Event Broadcaster]
        E[Mailer Service\nResend API]
    end

    subgraph Storage["🗄️ Persistence & State"]
        F[(Supabase PostgreSQL\nsecurity_events / nodes / reports)]
        G[(Redis / In-Memory\nQuarantine & Rate Cache)]
    end

    subgraph Frontend["🌐 3D Web HUD & SOC Dashboard (Vite :5173)"]
        H[3D Security Vault\nAttack Lab & Burn Secrets]
        I[/soc Admin Command\nLive Endpoints, FIM & Logs]
    end

    A -- "Bearer Token (1s Ticks & SHA-256 Alerts)" --> B
    H -- "HTTP Requests / Attack Sandbox" --> B
    B --> C
    C --> F
    C --> G
    C --> D
    C --> E
    D -- "Real-Time SSE Stream" --> H
    D -- "Real-Time SSE Stream" --> I
```

---

## 🧰 Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend & 3D HUD** | React, TypeScript, Vite, Tailwind CSS, `@react-three/fiber` (Three.js), EventSource (SSE) |
| **Security Gateway** | Node.js, Express, TypeScript, Custom WAF Middleware, JWT Auth & Revocation |
| **Endpoint Agent** | Node.js, TypeScript, `chokidar`, Node `crypto` (SHA-256), Standalone `.exe` Packaging |
| **Database & Cache** | Supabase (PostgreSQL), Redis / Upstash (with automatic in-memory fallback) |
| **Email Reporting** | Resend API (`server/src/mailer.ts`) |
| **QA & Automation** | Playwright (`@playwright/test`) End-to-End Test Suite |
| **Deployment** | Vercel (Frontend), Render / Railway (Backend Gateway) |

---

## 📂 Project Structure

```text
3d-web/
├── src/                  # React + Three.js 3D Vault, Attack Lab, Burn Secrets & /soc Dashboard
├── server/               # Node.js Security Gateway (port 4000), WAF, SSE Stream & Resend Mailer
│   └── supabase/         # SQL schema & v4 attack-phase migrations
├── agent/                # Zero-Trust Endpoint Agent (TypeScript source + standalone .exe build)
│   └── dist/             # Compiled cyber-enc-dec-agent.exe
├── e2e/                  # Playwright automated end-to-end security test specs
├── playwright.config.ts  # Playwright configuration
└── package.json          # Workspace scripts (dev:all, agent:init, test:e2e)
```

---

## 🚀 Quick Start & Setup

### Prerequisites
* **Node.js** `v18+` & **npm**
* A **Supabase** project (for `security_events`, endpoints, and report logs)
* A **Resend** API key (optional, for live email report delivery; falls back to console simulation if omitted)

### 1. Clone & Install Dependencies
```bash
git clone [https://github.com/YOUR_USERNAME/cyber-enc-dec.git](https://github.com/YOUR_USERNAME/cyber-enc-dec.git)
cd cyber-enc-dec
npm install
```
*(If `server/` or `agent/` manage separate dependencies, run `npm install` inside those folders as well.)*

### 2. Configure Environment Variables
Create a `.env` file inside `server/.env` (never commit this file to Git):

```env
# Server Port
PORT=4000

# Supabase Configuration
SUPABASE_URL=[https://your-project.supabase.co](https://your-project.supabase.co)
SUPABASE_SERVICE_ROLE_KEY=your_supabase_service_role_key

# Resend Email Dispatch (Optional - defaults to simulated console mode if blank)
RESEND_API_KEY=re_your_resend_api_key
MAIL_FROM=onboarding@resend.dev

# Optional: Redis URL for distributed quarantine cache
REDIS_URL=
```

### 3. Run Database Migrations
Open your **Supabase Dashboard → SQL Editor** and execute the SQL scripts in `server/supabase/` (including `migration_v4_attack_phases.sql`) to create the `security_events`, endpoint, and report tables.

### 4. Launch Frontend + Security Gateway
Start both the Vite 3D frontend (`http://localhost:5173`) and Node.js Security Gateway (`http://localhost:4000`) together:

```bash
npm run dev:all
```

* **Main 3D HUD & Attack Lab:** `http://localhost:5173`
* **SOC Command Dashboard:** `http://localhost:5173/soc`
* **Gateway Health Check:** `http://localhost:4000/api/status`

---

## 🛰️ Endpoint Agent (`v4.2`)

### 1. Enroll a Node
1. Open **`/soc` → Endpoints** and click **`+ Enroll Client Node`** to generate a one-time key (e.g., `CED-NODE-XXXX-XXXX`).
2. Initialize the agent from the project root pointing to any folder you want to protect:

```bash
npm run agent:init -- --key CED-NODE-XXXX-XXXX --watch "C:\Path\To\Monitor"
```

Or run the compiled Windows executable directly from any directory:

```powershell
.\agent\dist\cyber-enc-dec-agent.exe init --key CED-NODE-XXXX-XXXX --watch "C:\Path\To\Monitor"
```

3. Approve the Zero-Trust privacy prompt (`Y`) to baseline SHA-256 hashes and start the `1-second` background daemon.

### 2. Agent Management Commands
```powershell
# Check background daemon status & PID
.\agent\dist\cyber-enc-dec-agent.exe status

# Stop the background agent cleanly
.\agent\dist\cyber-enc-dec-agent.exe stop

# Rebuild the standalone Windows .exe
npm run agent:build-exe
```

### 3. Safe Attack Finder QA Test (PowerShell)
With the agent watching a test folder, safely simulate threats without harming your system:

```powershell
# Trigger TAMPER_EXECUTION (Crimson ISOLATED)
Set-Content -Path "C:\Path\To\Monitor\test_bug.ps1" -Value "Write-Output 'Safe QA test'"

# Trigger RECON_EXPOSURE (Amber WARN)
Set-Content -Path "C:\Path\To\Monitor\.env" -Value "DEMO_KEY=fake_test_value"

# Trigger RANSOMWARE_BURST (Crimson ISOLATED)
1..6 | ForEach-Object { Set-Content -Path "C:\Path\To\Monitor\demo_$_.locked" -Value "test" }
```

---

## 🧪 End-to-End Testing

Automated QA tests are powered by **Playwright** and verify the complete security lifecycle:
1. Baseline **Green (`SECURE`)** state & operational gateway status.
2. **Attack Spotted → Red (`ISOLATED`) → Recovery to Green (`SECURE`)** transition.
3. **Burn-After-Reading** secret creation, one-time decryption, and `410` purge.
4. **JWT Revocation** (`200 AUTHORIZED` → `401 REVOKED`).
5. **Agent Release Info & User Report Request** API-to-SSE flow.

Run the full suite while `npm run dev:all` is active:

```bash
# Headless CLI run
npm run test:e2e

# Interactive Playwright UI mode
npm run test:e2e:ui
```

---

## 🔒 Security Notice

* Never commit `.env` files, `SUPABASE_SERVICE_ROLE_KEY`, or `RESEND_API_KEY` to public repositories.
* The Attack Lab and PowerShell QA scripts are designed **strictly for authorized local testing and educational defense demonstrations**.

---

<div align="center">

Built by **Manoj M** • **ATC DevSec**

`[ SYSTEM STATUS: SECURE // ZERO-TRUST ACTIVE ]`

</div>
