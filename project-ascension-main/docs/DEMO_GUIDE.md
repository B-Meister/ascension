# Project ASCENSION -- Comprehensive Demonstration Guide

**Version:** 2.4 | **Classification:** UNCLASSIFIED // FOUO | **Last Updated:** 2026-06-02

---

## Table of Contents

1.  [Purpose and Scope](#1-purpose-and-scope)
2.  [What is Project ASCENSION?](#2-what-is-project-ascension)
3.  [Pre-Demonstration Checklist](#3-pre-demonstration-checklist)
4.  [Environment Setup (Step A -- Step D)](#4-environment-setup-step-a----step-d)
5.  [Data Seeding -- Populating Dummy Data (Step E -- Step F)](#5-data-seeding----populating-dummy-data-step-e----step-f)
6.  [Demo Phase 1: Live Ops Dashboard -- Scan Ingestion (Step G -- Step K)](#6-demo-phase-1-live-ops-dashboard----scan-ingestion-step-g----step-k)
7.  [Demo Phase 2: Live Ops Dashboard -- Swarm Mode (Step L -- Step N)](#7-demo-phase-2-live-ops-dashboard----swarm-mode-step-l----step-n)
8.  [Demo Phase 3: Live Ops Dashboard -- Exploit Engine (Step O -- Step Q)](#8-demo-phase-3-live-ops-dashboard----exploit-engine-step-o----step-q)
9.  [Demo Phase 4: Analyst Workbench (Step R -- Step V)](#9-demo-phase-4-analyst-workbench-step-r----step-v)
10. [Demo Phase 5: Director Dashboard (Step W -- Step X)](#10-demo-phase-5-director-dashboard-step-w----step-x)
11. [Demo Phase 6: RE Lab (Step Y)](#11-demo-phase-6-re-lab-step-y)
12. [Demo Phase 7: Cross-Cutting Features (Step Z)](#12-demo-phase-7-cross-cutting-features-step-z)
13. [Demo Phase 8: Post-Demonstration Cleanup (Step AA)](#13-demo-phase-8-post-demonstration-cleanup-step-aa)
14. [Talking Points and Key Messages](#14-talking-points-and-key-messages)
15. [Troubleshooting During a Live Demo](#15-troubleshooting-during-a-live-demo)
16. [Appendix A: File Inventory](#appendix-a-file-inventory)
17. [Appendix B: Expected Metric Ranges](#appendix-b-expected-metric-ranges)
18. [Appendix C: Audience-Specific Demo Tracks](#appendix-c-audience-specific-demo-tracks)

---

## 1. Purpose and Scope

This document provides a **complete, step-by-step demonstration protocol** for Project ASCENSION v2.4. It is designed to enable any operator -- regardless of prior experience with the platform -- to conduct a thorough, professional demonstration from initial boot through every major feature.

**Who this guide is for:**

| Audience              | What they get from this demo                                          |
|-----------------------|-----------------------------------------------------------------------|
| Leadership / Directors | ROI metrics, time savings, cost reduction evidence                   |
| Penetration Testers   | Workflow acceleration, AI-assisted reporting, exploit automation      |
| Security Engineers    | Parser coverage, compliance mapping, integration capabilities         |
| AI/Dev Team (Handoff) | Architecture understanding, data flow verification, module tour       |

**Demo duration estimates:**

| Track                     | Steps Covered       | Duration      |
|---------------------------|---------------------|---------------|
| Executive Summary         | Steps A-F, W-X      | 15-20 minutes |
| Operator Deep Dive        | Steps A-Q            | 30-45 minutes |
| Full Platform Walkthrough | Steps A-Z            | 60-90 minutes |

---

## 2. What is Project ASCENSION?

### The Problem

Manual penetration test reporting is the single largest time sink in offensive security operations. Industry data shows that **a single finding takes an average of 4.0 hours** to document manually -- including executive summary drafting, technical detail writeups, CVSS scoring, compliance mapping, evidence formatting, and remediation guidance.

For a standard engagement producing 30-50 findings, this translates to **120-200 hours** of reporting labor per engagement. Multiply across a program running 12 engagements per year, and the reporting burden consumes thousands of billable hours that could be spent on actual security testing.

### The Solution

Project ASCENSION is an **air-gapped, AI-powered penetration test reporting and engagement orchestration platform** that automates the entire reporting pipeline using a locally-hosted Large Language Model (LLM).

**Core Architecture:**

```
+---------------------+     +-------------------+     +------------------+
| Streamlit Web UI    |     | llama-server       |     | SQLite (WAL)     |
|                     |<--->| Ternary Bonsai 27B |<--->| pentest.db       |
| 4 Operational Tabs  |     | + Qdrant RAG       |     | + Bridge JSON    |
+---------------------+     +-------------------+     +------------------+
```

**Key capabilities:**

| Capability                    | Manual Process       | ASCENSION              | Improvement        |
|-------------------------------|----------------------|------------------------|--------------------|
| Single finding report         | 4.0 hours            | ~5 minutes             | 98% reduction      |
| Compliance mapping (NIST/MITRE)| 30 minutes/finding  | Automatic              | 100% automated     |
| CVSS scoring                  | 10-15 minutes        | Calculator + auto-map  | 90% reduction      |
| Multi-format export           | 1-2 hours reformatting| One-click (DOCX/PDF/HTML)| 95% reduction   |
| ROI tracking                  | Manual spreadsheets  | Real-time dashboard    | Fully automated    |
| Scan ingestion                | Manual copy/paste    | Drag-and-drop (4 formats)| Fully automated  |

**What makes it unique:**

1. **Completely air-gapped.** Zero external API calls. The ~27B-class Ternary Bonsai model (a ~7.2GB ternary GGUF) runs locally on the deployment hardware via `llama-server`. No data ever leaves the machine.
2. **RAG-enhanced accuracy.** Retrieval-Augmented Generation grounds the AI against authoritative NIST 800-53, MITRE ATT&CK, and CAPEC documentation stored locally in Qdrant, preventing hallucinated compliance references.
3. **Four operational perspectives.** A single platform serves the Operator (Live Ops), the Analyst (deep-dive refinement), the Director (ROI and trends), and the Reverse Engineer (binary analysis).
4. **Integration-ready.** Dispatches findings to Ghostwriter, VECTR, RedEye, and CLIO when connected.

---

## 3. Pre-Demonstration Checklist

Complete every item before the audience enters the room.

### 3.1 Hardware Requirements

| Component     | Minimum                | Recommended (Demo Hardware)              |
|---------------|------------------------|------------------------------------------|
| RAM           | 32 GB                  | 128 GB Unified Memory (ASUS Ascent GX10) |
| Storage       | 50 GB free             | 100 GB free (SSD/NVMe)                   |
| GPU/NPU       | CPU-only possible      | Dedicated GPU with 16+ GB VRAM           |
| Network       | None required (air-gapped) | None required                         |

### 3.2 Software Prerequisites

Run these checks in order. Every item must pass.

```powershell
# 1. Python 3.10+ installed and on PATH
python --version
# Expected: Python 3.10.x or higher

# 2. Ollama installed and running
ollama --version
# Expected: ollama version 0.x.x

# 3. Required model is pulled
ollama list
# Expected: qwen3.6-27b (or qwen3.6-27b:latest) appears in the list

# 4. Ollama daemon is responsive
curl http://localhost:11434/api/tags
# Expected: JSON response listing available models
# PowerShell alternative:
Invoke-RestMethod http://localhost:11434/api/tags
```

### 3.3 Pre-Flight Verification Script

```powershell
# Navigate to the project directory
cd C:\path\to\Prototype

# Activate virtual environment
.\venv\Scripts\Activate.ps1

# Verify critical imports load without error
python -c "from modules.config import Config; print('Config OK'); from modules.ai_engine import AIEngine; print('AI Engine OK'); from modules.reporting import init_db; print('Reporting OK')"
# Expected: Three 'OK' lines, no import errors

# Verify demo data files exist
Get-ChildItem demo_*.xml, demo_*.json | Format-Table Name, Length
# Expected: demo_nmap.xml, demo_nessus.xml, demo_burp.xml, demo_zap.json
```

### 3.4 Presenter Preparation

- [ ] Close all unnecessary applications to free system memory for the 27B model
- [ ] Set display to the highest resolution available; ASCENSION uses wide layout
- [ ] Disable system notifications, screensaver, and auto-sleep
- [ ] Open this guide on a second monitor or printed copy
- [ ] Pre-load the browser tab where Streamlit will appear (http://localhost:8501)
- [ ] If projecting, verify the audience can read the Streamlit UI text at projection size
- [ ] Have a backup plan: if Ollama is slow, the demo can still show ingestion, dashboards, and metrics without AI generation

---

## 4. Environment Setup (Step A -- Step D)

### Step A: Generate Demo Data Files

If the demo scan files do not already exist in the project root, generate them:

```powershell
cd C:\path\to\Prototype
.\venv\Scripts\Activate.ps1

python generate_test_data.py
```

**Expected output:**
```
Created demo_nmap.xml (5 hosts, 15 findings)
Created demo_nessus.xml (7 hosts, 24 findings)
Created demo_burp.xml (1 host, 9 findings)
Created demo_zap.json (2 hosts, 7 findings)
```

**What was just created:**

| File              | Format    | Hosts | Findings | Severity Mix                                   |
|-------------------|-----------|-------|----------|-------------------------------------------------|
| demo_nmap.xml     | Nmap XML  | 5     | 15       | 5 Critical (EternalBlue, Ghostcat), 4 High, 6 Low |
| demo_nessus.xml   | Nessus v2 | 7     | 24       | 2 Critical (Struts RCE, Log4Shell), 3 High, 2 Med, 1 Low |
| demo_burp.xml     | Burp XML  | 1     | 9        | 4 High (SQLi, CMDi, XSS, SSRF), 3 Med, 2 Low   |
| demo_zap.json     | ZAP JSON  | 2     | 7        | 2 High (SSRF, IDOR), 3 Med, 2 Low               |

All findings contain embedded MITRE ATT&CK technique IDs (e.g., T1210, T1190, T1059) which the parsers will extract and display.

### Step B: Seed the Database with Historical Data

This populates the Director Dashboard with 100 historical reports spanning Q1 2023 through Q4 2024, 20 live feed events, and a 127-row scan CSV:

```powershell
python seed_dashboard_data.py --reports 100 --reset
```

**Expected output:**
```
============================================================
Project ASCENSION - Dashboard Data Seeding
============================================================
Seeding 100 historical reports...
  Progress: 20/100 reports created
  Progress: 40/100 reports created
  Progress: 60/100 reports created
  Progress: 80/100 reports created
  Progress: 100/100 reports created
Successfully seeded 100/100 reports
Seeding live feed with activity events...
Seeded 20 events to live feed
Saved scan data to data\seeded_scan_data.csv (127 findings)
============================================================
Seeding Complete!
  - Reports created: 100
  - Events created: 20
  - Scan findings: 127
============================================================
```

**What the seeded data contains:**

- **100 historical reports** with realistic severity distribution: 5% Critical, 20% High, 40% Medium, 25% Low, 10% Info. Each includes MITRE ATT&CK mappings, NIST references, and remediation guidance.
- **20 live feed events** simulating real engagement activity: Kerberoasting attacks, LSASS memory dumps, PSExec lateral movement, UAC bypasses, DCSync attacks -- each tagged with MITRE technique IDs and BYPASSED/BLOCKED statuses.
- **127-row scan DataFrame** saved as CSV with CVSS scores, host/port/service data, and status distribution (30% Tested, 10% Exploited, 55% Blocked, 5% Remediated).

### Step C: Configure Environment Variables (Optional)

For a basic demo, no `.env` file is required -- ASCENSION uses sensible defaults. For integration demos, copy and edit:

```powershell
copy .env.example .env
# Edit .env only if demonstrating Ghostwriter/VECTR/CLIO integrations
```

Key defaults that apply without a `.env` file:

| Setting              | Default Value                  | Notes                          |
|----------------------|--------------------------------|--------------------------------|
| MODEL_NAME           | qwen3.6-27b                    | Must match `ollama list` output |
| EMBEDDING_MODEL      | BAAI/bge-m3                    | Used for RAG vector search     |
| DB_PATH              | data/pentest.db                | Auto-created on first run      |
| HOURLY_RATE          | $200/hour                      | Used for ROI calculations      |
| CLIO_ENABLED         | False                          | Enable only if CLIO server exists |

### Step D: Launch the Application

**Option 1: Boot script (recommended for first-time setup)**
```powershell
.\boot_ascension.ps1
```
The boot script performs an 8-step pre-flight:
1. Verifies Python installation
2. Verifies Ollama installation
3. Checks Ollama daemon is running (HTTP health check to port 11434)
4. Checks for the qwen3.6-27b model, pulls if missing
5. Creates/activates the virtual environment
6. Installs Python dependencies from requirements.txt
7. Starts the Bridge service as a background process
8. Launches Streamlit on http://localhost:8501

**Option 2: Manual launch (if environment is already configured)**
```powershell
cd C:\path\to\Prototype
.\venv\Scripts\Activate.ps1

# Start the Bridge service (background)
Start-Process python -ArgumentList "-m", "modules.bridge" -WindowStyle Hidden

# Launch the Streamlit UI
streamlit run main.py --server.headless true
```

**Expected result:** Your default browser opens to http://localhost:8501 showing the ASCENSION interface with the title "PROJECT ASCENSION" and the subtitle displaying the configured model name.

**What the audience sees on first load:**

```
PROJECT ASCENSION
Model: qwen3.6-27b | Program: [empty] | Contract: [empty]

[Live Ops (Swarm)] [Analyst (Refine)] [Director (Metrics)] [RE Lab]
```

> **Update:** the interface now ships a single master theme (dark, sharp-cornered, amber accent) and navigation moved from top tabs to a left sidebar rail. There is no theme switcher, so the theme-switching steps and per-theme colors described in this section no longer apply; skip them when presenting.

The interface loads in the **Operator (Green)** theme by default -- dark background with green text, giving a cybersecurity operations aesthetic.

> **PRESENTER NOTE:** Pause here and orient the audience. Explain the four-tab layout:
> - **Live Ops** = Where scans are ingested and batch AI processing happens
> - **Analyst** = Where individual findings are refined with AI assistance
> - **Director** = Where leadership sees ROI and efficiency metrics
> - **RE Lab** = Where binaries are analyzed and IOCs are extracted

---

## 5. Data Seeding -- Populating Dummy Data (Step E -- Step F)

### Step E: Set the Engagement Context

In the **left sidebar**, configure the engagement identity:

1. **Program Name:** Type `Acme Financial Corp` in the Program Name field
2. **Contract ID:** Type `PT-2024-047` in the Contract ID field

> **TALKING POINT:** "Every report generated by ASCENSION is tagged with the program and contract identifiers. This enables the Director Dashboard to track ROI per engagement and per contract, providing granular cost-savings visibility across your entire penetration testing program."

**Expected sidebar state after this step:**

```
ENGAGEMENT CONTEXT
  Program Name: Acme Financial Corp
  Contract ID:  PT-2024-047

THEME
  (*) Operator (Green)    -- Selected
  ( ) Director (Light)
  ( ) War Room (Red)

SWARM PARAMETERS
  AI Temperature: 0.3
```

### Step F: Demonstrate the Theme Engine

> **Update:** the interface now ships a single master theme (dark, sharp-cornered, amber accent) and navigation moved from top tabs to a left sidebar rail. There is no theme switcher, so the theme-switching steps and per-theme colors described in this section no longer apply; skip them when presenting.

Show the three visual themes to demonstrate audience-specific presentation modes:

1. **Operator (Green)** -- Already active. Dark background (#0e1117), green monospace text (#00ff41). This is the "hacker terminal" aesthetic designed for operators during active engagements.

2. Click **Director (Light)** in the sidebar. The entire UI transforms to a light, corporate-professional palette (#f0f2f6 background, dark text). Charts and metrics use blue/purple corporate colors.

> **TALKING POINT:** "The Director theme is designed for boardroom presentations. Same data, same metrics -- but presented in a format that executives expect. No terminal green, no military red."

3. Click **War Room (Red)** in the sidebar. The UI shifts to a deep red military aesthetic (#1a0000 background, #ff3333 text) designed for active threat monitoring during live engagements.

> **TALKING POINT:** "The War Room theme is for high-stakes, real-time monitoring. When the team is in the middle of an engagement and the client's blue team is actively hunting, this is the display on the big screen."

4. **Switch back to Operator (Green)** for the remainder of the demo.

---

## 6. Demo Phase 1: Live Ops Dashboard -- Scan Ingestion (Step G -- Step K)

### Step G: Navigate to the Live Ops Tab

Click the **"Live Ops (Swarm)"** tab. This is the operational heart of ASCENSION.

**What the audience sees:**

The tab is divided into two columns:
- **Left (2/3 width):** Vulnerability Ingestion area, Swarm Mode controls, Exploitation Engine, and the Scan Data Grid
- **Right (1/3 width):** Mission Impact Status (pie chart), Findings Status Summary (metric boxes), and a Defense Efficacy gauge

At this point, the scan data grid is empty and the charts show no data.

### Step H: Ingest the First Scan File (Nmap)

1. In the **"Upload Vulnerability Scan"** section, click **Browse files**
2. Navigate to the project root and select **`demo_nmap.xml`**
3. Click Open

**What happens behind the scenes (explain to technical audiences):**

```
demo_nmap.xml
    |
    v
Format Detection: XML file detected
    |
    v
Content Analysis: <nmaprun> root element found --> Nmap parser selected
    |
    v
nmap_parser.py: Extracts hosts, ports, services, findings
    |
    v
Schema Normalization: Enforces [Finding, Severity, Host, Port, Service,
                       CVSS, Details, Status] columns
    |
    v
Session State: DataFrame stored in st.session_state.scan_data
    |
    v
Dashboard Generation: pentest-cycle-dashboard.html rendered
                       warroom-dashboard.html rendered
    |
    v
Integration Dispatch: Findings sent to any configured integrations
```

**Expected result after upload:**

- A success toast message appears: "Successfully parsed 15 findings from Nmap scan"
- The **Scan Data Grid** populates with 15 rows showing findings from 5 hosts on the corp.local network
- The **Mission Impact Status** pie chart on the right updates showing the defense efficacy breakdown
- The **Findings Status Summary** boxes update with counts

**Scan Data Grid -- expected content (representative rows):**

| Host       | Port     | Service      | Finding                           | Severity | CVSS | Status  |
|------------|----------|--------------|-----------------------------------|----------|------|---------|
| 10.0.0.5   | 445/tcp  | Microsoft SMB| EternalBlue MS17-010              | Critical | 9.8  | Tested  |
| 10.0.0.5   | 445/tcp  | Microsoft SMB| SMB Signing Not Required          | High     | 7.5  | Tested  |
| 10.0.0.15  | 8009/tcp | Apache Tomcat| Ghostcat AJP File Read            | Critical | 9.8  | Tested  |
| 10.0.0.20  | 3389/tcp | Microsoft RDP| BlueKeep RDP Vulnerability        | High     | 8.1  | Tested  |
| 10.0.0.25  | 445/tcp  | Microsoft SMB| EternalBlue MS17-010              | Critical | 9.8  | Tested  |

> **TALKING POINT:** "In under 3 seconds, ASCENSION parsed an Nmap XML file, extracted 15 findings across 5 hosts, normalized the data into a standardized schema, assigned severity ratings, and generated two operational dashboards. Manually, this triage step alone takes 30-45 minutes."

### Step I: Ingest Additional Scan Formats

Demonstrate multi-format support by uploading the remaining files one at a time:

**Upload `demo_nessus.xml`:**
- Parser auto-detects `<NessusClientData` root element
- Adds 24 findings from 7 hosts to the existing grid
- Total findings: ~39

**Upload `demo_burp.xml`:**
- Parser auto-detects `<issues>` root element
- Adds 9 web application findings from host 10.0.0.50
- Total findings: ~48

**Upload `demo_zap.json`:**
- Parser detects `.json` extension and uses the ZAP parser
- Adds 7 findings from 2 sites
- Total findings: ~55

> **TALKING POINT:** "ASCENSION natively supports the four most common scan output formats in the industry: Nmap, Nessus, Burp Suite, and OWASP ZAP. There is no manual data entry. No copy-paste. No reformatting. The operator drops a file and the pipeline handles the rest."

### Step J: Explore the Scan Data Grid

After all four files are ingested, demonstrate the interactive data grid:

1. **Scroll through the grid** to show the full range of findings across all hosts
2. **Point out the Status column** -- all findings initially show "Tested" status
3. **Click a Status cell** and show the dropdown: Tested, Exploited, Blocked, Remediated
4. **Change one finding's status** to "Exploited" -- the dashboard charts update automatically
5. **Change another to "Blocked"** -- the defense efficacy gauge updates in real time

> **TALKING POINT:** "The scan grid is fully interactive. As the operator progresses through the engagement, they update finding statuses right here. The dashboards, metrics, and charts all update in real time. No separate tracking spreadsheet needed."

### Step K: Show the Generated Dashboards

After ingestion, ASCENSION auto-generates two HTML dashboards. Show the audience:

1. **Pentest Cycle Dashboard** -- Point out that this was auto-generated in the `data/` directory as an HTML file. It shows:
   - A phase tracker (Recon through Delivery)
   - Metrics grid with finding counts
   - Severity breakdown bars
   - Defense effectiveness gauge
   - MITRE ATT&CK technique coverage
   - A sortable findings table

2. **War Room Dashboard** -- A red-themed operational view with:
   - Live threat feed showing BYPASSED/BLOCKED events
   - Defense layer status (Firewall, EDR, WAF, SIEM)
   - Critical threat counter and impact metrics

> **TALKING POINT:** "These dashboards are fully self-contained HTML files. No internet required, no external CDN dependencies. You can email them to a client, open them on an air-gapped laptop, or project them in a SCIF. Every CSS file and JavaScript library is bundled locally."

---

## 7. Demo Phase 2: Live Ops Dashboard -- Swarm Mode (Step L -- Step N)

### Step L: Explain Swarm Mode

Swarm Mode is ASCENSION's batch AI processing engine. It takes the high-priority findings from the scan data and generates full penetration test reports for each one using the local LLM.

> **TALKING POINT:** "This is where the 4-hour-per-finding problem gets solved. Swarm Mode sends each High and Critical finding to the AI engine with full context -- host data, service information, MITRE technique mappings, and compliance references. The AI returns a complete, professional-grade report in approximately 5 minutes per finding. Note: The 27B model requires approximately 24GB+ for inference."

### Step M: Configure and Engage Swarm

1. Scroll down to the **"Swarm Mode (Batch Processing)"** section
2. The system auto-filters to show only **High and Critical** severity findings
3. A multi-select box lists all eligible targets -- select 3-5 findings for the demo (selecting all will take longer)

**Recommended demo selection (3 findings for time efficiency):**
- `10.0.0.5 | EternalBlue MS17-010` (Critical)
- `10.0.0.15 | Ghostcat AJP File Read` (Critical)
- `10.0.0.50 | SQL Injection` (High)

4. Click **"Engage Swarm"**

**What happens:**

```
For each selected finding:
  1. Extract host, port, service, severity, CVSS, details from the DataFrame row
  2. Build a context string with all available data
  3. Query the Compliance Engine for NIST/MITRE/CAPEC/CWE mappings
  4. Query Qdrant RAG for relevant knowledge base context
  5. Send the enriched prompt to Ollama (qwen3.6-27b)
  6. Stream the AI response token-by-token
  7. Save the completed report to SQLite via reporting.save_report()
  8. Update the progress bar
  9. Move to next finding
```

**Expected UI behavior during Swarm execution:**
- A progress bar appears showing "Processing 1/3: EternalBlue MS17-010..."
- Each finding takes approximately 2-5 minutes depending on hardware
- On completion, a success message appears for each processed finding
- The session auto-saves after all targets are processed

### Step N: Review Swarm Output

After Swarm completes, show the audience what was generated:

1. Each processed finding now has a full report stored in the database
2. Navigate to the **Analyst tab** (next phase) to show that reports are available for refinement
3. The **Director Dashboard** metrics have updated with the new reports

> **TALKING POINT:** "In the time it takes to write one manual report, Swarm Mode just generated three complete reports -- each with an executive summary, technical details, MITRE ATT&CK mapping, NIST compliance references, CVSS scoring, and remediation guidance. That is the core value proposition."

**Expected report structure (each Swarm-generated report contains):**

```markdown
## Executive Summary
A critical-severity vulnerability (EternalBlue MS17-010) was identified...

## Technical Details
**Finding:** CVE-2017-0144 EternalBlue MS17-010
**Severity:** Critical
**CVSS:** 9.8
**MITRE ATT&CK:** T1210 - Exploitation of Remote Services
**Tactic:** Lateral Movement

### Impact Analysis
This vulnerability allows remote code execution via SMB...

## Remediation Recommendations
1. Apply Microsoft Security Update MS17-010
2. Disable SMBv1 across all endpoints
3. Implement network segmentation...

## NIST 800-53 Mapping
- SI-2: Flaw Remediation
- SC-7: Boundary Protection
- AC-3: Access Enforcement

## References
- NIST SP 800-53 Rev. 5
- MITRE ATT&CK Framework v12
- CWE-119: Buffer Errors
```

---

## 8. Demo Phase 3: Live Ops Dashboard -- Exploit Engine (Step O -- Step Q)

### Step O: Explain the Exploit Engine

The Exploit Engine generates proof-of-concept exploit scripts for validated findings. It operates in two modes:

| Mode            | Behavior                                               | Use Case                     |
|-----------------|--------------------------------------------------------|------------------------------|
| Simulation Mode | Scripts run with a configurable success rate (70%)     | Demos, training, safe testing|
| Live Fire Mode  | Scripts execute against actual targets                 | Active engagements only      |

> **TALKING POINT:** "For this demonstration, we will use Simulation Mode. The exploit scripts are real -- they are generated by the AI based on the specific vulnerability and target context. But execution is simulated with a deterministic success/fail ratio so we can safely demonstrate the workflow without impacting any live systems."

### Step P: Run an Exploit Simulation

1. Scroll to the **"Exploitation Engine"** section in the Live Ops tab
2. Ensure the **"Live Fire"** toggle is **OFF** (Simulation Mode)
3. Select one or more findings from the scan grid
4. Click **"Run Exploit Simulation"**

**What happens during simulation:**

```
For each selected finding:
  1. AI generates a Python/Bash/Metasploit PoC script
  2. Script is displayed in the UI (syntax-highlighted)
  3. Simulation engine runs the script with 70% success probability
  4. If "successful": finding Status updates to "Exploited"
  5. If "failed": Auto-Healing Loop activates
     a. Error details are sent back to the AI
     b. AI analyzes the failure and generates a refined script
     c. Retry (up to 3 healing attempts)
  6. Results logged to exploit_history SQLite table
```

**Expected UI behavior:**
- The generated exploit script appears in a code block
- A status indicator shows PASS or FAIL for the simulation
- If auto-healing triggers, the audience sees the AI iteratively refining the script

### Step Q: Show Exploit Results

After simulation completes:

1. Point out that the finding's Status in the grid has changed to "Exploited"
2. The right-column charts have updated -- the Exploited count increased
3. The defense efficacy gauge shifted to reflect the new exploit

> **TALKING POINT:** "The auto-healing loop is a key differentiator. When an exploit fails, the AI does not just report the failure. It analyzes the error, identifies the root cause, generates a corrected script, and retries. This mimics how a senior penetration tester would iterate on a failed exploit -- but at machine speed."

---

## 9. Demo Phase 4: Analyst Workbench (Step R -- Step V)

### Step R: Navigate to the Analyst Tab

Click the **"Analyst (Refine)"** tab. This is the individual finding analysis workbench.

**What the audience sees:**

Two-column layout:
- **Left:** Target selector, finding details, CVSS calculator, compliance mappings, notes, and the Generate Report button
- **Right:** Report display area, refinement controls, export buttons, and exploit script generation

### Step S: Select a Finding and Generate a Report

1. In the **Target Selector** dropdown, select a finding from the scan data (e.g., `10.0.0.5 | EternalBlue MS17-010`)
2. The **Finding**, **Severity**, and **Context Notes** fields auto-populate from the scan data
3. Click **"Generate Single Report"**

**What the audience sees:**

The report streams in real-time -- tokens appear one by one with a blinking cursor (▌), simulating the AI "thinking" and writing. This is not a loading spinner; the audience watches the report being composed live.

> **TALKING POINT:** "This is the AI writing in real time. Every word you see appearing is being generated locally by the 35-billion-parameter model running on this machine. No cloud. No API call. No data leaving this room. The model is grounded by our RAG pipeline, which retrieves relevant NIST and MITRE documentation from the local Qdrant vector database to ensure accuracy."

**Expected streaming duration:** 1-3 minutes depending on hardware.

### Step T: Demonstrate the CVSS Calculator

1. In the **CVSS Calculator** section, enter a CVSS v3.1 vector string:
   ```
   CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H
   ```
2. Click **"Calculate"**

**Expected result:**
- Score: **10.0**
- Severity auto-updates to **Critical**
- The vector components are displayed in a breakdown

> **TALKING POINT:** "The CVSS calculator validates the vector string format, computes the score using the official CVSS v3.1 specification, and automatically maps the numeric score to the severity category. This eliminates manual CVSS errors, which are one of the most common quality issues in penetration test reports."

### Step U: Demonstrate Report Refinement

After the initial report is generated:

1. In the **Refinement** text input, type:
   ```
   Add specific Windows registry keys affected by EternalBlue and include PowerShell detection commands for the blue team.
   ```
2. Click **"Refine Report"**

**What happens:**
- The AI receives the original report plus the refinement instruction
- A new, improved version streams in real-time
- The refined report incorporates the requested changes while preserving the original structure

> **TALKING POINT:** "This is iterative AI-assisted editing. The analyst does not need to rewrite the report. They provide natural-language feedback, and the AI integrates the changes. This is particularly powerful for incorporating client-specific context or adding details that the initial generation missed."

### Step V: Export the Report

Demonstrate the three export formats:

1. Click **"Export as DOCX"** -- Downloads a Microsoft Word document
2. Click **"Export as PDF"** -- Downloads a PDF file
3. Click **"Export as HTML"** -- Downloads a self-contained HTML file

Each export includes:
- Professional formatting with ASCENSION branding
- The program name and contract ID in the header
- Full finding details, compliance mappings, and remediation guidance
- Timestamp and version information

Also demonstrate:

4. Click **"Save to Vault"** -- Saves the report to the SQLite database for historical tracking and Director Dashboard metrics

> **TALKING POINT:** "Three export formats, one click each. The DOCX format is for clients who need to edit. The PDF is for formal deliverables. The HTML is for air-gapped viewing on any device with a browser. Every export is self-contained with no external dependencies."

---

## 10. Demo Phase 5: Director Dashboard (Step W -- Step X)

### Step W: Navigate to the Director Tab

Click the **"Director (Metrics)"** tab.

> **PRESENTER NOTE:** Switch the theme to **Director (Light)** before showing this tab. The light, corporate aesthetic is appropriate for the metrics and ROI content.

**What the audience sees:**

**Row 1 -- Primary KPIs (4 columns):**

| Metric                   | Expected Range (with 100 seeded reports) |
|--------------------------|------------------------------------------|
| Cumulative Savings ($)   | $15,000 - $80,000                        |
| Total Hours Returned     | 75 - 400 hours                           |
| Global Efficiency (%)    | 85% - 98%                                |
| Total Findings Processed | 100+                                     |

**Row 2 -- Secondary KPIs (3 columns):**

| Metric                    | Expected Value                 |
|---------------------------|--------------------------------|
| Avg. Cost Saved/Finding   | $150 - $800                    |
| Avg. Time Saved/Finding   | 0.75 - 4.0 hours              |
| Est. Schedule Acceleration| Based on severity distribution |

**Main Content:**

- **Left (2/3):** Savings per Contract table and three Plotly timeline charts:
  - Cumulative Cost Savings Over Time (line chart with upward trend)
  - Cumulative Findings Processed (area chart, color-coded by severity)
  - Cumulative Hours Saved Over Time (area chart)

- **Right (1/3):** ROI Breakdown pie chart showing finding distribution by severity

### Step X: Explain the ROI Model

Walk the audience through the calculation methodology:

**The core formula:**

```
Time Savings per Finding = Manual Hours - AI Hours
                         = 4.0 hours - 0.08 hours (5 minutes)
                         = 3.92 hours saved per finding

Cost Savings per Finding = Time Savings * Hourly Rate
                         = 3.92 hours * $200/hour
                         = $784 per finding
```

**Severity-weighted model (used for aggregate metrics):**

| Severity | Manual Hours | AI Hours | Time Saved | Cost Saved |
|----------|-------------|----------|------------|------------|
| Critical | 8.0 hours   | 0.08     | 7.92 hours | $1,584     |
| High     | 4.0 hours   | 0.08     | 3.92 hours | $784       |
| Medium   | 2.0 hours   | 0.08     | 1.92 hours | $384       |
| Low      | 1.0 hour    | 0.08     | 0.92 hours | $184       |
| Info     | 0.5 hours   | 0.08     | 0.42 hours | $84        |

> **TALKING POINT:** "These are not theoretical numbers. The manual hours are based on industry benchmarks for penetration test report writing. The AI hours are measured from actual ASCENSION processing times. The $200/hour rate is configurable in the system configuration, so each organization can plug in their actual labor costs."

**Full engagement lifecycle comparison:**

```
                    Manual      AI-Assisted    Savings
                    ------      -----------    -------
Pre-engagement:     6 hours     4 hours        2 hours
Active testing:     24 hours    10 hours       14 hours
Report writing:     16 hours    2 hours        14 hours
QA / Review:        4 hours     2 hours        2 hours
Delivery:           4 hours     4 hours        0 hours
                    ------      ------         ------
TOTAL:              54 hours    22 hours       32 hours (59% reduction)
```

> **TALKING POINT:** "Across a full engagement lifecycle, ASCENSION reduces the total labor from 54 hours to 22 hours -- a 59% reduction. For a program running 12 engagements per year at $200/hour, that is approximately $76,800 in annual savings per operator."

---

## 11. Demo Phase 6: RE Lab (Step Y)

### Step Y: Navigate to the RE Lab Tab

Click the **"RE Lab"** tab (may also show as "RE Lab" with a microscope icon).

The RE Lab provides four sub-capabilities for reverse engineering and malware analysis:

**Sub-Tab 1: Binary Analysis**
- Upload a binary file (PE, ELF, Mach-O, or raw binary up to 100 MB)
- The analyzer extracts:
  - File metadata (type, size, hashes)
  - Section headers and entry points
  - Imported libraries and function calls
  - String extraction (ASCII and Unicode)
  - Entropy analysis (detects packing/encryption)

**Sub-Tab 2: IOC Extraction**
- Paste or upload text containing potential Indicators of Compromise
- The engine extracts:
  - IP addresses (IPv4 and IPv6)
  - Domain names and URLs
  - File hashes (MD5, SHA-1, SHA-256)
  - Email addresses
  - Registry keys and file paths

**Sub-Tab 3: YARA Generator**
- Based on analyzed binary or IOC data, the AI generates YARA rules
- Rules include metadata, string patterns, and condition blocks
- Suitable for deployment to EDR/SIEM for detection

**Sub-Tab 4: Quick Hash**
- Calculate MD5, SHA-1, SHA-256, and SHA-512 hashes for any uploaded file
- Useful for rapid file identification and IOC verification

> **TALKING POINT:** "The RE Lab extends ASCENSION beyond reporting into active analysis. When an operator discovers a suspicious binary during an engagement, they can analyze it right here -- extract IOCs, generate detection rules, and hash the file for attribution -- all without leaving the platform and all completely air-gapped."

**For the demo** (if no binary samples are available): Focus on the IOC Extraction and Quick Hash sub-tabs, which can be demonstrated with text input and any available file respectively.

---

## 12. Demo Phase 7: Cross-Cutting Features (Step Z)

### Step Z: Demonstrate Supporting Features

Complete the demo by showcasing these cross-cutting capabilities:

#### Z.1: Knowledge Base Management (Sidebar)

1. In the sidebar, expand **"Knowledge Base"**
2. Upload a sample document (any PDF, TXT, or MD file) using the file uploader
3. Show the KB stats updating (document count, chunk count)
4. Demonstrate **custom text ingestion**: paste a sample compliance policy into the text area and click ingest
5. Show that the ingested content now enhances AI report generation via RAG

> **TALKING POINT:** "The Knowledge Base is how ASCENSION gets smarter for your specific organization. Upload your security policies, compliance requirements, or client-specific standards, and the RAG pipeline automatically incorporates them into every report it generates."

#### Z.2: Session Persistence

1. Click **"Save Session"** in the sidebar
2. Explain that all current state -- scan data, reports, settings -- is serialized to disk
3. If the application restarts, all work is preserved and automatically restored

> **TALKING POINT:** "Session persistence uses atomic writes with crash recovery. If the application crashes mid-save, your data is never corrupted. The session manager uses a temp-file-and-rename strategy that guarantees either the old state or the new state is on disk -- never a partial write."

#### Z.3: Integration Hub Status

1. In the sidebar, show the **Integration Status** section
2. Point out the color-coded indicators for each integration:
   - Green = Connected and syncing
   - Yellow = Connected with warnings
   - Red = Connection failed
   - Gray = Not configured

Explain the five integrations:

| Integration    | Purpose                                  |
|----------------|------------------------------------------|
| Ghostwriter    | Push findings via GraphQL, trigger reports|
| VECTR          | Track purple-team test outcomes          |
| RedEye         | Export campaign data for blue team review |
| CLIO           | Stream real-time events with dead-letter queue |
| Action Logger  | Local audit trail of all operations      |

#### Z.4: Prompt Library (Sidebar)

1. Expand the **"Prompt Library"** section in the sidebar
2. Show the editable system prompt and user prompt templates
3. Explain that these prompts enforce the "Senior Penetration Tester" persona and suppress conversational filler

> **TALKING POINT:** "The prompt engineering is hardened. The AI is instructed to write as a senior penetration tester -- no casual language, no emojis, no filler. It outputs structured findings with mandatory CVSS scores, MITRE mappings, and actionable remediation steps. These prompts are fully editable, so your team can customize the output style."

#### Z.5: File Monitor (Automatic Ingestion)

Explain that ASCENSION includes a watchdog file monitor:

- The `data/monitored/` directory is watched for new scan files
- When a new `.xml` or `.json` file appears, it is automatically ingested
- This enables automated pipeline integration with other tools that drop scan output to a shared directory

---

## 13. Demo Phase 8: Post-Demonstration Cleanup (Step AA)

### Step AA: Secure Cleanup and Teardown

After the demonstration concludes, it is critical to sanitize the environment, especially if the workstation will be transported or connected to other networks. This models proper operational hygiene and OPSEC.

1. **Clear Session State:** Click **"Reset Knowledge Base"** and clear any loaded variables.
2. **Purge Database:** Run the reset script to drop the SQLite tables:
   ```bash
   python seed_dashboard_data.py --reset-only
   ```
3. **Delete Demo Files:** Remove the generated `.xml` and `.json` scan files to prevent accidental commingling with real engagement data.
4. **Shutdown Services:** Terminate the Ollama daemon and the Streamlit server gracefully.

> **TALKING POINT:** "Project ASCENSION leaves no trace. We can purge the entire operational database and session artifacts with a single command, ensuring zero data spillage after an engagement or a demonstration."

---

## 14. Talking Points and Key Messages

Use these as closing statements or as answers to anticipated questions:

### For Leadership

> "ASCENSION reduces penetration test reporting labor by 98% per finding. For your program running N engagements per year, the projected annual savings are N x 32 hours x $200/hour. The Director Dashboard tracks these savings in real time."

### For Operators

> "You upload your scan files -- Nmap, Nessus, Burp, ZAP -- and ASCENSION handles the rest. Swarm Mode generates reports for all your high-priority findings in parallel. You review, refine, and export. The 16-hour reporting phase of your engagement drops to 2 hours."

### For Security Engineers

> "Every report is grounded against NIST 800-53, MITRE ATT&CK, CAPEC, and CWE using a local RAG pipeline. The compliance engine performs both keyword scoring and semantic vector search. No hallucinated control mappings."

### For the AI Team (Handoff)

> "The codebase is fully documented with a 1,400-line technical manual, architecture diagrams, module dependency maps, and 60+ test files. The system uses SQLite in WAL mode with retry decorators for concurrency, JSON serialization for session state, and atomic file operations throughout."

### Anticipated Questions and Responses

| Question | Response |
|----------|----------|
| "What if the AI generates incorrect information?" | "Reports are always reviewed by the operator before export. The AI is a draft generator, not a final authority. The RAG pipeline grounds outputs against authoritative sources to minimize hallucination." |
| "Can this work without internet?" | "ASCENSION is designed for air-gapped operation. The AI model, vector database, compliance data, and all assets run locally. No external API calls are made." |
| "How accurate is the CVSS scoring?" | "The CVSS calculator implements the official CVSS v3.1 specification. It validates vector strings and computes scores deterministically -- the same vector always produces the same score." |
| "Can we customize the report format?" | "Yes. The prompt templates are editable in the sidebar. The HTML export templates are in the templates/ directory. The Word and PDF formats can be customized through the reporting module." |
| "What happens if Ollama crashes during generation?" | "The AI engine has timeout handling and graceful error recovery. The session auto-saves periodically, so no work is lost. Restart Ollama and retry." |

---

## 14. Troubleshooting During a Live Demo

### Issue: Streamlit Shows "Please wait..." on First Load

**Cause:** The AI engine is initializing the Qdrant vector store and loading embeddings.
**Fix:** Wait 10-15 seconds. This only happens on the first load after startup.

### Issue: Scan Upload Shows "Parser Error"

**Cause:** The demo data files may not have been generated or are corrupted.
**Fix:**
```powershell
python generate_test_data.py
# Re-upload the freshly generated file
```

### Issue: Ollama is Not Responding / AI Generation Hangs

**Cause:** Ollama daemon is not running or the model is not loaded into memory.
**Fix:**
```powershell
# Check Ollama is running
ollama list

# If not running, start it
ollama serve

# If the model is not listed, pull it
ollama pull qwen3.6-27b
```

**Fallback strategy:** If Ollama cannot be recovered during the demo, skip Steps M-N (Swarm) and S-U (Analyst AI generation). The scan ingestion, dashboards, CVSS calculator, data grid, and Director metrics all work without AI.

### Issue: Director Dashboard Shows No Data

**Cause:** The seed script was not run, or the database was reset.
**Fix:**
```powershell
python seed_dashboard_data.py --reports 100 --reset
# Refresh the Director tab in the UI
```

### Issue: Bridge Service Not Running (No Live Feed Updates)

**Cause:** The Bridge background process was not started.
**Fix:**
```powershell
Start-Process python -ArgumentList "-m", "modules.bridge" -WindowStyle Hidden
```

### Issue: "Database is locked" Error

**Cause:** Multiple processes are writing to SQLite simultaneously.
**Fix:** This resolves automatically -- the retry decorator will handle it. If persistent, restart the application.

### Issue: Theme Not Applying / CSS Looks Wrong

**Cause:** Browser cache is serving stale CSS.
**Fix:** Hard refresh the browser with `Ctrl+Shift+R` or clear the browser cache.

---

## Appendix A: File Inventory

### Demo Data Files (Generated)

| File               | Generated By              | Purpose                                |
|--------------------|---------------------------|----------------------------------------|
| demo_nmap.xml      | generate_test_data.py     | Nmap scan with 5 hosts, 15 findings    |
| demo_nessus.xml    | generate_test_data.py     | Nessus scan with 7 hosts, 24 findings  |
| demo_burp.xml      | generate_test_data.py     | Burp Suite scan with 1 host, 9 findings|
| demo_zap.json      | generate_test_data.py     | ZAP scan with 2 hosts, 7 findings      |

### Seeded Database Records

| Data Type          | Generated By              | Count | Purpose                              |
|--------------------|---------------------------|-------|--------------------------------------|
| Historical Reports | seed_dashboard_data.py    | 100   | Director Dashboard timeline charts   |
| Live Feed Events   | seed_dashboard_data.py    | 20    | War Room live threat feed            |
| Scan DataFrame     | seed_dashboard_data.py    | 127   | Scan data CSV for testing            |

### Key Application Files

| File                    | Purpose                                     |
|-------------------------|---------------------------------------------|
| main.py                 | Application entry point                     |
| ui/app.py               | Streamlit orchestrator, session init         |
| ui/sidebar.py           | Configuration, themes, KB management         |
| ui/tabs/ops.py          | Live Ops (Swarm) tab                         |
| ui/tabs/analyst.py      | Analyst (Refine) tab                         |
| ui/tabs/director.py     | Director (Metrics) tab                       |
| modules/ai_engine.py    | Ollama/LLM interface with streaming          |
| modules/parsers.py      | Nmap/Nessus/Burp/ZAP parsers                 |
| modules/reporting.py    | SQLite CRUD, dashboard generation            |
| modules/compliance.py   | NIST/MITRE/CAPEC/CWE mapping engine          |
| modules/config.py       | Centralized configuration                    |
| modules/bridge.py       | Live feed JSON I/O                           |
| modules/session_manager.py | Atomic session serialization              |

### HTML Dashboard Templates

| Template                        | Theme        | Audience    |
|---------------------------------|--------------|-------------|
| templates/director-dashboard.html    | Light/Corporate | Leadership  |
| templates/pentest-cycle-dashboard.html | Dark/Cyber   | Operators   |
| templates/warroom-dashboard.html     | Red/Military | War Room    |

---

## Appendix B: Expected Metric Ranges

After completing all demo steps (seeding + ingestion + swarm processing), the Director Dashboard should show metrics in these ranges:

| Metric                    | Lower Bound | Upper Bound | Notes                              |
|---------------------------|-------------|-------------|------------------------------------|
| Cumulative Savings ($)    | $15,000     | $100,000    | Depends on severity distribution   |
| Total Hours Returned      | 75          | 500         | Severity-weighted calculation      |
| Global Efficiency (%)     | 85%         | 98%         | AI time / Manual time ratio        |
| Total Findings Processed  | 100         | 200+        | 100 seeded + demo-generated        |
| Avg. Cost Saved/Finding   | $150        | $1,584      | $84 (Info) to $1,584 (Critical)    |

---

## Appendix C: Audience-Specific Demo Tracks

### Track 1: Executive Briefing (15-20 minutes)

| Step | Action                                     | Time    |
|------|--------------------------------------------|---------|
| A-D  | Setup and launch (pre-completed)           | 0 min   |
| E-F  | Set engagement context, show themes        | 3 min   |
| G-H  | Upload one scan file, show instant triage  | 3 min   |
| W-X  | Director Dashboard deep dive, ROI model    | 10 min  |
| --   | Q&A                                        | 5 min   |

**Key message:** "Here is how much time and money this saves."

### Track 2: Operator Workflow (30-45 minutes)

| Step | Action                                     | Time    |
|------|--------------------------------------------|---------|
| A-D  | Setup and launch                           | 5 min   |
| E-F  | Engagement context and themes              | 3 min   |
| G-K  | Full scan ingestion (all 4 formats)        | 10 min  |
| L-N  | Swarm Mode batch processing                | 10 min  |
| O-Q  | Exploit Engine simulation                  | 5 min   |
| R-V  | Analyst Workbench (1 finding)              | 10 min  |
| --   | Q&A                                        | 5 min   |

**Key message:** "Here is how much faster your engagement runs."

### Track 3: Full Platform Tour (60-90 minutes)

| Step | Action                                     | Time    |
|------|--------------------------------------------|---------|
| A-Z  | All steps in sequence                      | 60 min  |
| --   | Deep Q&A and hands-on exploration          | 30 min  |

**Key message:** "Here is everything the platform can do."

---

*This document is maintained as part of the Project ASCENSION documentation suite. For technical reference, see [user_manual.md](user_manual.md). For architecture details, see [architecture/system_overview.md](architecture/system_overview.md).*
