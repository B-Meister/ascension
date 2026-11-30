# PROJECT ASCENSION | 15-Minute Short Demo

**Audience:** Executive Stakeholders, Time-Constrained Prospects
**Goal:** Deliver the absolute highest impact in the shortest possible time, highlighting the "Automated Report Writing," "Compliance Mapping," and "Live CLIO Integration" features.

---

## The "One-Click" Setup (Do this right before the demo)

Instead of the manual 5-minute setup, we have consolidated everything into a single script.

```bash
# Open terminal
cd /path/to/Prototype
chmod +x run_short_demo.sh
./run_short_demo.sh
```

*This script will automatically:*
1. *Activate the environment.*
2. *Seed 100 historical reports for the ROI dashboard.*
3. *Start the simulated CLIO live feed.*
4. *Launch the UI.*

---

## 🎬 Minute 0-2: The Hook & Live CLIO Feed

1. **Open the Browser** to `http://localhost:8501`.
2. **Context Setting:** Point out the Sidebar. Set the Program to "Cyber Shield" and Contract to "CYB-2026-X". 
3. **Tab 1: Live Ops:** Draw attention to the right side of the screen.
   > *"What you're seeing here is the live CLIO integration. ASCENSION is passively monitoring the network and ingesting red team events in real-time. Notice the 'Blocked' vs 'Bypassed' statuses updating live."*

## 🎬 Minute 2-5: The Ingestion Engine

1. Tell the audience you're now going to drop in the results of a Nessus scan.
2. In the **Vulnerability & Log Ingestion** box on Tab 1, upload `demo_nessus.xml` (located in the `demo_data` folder).
3. **The Wow Factor:** Show how the universal parser instantly normalizes the XML into the structured Data Grid. Highlight that it calculated CVSS v3.1 AND estimated v4.0 automatically.
   > *"It took the raw XML, structured it, and enriched it with CVSS v4.0 estimates. We now have our findings ready."*

## 🎬 Minute 5-8: AI Report Generation

1. **Switch to Tab 2 (Analyst).**
2. In the **Target Selector** dropdown, pick a Critical finding (e.g., *Log4Shell (CVE-2021-44228)*).
3. Click **Generate Report**.
4. **The Wow Factor:** Let the audience watch the model stream the report in real-time. Call out the compliance mappings.
   > *"This isn't a template. The AI is actively writing the Executive Summary, mapping it to NIST 800-53 controls (SI-4, AC-6), adding MITRE ATT&CK codes, and providing CLI commands for remediation. All running entirely locally, air-gapped, on this machine."*
5. Click **Save to Vault**.

## 🎬 Minute 8-11: Swarm Mode

1. **Switch back to Tab 1 (Live Ops).**
2. In the **Swarm Mode** section, multi-select 3 high-severity findings.
3. Click **Engage Swarm**.
4. **The Wow Factor:** As the progress bars fill, explain the scale.
   > *"If an analyst takes 4 hours per critical finding, we just handed them 12 hours of work. The Swarm is tackling all three in parallel. This is where the ROI explodes."*

## 🎬 Minute 11-14: The ROI Dashboard

1. **Switch to Tab 3 (Director).**
2. Point out the top metrics cards: **Total Hours Returned** and **Cumulative Savings**.
3. **The Wow Factor:** Show the "Cumulative Findings Processed" and "Cumulative Cost Savings" charts.
   > *"Because we seeded 100 historical reports, you can see the trendline. This is what you hand to the board. We can definitively say that on Contract CYB-2026-X, we have returned 78 hours to the schedule and saved $15,600 in labor costs."*

## 🎬 Minute 14-15: Closing & Export

1. Briefly switch to **Tab 2 (Analyst)** or **Tab 3 (Director)** and point out the `Download DOCX` or `Download SIEM JSON` buttons.
2. Provide your closing statement.
   > *"ASCENSION takes us from a raw XML scan to a fully compliant, SIEM-ready, executive-polished report in minutes, all while giving leadership the financial metrics to prove its worth."*
