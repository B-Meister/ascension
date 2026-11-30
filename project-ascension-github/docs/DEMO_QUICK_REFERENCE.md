# PROJECT ASCENSION | Demo Quick Reference Card

**Print this card and keep it at your desk during the demo.**

---

## ⚡ 5-Minute Setup

```powershell
cd C:\Users\Madden\Desktop\Development\20250506\Prototype
.\venv\Scripts\Activate.ps1
python generate_test_data.py
python seed_dashboard_data.py --reports 100
python data/generate_compliance_data.py
.\boot_ascension.ps1
```

---

## 🎯 Demo Flow (Steps A–Z)

| Step | Time | Action | Tab |
|:---:|:---:|:---|:---:|
| A | 3 min | Setup & verify environment | Terminal |
| B | 2 min | Boot ASCENSION (`boot_ascension.ps1`) | Terminal |
| C | 2 min | Seed demo data | Terminal |
| D | 5 min | Sidebar tour: themes, engagement context, AI params | Sidebar |
| E | 3 min | Upload `demo_nmap.xml` — show parsed grid | Tab 1 |
| F | 3 min | Upload `demo_nessus.xml` — show CVSS auto-calc | Tab 1 |
| G | 3 min | Upload `demo_burp.xml` + `demo_zap.json` | Tab 1 |
| H | 5 min | Generate single finding report (streaming) | Tab 2 |
| I | 3 min | Walk through 10-section report structure | Tab 2 |
| J | 3 min | Refine report with feedback | Tab 2 |
| K | 1 min | Save to Vault | Tab 2 |
| L | 2 min | Select 5 findings for Swarm | Tab 1 |
| M | 5 min | Engage Swarm — watch batch processing | Tab 1 |
| N | 3 min | CVSS Calculator demonstration | Tab 2 |
| O | 3 min | Compliance mapping viewer | Tab 2 |
| P | 3 min | Knowledge base RAG query | Tab 2 |
| Q | 5 min | Exploit simulation mode | Tab 1 |
| R | 3 min | Auto-healing loop explanation | Tab 1 |
| S | 5 min | Director Dashboard — metrics cards | Tab 3 |
| T | 5 min | Timeline charts & ROI breakdown | Tab 3 |
| U | 5 min | Binary analysis demo | Tab 4 |
| V | 3 min | IOC extraction with defanging | Tab 4 |
| W | 3 min | YARA rule generation | Tab 4 |
| X | 3 min | Export DOCX/PDF/HTML | Tab 2 |
| Y | 3 min | Export standalone dashboards | Tab 3 |
| Z | 3 min | Integration ecosystem overview | Sidebar |

**Total: ~90 minutes (full) / ~45 minutes (abbreviated: A-D, E, H-K, M, S-T, X)**

---

## 🗣️ Key Talking Points

| Topic | Stat | Source |
|:---|:---|:---|
| Time savings | 4 hrs → 5 min per finding | Config: Manual=4.0h, AI=0.08h |
| Cost savings | $200/hr × hours saved | Config: HOURLY_RATE=$200 |
| Efficiency | 98% reduction | (4.0 - 0.08) / 4.0 × 100 |
| Compliance | 4 frameworks simultaneously | NIST, MITRE, CAPEC, CWE |
| CVSS | v3.1 + v4.0 auto-calc | modules/cvss_calculator.py |
| Integrations | 5 external platforms | GW, VECTR, RedEye, CLIO, Logger |
| Parsers | 4 scan formats | Nmap, Nessus, Burp, ZAP |
| Export | 3 formats + 3 dashboards | DOCX, PDF, HTML |
| AI Model | ~27B-class reasoning, ~7.2GB local | Ternary Bonsai 27B via `llama-server` |
| Security | Zero cloud calls | Air-gapped by design |

---

## 🛑 If Something Goes Wrong

| Symptom | Quick Fix |
|:---|:---|
| "Connection refused" | `ollama serve` in new terminal |
| Model not found | `ollama pull qwen3.6-27b` |
| Empty dashboard | `python seed_dashboard_data.py --reports 100` |
| Slow generation | Close other apps, check RAM usage |
| Import error | `pip install -r requirements.txt` |
| Blank screen | `Ctrl+C` and re-run `streamlit run main.py` |

---

## 📋 Abbreviated Demo (30 min)

For a shorter demo, hit these highlights only:

1. **Boot** (2 min) — `boot_ascension.ps1`
2. **Ingest** (3 min) — Upload `demo_nmap.xml`
3. **Generate** (5 min) — Single finding AI report with streaming
4. **Swarm** (5 min) — Batch process 3 findings
5. **Dashboard** (5 min) — Director metrics and charts
6. **Export** (3 min) — Download DOCX report
7. **Themes** (2 min) — Switch Operator → Director → War Room
8. **Q&A** (5 min) — See Appendix B of full playbook
