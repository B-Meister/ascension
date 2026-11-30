# Lumen

Lumen builds, reviews, and packages Splunk detections using local Splunk context and an LM AI agent.

## Start

1. Run `Start-App.bat`.
2. Open **Settings** and enter the LM AI token, agent ID, and organization.
3. Add Splunk files or choose **smart folder** from the Context `+` menu.
4. Begin analysis or use the Co-Pilot.

## Main features

- **Workspaces:** Keep context, alerts, and chat history separate by project.
- **Context memory:** Locally indexes configs, lookups, logs, and existing searches for retrieval.
- **Gap analysis:** Reviews each selected index in one complete request, remembers prior coverage, and removes duplicates.
- **Alerts:** Search, group, sort, tailor, select, delete, and switch between detailed and compact views.
- **Playbooks:** Included by default with generated and tailored alerts.
- **Co-Pilot:** Creates or modifies alerts from requests and sample logs.
- **AI Debug:** Shows request activity, usage, retries, errors, and reasoning summaries.
- **Memory:** Searches existing alerts, generated alerts, and indexed context.
- **Build:** Exports selected detections as a Splunk package with optional test content.

Co-Pilot can create a provisional draft when context is incomplete; assumptions are clearly labeled.
