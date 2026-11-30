# Using ASCENSION on an air-gapped Kali Linux machine

This is the field guide for a Kali Linux (x86_64) laptop that is only connected to a tactical network,
with no internet. ASCENSION never needs a network: the web page, the language model and the document
search all run on the same machine, and the servers listen on `127.0.0.1` only.

> Status: the Windows path was tested end to end, including offline. The Linux path (`start.sh`) uses
> the same launcher but has **not** been run on Kali yet. Do a dry run on a spare Kali box before an
> engagement, and note anything that differs.

## 1. What you need

| | |
|---|---|
| Connected Linux machine | Same OS family and CPU type as the Kali target (Linux x86_64). Used once to build the bundle. A Windows or macOS machine cannot build a Linux bundle. |
| Kali target | Linux x86_64, 16 GB RAM or more, about 20 GB free disk. ARM Kali (Raspberry Pi, ARM VMs) is not covered by the automatic setup. |
| Transfer media | At least 16 GB, formatted **exFAT, NTFS or ext4**. FAT32 cannot hold the 7.6 GB model file. |
| Already on Kali | `bash`, `tar`, `sha256sum` (all standard). No Python, pip or git needed. |

## 2. Prepare on the connected machine (once)

```bash
git clone <your repository URL> project-ascension
cd project-ascension
./start.sh --prepare-offline
```

This downloads about 12 GB (Python, every package, llama.cpp, the model, the embedding models) into
`offline-bundle/` with a SHA-256 checksum for every file. It takes a while and needs internet.
The `--bundle-backends cpu,cuda` option is Windows-only; on Linux the bundle contains the CPU build.

## 3. Move it to the Kali machine

Copy the **whole project folder** (including `offline-bundle/`) with your approved media process.
You may leave out `.runtime/` and `models/`. Keep your own media-scanning and chain-of-custody steps;
the launcher's checksum check proves the copy is intact, not that the source is trustworthy.

## 4. Run it

```bash
cd project-ascension
./start.sh
```

- It detects `offline-bundle/`, verifies the checksums once (a minute or two), installs from the
  bundle with no network, loads the model, and prints `ASCENSION is running: http://127.0.0.1:8501`.
- Open that address in Firefox on the same machine. Use `./start.sh --no-browser` on a headless box.
- **Keep that terminal open.** Closing it or pressing Ctrl+C stops the app (and the browser then shows
  "Is Streamlit still running?" / "Are you connected to the internet?" - that is only Streamlit's
  wording for a lost connection).
- Useful options: `--ctx 8192` (less memory), `--ui-port 8502`, `--llm-port 8081`.

## 5. A typical engagement workflow

1. **Collect** with the normal Kali tools, saving machine-readable output:
   - `nmap -sV -oX scan.xml <targets>`
   - Nessus export (`.nessus` XML), Burp Suite XML, OWASP ZAP JSON report
   - or a normalized CSV (columns: Host, Port, Service, Finding, Severity, CVSS, CVSS_v4, Details)
2. **Ingest** in the **Live Ops** tab: drag the files into the uploader. Findings appear in the table
   with severity and CVSS. (Dropping files in `data/monitored/` also feeds the folder watcher.)
3. **Write up** in **Analyst Workbench**: pick a finding, click *Generate Single Report*, then refine
   ("make it PowerShell-specific", "add NIST mappings"). The same page produces CVSS and DREAD scores,
   STRIDE models, Jira/GitHub/ITSM ticket text, IR playbooks and fix scripts.
4. **Load your rules** in **Knowledge Base**: upload the unit's policies and the NIST/compliance PDFs.
   Reports then cite them. Use *Reset Knowledge Base* between customers so nothing carries over.
5. **Export** the report as DOCX, PDF or HTML, and use **Director Dashboard** for time and cost metrics.

The model's output is a draft. An analyst must review every report before it leaves the tool.

## 6. Tactical-network notes

- **No outbound traffic.** The launcher turns off Hugging Face access and usage telemetry, and the app
  makes no internet calls. Your firewall can block everything outbound and it will still work.
- **Single-user by design.** The UI has no login. Do not bind it to `0.0.0.0` or open port 8501 on
  the network. To let a teammate use the same machine, tunnel instead:
  `ssh -L 8501:127.0.0.1:8501 kali@<host>` and browse to `http://127.0.0.1:8501` on their laptop.
- **Data stays in the folder.** Reports and the findings database are in `data/` (for example
  `data/pentest.db`); the document index is in `data/qdrant_db/`. Sanitize or delete these between
  engagements according to your handling rules. `.runtime/` and `models/` hold only software.
- **Speed.** The Linux launcher uses the CPU build, so a 27B model is slow. If the machine has an
  NVIDIA GPU, build or obtain a CUDA `llama-server` (llama.cpp build b11556 or newer, because older
  builds silently produce garbage for this model) and start with `./start.sh --server /path/to/llama-server`.
- **Updating.** To change the model, packages or llama.cpp version, rebuild the bundle on a connected
  machine and replace the folder. Do not try to update in the field.

## 7. If something goes wrong

| Symptom | Likely cause and fix |
|---|---|
| "This offline bundle was built for ..., but this machine is ..." | The bundle was built on another OS or CPU type. Rebuild on a matching Linux x86_64 machine. |
| "bundle is damaged / incomplete" | The copy is damaged or partial. Copy the whole folder again (and check the media is not FAT32). |
| "Port 8501 is in use" | ASCENSION is already running, or another program has the port. Use `--ui-port`. |
| llama-server exits at start | Out of memory: use `--ctx 8192` or `--ctx 4096`. See `.runtime/logs/llama-server.log`. |
| Browser says it can't connect | The terminal running `start.sh` was closed. Start it again and reload. |
| Page loads slowly the first time | The embedding models load on the first page view (about 20 seconds). |

Logs are in `.runtime/logs/` (`llama-server.log`, `streamlit.log`) and `logs/ascension.log`.
