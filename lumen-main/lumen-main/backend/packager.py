import csv
import io
import re
import tarfile
import time
import zipfile
from typing import Any, Dict, List

from backend.config_parser import ContextStore, parse_csv_content, parse_splunk_conf


def build_splunk_package(
    store: ContextStore,
    test_mode: str = "live_simulator",
    splunk_install_path: str = r"C:\Program Files\Splunk",
    custom_app_name: str = "",
) -> bytes:
    """
    Packages all checked Alert Cards (plus merged existing configs, props/transforms,
    macros, lookups, .spl archive, Deploy-To-Splunk.bat, and synthetic test generators)
    into an in-memory .zip archive ready for download.

    test_mode:
      - "live_simulator": Includes Run-Simulator.bat, .stash_hec synthetic raw events,
                          and KV Store / Alert test seeder + 1-click cleanup macros.
      - "verification_guide": Includes TEST_CASES_AND_SPL_VERIFICATION.md with standalone
                              | makeresults SPL queries and sample raw logs.
      - "alerts_only": Packages only the Splunk detection configs and Deploy-To-Splunk.bat.
    """
    env = store.parse_environment_model()
    app_name = (custom_app_name or env.get("app_name") or "Splunk_Program_Detections").strip()
    app_name = re.sub(r"[^a-zA-Z0-9_-]", "_", app_name)

    selected_alerts = [a for a in store.alerts.values() if a.get("selected", True)]
    if not selected_alerts and store.alerts:
        selected_alerts = list(store.alerts.values())

    # 1. Build merged savedsearches.conf
    savedsearches_content = _generate_savedsearches_conf(env, selected_alerts, test_mode)

    # 2. Build merged props.conf & transforms.conf
    props_content = _generate_props_conf(env, selected_alerts)
    transforms_content = _generate_transforms_conf(env, selected_alerts)

    # 3. Build merged macros.conf (including test seeder & cleanup macros if live_simulator)
    macros_content = _generate_macros_conf(env, selected_alerts, test_mode)

    # 4. Build merged collections.conf & indexes.conf if present or needed
    collections_content = _generate_collections_conf(env, selected_alerts)
    indexes_content = _generate_indexes_conf(env, selected_alerts)

    # 5. Build lookups/*.csv (merge existing lookups + playbook_look_up.csv + any custom lookups)
    lookups_map = _generate_lookups(env, selected_alerts)

    # 6. Build default/app.conf so Splunk Web recognizes the package cleanly
    app_conf_content = (
        "[install]\n"
        "is_configured = 1\n"
        "state = enabled\n\n"
        "[ui]\n"
        "is_visible = 1\n"
        f"label = {app_name}\n\n"
        "[launcher]\n"
        "author = Lumen (LM AI)\n"
        "description = Tailored Splunk detections, field extractions, lookups, and SOC playbooks.\n"
        "version = 1.0.0\n"
    )

    # Collect all app files relative to `<AppName>/...`
    app_files: Dict[str, str] = {
        f"default/app.conf": app_conf_content,
        f"local/savedsearches.conf": savedsearches_content,
        f"local/macros.conf": macros_content,
        f"local/props.conf": props_content,
        f"local/transforms.conf": transforms_content,
    }
    if collections_content.strip():
        app_files["local/collections.conf"] = collections_content
    if indexes_content.strip():
        app_files["local/indexes.conf"] = indexes_content

    for csv_name, csv_text in lookups_map.items():
        app_files[f"lookups/{csv_name}"] = csv_text

    # 7. Create the .spl archive (tar.gz with <AppName>/ prefix for Splunk Web UI install)
    spl_bytes = _build_spl_tar_gz(app_name, app_files)

    # 8. Create One-Click Deploy-To-Splunk.bat
    deploy_bat = _generate_deploy_bat(app_name, splunk_install_path, test_mode)

    # 9. Create Verification Guide / Test Cases Markdown
    verification_md = _generate_verification_guide(app_name, selected_alerts, env, test_mode)

    # Assemble final .zip bundle
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        # Write etc/apps/<AppName>/... structure
        for rel_path, text_content in app_files.items():
            zf.writestr(f"etc/apps/{app_name}/{rel_path}", text_content.encode("utf-8"))

        # Write .spl archive for Splunk Web UI upload
        zf.writestr(f"{app_name}.spl", spl_bytes)

        # Write One-Click Install Script
        zf.writestr("Deploy-To-Splunk.bat", deploy_bat.replace("\n", "\r\n").encode("utf-8"))

        # Write Verification & Test Cases Guide (for live_simulator and verification_guide modes)
        if test_mode in ("live_simulator", "verification_guide"):
            zf.writestr("TEST_CASES_AND_SPL_VERIFICATION.md", verification_md.encode("utf-8"))

        # Write Live Synthetic Test Injector (.stash_hec + Run-Simulator.bat) if selected
        if test_mode == "live_simulator":
            stash_content = _generate_stash_hec_payload(selected_alerts, env)
            sim_bat = _generate_simulator_bat(app_name, splunk_install_path, len(selected_alerts))
            zf.writestr("synthetic_tests/synthetic_alerts_test.stash_hec", stash_content.encode("utf-8"))
            zf.writestr("Run-Simulator.bat", sim_bat.replace("\n", "\r\n").encode("utf-8"))

    return zip_buf.getvalue()


def _generate_savedsearches_conf(
    env: Dict[str, Any], selected_alerts: List[Dict[str, Any]], test_mode: str
) -> str:
    lines = [
        "# =============================================================================",
        "# savedsearches.conf — Generated & Merged by Splunk Detection Builder",
        "# =============================================================================",
        "",
    ]

    # Preserve existing savedsearches if present in context
    existing = env.get("savedsearches", {})
    new_stanzas = {a["stanza_name"] for a in selected_alerts}

    for st_name, kv in existing.items():
        if st_name in new_stanzas:
            continue
        lines.append(f"[{st_name}]")
        for k, v in kv.items():
            lines.append(f"{k} = {v}")
        lines.append("")

    severity_to_splunk_num = {
        "low": "2",
        "medium": "3",
        "high": "4",
        "critical": "5",
    }

    for alert in selected_alerts:
        stanza = alert["stanza_name"]
        sev_num = severity_to_splunk_num.get(alert.get("severity", "high").lower(), "4")
        desc = alert.get("description") or f"{alert['title']} ({alert.get('mitre_id', '')})"
        lines.append(f"# Alert: {alert['title']} | MITRE: {alert.get('mitre_id', '')} ({alert.get('mitre_tactic', '')})")
        lines.append(f"[{stanza}]")
        lines.append(f"description = {desc}")
        lines.append("disabled = 0")
        lines.append("enableSched = 1")
        lines.append(f"cron_schedule = {alert.get('cron_schedule', '*/5 * * * *')}")
        lines.append(f"dispatch.earliest_time = {alert.get('earliest_time', '-5m')}")
        lines.append(f"dispatch.latest_time = {alert.get('latest_time', 'now')}")
        lines.append("alert.track = 1")
        lines.append(f"alert.severity = {sev_num}")
        lines.append("counttype = number of events")
        lines.append("relation = greater than")
        lines.append("quantity = 0")
        if alert.get("suppress_enabled"):
            lines.append("alert.suppress = 1")
            lines.append(f"alert.suppress.period = {alert.get('suppress_period', '60s')}")
            lines.append(f"alert.suppress.fields = {alert.get('suppress_fields', 'host,user')}")
        else:
            lines.append("alert.suppress = 0")
        lines.append(f"search = {alert.get('spl', '').strip()}")
        lines.append("")

    if test_mode == "live_simulator":
        lines.extend([
            "# =============================================================================",
            "# Synthetic Test Helper Searches (1-Click Seed & Cleanup)",
            "# =============================================================================",
            "[Seed_Synthetic_Test_Alerts]",
            "description = Injects synthetic test alert rows to verify dashboards and alert triage workflows.",
            "disabled = 0",
            "enableSched = 0",
            "search = | makeresults | `seed_synthetic_test_alerts`",
            "",
            "[Clear_Synthetic_Test_Alerts]",
            "description = Removes synthetic test alerts injected by Seed_Synthetic_Test_Alerts.",
            "disabled = 0",
            "enableSched = 0",
            "search = | makeresults | `clear_synthetic_test_alerts`",
            "",
        ])

    return "\n".join(lines)


def _generate_props_conf(env: Dict[str, Any], selected_alerts: List[Dict[str, Any]]) -> str:
    lines = [
        "# =============================================================================",
        "# props.conf — Field Extractions & Line Breaking",
        "# =============================================================================",
        "",
    ]
    existing_props = env.get("props", {})
    for st_name, kv in existing_props.items():
        lines.append(f"[{st_name}]")
        for k, v in kv.items():
            lines.append(f"{k} = {v}")
        lines.append("")

    added_stanzas = set(existing_props.keys())
    for alert in selected_alerts:
        raw_stanza = (alert.get("required_props_stanza") or "").strip()
        if raw_stanza:
            parsed = parse_splunk_conf(raw_stanza)
            for st_name, kv in parsed.items():
                if st_name not in added_stanzas:
                    lines.append(f"# Auto-generated extraction for: {alert['title']}")
                    lines.append(f"[{st_name}]")
                    for k, v in kv.items():
                        lines.append(f"{k} = {v}")
                    lines.append("")
                    added_stanzas.add(st_name)

    return "\n".join(lines)


def _generate_transforms_conf(env: Dict[str, Any], selected_alerts: List[Dict[str, Any]]) -> str:
    lines = [
        "# =============================================================================",
        "# transforms.conf — Lookups & Field Transforms",
        "# =============================================================================",
        "",
    ]
    existing_transforms = env.get("transforms", {})
    for st_name, kv in existing_transforms.items():
        lines.append(f"[{st_name}]")
        for k, v in kv.items():
            lines.append(f"{k} = {v}")
        lines.append("")

    # Ensure playbook_look_up and any custom CSV lookups have transform definitions
    if "playbook_look_up" not in existing_transforms:
        lines.extend([
            "[playbook_look_up]",
            "filename = playbook_look_up.csv",
            "case_sensitive_match = false",
            "",
        ])

    for alert in selected_alerts:
        lfile = (alert.get("lookup_file") or "").strip()
        if lfile and lfile.endswith(".csv"):
            stanza_id = lfile[:-4]
            if stanza_id not in existing_transforms and stanza_id != "playbook_look_up":
                lines.extend([
                    f"[{stanza_id}]",
                    f"filename = {lfile}",
                    "case_sensitive_match = false",
                    "",
                ])
                existing_transforms[stanza_id] = {"filename": lfile}

    return "\n".join(lines)


def _generate_macros_conf(
    env: Dict[str, Any], selected_alerts: List[Dict[str, Any]], test_mode: str
) -> str:
    lines = [
        "# =============================================================================",
        "# macros.conf — Search Macros & Synthetic Test Seeders",
        "# =============================================================================",
        "",
    ]
    existing_macros = env.get("macros", {})
    for st_name, kv in existing_macros.items():
        lines.append(f"[{st_name}]")
        for k, v in kv.items():
            lines.append(f"{k} = {v}")
        lines.append("")

    # If any alert uses `write_alert_db(...)` and it wasn't in existing_macros, provide a compatible macro definition
    uses_write_db = any(a.get("use_write_alert_db") or "write_alert_db" in a.get("spl", "") for a in selected_alerts)
    if uses_write_db and not any(m.startswith("write_alert_db") for m in existing_macros):
        lines.extend([
            "[write_alert_db(5)]",
            "args = rule_name, tactic, severity, user_field, ip_field",
            'definition = eval Rule="$rule_name$", Tactic="$tactic$", Severity="$severity$", User=$user_field$, IP=$ip_field$, Time=strftime(now(), "%Y-%m-%d %H:%M:%S"), Status="Unmitigated", Notes="", ID=md5(Rule.Time.User.IP) | lookup playbook_look_up.csv Rule OUTPUT Plan | table ID, Time, Rule, Tactic, Severity, User, IP, Status, Notes, Plan | outputlookup append=true alert_mitigation_db',
            "iseval = 0",
            "",
        ])

    if test_mode == "live_simulator":
        # Build synthetic test seeder macro that populates sample alerts for every packaged detection
        append_pipes = []
        for idx, a in enumerate(selected_alerts):
            title_clean = a["title"].replace('"', "'")
            tactic_clean = a.get("mitre_tactic", "Execution").replace('"', "'")
            sev_clean = a.get("severity", "high").capitalize()
            append_pipes.append(
                f'| append [| makeresults | eval Rule="{title_clean}", Tactic="{tactic_clean}", Severity="{sev_clean}", '
                f'User="SIM_TEST_USER_{idx+1}", IP="192.168.10.{100+idx}", host="sim-host-0{idx+1}", '
                f'Time=strftime(now()-{idx*60}, "%Y-%m-%d %H:%M:%S"), Status="Unmitigated", '
                f'Notes="[SYNTHETIC_TEST] Injected by Splunk Detection Builder Simulator", '
                f'ID="SYNTH_TEST_{idx+1}_".strftime(now(), "%H%M%S")]'
            )

        seeder_body = (
            'eval Rule="SIMULATOR_HEARTBEAT" | where Rule!="SIMULATOR_HEARTBEAT" '
            + " ".join(append_pipes)
            + " | lookup playbook_look_up.csv Rule OUTPUT Plan"
        )
        if uses_write_db or env.get("has_write_alert_db"):
            seeder_body += " | outputlookup append=true alert_mitigation_db"

        lines.extend([
            "[seed_synthetic_test_alerts]",
            f"definition = {seeder_body}",
            "iseval = 0",
            "",
            "[clear_synthetic_test_alerts]",
            'definition = inputlookup alert_mitigation_db | where NOT match(ID, "^SYNTH_TEST_") AND NOT match(Notes, "SYNTHETIC_TEST") | outputlookup alert_mitigation_db',
            "iseval = 0",
            "",
        ])

    return "\n".join(lines)


def _generate_collections_conf(env: Dict[str, Any], selected_alerts: List[Dict[str, Any]]) -> str:
    existing = env.get("collections", {})
    uses_write_db = any(a.get("use_write_alert_db") or "write_alert_db" in a.get("spl", "") for a in selected_alerts)
    if not existing and not uses_write_db:
        return ""

    lines = [
        "# =============================================================================",
        "# collections.conf — KV Store Schemas",
        "# =============================================================================",
        "",
    ]
    for st_name, kv in existing.items():
        lines.append(f"[{st_name}]")
        for k, v in kv.items():
            lines.append(f"{k} = {v}")
        lines.append("")

    if uses_write_db and "alert_mitigation_db" not in existing:
        lines.extend([
            "[alert_mitigation_db]",
            "enforceTypes = false",
            "field.ID = string",
            "field.Time = string",
            "field.Rule = string",
            "field.Tactic = string",
            "field.Severity = string",
            "field.User = string",
            "field.IP = string",
            "field.Status = string",
            "field.Notes = string",
            "",
        ])
    return "\n".join(lines)


def _generate_indexes_conf(env: Dict[str, Any], selected_alerts: List[Dict[str, Any]]) -> str:
    existing = env.get("indexes", {})
    lines = [
        "# =============================================================================",
        "# indexes.conf — Program Index Definitions",
        "# =============================================================================",
        "",
    ]
    wrote_any = False
    for st_name, kv in existing.items():
        if "inferred_from" in kv and len(kv) == 1:
            continue
        wrote_any = True
        lines.append(f"[{st_name}]")
        for k, v in kv.items():
            lines.append(f"{k} = {v}")
        lines.append("")

    return "\n".join(lines) if wrote_any else ""


def _generate_lookups(env: Dict[str, Any], selected_alerts: List[Dict[str, Any]]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    existing_lookups = env.get("lookups_files", {})
    for fname, meta in existing_lookups.items():
        out[fname] = meta.get("raw", "")

    # Merge or create playbook_look_up.csv with playbooks from selected alerts
    playbooks = dict(env.get("playbooks", {}))
    for a in selected_alerts:
        if a.get("playbook_steps"):
            playbooks[a["title"]] = a["playbook_steps"]

    if playbooks:
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(["Rule", "Plan"])
        for rule_title, plan_text in playbooks.items():
            writer.writerow([rule_title, plan_text])
        out["playbook_look_up.csv"] = buf.getvalue()

    # Ensure host.csv exists if referenced by any alert
    if "host.csv" not in out:
        out["host.csv"] = (
            "ip,hostname,mac,role\n"
            "192.168.10.10,server01,00:00:00:00:00:01,server\n"
            "192.168.10.20,workstation01,00:00:00:00:00:02,workstation\n"
        )

    # Include any custom CSV content authored on individual alert cards
    for a in selected_alerts:
        lfile = (a.get("lookup_file") or "").strip()
        custom_csv = (a.get("custom_lookup_csv") or "").strip()
        if lfile and custom_csv:
            out[lfile] = custom_csv

    return out


def _build_spl_tar_gz(app_name: str, app_files: Dict[str, str]) -> bytes:
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
        for rel_path, content in app_files.items():
            data = content.encode("utf-8")
            info = tarfile.TarInfo(name=f"{app_name}/{rel_path}")
            info.size = len(data)
            info.mtime = int(time.time())
            tf.addfile(info, io.BytesIO(data))
    return tar_buf.getvalue()


def _generate_stash_hec_payload(selected_alerts: List[Dict[str, Any]], env: Dict[str, Any]) -> str:
    """
    Generates a Splunk .stash_hec file that can be dropped directly into
    $SPLUNK_HOME/var/spool/splunk/ to inject realistic synthetic raw logs
    into the exact target indexes and sourcetypes without needing network sockets.
    """
    chunks = []
    now_epoch = int(time.time())

    # 1. Nominal background baseline event
    primary_idx = next(iter(env.get("indexes", {}).keys()), "main")
    chunks.append(
        f"***SPLUNK*** index={primary_idx} sourcetype=linux:audit host=server01\n"
        f'type=USER_ACCT msg=audit({now_epoch}.100:101): pid=2001 uid=0 auid=1000 ses=1 msg=\'op=PAM:accounting acct="authorized_admin" exe="/usr/sbin/sshd" hostname=192.168.10.10 addr=192.168.10.10 terminal=ssh res=success\''
    )

    # 2. Synthetic trigger logs for each selected alert
    for i, a in enumerate(selected_alerts):
        idx = a.get("index", primary_idx)
        stype = a.get("sourcetype", "linux:audit")
        sample = (a.get("sample_trigger_log") or "").strip()
        if not sample:
            sample = (
                f'type=USER_AUTH msg=audit({now_epoch + i}.200:{300 + i}): pid={4000 + i} uid=0 auid=1001 ses={10 + i} '
                f'msg=\'op=PAM:authentication acct="sim_test_user" exe="/usr/sbin/sshd" hostname=192.168.10.99 addr=192.168.10.99 terminal=ssh res=failed rule="{a["title"]}"\''
            )
        # Repeat 6 times if correlation/threshold is enabled so threshold rules (>=5) reliably trigger!
        repeat_count = 6 if a.get("correlation_enabled") else 1
        for r in range(repeat_count):
            chunks.append(
                f"***SPLUNK*** index={idx} sourcetype={stype} host=sim-target-01\n"
                f"{sample}"
            )

    return "\n==##~~##~~  1E8N3D4E6V5E7N2T9 ~~##~~##==\n".join(chunks) + "\n"


def _generate_deploy_bat(app_name: str, default_splunk_path: str, test_mode: str) -> str:
    return f"""@echo off
setlocal EnableDelayedExpansion
title Splunk Detection Builder - One-Click Deployment ({app_name})

echo ============================================================================
echo   SPLUNK DETECTION BUILDER - ONE-CLICK INSTALLER
echo   Target Application: {app_name}
echo ============================================================================
echo.

set "DEFAULT_SPLUNK={default_splunk_path}"
set /p "SPLUNK_HOME=Enter Splunk installation path [Press Enter for %DEFAULT_SPLUNK%]: "
if "%SPLUNK_HOME%"=="" set "SPLUNK_HOME=%DEFAULT_SPLUNK%"

if not exist "%SPLUNK_HOME%\\etc\\apps" (
    echo [WARNING] Could not find "%SPLUNK_HOME%\\etc\\apps".
    echo Creating target directory structure under "%SPLUNK_HOME%\\etc\\apps\\{app_name}"...
)

set "TARGET_APP=%SPLUNK_HOME%\\etc\\apps\\{app_name}"
echo.
echo [1/3] Copying {app_name} configuration bundle to:
echo       "%TARGET_APP%"
xcopy /E /I /Y "%~dp0etc\\apps\\{app_name}\\*" "%TARGET_APP%\\" >nul
if errorlevel 1 (
    echo [ERROR] Failed to copy files. Please run this script as Administrator.
    pause
    exit /b 1
)
echo       [OK] savedsearches.conf, macros.conf, props.conf, transforms.conf, and lookups deployed.

echo.
echo [2/3] Triggering Splunk configuration reload...
echo       You can refresh Splunk instantly via Web UI:
echo       http://localhost:8000/en-US/debug/refresh
echo.
set /p "OPEN_REFRESH=Open http://localhost:8000/en-US/debug/refresh in your browser now? (Y/N) [Y]: "
if /I not "%OPEN_REFRESH%"=="N" (
    start "" "http://localhost:8000/en-US/debug/refresh"
)

echo.
echo [3/3] Deployment Complete!
if "{test_mode}"=="live_simulator" (
    echo       To inject synthetic test logs and test alerts into Splunk, run:
    echo       Run-Simulator.bat
)
echo ============================================================================
pause
"""


def _generate_simulator_bat(app_name: str, default_splunk_path: str, alert_count: int) -> str:
    return f"""@echo off
setlocal EnableDelayedExpansion
title Splunk Synthetic Alert & Log Simulator ({app_name})

echo ============================================================================
echo   SPLUNK SYNTHETIC TELEMETRY ^& ALERT SIMULATOR
echo   App: {app_name} ^| Packaged Detections: {alert_count}
echo ============================================================================
echo.

set "DEFAULT_SPLUNK={default_splunk_path}"
set /p "SPLUNK_HOME=Enter Splunk installation path [Press Enter for %DEFAULT_SPLUNK%]: "
if "%SPLUNK_HOME%"=="" set "SPLUNK_HOME=%DEFAULT_SPLUNK%"

set "SPOOL_DIR=%SPLUNK_HOME%\\var\\spool\\splunk"
if not exist "%SPOOL_DIR%" (
    echo [INFO] Creating spool directory "%SPOOL_DIR%"...
    mkdir "%SPOOL_DIR%" 2>nul
)

echo [1/2] Injecting synthetic raw logs (.stash_hec) into Splunk spooler...
copy /Y "%~dp0synthetic_tests\\synthetic_alerts_test.stash_hec" "%SPOOL_DIR%\\synthetic_alerts_%RANDOM%.stash_hec" >nul
if errorlevel 1 (
    echo [WARNING] Could not copy to "%SPOOL_DIR%". Try running as Administrator.
) else (
    echo       [OK] Synthetic raw events queued for immediate indexing by Splunk!
)

echo.
echo [2/2] How to Trigger or Clean Up Synthetic Alerts in Splunk Search:
echo       - To seed test alerts directly into KV Store / Alert Tables:
echo         ^| makeresults ^| `seed_synthetic_test_alerts`
echo       - To remove all synthetic test alerts in 1 click:
echo         ^| makeresults ^| `clear_synthetic_test_alerts`
echo ============================================================================
pause
"""


def _generate_verification_guide(
    app_name: str, selected_alerts: List[Dict[str, Any]], env: Dict[str, Any], test_mode: str
) -> str:
    lines = [
        f"# Splunk Detection Verification & Test Case Guide (`{app_name}`)",
        "",
        f"- **Packaged Detections**: {len(selected_alerts)}",
        f"- **Test Bundle Mode**: `{test_mode}`",
        "",
        "## Quick Verification Steps",
        "1. Run **`Deploy-To-Splunk.bat`** (or upload `" + app_name + ".spl` via Splunk Web -> *Apps -> Manage Apps -> Install app from file*).",
        "2. Visit `http://localhost:8000/en-US/debug/refresh` and click **Refresh** to reload `savedsearches.conf`, `macros.conf`, `props.conf`, and `transforms.conf` without restarting Splunk.",
    ]
    if test_mode == "live_simulator":
        lines.extend([
            "3. Run **`Run-Simulator.bat`** to drop synthetic `.stash_hec` raw trigger logs into `$SPLUNK_HOME\\var\\spool\\splunk`.",
            "4. Or run `| makeresults | `seed_synthetic_test_alerts`` in the Splunk Search bar to immediately populate test alerts, and `| makeresults | `clear_synthetic_test_alerts`` to clean them up.",
        ])
    lines.extend(["", "---", "", "## Individual Alert Test Cases & Standalone `| makeresults` Queries", ""])

    for idx, a in enumerate(selected_alerts, start=1):
        sample_log = (a.get("sample_trigger_log") or 'type=USER_AUTH acct="test_user" addr=192.168.10.99 res=failed').replace('"', '\\"')
        lines.extend([
            f"### {idx}. {a['title']} (`{a.get('mitre_id', 'T1059')}` — {a.get('severity', 'high').upper()})",
            f"- **Stanza**: `[{a['stanza_name']}]`",
            f"- **Target**: `index=\"{a['index']}\" sourcetype=\"{a['sourcetype']}\"`",
            f"- **Schedule**: `{a.get('cron_schedule', '*/5 * * * *')}` (`{a.get('earliest_time', '-5m')}` to `{a.get('latest_time', 'now')}`)",
            "",
            "#### Production SPL Query",
            "```spl",
            a.get("spl", ""),
            "```",
            "",
            "#### Sample Raw Trigger Log",
            "```text",
            a.get("sample_trigger_log") or 'type=USER_AUTH acct="test_user" addr=192.168.10.99 res=failed',
            "```",
            "",
            "#### Standalone `| makeresults` Verification Query (Paste into Splunk Search)",
            "```spl",
            f'| makeresults count=6 | eval host="test-host-01", user="sim_tester", src_ip="192.168.10.99", _raw="{sample_log}" | stats count by host, user, src_ip',
            "```",
            "",
        ])

    return "\n".join(lines)
