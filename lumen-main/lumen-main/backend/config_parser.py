import csv
import io
import os
import re
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


MANDATORY_SPLUNK_SPECS = [
    {
        "id": "indexes.conf",
        "label": "indexes.conf",
        "why_needed": "Shows what Splunk indexes exist to store logs (e.g., endpoint, network, main).",
        "detail": "Index definitions (e.g., main, wineventlog, os, netfw, or custom program indexes)",
        "match_names": ["indexes.conf"],
    },
    {
        "id": "inputs.conf",
        "label": "inputs.conf",
        "why_needed": "Shows which systems/appliances are sending logs, on which ports/paths, and into which index & sourcetype.",
        "detail": "Data sources, WinEventLog/syslog/monitor inputs, ports & sourcetypes",
        "match_names": ["inputs.conf"],
    },
    {
        "id": "props_transforms",
        "label": "props.conf & transforms.conf",
        "why_needed": "Shows how raw logs are parsed into searchable fields (like src_ip, user, action). Without this, you should provide Sample Raw Logs.",
        "detail": "Field extractions (EXTRACT/REPORT), line breaking, lookups & routing",
        "match_names": ["props.conf", "transforms.conf"],
    },
    {
        "id": "macros.conf",
        "label": "macros.conf",
        "why_needed": "Shows reusable SPL shortcuts, field normalization macros, or custom alert output macros.",
        "detail": "Search macros, CIM/field normalization & alert output macros",
        "match_names": ["macros.conf", "eventtypes.conf", "tags.conf"],
    },
    {
        "id": "collections.conf",
        "label": "collections.conf",
        "why_needed": "Optional — defines KV Store tables if your environment writes alerts or state to a KV database.",
        "detail": "KV Store collection schemas (if using stateful lookups or alert KV stores)",
        "match_names": ["collections.conf"],
    },
    {
        "id": "savedsearches.conf",
        "label": "savedsearches.conf",
        "why_needed": "Shows alerts your team already has so the AI can map gaps without duplicating existing rules.",
        "detail": "Existing Splunk alerts, scheduled detections & correlation searches",
        "match_names": ["savedsearches.conf"],
    },
    {
        "id": "lookups_csv",
        "label": "lookups/*.csv (e.g., host.csv)",
        "why_needed": "Lists known program hosts/IPs, subnets, or allowlists so alerts can flag rogue/unknown devices.",
        "detail": "CSV lookup tables (asset inventories, IOC lists, allowlists, playbooks)",
        "match_names": [".csv"],
    },
]

DEFAULT_PLAYBOOK_STEPS = (
    "1. Verify whether the activity matches an authorized request, maintenance window, or expected administrator action. "
    "If authorized, document the evidence and close or mitigate the alert according to local procedure. "
    "2. If unauthorized or unclear, review the associated raw events and nearby authentication, process, service, "
    "configuration, and network activity. Record the affected user, host, source, destination, time, and relevant findings. "
    "3. Scope for the same behavior across related accounts and assets, and preserve supporting logs or command output. "
    "4. If suspicious activity remains, escalate as a potential security incident and follow the program's containment, "
    "reporting, and evidence-handling procedures."
)


def parse_splunk_conf(content: str) -> Dict[str, Dict[str, str]]:
    """
    Parses a Splunk .conf file, handling multi-line backslash continuations
    and returning {stanza_name: {key: value}}.
    """
    stanzas: Dict[str, Dict[str, str]] = {}
    current_stanza: Optional[str] = None
    lines = content.splitlines()
    i = 0
    n = len(lines)

    while i < n:
        raw_line = lines[i]
        stripped = raw_line.strip()
        i += 1

        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue

        if stripped.startswith("[") and stripped.endswith("]"):
            current_stanza = stripped[1:-1].strip()
            if current_stanza not in stanzas:
                stanzas[current_stanza] = {}
            continue

        if current_stanza is None:
            current_stanza = "default"
            stanzas.setdefault(current_stanza, {})

        acc = raw_line
        while acc.rstrip().endswith("\\") and i < n:
            acc = acc.rstrip()[:-1] + "\n" + lines[i]
            i += 1

        if "=" in acc:
            k, v = acc.split("=", 1)
            stanzas[current_stanza][k.strip()] = v.strip()

    return stanzas


def parse_csv_content(content: str) -> Tuple[List[str], List[Dict[str, str]]]:
    f = io.StringIO(content.strip())
    try:
        reader = csv.DictReader(f)
        headers = list(reader.fieldnames or [])
        rows = []
        for idx, r in enumerate(reader):
            if idx >= 500:
                break
            rows.append({k: (v or "") for k, v in r.items() if k is not None})
        return headers, rows
    except Exception:
        return [], []


def _extract_parent_context_label(rel_path: str) -> str:
    norm = rel_path.replace("\\", "/").strip("/")
    parts = norm.split("/")
    if len(parts) <= 1:
        return ""
    app_match = re.search(r"etc/(?:deployment-|manager-|shcluster/)?apps/([^/]+)/([^/]+)", norm, re.IGNORECASE)
    if app_match:
        return f"{app_match.group(1)}/{app_match.group(2)}"
    sys_match = re.search(r"etc/system/([^/]+)", norm, re.IGNORECASE)
    if sys_match:
        return f"system/{sys_match.group(1)}"
    return "/".join(parts[-3:-1]) if len(parts) >= 3 else parts[0]


def classify_node(filename: str, rel_path: str, content: str) -> Dict[str, Any]:
    base_name = os.path.basename(filename)
    lower_name = base_name.lower()
    lower_rel = rel_path.replace("\\", "/").lower()
    category = "context_doc"
    subkind = "document"
    summary = ""
    parsed_meta: Dict[str, Any] = {"raw_filename": base_name}

    parent_ctx = _extract_parent_context_label(rel_path)
    if parent_ctx:
        parsed_meta["parent_context"] = parent_ctx

    if lower_name.endswith(".conf"):
        stanzas = parse_splunk_conf(content)
        stanza_names = [s for s in stanzas.keys() if s != "default"]
        parsed_meta["stanza_count"] = len(stanza_names)
        parsed_meta["stanzas"] = stanza_names[:60]

        if lower_name == "indexes.conf":
            category = "splunk_conf"
            subkind = "indexes.conf"
            summary = f"{len(stanza_names)} index(es): {', '.join(stanza_names[:5])}"
        elif lower_name == "inputs.conf":
            category = "splunk_conf"
            subkind = "inputs.conf"
            active_inputs = [s for s, kv in stanzas.items() if s != "default" and kv.get("disabled", "0") != "1"]
            disabled_inputs = [s for s, kv in stanzas.items() if s != "default" and kv.get("disabled", "0") == "1"]
            parsed_meta["active_inputs"] = active_inputs
            parsed_meta["disabled_inputs"] = disabled_inputs
            summary = f"{len(active_inputs)} active, {len(disabled_inputs)} disabled input(s)"
        elif lower_name == "props.conf":
            category = "splunk_conf"
            subkind = "props.conf"
            summary = f"{len(stanza_names)} sourcetype extraction stanza(s)"
        elif lower_name == "transforms.conf":
            category = "splunk_conf"
            subkind = "transforms.conf"
            summary = f"{len(stanza_names)} transform/lookup definition(s)"
        elif lower_name == "macros.conf":
            category = "splunk_conf"
            subkind = "macros.conf"
            summary = f"{len(stanza_names)} macro(s): {', '.join(stanza_names[:4])}"
        elif lower_name == "collections.conf":
            category = "splunk_conf"
            subkind = "collections.conf"
            summary = f"{len(stanza_names)} KV store collection(s)"
        elif lower_name == "savedsearches.conf":
            category = "splunk_conf"
            subkind = "savedsearches.conf"
            summary = f"{len(stanza_names)} existing saved search / alert(s)"
        else:
            category = "splunk_conf"
            subkind = lower_name
            summary = f"{len(stanza_names)} stanza(s)"

    elif lower_name.endswith(".csv"):
        headers, rows = parse_csv_content(content)
        category = "lookup_csv"
        subkind = "lookups/*.csv"
        parsed_meta["headers"] = headers
        parsed_meta["row_count"] = len(rows)
        lheaders = [h.lower() for h in headers]
        if "ip" in lheaders and any(h in lheaders for h in ["hostname", "host", "asset", "device"]):
            subkind = "asset_lookup"
            summary = f"{len(rows)} network asset(s) ({', '.join(headers)})"
        elif "rule" in lheaders and "plan" in lheaders:
            subkind = "playbook_lookup"
            summary = f"{len(rows)} SOC triage playbook(s)"
        else:
            summary = f"{len(rows)} row(s) [{', '.join(headers[:5])}]"

    elif lower_name.endswith(".xml"):
        category = "splunk_dashboard"
        subkind = "dashboard_xml"
        label_match = re.search(r"<label>(.*?)</label>", content, re.IGNORECASE)
        dash_title = label_match.group(1) if label_match else base_name
        summary = f"Dashboard: {dash_title}"

    elif any(k in lower_name for k in ["icd", "interface", "spec", "cdd", "architecture", "topology", "inventory", "ssp"]):
        category = "program_context"
        subkind = "icd"
        summary = f"ICD / System Architecture ({len(content.splitlines())} lines)"

    elif any(k in lower_name for k in ["mitre", "threat", "intel", "attack", "stig"]):
        category = "program_context"
        subkind = "threat_intel"
        summary = f"Threat Intel / MITRE Context ({len(content.splitlines())} lines)"

    elif lower_name.endswith((".log", ".stash_hec", ".txt", ".json", ".syslog")):
        category = "sample_log"
        subkind = "sample_logs"
        line_count = len(content.splitlines())
        summary = f"Sample logs / telemetry ({line_count} lines)"

    else:
        line_count = len(content.splitlines())
        summary = f"{line_count} lines"

    app_match = re.search(r"etc/(?:deployment-)?apps/([^/]+)/", lower_rel)
    if app_match:
        raw_parts = re.split(r"etc/(?:deployment-)?apps/", rel_path.replace("\\", "/"), flags=re.IGNORECASE)
        if len(raw_parts) > 1:
            parsed_meta["detected_app"] = raw_parts[1].split("/")[0]

    return {
        "category": category,
        "subkind": subkind,
        "summary": summary,
        "meta": parsed_meta,
    }


def parse_cron_to_24h_slots(cron_expr: str) -> Dict[str, Any]:
    """
    Deterministically parses a 5-field cron schedule (min hour dom mon dow)
    into:
      - hourly_runs: list of 24 integers (how many times the search fires in each hour 0..23)
      - minute_offsets: list of minutes (0..59) within an active hour when the search fires
      - frequency_label: human-readable summary (e.g., 'Every 5m', 'Every 15m (offset +2m)', 'Daily at 02:30')
    """
    parts = cron_expr.strip().split()
    if len(parts) < 5:
        parts = ["*/5", "*", "*", "*", "*"]
    min_field, hour_field = parts[0], parts[1]

    minutes = _expand_cron_field(min_field, 0, 59)
    hours = _expand_cron_field(hour_field, 0, 23)

    hourly_runs = [len(minutes) if h in hours else 0 for h in range(24)]

    # Build human-friendly label
    if len(hours) == 24:
        if len(minutes) >= 12:
            step = 60 // max(1, len(minutes))
            offset = minutes[0] if minutes else 0
            frequency_label = f"Every {step}m" + (f" (+{offset}m stagger)" if offset > 0 else "")
        elif len(minutes) > 1:
            step = 60 // len(minutes)
            offset = minutes[0]
            frequency_label = f"Every {step}m" + (f" (+{offset}m stagger)" if offset > 0 else "")
        else:
            m0 = minutes[0] if minutes else 0
            frequency_label = f"Hourly at :{m0:02d}"
    else:
        m0 = minutes[0] if minutes else 0
        h_str = ", ".join(f"{h:02d}:{m0:02d}" for h in hours[:4])
        frequency_label = f"At {h_str}" + ("..." if len(hours) > 4 else "")

    return {
        "cron": cron_expr,
        "hourly_runs": hourly_runs,
        "minute_offsets": minutes,
        "active_hours": hours,
        "runs_per_day": sum(hourly_runs),
        "frequency_label": frequency_label,
    }


def _expand_cron_field(field_str: str, min_val: int, max_val: int) -> List[int]:
    result = set()
    for part in field_str.split(","):
        part = part.strip()
        if not part:
            continue
        step = 1
        if "/" in part:
            base, step_s = part.split("/", 1)
            try:
                step = max(1, int(step_s))
            except ValueError:
                step = 1
        else:
            base = part

        if base == "*":
            start, end = min_val, max_val
        elif "-" in base:
            s_str, e_str = base.split("-", 1)
            try:
                start, end = max(min_val, int(s_str)), min(max_val, int(e_str))
            except ValueError:
                start, end = min_val, max_val
        else:
            try:
                val = int(base)
                if "/" in part:
                    start, end = max(min_val, val), max_val
                else:
                    start, end = val, val
            except ValueError:
                start, end = min_val, max_val

        for v in range(start, end + 1, step):
            if min_val <= v <= max_val:
                result.add(v)

    return sorted(result) if result else [min_val]


ATTACK_SURFACE_CATALOG = [
    {
        "surface_id": "auth_identity",
        "surface_name": "Authentication & Identity Surface",
        "description": "Monitors logins, brute force attempts, privileged account usage, and account/group lifecycle changes across OS and application logs.",
        "mitre_tactics": ["Initial Access", "Credential Access", "Persistence"],
        "preferred_keywords": ["audit", "security", "auth", "secure", "wineventlog", "syslog"],
        "techniques": [
            {
                "mitre_id": "T1110",
                "tactic": "Credential Access",
                "name": "Brute Force & Authentication Failures",
                "summary": "Broadly catches failed authentication attempts across SSH, PAM, Windows Security (4625), and syslog.",
            },
            {
                "mitre_id": "T1078",
                "tactic": "Initial Access / Privilege Escalation",
                "name": "Valid & Privileged Account Logon Activity",
                "summary": "Monitors successful logons to privileged accounts (root, admin, SYSTEM, service accounts) or anomalous logon types.",
            },
            {
                "mitre_id": "T1136",
                "tactic": "Persistence",
                "name": "Account Creation & Lifecycle Changes",
                "summary": "Detects creation, enabling, or deletion of local/domain user accounts (ADD_USER, useradd, EventCode 4720/4722/4726).",
            },
            {
                "mitre_id": "T1098",
                "tactic": "Persistence / Privilege Escalation",
                "name": "Account Manipulation & Admin Group Assignment",
                "summary": "Detects users added to privileged groups (wheel, sudo, Administrators, Domain Admins — EventCode 4728/4732/4756).",
            },
        ],
    },
    {
        "surface_id": "endpoint_exec",
        "surface_name": "Endpoint & Command Execution Surface",
        "description": "Monitors command interpreters, sudo/privilege elevation, script execution, and unusual binaries.",
        "mitre_tactics": ["Execution", "Privilege Escalation"],
        "preferred_keywords": ["audit", "sysmon", "security", "exec", "syslog"],
        "techniques": [
            {
                "mitre_id": "T1548.003",
                "tactic": "Privilege Escalation",
                "name": "Sudo / Admin Elevation & Sudoers Modification",
                "summary": "Broadly catches sudo/su command execution, elevation failures, visudo, and /etc/sudoers modifications.",
            },
            {
                "mitre_id": "T1059",
                "tactic": "Execution",
                "name": "Command & Scripting Interpreter Execution",
                "summary": "Monitors interactive/non-interactive shells, PowerShell, bash -c, python/perl one-liners, and encoded commands.",
            },
        ],
    },
    {
        "surface_id": "persistence_cfg",
        "surface_name": "Persistence & System Configuration Surface",
        "description": "Tracks scheduled tasks, cron jobs, system services, and startup configuration changes.",
        "mitre_tactics": ["Persistence", "Privilege Escalation"],
        "preferred_keywords": ["audit", "cron", "syslog", "security", "system"],
        "techniques": [
            {
                "mitre_id": "T1053",
                "tactic": "Persistence / Execution",
                "name": "Scheduled Task & Cron Job Persistence",
                "summary": "Broadly detects modifications to /etc/cron*, /var/spool/cron, at jobs, schtasks, or EventCode 4698.",
            },
            {
                "mitre_id": "T1543",
                "tactic": "Persistence",
                "name": "System Service / Daemon Creation or Modification",
                "summary": "Detects new systemd unit files, service installations (EventCode 7045/4697), or daemon reloads.",
            },
        ],
    },
    {
        "surface_id": "evasion_integrity",
        "surface_name": "Defense Evasion & Telemetry Integrity Surface",
        "description": "Protects the logging pipeline itself against tampering, service shutdown, log clearing, and critical file permission edits.",
        "mitre_tactics": ["Defense Evasion"],
        "preferred_keywords": ["audit", "security", "syslog", "sysmon"],
        "techniques": [
            {
                "mitre_id": "T1562.001",
                "tactic": "Defense Evasion",
                "name": "Audit & Security Logging Tampering / Daemon Stop",
                "summary": "Catches stopping of auditd/rsyslog/splunkd, auditctl rule flushes, firewall disables, or EventCode 1102/104.",
            },
            {
                "mitre_id": "T1222",
                "tactic": "Defense Evasion / Credential Access",
                "name": "Critical File Integrity & Permission Changes",
                "summary": "Broadly monitors chmod/chown and access/modifications to /etc/passwd, /etc/shadow, /etc/ssh, and PAM configs.",
            },
        ],
    },
    {
        "surface_id": "network_lateral",
        "surface_name": "Network, Perimeter & Lateral Movement Surface",
        "description": "Monitors firewall blocks, port scans, lateral movement sessions, and unregistered/rogue host IPs.",
        "mitre_tactics": ["Discovery", "Lateral Movement", "Command and Control"],
        "preferred_keywords": ["firewall", "net", "asa", "pan", "forti", "syslog", "audit"],
        "techniques": [
            {
                "mitre_id": "T1046",
                "tactic": "Discovery / Command and Control",
                "name": "Firewall Deny / Blocked Traffic & Port Scan Activity",
                "summary": "Broadly catches denied/dropped/blocked connections and multi-port scanning behavior across network/firewall logs.",
            },
            {
                "mitre_id": "T1021",
                "tactic": "Lateral Movement",
                "name": "Remote Services & Unregistered Asset Activity",
                "summary": "Monitors SSH/RDP/SMB lateral sessions and cross-references source IPs against asset lookup tables (host.csv).",
            },
        ],
    },
    {
        "surface_id": "data_exfil",
        "surface_name": "Removable Media, Collection & Exfiltration Surface",
        "description": "Detects physical USB/removable storage mounts, staging archives, and unauthorized data transfers.",
        "mitre_tactics": ["Initial Access", "Collection", "Exfiltration"],
        "preferred_keywords": ["audit", "syslog", "security", "system", "usb"],
        "techniques": [
            {
                "mitre_id": "T1091",
                "tactic": "Initial Access / Exfiltration",
                "name": "Removable Media & USB Storage Mount Activity",
                "summary": "Broadly detects USB device insertion, mount syscalls, /media or /mnt activity, and EventCode 6416/4663.",
            },
        ],
    },
]


class ContextStore:
    """
    Holds all ingested context nodes, parsed Splunk configuration state,
    multiple workspaces/projects, and alert proposals with full Undo history.
    """

    def __init__(self) -> None:
        self.current_workspace_id: str = "ws_default"
        self.workspace_name: str = "Primary SOC Workspace"
        self.workspaces: Dict[str, Dict[str, Any]] = {}
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.alerts: Dict[str, Dict[str, Any]] = {}
        self.deleted_alerts_stack: List[Dict[str, Any]] = []
        self.chat_history: List[Dict[str, Any]] = []
        self.last_scan_report: Dict[str, Any] = {}
        self.gap_analysis_status: Dict[str, Any] = {
            "running": False,
            "completed": False,
            "step": "idle",
            "progress": 0,
            "logs": [],
            "coverage_summary": {},
        }
        self._save_current_workspace_snapshot()

    def _save_current_workspace_snapshot(self) -> None:
        self.workspaces[self.current_workspace_id] = {
            "id": self.current_workspace_id,
            "name": self.workspace_name,
            "nodes": dict(self.nodes),
            "alerts": dict(self.alerts),
            "deleted_alerts_stack": list(self.deleted_alerts_stack),
            "chat_history": list(self.chat_history),
            "last_scan_report": dict(self.last_scan_report),
            "gap_analysis_status": dict(self.gap_analysis_status),
        }

    def list_workspaces(self) -> List[Dict[str, Any]]:
        self._save_current_workspace_snapshot()
        out = []
        for wid, w in self.workspaces.items():
            out.append({
                "id": wid,
                "name": w["name"],
                "active": wid == self.current_workspace_id,
                "node_count": len(w["nodes"]),
                "alert_count": len(w["alerts"]),
            })
        return out

    def create_or_switch_workspace(
        self, name: Optional[str] = None, workspace_id: Optional[str] = None, create_new: bool = False
    ) -> Dict[str, Any]:
        self._save_current_workspace_snapshot()

        if not create_new and workspace_id and workspace_id in self.workspaces:
            target = self.workspaces[workspace_id]
            self.current_workspace_id = workspace_id
            self.workspace_name = name.strip() if (name and name.strip()) else target["name"]
            self.nodes = dict(target["nodes"])
            self.alerts = dict(target["alerts"])
            self.deleted_alerts_stack = list(target["deleted_alerts_stack"])
            self.chat_history = list(target["chat_history"])
            self.last_scan_report = dict(target.get("last_scan_report", {}))
            self.gap_analysis_status = dict(target["gap_analysis_status"])
            self._save_current_workspace_snapshot()
            return {"id": self.current_workspace_id, "name": self.workspace_name}

        new_id = f"ws_{uuid.uuid4().hex[:6]}"
        clean_name = (name or "").strip() or f"SOC Project {len(self.workspaces) + 1}"
        self.current_workspace_id = new_id
        self.workspace_name = clean_name
        self.nodes = {}
        self.alerts = {}
        self.deleted_alerts_stack = []
        self.chat_history = []
        self.last_scan_report = {}
        self.gap_analysis_status = {
            "running": False,
            "completed": False,
            "step": "idle",
            "progress": 0,
            "logs": [],
            "coverage_summary": {},
        }
        self._save_current_workspace_snapshot()
        return {"id": self.current_workspace_id, "name": self.workspace_name}

    def rename_current_workspace(self, new_name: str) -> Dict[str, Any]:
        if new_name and new_name.strip():
            self.workspace_name = new_name.strip()
            self._save_current_workspace_snapshot()
        return {"id": self.current_workspace_id, "name": self.workspace_name}

    def add_node(self, filename: str, rel_path: str, content: str, source_type: str = "upload") -> Dict[str, Any]:
        clean_rel = rel_path.replace("\\", "/").lstrip("/")
        base_name = os.path.basename(filename)
        existing_id = None
        for nid, n in self.nodes.items():
            if n["path"].lower() == clean_rel.lower():
                existing_id = nid
                break

        node_id = existing_id or f"node_{uuid.uuid4().hex[:8]}"
        info = classify_node(base_name, clean_rel, content)
        parent_ctx = info["meta"].get("parent_context", "")

        # Disambiguate display name if another file with the same base_name exists from a different folder/app
        display_name = base_name
        if parent_ctx and any(
            nid != node_id and os.path.basename(n["path"]).lower() == base_name.lower()
            for nid, n in self.nodes.items()
        ):
            display_name = f"{base_name} [{parent_ctx}]"
            # Also update any earlier node with the same base_name so both show their folder context
            for nid, n in self.nodes.items():
                if nid != node_id and os.path.basename(n["path"]).lower() == base_name.lower():
                    other_ctx = n.get("meta", {}).get("parent_context")
                    if other_ctx and "[" not in n["name"]:
                        n["name"] = f"{os.path.basename(n['path'])} [{other_ctx}]"

        node = {
            "id": node_id,
            "name": display_name,
            "raw_name": base_name,
            "path": clean_rel,
            "content": content,
            "size": len(content.encode("utf-8", errors="ignore")),
            "lines": len(content.splitlines()),
            "source_type": source_type,
            "category": info["category"],
            "subkind": info["subkind"],
            "summary": info["summary"],
            "meta": info["meta"],
        }
        self.nodes[node_id] = node
        return self._public_node(node)

    def remove_node(self, node_id: str) -> bool:
        if node_id in self.nodes:
            del self.nodes[node_id]
            return True
        return False

    def clear_nodes(self) -> None:
        self.nodes.clear()

    def scan_local_directory(self, folder_path: str) -> List[Dict[str, Any]]:
        """
        Smart AI Folder Scanner:
        Recursively scans ANY folder (a full Splunk install, an etc/apps directory,
        a Universal Forwarder config dump, or a program documentation/log directory)
        and automatically picks out the exact .conf, .csv, .log, .xml, and context files
        relevant for detection engineering, even when many .conf files share the same name.
        """
        p = Path(folder_path).expanduser().resolve()
        if not p.exists():
            raise FileNotFoundError(f"Path does not exist: {folder_path}")

        if p.is_file():
            content = p.read_text(encoding="utf-8", errors="replace")
            return [self.add_node(p.name, p.name, content, source_type="local_scan")]

        added: List[Dict[str, Any]] = []
        high_value_conf_names = {
            "indexes.conf",
            "inputs.conf",
            "props.conf",
            "transforms.conf",
            "macros.conf",
            "collections.conf",
            "savedsearches.conf",
            "eventtypes.conf",
            "tags.conf",
            "alert_actions.conf",
            "outputs.conf",
            "serverclass.conf",
        }
        skip_system_apps = {
            "audit_trail",
            "appsbrowser",
            "introspection_generator_addon",
            "journald_input",
            "launcher",
            "learned",
            "legacy",
            "python_upgrade_readiness_app",
            "sample_app",
            "splunk-dashboard-studio",
            "splunk-visual-exporter",
            "splunkdeploymentserverconfig",
            "splunkforwarder",
            "splunklightforwarder",
            "splunk_app_for_splunk_o11y_cloud",
            "splunk_app_stream",
            "splunk_archiver",
            "splunk_assist",
            "splunk_gdi",
            "splunk_httpinput",
            "splunk_ingest_actions",
            "splunk_instrumentation",
            "splunk_internal_metrics",
            "splunk_metrics_workspace",
            "splunk_monitoring_console",
            "splunk_rapid_diag",
            "splunk_secure_gateway",
            "splunk_security_essentials",
            "user-prefs",
        }
        skip_dirs = {
            "bin",
            "lib",
            "python-3.7",
            "python-3.9",
            "share",
            "var",
            "quarantined_files",
            "swidtag",
            "__pycache__",
            ".git",
            "node_modules",
            "splunkdetectionbuilder",
            "appserver",
            "static",
        }

        total_examined = 0
        skipped_as_noise = 0
        conf_name_counts: Dict[str, List[str]] = {}

        for root, dirs, files in os.walk(str(p)):
            rel_root = os.path.relpath(root, str(p)).replace("\\", "/")
            dirs[:] = sorted([
                d
                for d in dirs
                if d.lower() not in skip_dirs
                and not (
                    ("etc/apps" in rel_root.lower() or "etc/deployment-apps" in rel_root.lower())
                    and d.lower() in skip_system_apps
                )
            ])

            if "etc/system/default" in rel_root.lower() or "etc/apps/search/default" in rel_root.lower():
                dirs[:] = []
                continue

            for fname in sorted(files):
                total_examined += 1
                lower_f = fname.lower()
                fpath = Path(root) / fname
                rel_file = os.path.relpath(str(fpath), str(p)).replace("\\", "/")

                try:
                    fsize = fpath.stat().st_size
                except Exception:
                    continue
                if fsize == 0 or fsize > 2 * 1024 * 1024:
                    continue

                should_ingest = False
                if lower_f in high_value_conf_names or lower_f.endswith(".conf"):
                    conf_path = f"/{rel_file.lower()}"
                    supported_conf_location = (
                        "/etc/system/local/" in conf_path
                        or re.search(r"/etc/(?:deployment-)?apps/[^/]+/(?:local|default)/", conf_path)
                        or re.search(r"/etc/(?:manager|master)-apps/[^/]+/local/", conf_path)
                    )
                    should_ingest = bool(supported_conf_location and lower_f in high_value_conf_names)
                elif lower_f.endswith(".csv") and (
                    any(k in lower_f for k in [
                        "asset", "host", "playbook", "seed", "ioc", "allow",
                        "deny", "subnet", "inventory", "cmdb",
                    ])
                ):
                    should_ingest = True
                elif lower_f.endswith(".json"):
                    json_path = rel_file.lower()
                    json_noise = any(
                        noise in json_path
                        for noise in ["/eventgen/", "/samples/", "/tests/", "/fixtures/", "release_notes"]
                    )
                    json_signal = any(
                        signal in json_path
                        for signal in [
                            "log", "event", "audit", "firewall", "suricata", "syslog",
                            "config", "asset", "inventory", "topology", "icd",
                        ]
                    )
                    should_ingest = not json_noise and json_signal and fsize <= 512 * 1024
                elif lower_f.endswith((".icd", ".md", ".txt", ".log", ".stash_hec", ".syslog", ".sample")) and not any(
                    noise in f"{rel_file.lower()} {lower_f}"
                    for noise in [
                        "license", "apache-2.0", "readme", "copyright", "notice",
                        "package", "manifest", "tsconfig", "changelog", "contributing",
                        "requirements.txt", "release_notes", "unreleased.md",
                        "private-terms", "public-terms", "anonymizer-time",
                    ]
                ):
                    if fsize <= 512 * 1024:
                        should_ingest = True

                if should_ingest:
                    try:
                        text = fpath.read_text(encoding="utf-8", errors="replace")
                        # Skip .conf files that only contain comments or empty stanzas
                        if lower_f.endswith(".conf"):
                            parsed_st = parse_splunk_conf(text)
                            non_default = [s for s, kv in parsed_st.items() if s != "default" and len(kv) > 0]
                            if not non_default:
                                continue
                            conf_name_counts.setdefault(lower_f, []).append(rel_file)
                        added.append(self.add_node(fname, rel_file, text, source_type="local_scan"))
                    except Exception:
                        pass
                else:
                    skipped_as_noise += 1

        duplicates_disambiguated = {
            k: v for k, v in conf_name_counts.items() if len(v) > 1
        }
        self.last_scan_report = {
            "scanned_root": str(p),
            "total_files_examined": total_examined,
            "ingested_count": len(added),
            "skipped_as_noise": skipped_as_noise,
            "duplicates_disambiguated": duplicates_disambiguated,
        }
        self._save_current_workspace_snapshot()
        return added

    def _public_node(self, node: Dict[str, Any]) -> Dict[str, Any]:
        return {k: v for k, v in node.items() if k != "content"}

    def list_public_nodes(self) -> List[Dict[str, Any]]:
        return [self._public_node(n) for n in self.nodes.values()]

    def get_checklist_status(self) -> Dict[str, Any]:
        raw_filenames = {(n.get("raw_name") or n["name"]).lower() for n in self.nodes.values()}
        subkinds = {n["subkind"] for n in self.nodes.values()}

        mandatory_status = []
        for spec in MANDATORY_SPLUNK_SPECS:
            present = False
            matched_files = []
            for n in self.nodes.values():
                nl = (n.get("raw_name") or n["name"]).lower()
                if any(nl == m or nl.endswith(m) for m in spec["match_names"]):
                    present = True
                    matched_files.append(n["name"])
            mandatory_status.append({
                "id": spec["id"],
                "label": spec["label"],
                "why_needed": spec.get("why_needed", ""),
                "detail": spec["detail"],
                "present": present,
                "matched_files": matched_files,
            })

        hints_status = {
            "network_assets": "asset_lookup" in subkinds or "host.csv" in raw_filenames,
            "icds": "icd" in subkinds,
            "threat_intel": "threat_intel" in subkinds or "savedsearches.conf" in raw_filenames,
            "sample_logs": "sample_logs" in subkinds,
        }

        # Context Diagnostic Guidance: explain what the user has provided and whether sample logs are needed
        has_sources = any(s["present"] for s in mandatory_status if s["id"] in ("inputs.conf", "indexes.conf")) or hints_status["icds"] or hints_status["network_assets"]
        has_schema = any(s["present"] for s in mandatory_status if s["id"] == "props_transforms") or hints_status["sample_logs"]
        diagnostics = []
        if len(self.nodes) == 0:
            diagnostics.append("No context loaded yet. Drop your Splunk folder, individual .conf/.csv files, ICDs, or sample raw logs.")
        else:
            if not has_sources:
                diagnostics.append("Missing System/Log Inventory: Add inputs.conf, indexes.conf, host.csv, or an ICD so we know which appliances/systems collect logs.")
            if not has_schema:
                diagnostics.append("Missing Log Format / Extractions: Since props.conf was not provided, please include Sample Raw Logs (.log/.txt) so the AI can see your field names.")
            if has_sources and has_schema:
                diagnostics.append("Good Context Coverage: Both log sources/indexes and field extraction/log format context are available.")

        return {
            "mandatory": mandatory_status,
            "hints": hints_status,
            "diagnostics": diagnostics,
            "total_nodes": len(self.nodes),
            "ready_to_proceed": len(self.nodes) > 0,
        }

    def parse_environment_model(self) -> Dict[str, Any]:
        """
        Synthesizes a complete structured model of the user's Splunk environment
        from all currently ingested context nodes.
        """
        indexes: Dict[str, Dict[str, str]] = {}
        inputs: Dict[str, Dict[str, str]] = {}
        props: Dict[str, Dict[str, str]] = {}
        transforms: Dict[str, Dict[str, str]] = {}
        macros: Dict[str, Dict[str, str]] = {}
        collections: Dict[str, Dict[str, str]] = {}
        savedsearches: Dict[str, Dict[str, str]] = {}
        assets: List[Dict[str, str]] = []
        playbooks: Dict[str, str] = {}
        lookups_files: Dict[str, Dict[str, Any]] = {}
        sample_logs: List[Dict[str, str]] = []
        icds_and_docs: List[Dict[str, str]] = []
        discovered_apps: List[str] = []
        detected_app = "Splunk_Program_Detections"

        for n in self.nodes.values():
            lname = (n.get("raw_name") or os.path.basename(n["path"])).lower()
            content = n["content"]
            source_label = n["name"]
            app_candidate = n.get("meta", {}).get("detected_app")
            if app_candidate and app_candidate not in discovered_apps:
                discovered_apps.append(app_candidate)
                if not app_candidate.lower().startswith(("splunk_ta_", "ta-", "search")):
                    detected_app = app_candidate

            if lname == "indexes.conf":
                for st, kv in parse_splunk_conf(content).items():
                    # Non-index control stanzas live in indexes.conf too.
                    if st != "default" and not st.lower().startswith((
                        "volume:", "provider-family:", "workload_pool:",
                    )):
                        kv_copy = dict(kv)
                        kv_copy["_source_file"] = source_label
                        indexes.setdefault(st, {}).update(kv_copy)
            elif lname == "inputs.conf":
                parsed_inputs = parse_splunk_conf(content)
                input_defaults = parsed_inputs.get("default", {})
                for st, kv in parsed_inputs.items():
                    if st != "default":
                        kv_copy = {**input_defaults, **kv}
                        kv_copy["_source_file"] = source_label
                        inputs.setdefault(st, {}).update(kv_copy)
            elif lname == "props.conf":
                for st, kv in parse_splunk_conf(content).items():
                    if st != "default":
                        kv_copy = dict(kv)
                        kv_copy["_source_file"] = source_label
                        props.setdefault(st, {}).update(kv_copy)
            elif lname == "transforms.conf":
                for st, kv in parse_splunk_conf(content).items():
                    if st != "default":
                        transforms.setdefault(st, {}).update(kv)
            elif lname == "macros.conf":
                for st, kv in parse_splunk_conf(content).items():
                    if st != "default":
                        macros.setdefault(st, {}).update(kv)
            elif lname == "collections.conf":
                for st, kv in parse_splunk_conf(content).items():
                    if st != "default":
                        collections.setdefault(st, {}).update(kv)
            elif lname == "savedsearches.conf":
                for st, kv in parse_splunk_conf(content).items():
                    if st != "default":
                        kv_copy = dict(kv)
                        kv_copy["_source_file"] = source_label
                        savedsearches.setdefault(st, {}).update(kv_copy)
            elif lname.endswith(".csv"):
                headers, rows = parse_csv_content(content)
                lookups_files[n.get("raw_name") or n["name"]] = {
                    "headers": headers,
                    "row_count": len(rows),
                    "rows": rows[:50],
                    "raw": content,
                }
                lower_headers = [h.lower() for h in headers]
                if lname == "host.csv" or ("ip" in lower_headers and any(h in lower_headers for h in ["hostname", "host", "asset"])):
                    assets.extend(rows)
                elif "playbook" in lname or ("rule" in lower_headers and "plan" in lower_headers):
                    for r in rows:
                        rule_name = r.get("Rule") or r.get("rule") or ""
                        plan_text = r.get("Plan") or r.get("plan") or ""
                        if rule_name:
                            playbooks[rule_name] = plan_text
            elif n["category"] == "sample_log":
                sample_logs.append({"name": n["name"], "path": n["path"], "snippet": content[:4000]})
            elif n["category"] in ("program_context", "context_doc"):
                icds_and_docs.append({"name": n["name"], "path": n["path"], "snippet": content[:4000]})

        discovered_sourcetypes: List[str] = []
        for st, kv in inputs.items():
            if kv.get("disabled", "0") == "1":
                continue
            idx = kv.get("index")
            if idx and idx not in indexes:
                indexes[idx] = {"inferred_from": f"inputs.conf [{st}]"}
            stype = kv.get("sourcetype")
            if stype and stype not in discovered_sourcetypes:
                discovered_sourcetypes.append(stype)

        for st, kv in savedsearches.items():
            if kv.get("disabled", "0") == "1":
                continue
            srch = kv.get("search", "")
            for m in re.finditer(r'index\s*=\s*"?([a-zA-Z0-9_*-]+)"?', srch):
                idx = m.group(1)
                # Search wildcards are selectors, not actual index names.
                if "*" not in idx and idx not in indexes:
                    indexes[idx] = {"inferred_from": f"savedsearches.conf [{st}]"}
            for m in re.finditer(r'sourcetype\s*=\s*"?([a-zA-Z0-9_:.-]+)"?', srch):
                stype = m.group(1)
                if stype not in discovered_sourcetypes:
                    discovered_sourcetypes.append(stype)

        has_write_alert_db = any(m.startswith("write_alert_db") for m in macros.keys())
        has_linux_norm = "linux_log_normalization" in macros
        normalization_macros = [
            m for m in macros.keys() if "norm" in m.lower() or "cim" in m.lower() or "extract" in m.lower()
        ]
        output_macros = [
            m for m in macros.keys() if "alert" in m.lower() or "notable" in m.lower() or "output" in m.lower() or "db" in m.lower()
        ]
        internal_indexes = {
            "_audit", "_configtracker", "_dsappevent", "_dsclient", "_dsphonehome",
            "_internal", "_introspection", "_metrics", "_metrics_rollup", "_telemetry",
            "_thefishbucket", "history",
        }
        index_inventory = []
        for index_name, index_config in indexes.items():
            active_input_count = sum(
                1 for values in inputs.values()
                if values.get("disabled", "0") != "1" and values.get("index") == index_name
            )
            savedsearch_count = sum(
                1 for values in savedsearches.values()
                if re.search(
                    rf'\bindex\s*=\s*"?{re.escape(index_name)}"?',
                    values.get("search", ""),
                    re.IGNORECASE,
                )
            )
            is_internal = index_name.lower() in internal_indexes or index_name.startswith("_")
            index_inventory.append({
                "name": index_name,
                "active_input_count": active_input_count,
                "savedsearch_count": savedsearch_count,
                "is_internal": is_internal,
                "defined": "_source_file" in index_config,
                "source": index_config.get("_source_file") or index_config.get("inferred_from", ""),
                "default_relevant": bool(
                    (active_input_count or savedsearch_count)
                    and (not is_internal or index_name in {"_audit", "_internal"})
                ),
            })

        return {
            "app_name": detected_app,
            "discovered_apps": discovered_apps,
            "indexes": indexes,
            "index_inventory": index_inventory,
            "sourcetypes": discovered_sourcetypes,
            "inputs": inputs,
            "props": props,
            "transforms": transforms,
            "macros": macros,
            "collections": collections,
            "savedsearches": savedsearches,
            "assets": assets,
            "playbooks": playbooks,
            "lookups_files": lookups_files,
            "sample_logs": sample_logs,
            "icds_and_docs": icds_and_docs,
            "has_write_alert_db": has_write_alert_db,
            "has_linux_norm": has_linux_norm,
            "normalization_macros": normalization_macros,
            "output_macros": output_macros,
        }

    def build_infrastructure_topology(self) -> Dict[str, Any]:
        """
        Pure, deterministic, repeatable function that computes the exact
        3-tier Splunk Infrastructure & Telemetry Topology Graph from the
        ingested environment and current alerts:
          Tier 1: Data Sources / Inputs & Asset Groups
          Tier 2: Sourcetypes (with props.conf extraction health)
          Tier 3: Splunk Indexes (with attached Alerts & Existing Saved Searches)
        """
        env = self.parse_environment_model()
        all_alerts = list(self.alerts.values())

        # Collect deterministic sorted Indexes
        index_names = sorted(set(list(env["indexes"].keys()) + [a.get("index", "main") for a in all_alerts if a.get("index")]))
        if not index_names:
            index_names = ["main"]

        # Collect deterministic sorted Sourcetypes
        stype_names = sorted(set(env["sourcetypes"] + [a.get("sourcetype", "syslog") for a in all_alerts if a.get("sourcetype")]))
        if not stype_names:
            stype_names = ["linux:audit", "syslog"]

        # Map sourcetypes -> indexes from inputs, savedsearches, and alerts
        stype_to_indexes: Dict[str, set] = {st: set() for st in stype_names}
        input_nodes: List[Dict[str, Any]] = []
        edges: List[Dict[str, str]] = []

        # 1. Build Input / Appliance Source Nodes deterministically
        for inp_stanza in sorted(env["inputs"].keys()):
            kv = env["inputs"][inp_stanza]
            disabled = kv.get("disabled", "0") == "1"
            idx = kv.get("index") or index_names[0]
            stype = kv.get("sourcetype") or stype_names[0]
            if stype not in stype_to_indexes:
                stype_to_indexes[stype] = set()
                stype_names.append(stype)
            stype_to_indexes[stype].add(idx)

            node_id = f"src_input::{inp_stanza}"
            input_nodes.append({
                "id": node_id,
                "label": inp_stanza,
                "tier": "source",
                "subkind": "splunk_input",
                "status": "disabled" if disabled else "active",
                "index": idx,
                "sourcetype": stype,
                "source_file": kv.get("_source_file", "inputs.conf"),
                "detail": f"{'DISABLED' if disabled else 'Active'} input -> index={idx}, sourcetype={stype}",
            })
            edges.append({"from": node_id, "to": f"stype::{stype}", "kind": "disabled" if disabled else "active"})

        # Add Asset Inventory groups from host.csv if present
        if env["assets"]:
            roles_map: Dict[str, List[Dict[str, str]]] = {}
            for row in env["assets"]:
                role = row.get("role") or row.get("Role") or row.get("type") or "Monitored Hosts"
                roles_map.setdefault(role, []).append(row)
            for role_name in sorted(roles_map.keys()):
                hosts_in_role = roles_map[role_name]
                node_id = f"src_asset::{role_name}"
                sample_names = ", ".join(
                    (h.get("hostname") or h.get("ip") or "host") for h in hosts_in_role[:4]
                )
                target_stype = stype_names[0]
                input_nodes.append({
                    "id": node_id,
                    "label": f"{role_name} ({len(hosts_in_role)} hosts)",
                    "tier": "source",
                    "subkind": "asset_group",
                    "status": "active",
                    "index": index_names[0],
                    "sourcetype": target_stype,
                    "source_file": "host.csv",
                    "detail": f"Assets: {sample_names}",
                    "hosts": hosts_in_role,
                })
                edges.append({"from": node_id, "to": f"stype::{target_stype}", "kind": "asset"})

        # Ensure every sourcetype links to at least one index
        for a in all_alerts:
            st = a.get("sourcetype") or stype_names[0]
            ix = a.get("index") or index_names[0]
            stype_to_indexes.setdefault(st, set()).add(ix)

        for st in sorted(stype_to_indexes.keys()):
            if not stype_to_indexes[st]:
                stype_to_indexes[st].add(index_names[0])

        # 2. Build Sourcetype Nodes deterministically
        sourcetype_nodes: List[Dict[str, Any]] = []
        for st in sorted(set(stype_names)):
            has_props = st in env["props"]
            prop_kv = env["props"].get(st, {})
            extractions = [k for k in prop_kv.keys() if k.upper().startswith(("EXTRACT", "REPORT", "LOOKUP"))]
            st_alerts = [
                {
                    "id": a["id"],
                    "title": a["title"],
                    "severity": a["severity"],
                    "mitre_id": a["mitre_id"],
                    "selected": a["selected"],
                }
                for a in all_alerts
                if a.get("sourcetype") == st
            ]
            linked_idxs = sorted(list(stype_to_indexes.get(st, {index_names[0]})))
            st_node_id = f"stype::{st}"
            sourcetype_nodes.append({
                "id": st_node_id,
                "label": st,
                "tier": "sourcetype",
                "subkind": "sourcetype",
                "index": linked_idxs[0],
                "indexes": linked_idxs,
                "sourcetype": st,
                "has_props": has_props,
                "extractions": extractions,
                "alerts": st_alerts,
                "alert_count": len(st_alerts),
                "coverage_status": "covered" if len(st_alerts) >= 2 else ("partial" if len(st_alerts) == 1 else "blind_spot"),
                "detail": f"{len(extractions)} extraction(s) in props.conf · {len(st_alerts)} alert(s)",
            })
            for ix in linked_idxs:
                edges.append({"from": st_node_id, "to": f"index::{ix}", "kind": "telemetry"})

        # 3. Build Index Nodes deterministically (Primary Topology Hubs)
        index_nodes: List[Dict[str, Any]] = []
        for ix in index_names:
            ix_alerts = [
                {
                    "id": a["id"],
                    "title": a["title"],
                    "severity": a["severity"],
                    "mitre_id": a["mitre_id"],
                    "mitre_tactic": a["mitre_tactic"],
                    "sourcetype": a["sourcetype"],
                    "selected": a["selected"],
                    "cron_schedule": a["cron_schedule"],
                }
                for a in all_alerts
                if a.get("index") == ix
            ]
            # Existing savedsearches in savedsearches.conf referencing this index
            existing_ss = [
                st_name
                for st_name, kv in env["savedsearches"].items()
                if ix in kv.get("search", "")
            ]
            connected_stypes = sorted([
                st for st, idxs in stype_to_indexes.items() if ix in idxs
            ])
            tactics_covered = sorted(list({a["mitre_tactic"] for a in ix_alerts if a.get("mitre_tactic")}))

            index_nodes.append({
                "id": f"index::{ix}",
                "label": ix,
                "tier": "index",
                "subkind": "splunk_index",
                "index": ix,
                "sourcetype": connected_stypes[0] if connected_stypes else stype_names[0],
                "sourcetypes": connected_stypes,
                "alerts": ix_alerts,
                "alert_count": len(ix_alerts),
                "existing_savedsearches": existing_ss,
                "tactics_covered": tactics_covered,
                "coverage_status": "covered" if len(ix_alerts) >= 3 else ("partial" if len(ix_alerts) >= 1 else "blind_spot"),
                "detail": f"{len(ix_alerts)} workbench alert(s) · {len(existing_ss)} existing search(es) · {len(connected_stypes)} sourcetype(s)",
            })

        return {
            "app_name": env["app_name"],
            "sources": input_nodes,
            "sourcetypes": sourcetype_nodes,
            "indexes": index_nodes,
            "edges": edges,
            "total_nodes": len(input_nodes) + len(sourcetype_nodes) + len(index_nodes),
        }

    def build_24h_schedule(self) -> Dict[str, Any]:
        """
        Computes a 24-hour firing schedule across all alerts, plus 5-minute
        intra-hour load distribution and collision diagnostics.
        """
        hourly_totals = [0] * 24
        minute_slot_totals = [0] * 60
        alert_schedules = []

        for a in self.alerts.values():
            cron = a.get("cron_schedule") or "*/5 * * * *"
            parsed = parse_cron_to_24h_slots(cron)
            if a.get("selected", True):
                for h in range(24):
                    hourly_totals[h] += parsed["hourly_runs"][h]
                for m in parsed["minute_offsets"]:
                    minute_slot_totals[m] += 1

            alert_schedules.append({
                "id": a["id"],
                "title": a["title"],
                "severity": a["severity"],
                "index": a["index"],
                "sourcetype": a["sourcetype"],
                "selected": a.get("selected", True),
                "cron_schedule": cron,
                "earliest_time": a.get("earliest_time", "-5m"),
                "frequency_label": parsed["frequency_label"],
                "hourly_runs": parsed["hourly_runs"],
                "minute_offsets": parsed["minute_offsets"],
                "runs_per_day": parsed["runs_per_day"],
            })

        peak_minute = max(range(60), key=lambda m: minute_slot_totals[m]) if any(minute_slot_totals) else 0
        collision_warning = minute_slot_totals[0] >= 3 and sum(minute_slot_totals[1:]) == 0

        return {
            "hourly_totals": hourly_totals,
            "minute_slot_totals": minute_slot_totals,
            "peak_minute": peak_minute,
            "peak_concurrent_searches": minute_slot_totals[peak_minute],
            "collision_warning": collision_warning,
            "alerts": alert_schedules,
        }

    def auto_stagger_schedules(self) -> List[Dict[str, Any]]:
        """
        Splunk Best Practice: Automatically staggers cron minute offsets across selected alerts
        so scheduled searches do not all collide at :00/:05/:10 on the Search Head.
        """
        for idx, a in enumerate(self.alerts.values()):
            cron = (a.get("cron_schedule") or "*/5 * * * *").strip()
            parts = cron.split()
            if len(parts) < 5:
                parts = ["*/5", "*", "*", "*", "*"]
            m_field = parts[0]
            if m_field.startswith("*/") or re.match(r"^\d+-\d+/\d+$", m_field):
                step = int(m_field.split("/")[1])
                offset = idx % max(1, step)
                parts[0] = f"{offset}-59/{step}" if offset > 0 else f"*/{step}"
                a["cron_schedule"] = " ".join(parts)
            elif m_field == "0":
                offset = (idx * 3) % 58 + 1
                parts[0] = str(offset)
                a["cron_schedule"] = " ".join(parts)
        return list(self.alerts.values())

    def update_alert_schedule(
        self,
        alert_id: str,
        cron_schedule: Optional[str] = None,
        earliest_time: Optional[str] = None,
        toggle_hour: Optional[int] = None,
        minute_offset: Optional[int] = None,
    ) -> Optional[Dict[str, Any]]:
        if alert_id not in self.alerts:
            return None
        alert = self.alerts[alert_id]
        current_cron = (cron_schedule or alert.get("cron_schedule") or "*/5 * * * *").strip()
        parts = current_cron.split()
        if len(parts) < 5:
            parts = ["*/5", "*", "*", "*", "*"]

        if toggle_hour is not None and 0 <= toggle_hour <= 23:
            active_hours = set(_expand_cron_field(parts[1], 0, 23))
            if toggle_hour in active_hours and len(active_hours) > 1:
                active_hours.remove(toggle_hour)
            else:
                active_hours.add(toggle_hour)
            sorted_h = sorted(active_hours)
            if len(sorted_h) == 24:
                parts[1] = "*"
            else:
                parts[1] = ",".join(str(h) for h in sorted_h)

        if minute_offset is not None and 0 <= minute_offset <= 59:
            m_field = parts[0]
            if "/" in m_field:
                step = max(1, int(m_field.split("/")[1]))
                off = minute_offset % step
                parts[0] = f"{off}-59/{step}" if off > 0 else f"*/{step}"
            else:
                parts[0] = str(minute_offset)

        alert["cron_schedule"] = " ".join(parts)
        if earliest_time:
            alert["earliest_time"] = earliest_time.strip()
        self._save_current_workspace_snapshot()
        return alert

    def build_attack_surface_coverage(self) -> Dict[str, Any]:
        """
        Maps the full Attack Surface & MITRE ATT&CK catalog against the user's
        discovered Splunk indexes/sourcetypes and active workbench alerts.
        Used for the hand-held Guided Coverage Builder.
        """
        env = self.parse_environment_model()
        all_alerts = list(self.alerts.values())
        indexes_list = list(env["indexes"].keys()) or ["main"]
        sourcetypes_list = env["sourcetypes"] or ["linux:audit", "syslog"]

        def pick_surface_target(keywords: List[str]) -> Tuple[str, str]:
            for st, kv in env["inputs"].items():
                stype = kv.get("sourcetype", "")
                idx = kv.get("index", indexes_list[0])
                if any(k in stype.lower() or k in st.lower() for k in keywords):
                    return idx, (stype or sourcetypes_list[0])
            for stype in sourcetypes_list:
                if any(k in stype.lower() for k in keywords):
                    return indexes_list[0], stype
            return indexes_list[0], sourcetypes_list[0]

        surfaces_out = []
        total_techniques = 0
        covered_techniques = 0

        for surf in ATTACK_SURFACE_CATALOG:
            rec_idx, rec_stype = pick_surface_target(surf["preferred_keywords"])
            techs_out = []
            surf_alerts_count = 0

            for tech in surf["techniques"]:
                total_techniques += 1
                mid = tech["mitre_id"].split(".")[0].upper()
                matching_alerts = [
                    {
                        "id": a["id"],
                        "title": a["title"],
                        "severity": a["severity"],
                        "index": a["index"],
                        "sourcetype": a["sourcetype"],
                        "selected": a.get("selected", True),
                    }
                    for a in all_alerts
                    if mid in (a.get("mitre_id") or "").upper()
                    or tech["name"].lower() in (a.get("title") or "").lower()
                ]
                if matching_alerts:
                    covered_techniques += 1
                    surf_alerts_count += len(matching_alerts)

                techs_out.append({
                    "mitre_id": tech["mitre_id"],
                    "tactic": tech["tactic"],
                    "name": tech["name"],
                    "summary": tech["summary"],
                    "covered": len(matching_alerts) > 0,
                    "alerts": matching_alerts,
                    "recommended_index": rec_idx,
                    "recommended_sourcetype": rec_stype,
                })

            surfaces_out.append({
                "surface_id": surf["surface_id"],
                "surface_name": surf["surface_name"],
                "description": surf["description"],
                "mitre_tactics": surf["mitre_tactics"],
                "recommended_index": rec_idx,
                "recommended_sourcetype": rec_stype,
                "techniques": techs_out,
                "covered_count": sum(1 for t in techs_out if t["covered"]),
                "total_count": len(techs_out),
                "alert_count": surf_alerts_count,
            })

        coverage_pct = int(round((covered_techniques / max(1, total_techniques)) * 100))
        return {
            "coverage_pct": coverage_pct,
            "covered_techniques": covered_techniques,
            "total_techniques": total_techniques,
            "available_indexes": indexes_list,
            "available_sourcetypes": sourcetypes_list,
            "surfaces": surfaces_out,
        }

    def import_existing_savedsearches(self) -> List[Dict[str, Any]]:
        """Expose existing Splunk alerts as editable workbench cards without regenerating them."""
        env = self.parse_environment_model()
        imported = []
        for title, values in env["savedsearches"].items():
            search = values.get("search", "")
            index_match = re.search(r'index\s*=\s*"?([a-zA-Z0-9_-]+)"?', search)
            stype_match = re.search(r'sourcetype\s*=\s*"?([a-zA-Z0-9_:.-]+)"?', search)
            mitre_match = re.search(r"\b(T\d{4}(?:\.\d{3})?)\b", f"{title} {search}", re.IGNORECASE)
            card = self.upsert_alert({
                "title": title,
                "stanza_name": title,
                "severity": values.get("alert.severity", values.get("severity", "medium")),
                "priority": "P2",
                "status": "enabled" if values.get("disabled", "0") != "1" else "draft",
                "coverage_layer": "existing",
                "confidence": "medium",
                "expected_noise": "unknown",
                "relevance_basis": f"Imported from {values.get('_source_file', 'savedsearches.conf')} for review and modification.",
                "mitre_id": mitre_match.group(1).upper() if mitre_match else "T0000",
                "mitre_tactic": "Unmapped - AI review required",
                "attack_surface": "Existing SOC Detection",
                "index": index_match.group(1) if index_match else next(iter(env["indexes"].keys()), "main"),
                "sourcetype": stype_match.group(1) if stype_match else (env["sourcetypes"][0] if env["sourcetypes"] else "syslog"),
                "description": values.get("description", "Existing Splunk saved search imported for review."),
                "origin": "imported_savedsearch",
                "spl": search,
                "cron_schedule": values.get("cron_schedule", "*/5 * * * *"),
                "earliest_time": values.get("dispatch.earliest_time", "-10m@m"),
                "latest_time": values.get("dispatch.latest_time", "-5m@m"),
                "suppress_enabled": values.get("alert.suppress", "0") in ("1", "true"),
                "suppress_period": values.get("alert.suppress.period", "60m"),
                "playbook_steps": "",
            })
            imported.append(card)
        return imported

    # Alert management with Undo support and analyst playbooks by default
    def upsert_alert(self, alert_spec: Dict[str, Any]) -> Dict[str, Any]:
        env = self.parse_environment_model()
        default_idx = next(iter(env["indexes"].keys()), "main")
        default_stype = env["sourcetypes"][0] if env["sourcetypes"] else "syslog"
        default_lookup = next(iter(env["lookups_files"].keys()), "host.csv")

        alert_id = alert_spec.get("id")
        if not alert_id:
            title_norm = (alert_spec.get("title") or "").strip().lower()
            stanza_norm = (alert_spec.get("stanza_name") or "").strip().lower()
            spl_norm = re.sub(r"\s+", " ", (alert_spec.get("spl") or "").strip().lower())
            for eid, existing in self.alerts.items():
                existing_spl_norm = re.sub(r"\s+", " ", (existing.get("spl") or "").strip().lower())
                if (title_norm and existing.get("title", "").lower() == title_norm) or (
                    stanza_norm and existing.get("stanza_name", "").lower() == stanza_norm
                ) or (
                    spl_norm and existing_spl_norm == spl_norm
                ):
                    alert_id = eid
                    break

        if not alert_id:
            alert_id = f"alert_{uuid.uuid4().hex[:8]}"

        existing = self.alerts.get(alert_id, {})
        title = alert_spec.get("title") or existing.get("title") or "Untitled Splunk Detection"
        mitre_id = alert_spec.get("mitre_id") or existing.get("mitre_id") or "T1078"
        mitre_tactic = alert_spec.get("mitre_tactic") or existing.get("mitre_tactic") or "Initial Access"
        attack_surface = alert_spec.get("attack_surface") or existing.get("attack_surface") or "Authentication & Identity"
        stanza_default = re.sub(r"[^a-zA-Z0-9_.]", "_", f"{title}_Corre_{mitre_id}")
        stanza_default = re.sub(r"_+", "_", stanza_default).strip("_")

        merged = {
            "id": alert_id,
            "selected": alert_spec.get("selected", existing.get("selected", True)),
            "title": title,
            "stanza_name": alert_spec.get("stanza_name") or existing.get("stanza_name") or stanza_default,
            "severity": (alert_spec.get("severity") or existing.get("severity") or "high").lower(),
            "attack_surface": attack_surface,
            "mitre_id": mitre_id,
            "mitre_tactic": mitre_tactic,
            "index": alert_spec.get("index") or existing.get("index") or default_idx,
            "sourcetype": alert_spec.get("sourcetype") or existing.get("sourcetype") or default_stype,
            "description": alert_spec.get("description") or existing.get("description") or "",
            "gap_rationale": alert_spec.get("gap_rationale") or existing.get("gap_rationale") or "",
            "origin": alert_spec.get("origin") or existing.get("origin") or "gap_analysis",
            "status": alert_spec.get("status") or existing.get("status") or "draft",
            "priority": alert_spec.get("priority") or existing.get("priority") or "P2",
            "coverage_layer": alert_spec.get("coverage_layer") or existing.get("coverage_layer") or "environment",
            "confidence": alert_spec.get("confidence") or existing.get("confidence") or "medium",
            "expected_noise": alert_spec.get("expected_noise") or existing.get("expected_noise") or "medium",
            "relevance_basis": alert_spec.get("relevance_basis") or existing.get("relevance_basis") or "",
            "tuning_guidance": alert_spec.get("tuning_guidance") or existing.get("tuning_guidance") or "",
            "spl": alert_spec.get("spl") or existing.get("spl") or "",
            "cron_schedule": alert_spec.get("cron_schedule") or existing.get("cron_schedule") or "*/5 * * * *",
            # A delayed, overlapping window tolerates normal ingestion latency.
            "earliest_time": alert_spec.get("earliest_time") or existing.get("earliest_time") or "-10m@m",
            "latest_time": alert_spec.get("latest_time") or existing.get("latest_time") or "-5m@m",
            "suppress_enabled": alert_spec.get("suppress_enabled", existing.get("suppress_enabled", True)),
            "suppress_period": alert_spec.get("suppress_period") or existing.get("suppress_period") or "60m",
            "suppress_fields": alert_spec.get("suppress_fields") or existing.get("suppress_fields") or "host,user,src_ip",
            "correlation_enabled": alert_spec.get("correlation_enabled", existing.get("correlation_enabled", False)),
            "correlation_type": alert_spec.get("correlation_type") or existing.get("correlation_type") or "stats_threshold",
            "correlation_threshold": alert_spec.get("correlation_threshold") or existing.get("correlation_threshold") or "count >= 1",
            "correlation_window": alert_spec.get("correlation_window") or existing.get("correlation_window") or "5m",
            "use_normalization_macro": alert_spec.get(
                "use_normalization_macro",
                existing.get("use_normalization_macro", env["has_linux_norm"] or bool(env["normalization_macros"])),
            ),
            "use_write_alert_db": alert_spec.get(
                "use_write_alert_db",
                existing.get("use_write_alert_db", env["has_write_alert_db"]),
            ),
            "lookup_file": alert_spec.get("lookup_file") or existing.get("lookup_file") or default_lookup,
            "lookup_match_field": alert_spec.get("lookup_match_field") or existing.get("lookup_match_field") or "ip AS src_ip OUTPUT hostname",
            "custom_lookup_csv": alert_spec.get("custom_lookup_csv") or existing.get("custom_lookup_csv") or "",
            "playbook_steps": (
                alert_spec.get("playbook_steps")
                if "playbook_steps" in alert_spec
                else (existing.get("playbook_steps") or DEFAULT_PLAYBOOK_STEPS)
            ),
            "sample_trigger_log": alert_spec.get("sample_trigger_log") or existing.get("sample_trigger_log") or "",
            "required_props_stanza": alert_spec.get("required_props_stanza") or existing.get("required_props_stanza") or "",
        }
        self.alerts[alert_id] = merged
        return merged

    def delete_alert(self, alert_id: str) -> Optional[Dict[str, Any]]:
        if alert_id in self.alerts:
            removed = self.alerts.pop(alert_id)
            self.deleted_alerts_stack.append(removed)
            return removed
        return None

    def undo_delete_alert(self) -> Optional[Dict[str, Any]]:
        if self.deleted_alerts_stack:
            restored = self.deleted_alerts_stack.pop()
            self.alerts[restored["id"]] = restored
            return restored
        return None
