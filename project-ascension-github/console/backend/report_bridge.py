"""Live Console | Recorded-Session-to-Report Bridge.

Turns a `SessionRecorder` transcript directly into a Project ASCENSION report
by reusing the *existing* `modules.ai_engine.AIEngine.generate_report()` and
`modules.reporting.save_report()` pipeline — the same code path the main
Streamlit Analyst Workbench uses. This is the "synergy" between the live
terminal and the report generator: a session recorded here appears in the
same SQLite database, Director Dashboard ROI metrics, and export formats as
any other finding, with no separate reporting logic to keep in sync.

It also mirrors session activity into the shared live-feed bridge
(`modules.bridge`) so the existing Live Ops tab reflects Live Console
activity in real time, and vice versa.
"""

import re
from typing import Any, Dict, List, Optional

from modules import bridge, reporting
from modules.config import Config
from modules.logger import get_logger

logger = get_logger("ascension.console.report_bridge")

# Recognized pentest tool invocations, used only to synthesize a human-readable
# finding title from a raw command transcript. Does not affect what is executed.
_TOOL_KEYWORDS = {
    "nmap": "Network/Service Enumeration (Nmap)",
    "masscan": "Network/Service Enumeration (Masscan)",
    "sqlmap": "SQL Injection Testing (sqlmap)",
    "hydra": "Credential Brute Force (Hydra)",
    "medusa": "Credential Brute Force (Medusa)",
    "john": "Password Cracking (John the Ripper)",
    "hashcat": "Password Cracking (Hashcat)",
    "msfconsole": "Exploitation (Metasploit Framework)",
    "metasploit": "Exploitation (Metasploit Framework)",
    "nikto": "Web Server Scanning (Nikto)",
    "gobuster": "Directory/Content Discovery (Gobuster)",
    "ffuf": "Directory/Content Discovery (ffuf)",
    "wpscan": "CMS Scanning (WPScan)",
    "crackmapexec": "Lateral Movement Enumeration (CrackMapExec)",
    "netexec": "Lateral Movement Enumeration (NetExec)",
    "impacket": "Windows Protocol Exploitation (Impacket)",
    "bloodhound": "Active Directory Attack Path Analysis (BloodHound)",
    "mimikatz": "Credential Access (Mimikatz)",
    "responder": "Network Credential Capture (Responder)",
    "burpsuite": "Web Application Testing (Burp Suite)",
    "zaproxy": "Web Application Testing (OWASP ZAP)",
    "enum4linux": "SMB/Active Directory Enumeration (enum4linux)",
    "smbclient": "SMB Enumeration",
    "ssh": "Remote Access Activity (SSH)",
    "curl": "HTTP/API Interaction",
    "wget": "File Retrieval Activity",
}


def summarize_session_title(transcript: str) -> str:
    """Derives a human-readable finding title from a recorded command transcript.

    Scans the transcript for recognized pentest tool invocations and returns
    a title naming the most frequently used tool/technique; falls back to a
    generic title when no recognized tool is present.

    Args:
        transcript: The raw recorded command transcript text.

    Returns:
        str: A concise, human-readable finding title.
    """
    lowered = transcript.lower()
    counts: Dict[str, int] = {}
    for keyword, label in _TOOL_KEYWORDS.items():
        occurrences = len(re.findall(rf"\b{re.escape(keyword)}\b", lowered))
        if occurrences:
            counts[label] = counts.get(label, 0) + occurrences

    if not counts:
        return "Live Terminal Session Analysis"

    top_labels = sorted(counts.items(), key=lambda item: item[1], reverse=True)
    if len(top_labels) == 1:
        return top_labels[0][0]
    primary = top_labels[0][0]
    secondary_count = len(top_labels) - 1
    return f"{primary} (+{secondary_count} other technique{'s' if secondary_count != 1 else ''})"


def generate_report_from_session(
    ai_engine: Any,
    transcript: str,
    program: str,
    contract: str,
    severity: str = "Medium",
    host: str = "",
    finding_title: Optional[str] = None,
    user_notes: str = "",
) -> Dict[str, Any]:
    """Generates and persists a report from a recorded Live Console session.

    Args:
        ai_engine: The shared `AIEngine` instance (same one used by the
            Streamlit app) used to generate the report content.
        transcript: The recorded command transcript from `SessionRecorder.get_transcript()`.
        program: Engagement program name.
        contract: Engagement contract identifier.
        severity: Severity level to file the finding under.
        host: Optional target host/system context.
        finding_title: Optional explicit finding title; auto-derived from the
            transcript when omitted.
        user_notes: Optional additional operator notes to prepend to the transcript.

    Returns:
        Dict[str, Any]: `{"success": bool, "finding": str, "content": str,
            "error": Optional[str], "saved": bool}`.
    """
    if not transcript.strip():
        return {
            "success": False,
            "error": "No recorded commands to generate a report from. Start recording, "
            "run some commands, then stop recording before generating a report.",
        }

    title = finding_title or summarize_session_title(transcript)
    combined_notes = (
        f"{user_notes.strip()}\n\n" if user_notes.strip() else ""
    ) + (
        "The following is a verbatim transcript of commands executed and their output "
        "during a live, operator-driven terminal session. Use it as direct evidence of "
        "the testing activity performed; do not assume additional steps were taken beyond "
        f"what is shown.\n\n{transcript[:18000]}"
    )

    bridge.add_event(
        "Report Generation Started",
        f"Generating report for: {title}",
        "PENDING",
        source="LiveConsole",
    )

    try:
        result = ai_engine.generate_report(
            finding=title,
            severity=severity,
            user_notes=combined_notes,
            program=program,
            contract=contract,
            host=host,
        )
    except Exception as exc:
        logger.error(f"Live Console report generation failed: {exc}")
        bridge.add_event(
            "Report Generation Failed", f"{title}: {exc}", "BLOCKED", source="LiveConsole"
        )
        return {"success": False, "error": str(exc), "finding": title}

    content = str(result)
    success = bool(getattr(result, "success", bool(content)))
    error = getattr(result, "error", None)

    saved = False
    if success and content:
        saved = reporting.save_report(
            program=program,
            contract=contract,
            finding=title,
            severity=severity,
            content=content,
            host=host,
            review_status="AI Draft — Analyst Review Required",
        )

    bridge.add_event(
        "Report Generated" if saved else "Report Generation Incomplete",
        title,
        "DETECTED" if saved else "PENDING",
        source="LiveConsole",
    )

    return {
        "success": success,
        "saved": saved,
        "finding": title,
        "content": content,
        "error": error,
        "program": program,
        "contract": contract,
        "severity": severity,
    }


def recorded_commands_summary(commands: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Builds a small summary of a recorded command list for the UI.

    Args:
        commands: Serialized command executions (see `CommandExecution.to_dict`).

    Returns:
        Dict[str, Any]: Counts of successful/failed commands and total duration.
    """
    total_duration = sum(float(c.get("duration_seconds", 0) or 0) for c in commands)
    failed = sum(1 for c in commands if c.get("status") in ("failed", "timeout"))
    return {
        "command_count": len(commands),
        "failed_count": failed,
        "total_duration_seconds": round(total_duration, 2),
        "manual_hours_baseline": Config.MANUAL_HOURS_PER_REPORT,
    }
