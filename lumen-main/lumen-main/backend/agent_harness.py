import json
import math
import os
import re
import time
import urllib.error
import urllib.request
import uuid
from collections import Counter, defaultdict
from typing import Any, Callable, Dict, List, Optional

from backend.config_parser import ATTACK_SURFACE_CATALOG, ContextStore


# Strict Air-Gapped / Offline Guardrail: ONLY these 5 local tools may ever be called.
STRICT_ALLOWED_TOOLS = {
    "list_context_nodes",
    "read_context_file",
    "search_context_regex",
    "upsert_alert_card",
    "request_clarification_or_sample_log",
}

DEFAULT_PLAYBOOK_STEPS = (
    "1. Verify whether the activity matches an authorized request, maintenance window, or expected administrator action. "
    "If authorized, document the evidence and close or mitigate the alert according to local procedure. "
    "2. If unauthorized or unclear, review the associated raw events and nearby authentication, process, service, "
    "configuration, and network activity. Record the affected user, host, source, destination, time, and relevant findings. "
    "3. Scope for the same behavior across related accounts and assets, and preserve supporting logs or command output. "
    "4. If suspicious activity remains, escalate as a potential security incident and follow the program's containment, "
    "reporting, and evidence-handling procedures."
)

AGENT_TOOLS_SCHEMA = [
    {
        "type": "function",
        "function": {
            "name": "list_context_nodes",
            "description": "Lists all ingested Splunk configuration files, lookups, ICDs, threat intel, and sample log nodes in the local workspace.",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_context_file",
            "description": "Reads lines from an ingested local context file by path or name.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "File name or relative path of the ingested node"},
                    "offset": {"type": "integer", "description": "1-based starting line number", "default": 1},
                    "limit": {"type": "integer", "description": "Max lines to read", "default": 120},
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_context_regex",
            "description": "Searches across all ingested local Splunk configs, lookups, and logs using a regular expression.",
            "parameters": {
                "type": "object",
                "properties": {
                    "pattern": {"type": "string", "description": "Regular expression pattern to search for"}
                },
                "required": ["pattern"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "upsert_alert_card",
            "description": "Creates or updates an interactive Splunk Alert Card in the Alerts workbench pane.",
            "parameters": {
                "type": "object",
                "properties": {
                    "alert_spec": {
                        "type": "object",
                        "description": "Full or partial alert specification including id/title, status, priority, coverage_layer, confidence, relevance_basis, severity, MITRE mapping, explicit index/sourcetype, SPL, schedule, threshold, suppression, a default analyst playbook, sample log, and required props stanza.",
                    }
                },
                "required": ["alert_spec"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "request_clarification_or_sample_log",
            "description": "Asks the user beginner-friendly SOC clarifying questions or requests a sample raw log line when field extractions or specifics are missing.",
            "parameters": {
                "type": "object",
                "properties": {
                    "question": {
                        "type": "string",
                        "description": "Clear, structured question for a user new to Splunk/SOC.",
                    },
                    "missing_fields": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "List of missing parameters, log fields, or config files.",
                    },
                },
                "required": ["question", "missing_fields"],
            },
        },
    },
]


class AgentHarness:
    """
    LM AI agent harness. Local context is sent to one configured LM agent;
    credentials remain server-side and are never returned to the browser.
    """

    def __init__(self, store: ContextStore) -> None:
        self.store = store
        self.api_key: str = ""
        self.api_base: str = "https://api.ai.us.lmco.com/api/v1"
        self.agent_id: str = "2f715717-3eba-4f20-895b-2a98784628da"
        self.organization: str = ""
        self.max_parallel_agents: int = 6
        self.usage: Dict[str, Any] = {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "requests": 0,
            "estimated_cost_usd": 0.0,
            "actual_cost_usd": 0.0,
            "cost_usd": 0.0,
            "cost_source": "estimate",
            "input_usd_per_million": float(os.environ.get("LM_AI_INPUT_USD_PER_MILLION", "2.50")),
            "output_usd_per_million": float(os.environ.get("LM_AI_OUTPUT_USD_PER_MILLION", "10.00")),
        }
        self.debug_events: List[Dict[str, Any]] = []
        self.debug_exchange: Dict[str, Any] = {}
        self.debug_exchanges: Dict[str, Dict[str, Any]] = {}
        self.debug_active: bool = False
        self.active_debug_requests: set[str] = set()
        self.context_memories: Dict[str, Dict[str, Any]] = {}
        self.rag_banks: Dict[str, Dict[str, Any]] = {}
        self.index_reviews: Dict[str, Dict[str, Any]] = {}

    def _debug_event(self, event_type: str, title: str, detail: str = "", data: Optional[Dict[str, Any]] = None) -> None:
        self.debug_events.append({
            "id": f"debug_{uuid.uuid4().hex[:10]}",
            "timestamp": time.time(),
            "type": event_type,
            "title": title,
            "detail": detail,
            "data": data or {},
        })
        self.debug_events = self.debug_events[-120:]

    def get_debug_state(self) -> Dict[str, Any]:
        return {
            "active": self.debug_active,
            "events": self.debug_events,
            "exchange": self.debug_exchange,
            "exchange_count": len(self.debug_exchanges),
            "usage": self.usage,
        }

    def clear_debug_state(self) -> None:
        self.debug_events = []
        self.debug_exchange = {}
        self.debug_exchanges = {}

    def _finish_debug_request(self, request_id: str) -> None:
        self.active_debug_requests.discard(request_id)
        self.debug_active = bool(self.active_debug_requests)

    def get_context_memory_state(self) -> Dict[str, Any]:
        memory = self.context_memories.get(self.store.current_workspace_id) or {}
        if memory and memory.get("signature") != self._context_signature():
            memory = {}
        return {
            "ready": bool(memory),
            "selected_node_ids": memory.get("selected_node_ids", []),
            "catalog_count": memory.get("catalog_count", len(self.store.nodes)),
            "environment_summary": memory.get("environment_summary", ""),
            "detection_domains": memory.get("detection_domains", []),
            "missing_evidence": memory.get("missing_evidence", []),
            "rag_stats": memory.get("rag_stats", {}),
        }

    def review_index_relevance(self) -> Dict[str, Any]:
        """Classify parsed indexes before the user builds a detection plan."""
        env = self.store.parse_environment_model()
        inventory = env.get("index_inventory", [])
        cache_key = f"{self.store.current_workspace_id}:{self._context_signature()}"
        cached = self.index_reviews.get(cache_key)
        if cached:
            return {**cached, "cached": True}
        fallback = [
            {
                **item,
                "relevant": bool(item.get("default_relevant")),
                "category": "splunk_internal" if item.get("is_internal") else "program_telemetry",
                "reason": (
                    "Active Splunk internal telemetry; include only for platform-health detections."
                    if item.get("is_internal") and item.get("active_input_count")
                    else "Active program telemetry."
                    if item.get("active_input_count")
                    else "No active input or existing saved-search evidence was found."
                ),
            }
            for item in inventory
        ]
        if not inventory or not (self.api_key and self.agent_id and self.organization):
            response = {"indexes": fallback, "reviewed_by_ai": False}
            self.index_reviews[cache_key] = response
            return response

        schema = {
            "type": "object",
            "properties": {
                "indexes": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": {"type": "string"},
                            "relevant": {"type": "boolean"},
                            "category": {"type": "string"},
                            "reason": {"type": "string"},
                        },
                        "required": ["name", "relevant", "category", "reason"],
                    },
                },
                "summary": {"type": "string"},
            },
            "required": ["indexes", "summary"],
        }
        prompt = (
            "Review this parsed Splunk index inventory for a detection-engineering gap analysis. Mark an index relevant "
            "when it contains security, identity, endpoint, network, application, audit, or useful platform-health "
            "telemetry. Usually exclude inactive indexes, wildcard selectors, volume/config stanzas, deployment-client "
            "bookkeeping, metrics rollups, fishbucket/history, and other Splunk implementation stores unless the evidence "
            "shows a concrete detection use. Keep _audit or _internal only when platform/security monitoring is justified. "
            "Do not infer that every indexes.conf stanza has searchable events. Return one verdict per supplied name.\n\n"
            f"Inventory:\n{json.dumps(inventory)}"
        )
        try:
            result = self._run_lm_agent_completion(prompt, schema, timeout_seconds=180)
        except Exception as exc:
            self._debug_event("warning", "AI index review unavailable", str(exc))
            response = {"indexes": fallback, "reviewed_by_ai": False}
            self.index_reviews[cache_key] = response
            return response

        verdicts = {
            str(item.get("name")): item
            for item in (result.get("indexes") or [])
            if isinstance(item, dict) and item.get("name")
        }
        reviewed = []
        always_excluded = {
            "_configtracker", "_dsappevent", "_dsclient", "_dsphonehome",
            "_introspection", "_metrics", "_metrics_rollup", "_telemetry",
            "_thefishbucket", "history",
        }
        for item in fallback:
            verdict = verdicts.get(item["name"], {})
            relevant = bool(verdict.get("relevant", item["relevant"]))
            if item["name"].lower() in always_excluded:
                relevant = False
            reviewed.append({
                **item,
                "relevant": relevant,
                "category": str(verdict.get("category") or item["category"]),
                "reason": str(verdict.get("reason") or item["reason"]),
            })
        response = {
            "indexes": reviewed,
            "reviewed_by_ai": True,
            "summary": str(result.get("summary") or ""),
            "usage": self.usage,
        }
        self.index_reviews[cache_key] = response
        return response

    def configure(
        self,
        api_key: Optional[str] = None,
        api_base: Optional[str] = None,
        agent_id: Optional[str] = None,
        organization: Optional[str] = None,
        max_parallel_agents: Optional[int] = None,
    ) -> Dict[str, Any]:
        # An omitted token means "keep the configured secret".
        if api_key is not None and api_key.strip() and "..." not in api_key:
            self.api_key = api_key.strip()
        if api_base and api_base.strip():
            self.api_base = api_base.strip().rstrip("/")
        if agent_id is not None and agent_id.strip():
            self.agent_id = agent_id.strip()
        if organization is not None and organization.strip():
            self.organization = organization.strip()
        if max_parallel_agents is not None:
            self.max_parallel_agents = max(1, min(12, int(max_parallel_agents)))
        self._debug_event(
            "configuration",
            "LM AI connection configured",
            f"Agent {self.agent_id[:8]}... / organization {self.organization}",
            {"api_base": self.api_base, "token": "[REDACTED]"},
        )
        return {
            "configured": bool(self.api_key and self.agent_id and self.organization),
            "masked_key": (self.api_key[:6] + "..." + self.api_key[-4:]) if len(self.api_key) > 10 else ("***" if self.api_key else ""),
            "api_base": self.api_base,
            "agent_id": self.agent_id,
            "organization": self.organization,
            "max_parallel_agents": self.max_parallel_agents,
            "usage": self.usage,
            "offline_guardrails": "LOCAL_CONTEXT_TOOLS_ONLY",
            "allowed_tools": sorted(list(STRICT_ALLOWED_TOOLS)),
        }

    # =========================================================================
    # Strict Local Tool Implementations (Guardrail Enforced)
    # =========================================================================
    def execute_tool(self, tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if tool_name not in STRICT_ALLOWED_TOOLS:
            return {
                "error": f"SECURITY GUARDRAIL BLOCKED: Tool '{tool_name}' is prohibited. External/online tools are strictly disabled.",
                "blocked": True,
            }

        if tool_name == "list_context_nodes":
            return self._tool_list_context_nodes()
        elif tool_name == "read_context_file":
            return self._tool_read_context_file(
                path=str(args.get("path", "")),
                offset=int(args.get("offset", 1)),
                limit=int(args.get("limit", 120)),
            )
        elif tool_name == "search_context_regex":
            return self._tool_search_context_regex(pattern=str(args.get("pattern", "")))
        elif tool_name == "upsert_alert_card":
            spec = args.get("alert_spec", args)
            return self._tool_upsert_alert_card(spec)
        elif tool_name == "request_clarification_or_sample_log":
            return self._tool_request_clarification(
                question=str(args.get("question", "")),
                missing_fields=list(args.get("missing_fields", [])),
            )
        return {"error": "Unknown tool"}

    def _tool_list_context_nodes(self) -> Dict[str, Any]:
        nodes = self.store.list_public_nodes()
        return {
            "count": len(nodes),
            "nodes": [
                {
                    "id": n["id"],
                    "name": n["name"],
                    "path": n["path"],
                    "category": n["category"],
                    "subkind": n["subkind"],
                    "summary": n["summary"],
                    "lines": n["lines"],
                }
                for n in nodes
            ],
        }

    def _tool_read_context_file(self, path: str, offset: int = 1, limit: int = 120) -> Dict[str, Any]:
        target = path.strip().replace("\\", "/").lower()
        matched_node = None
        for n in self.store.nodes.values():
            if n["path"].lower() == target or n["name"].lower() == target or n["path"].lower().endswith(target):
                matched_node = n
                break
        if not matched_node:
            return {"error": f"Context file '{path}' not found in local workspace nodes."}

        lines = matched_node["content"].splitlines()
        start = max(0, offset - 1)
        end = min(len(lines), start + max(1, limit))
        numbered = [f"{idx + 1}: {lines[idx]}" for idx in range(start, end)]
        return {
            "name": matched_node["name"],
            "path": matched_node["path"],
            "total_lines": len(lines),
            "offset": start + 1,
            "limit": limit,
            "content": "\n".join(numbered),
        }

    def _tool_search_context_regex(self, pattern: str) -> Dict[str, Any]:
        try:
            rx = re.compile(pattern, re.IGNORECASE)
        except re.error as e:
            return {"error": f"Invalid regex pattern: {e}"}

        matches = []
        for n in self.store.nodes.values():
            for idx, line in enumerate(n["content"].splitlines()):
                if rx.search(line):
                    matches.append({
                        "file": n["path"],
                        "line": idx + 1,
                        "snippet": line.strip()[:220],
                    })
                    if len(matches) >= 60:
                        break
            if len(matches) >= 60:
                break
        return {"pattern": pattern, "match_count": len(matches), "matches": matches}

    def _tool_upsert_alert_card(self, alert_spec: Dict[str, Any]) -> Dict[str, Any]:
        card = self.store.upsert_alert(alert_spec)
        return {
            "status": "upserted",
            "alert_id": card["id"],
            "title": card["title"],
            "stanza_name": card["stanza_name"],
            "index": card["index"],
            "sourcetype": card["sourcetype"],
        }

    def _tool_request_clarification(self, question: str, missing_fields: List[str]) -> Dict[str, Any]:
        return {
            "status": "clarification_requested",
            "question": question,
            "missing_fields": missing_fields,
        }

    # =========================================================================
    # SPL Helper: Format SPL according to the environment's conventions
    # =========================================================================
    def _build_env_aware_spl(
        self,
        env: Dict[str, Any],
        index: str,
        sourcetype: str,
        core_filter_and_stats: str,
        title: str,
        mitre_tactic: str,
        severity: str,
        user_field: str = "user",
        src_ip_field: str = "src_ip",
        use_norm: Optional[bool] = None,
        use_write_db: Optional[bool] = None,
        lookup_file: Optional[str] = None,
    ) -> str:
        has_linux_norm = env.get("has_linux_norm", False)
        has_write_db = env.get("has_write_alert_db", False)
        lookups = env.get("lookups_files", {})

        norm_prefix = ""
        if (use_norm is True or (use_norm is None and has_linux_norm)) and has_linux_norm and (
            "linux" in sourcetype.lower() or "syslog" in sourcetype.lower() or "audit" in sourcetype.lower()
        ):
            norm_prefix = "| `linux_log_normalization` "

        lookup_stage = ""
        chosen_lookup = lookup_file or ("host.csv" if "host.csv" in lookups else next(iter(lookups.keys()), ""))
        if chosen_lookup and chosen_lookup in lookups:
            headers = [h.lower() for h in lookups[chosen_lookup].get("headers", [])]
            if "ip" in headers and "hostname" in headers:
                lookup_stage = f" | lookup {chosen_lookup} ip AS {src_ip_field} OUTPUT hostname AS asset_hostname"

        output_suffix = ""
        if (use_write_db is True or (use_write_db is None and has_write_db)) and has_write_db:
            output_suffix = f' | `write_alert_db("{title}", "{mitre_tactic}", "{severity}", {user_field}, {src_ip_field})`'
        else:
            output_suffix = (
                f' | eval alert_title="{title}", mitre_tactic="{mitre_tactic}", severity="{severity}"'
                f" | table _time, host, {user_field}, {src_ip_field}, alert_title, mitre_tactic, severity, count"
            )

        base = f'index="{index}" sourcetype="{sourcetype}" {norm_prefix}{core_filter_and_stats}{lookup_stage}{output_suffix}'
        return re.sub(r"\s+", " ", base).strip()

    def _build_baseline_proposal(self, surface_id: str, mitre_id: str) -> Dict[str, Any]:
        """Build a broad, environment-aware baseline detection for the guided builder."""
        env = self.store.parse_environment_model()
        surface = next((s for s in ATTACK_SURFACE_CATALOG if s["surface_id"] == surface_id), None)
        if not surface:
            raise ValueError(f"Unknown attack surface: {surface_id}")
        technique = next((t for t in surface["techniques"] if t["mitre_id"] == mitre_id), None)
        if not technique:
            raise ValueError(f"Unknown MITRE technique for this surface: {mitre_id}")

        indexes = list(env["indexes"].keys()) or ["main"]
        sourcetypes = env["sourcetypes"] or ["syslog"]
        index, sourcetype = indexes[0], sourcetypes[0]
        for stanza, values in env["inputs"].items():
            candidate = values.get("sourcetype", "")
            if any(k in candidate.lower() or k in stanza.lower() for k in surface["preferred_keywords"]):
                index = values.get("index", index)
                sourcetype = candidate or sourcetype
                break
        else:
            sourcetype = next(
                (s for s in sourcetypes if any(k in s.lower() for k in surface["preferred_keywords"])),
                sourcetype,
            )

        filters = {
            "T1110": '("failed password" OR "authentication failure" OR "login failed" OR EventCode=4625 OR action=failure OR res=failed) | eval user=coalesce(user, acct, Account_Name, "unknown"), src_ip=coalesce(src_ip, src, addr, IpAddress, host) | stats count, dc(host) as targets by user, src_ip | where count >= 5',
            "T1078": '("accepted password" OR "session opened" OR EventCode=4624 OR action=success OR res=success) | eval user=coalesce(user, acct, Account_Name, "unknown"), src_ip=coalesce(src_ip, src, addr, IpAddress, host) | search user IN ("root","admin","administrator","system","svc_*") | stats count, values(host) as targets by user, src_ip',
            "T1136": '("useradd" OR "add_user" OR "account created" OR EventCode=4720 OR EventCode=4722 OR EventCode=4726) | eval user=coalesce(TargetUserName, user, acct, "unknown"), src_ip=coalesce(src_ip, src, addr, host) | stats count, values(action) as actions by host, user, src_ip',
            "T1098": '("usermod" OR "groupadd" OR "wheel" OR "domain admins" OR EventCode=4728 OR EventCode=4732 OR EventCode=4756) | eval user=coalesce(TargetUserName, MemberName, user, acct, "unknown"), src_ip=coalesce(src_ip, src, addr, host) | stats count, values(GroupName) as groups by host, user, src_ip',
            "T1548.003": '("sudo" OR "su:" OR "visudo" OR "/etc/sudoers" OR EventCode=4672) | eval user=coalesce(user, acct, SubjectUserName, "unknown"), src_ip=coalesce(src_ip, src, addr, host) | stats count, values(command) as commands by host, user, src_ip',
            "T1059": '("powershell" OR "pwsh" OR "cmd.exe" OR "/bin/bash" OR "/bin/sh" OR "python -c" OR "perl -e" OR "-enc") | eval user=coalesce(user, acct, SubjectUserName, "unknown"), src_ip=coalesce(src_ip, src, addr, host) | stats count, values(process_name) as processes by host, user, src_ip',
            "T1053": '("/etc/cron" OR "/var/spool/cron" OR "crontab" OR "schtasks" OR EventCode=4698) | eval user=coalesce(user, acct, SubjectUserName, "unknown"), src_ip=coalesce(src_ip, src, addr, host) | stats count, values(name) as targets by host, user, src_ip',
            "T1543": '("systemctl enable" OR "/etc/systemd/system" OR "service installed" OR EventCode=7045 OR EventCode=4697) | eval user=coalesce(user, acct, SubjectUserName, "unknown"), src_ip=coalesce(src_ip, src, addr, host) | stats count, values(service_name) as services by host, user, src_ip',
            "T1562.001": '("auditctl -D" OR "systemctl stop auditd" OR "systemctl stop rsyslog" OR "splunk stop" OR EventCode=1102 OR EventCode=104 OR "firewall disabled") | eval user=coalesce(user, acct, SubjectUserName, "unknown"), src_ip=coalesce(src_ip, src, addr, host) | stats count, values(command) as actions by host, user, src_ip',
            "T1222": '("chmod" OR "chown" OR "/etc/passwd" OR "/etc/shadow" OR "/etc/ssh" OR "/etc/pam.d" OR EventCode=4670) | eval user=coalesce(user, acct, SubjectUserName, "unknown"), src_ip=coalesce(src_ip, src, addr, host) | stats count, values(file_path) as files by host, user, src_ip',
            "T1046": '("deny" OR "denied" OR "drop" OR "blocked" OR action=blocked OR action=denied) | eval src_ip=coalesce(src_ip, src, source, addr), user=coalesce(user, src_user, "network") | stats count, dc(dest_port) as unique_ports, values(dest_ip) as targets by src_ip, user | where count >= 10 OR unique_ports >= 8',
            "T1021": '("ssh" OR "rdp" OR "smb" OR dest_port IN (22,3389,445) OR EventCode=4624) | eval src_ip=coalesce(src_ip, src, addr, IpAddress), user=coalesce(user, acct, Account_Name, "unknown") | stats count, dc(dest_ip) as targets by src_ip, user | where count >= 3',
            "T1091": '("usb" OR "removable" OR "/media/" OR "/mnt/" OR EventCode=6416 OR EventCode=4663) | eval user=coalesce(user, acct, SubjectUserName, "unknown"), src_ip=coalesce(src_ip, src, addr, host) | stats count, values(device) as devices by host, user, src_ip',
        }
        base_id = technique["mitre_id"].split(".")[0]
        core = filters.get(technique["mitre_id"], filters.get(base_id))
        if not core:
            core = '| eval user=coalesce(user, acct, "unknown"), src_ip=coalesce(src_ip, src, addr, host) | stats count by host, user, src_ip | where count >= 1'

        title = f"Baseline: {technique['name']}"
        schedule_offset = len(self.store.alerts) % 5
        cron = "*/5 * * * *" if schedule_offset == 0 else f"{schedule_offset}-59/5 * * * *"
        spl = self._build_env_aware_spl(
            env=env,
            index=index,
            sourcetype=sourcetype,
            core_filter_and_stats=core,
            title=title,
            mitre_tactic=technique["tactic"],
            severity="high",
        )
        return {
            "title": title,
            "severity": "high",
            "attack_surface": surface["surface_name"],
            "mitre_id": technique["mitre_id"],
            "mitre_tactic": technique["tactic"],
            "index": index,
            "sourcetype": sourcetype,
            "description": technique["summary"],
            "gap_rationale": "Broad baseline coverage. Tailor thresholds and exclusions after observing normal activity.",
            "origin": "guided_baseline",
            "spl": spl,
            "cron_schedule": cron,
            "earliest_time": "-10m@m",
            "latest_time": "-5m@m",
            "suppress_enabled": True,
            "suppress_period": "60m",
            "suppress_fields": "host,user,src_ip",
            "playbook_steps": DEFAULT_PLAYBOOK_STEPS,
        }

    def create_guided_alert(self, surface_id: str, mitre_id: str) -> Dict[str, Any]:
        proposal = self._build_baseline_proposal(surface_id, mitre_id)
        card = self.store.upsert_alert(proposal)
        return {"alert": card, "alerts": list(self.store.alerts.values())}

    def _record_usage(self, payload: Dict[str, Any]) -> None:
        usage = payload.get("usage") or {}
        prompt = int(usage.get("prompt_tokens") or usage.get("input_tokens") or 0)
        completion = int(usage.get("completion_tokens") or usage.get("output_tokens") or 0)
        total = int(usage.get("total_tokens") or (prompt + completion))
        self.usage["prompt_tokens"] += prompt
        self.usage["completion_tokens"] += completion
        self.usage["total_tokens"] += total
        self.usage["requests"] += 1
        self.usage["estimated_cost_usd"] = round(
            (
                self.usage["prompt_tokens"] * self.usage["input_usd_per_million"]
                + self.usage["completion_tokens"] * self.usage["output_usd_per_million"]
            ) / 1_000_000,
            6,
        )
        provider_cost = usage.get("cost") or {}
        request_cost = provider_cost.get("request_cost") if isinstance(provider_cost, dict) else None
        if request_cost is not None:
            self.usage["actual_cost_usd"] = round(
                self.usage["actual_cost_usd"] + float(request_cost),
                6,
            )
            self.usage["cost_usd"] = self.usage["actual_cost_usd"]
            self.usage["cost_source"] = "provider"
        else:
            self.usage["cost_usd"] = self.usage["estimated_cost_usd"]
            self.usage["cost_source"] = "estimate"

    def _run_lm_agent_completion(
        self,
        prompt: str,
        structured_output_schema: Dict[str, Any],
        timeout_seconds: int = 600,
    ) -> Dict[str, Any]:
        if not self.api_key or not self.agent_id or not self.organization:
            raise PermissionError("Configure the LM AI token, agent ID, and organization before using the Co-Pilot.")
        url = f"{self.api_base}/agents/{self.agent_id}/chat/completions"
        request_id = f"lm_{uuid.uuid4().hex[:10]}"
        started_at = time.perf_counter()
        schema_instruction = (
            "\n\nReturn only valid JSON matching this JSON Schema. Do not wrap it in Markdown fences:\n"
            + json.dumps(structured_output_schema)
        )
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "OpenAI-Organization": self.organization,
        }
        payload = {
            "messages": [
                {
                    "role": "user",
                    "content": prompt + schema_instruction,
                }
            ],
        }
        self.active_debug_requests.add(request_id)
        self.debug_active = True
        exchange = {
            "request_id": request_id,
            "request": {
                "endpoint": url,
                "method": "POST",
                "headers": {
                    "Authorization": "[REDACTED]",
                    "Content-Type": "application/json",
                    "OpenAI-Organization": self.organization,
                },
                "agent_id": self.agent_id,
                "prompt_chars": len(prompt),
                "prompt_preview": prompt[:4000],
                "response_schema_keys": list((structured_output_schema.get("properties") or {}).keys()),
                "structured_output_transport": "prompt-enforced JSON schema",
            },
            "response": None,
        }
        self.debug_exchange = exchange
        self.debug_exchanges[request_id] = exchange
        if len(self.debug_exchanges) > 20:
            oldest_id = next(iter(self.debug_exchanges))
            self.debug_exchanges.pop(oldest_id, None)
        self._debug_event(
            "request",
            "Request prepared",
            f"{len(prompt):,} prompt characters sent to agent {self.agent_id[:8]}...",
            {"request_id": request_id, "endpoint": url},
        )
        self._debug_event(
            "compatibility",
            "Agent Gateway compatibility mode",
            "The Agent Gateway currently rejects response_format.json_schema objects, so the schema is enforced in the prompt and validated locally.",
            {"request_id": request_id},
        )
        self._debug_event(
            "waiting",
            "Waiting for LM AI",
            "The agent is analyzing the supplied workspace context.",
            {"request_id": request_id},
        )
        request = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
                http_status = response.status
                body = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:1000]
            self._debug_event("error", f"HTTP {exc.code}", detail, {"request_id": request_id})
            exchange["response"] = {"http_status": exc.code, "error": detail}
            self._finish_debug_request(request_id)
            raise RuntimeError(f"LM AI agent request failed (HTTP {exc.code}): {detail}") from exc
        except Exception as exc:
            self._debug_event("error", "Request failed", str(exc), {"request_id": request_id})
            exchange["response"] = {"error": str(exc)}
            self._finish_debug_request(request_id)
            raise RuntimeError(f"Could not reach the LM AI agent: {exc}") from exc

        self._record_usage(body)
        duration_ms = int((time.perf_counter() - started_at) * 1000)
        choice = (body.get("choices") or [{}])[0]
        message_object = choice.get("message") or {}
        message = message_object.get("content")
        tool_calls = message_object.get("tool_calls") or []
        tool_call_names = [
            str((call.get("function") or {}).get("name") or call.get("type") or "tool")
            for call in tool_calls
            if isinstance(call, dict)
        ]
        exchange["response"] = {
            "http_status": http_status,
            "duration_ms": duration_ms,
            "model": body.get("model"),
            "finish_reason": choice.get("finish_reason"),
            "usage": body.get("usage") or {},
            "content_preview": str(message or "")[:12000],
            "reasoning_content_available": bool(message_object.get("reasoning_content")),
            "tool_call_count": len(tool_calls),
            "tool_call_names": tool_call_names,
        }
        self._debug_event(
            "response",
            "Response received",
            f"HTTP {http_status} in {duration_ms / 1000:.1f}s / {body.get('model') or 'configured agent model'}",
            {
                "request_id": request_id,
                "finish_reason": choice.get("finish_reason"),
                "usage": body.get("usage") or {},
                "tool_call_count": len(tool_calls),
                "tool_call_names": tool_call_names,
            },
        )
        if isinstance(message, dict):
            result = message
        else:
            raw = str(message or "").strip()
            fenced = re.search(r"```(?:json)?\s*([\s\S]*?)```", raw, re.IGNORECASE)
            if fenced:
                raw = fenced.group(1).strip()
            if not raw.startswith("{"):
                start, end = raw.find("{"), raw.rfind("}")
                raw = raw[start:end + 1] if start >= 0 and end > start else raw
            try:
                result = json.loads(raw)
            except Exception as exc:
                self._debug_event("error", "Structured output parse failed", str(exc), {"request_id": request_id})
                self._finish_debug_request(request_id)
                raise RuntimeError("LM AI returned a response that was not valid structured JSON.") from exc
        if not isinstance(result, dict):
            self._finish_debug_request(request_id)
            raise RuntimeError("LM AI returned structured output in an unexpected format.")
        self._debug_event(
            "complete",
            "Structured output validated",
            f"Parsed keys: {', '.join(result.keys())}",
            {"request_id": request_id},
        )
        for step in result.get("debug_trace", []):
            if not isinstance(step, dict):
                continue
            self._debug_event(
                "reasoning_summary",
                str(step.get("step") or "AI reasoning summary"),
                str(step.get("summary") or ""),
                {"request_id": request_id},
            )
        self._finish_debug_request(request_id)
        return result

    def test_connection(self) -> Dict[str, Any]:
        result = self._run_lm_agent_completion(
            prompt='Reply with only "yes" to confirm that the LM AI agent is working.',
            structured_output_schema={
                "type": "object",
                "properties": {"reply": {"type": "string"}},
                "required": ["reply"],
            },
            timeout_seconds=60,
        )
        return {"ok": True, "reply": str(result.get("reply") or "LM AI agent is working.")}

    def _context_signature(self) -> str:
        return "|".join(
            f"{node_id}:{node.get('size', 0)}:{node.get('path', '')}:{hash(node.get('content', ''))}"
            for node_id, node in sorted(self.store.nodes.items())
        )

    @staticmethod
    def _rag_tokens(text: str) -> List[str]:
        return [
            token.lower()
            for token in re.findall(r"[a-zA-Z0-9_.:-]{2,}", text)
            if token.lower() not in {
                "the", "and", "for", "with", "from", "this", "that", "are",
                "was", "into", "true", "false", "none", "null",
            }
        ]

    def _rag_signature(self, env: Optional[Dict[str, Any]] = None) -> str:
        alert_part = "|".join(
            f"{alert_id}:{alert.get('title', '')}:{len(alert.get('spl', ''))}"
            for alert_id, alert in sorted(self.store.alerts.items())
        )
        env = env or self.store.parse_environment_model()
        existing_part = "|".join(
            f"{title}:{len(values.get('search', ''))}"
            for title, values in sorted(env["savedsearches"].items())
        )
        return f"{self._context_signature()}::{alert_part}::{existing_part}"

    def _ensure_rag_bank(self, env: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        workspace_id = self.store.current_workspace_id
        env = env or self.store.parse_environment_model()
        signature = self._rag_signature(env)
        cached = self.rag_banks.get(workspace_id)
        if cached and cached.get("signature") == signature:
            return cached

        documents: List[Dict[str, Any]] = []
        total_context_chars = 0
        max_context_chars = 4_000_000
        chunk_size = 1600
        overlap = 180

        for node in self.store.nodes.values():
            if total_context_chars >= max_context_chars:
                break
            content = (node.get("content") or "")[:50000]
            if not content:
                content = node.get("summary", "")
            header = (
                f"{node.get('name', '')} {node.get('path', '')} "
                f"{node.get('category', '')} {node.get('subkind', '')} {node.get('summary', '')}\n"
            )
            start = 0
            chunk_number = 0
            while start < len(content) and total_context_chars < max_context_chars:
                chunk = content[start:start + chunk_size]
                text = header + chunk
                documents.append({
                    "id": f"context::{node['id']}::{chunk_number}",
                    "kind": "context",
                    "source_id": node["id"],
                    "title": node.get("name", ""),
                    "path": node.get("path", ""),
                    "summary": node.get("summary", ""),
                    "text": text,
                    "content_excerpt": chunk,
                })
                total_context_chars += len(chunk)
                if len(chunk) < chunk_size:
                    break
                start += chunk_size - overlap
                chunk_number += 1

        for title, values in env["savedsearches"].items():
            search = values.get("search", "")
            documents.append({
                "id": f"existing_alert::{title}",
                "kind": "existing_alert",
                "source_id": title,
                "title": title,
                "path": values.get("_source_file", "savedsearches.conf"),
                "summary": values.get("description", "Existing Splunk saved search"),
                "text": (
                    f"{title} {values.get('description', '')} {search} "
                    f"{values.get('cron_schedule', '')}"
                ),
                "content_excerpt": search,
                "index": next(iter(re.findall(r'index\s*=\s*"?([a-zA-Z0-9_-]+)', search)), ""),
                "sourcetype": next(iter(re.findall(r'sourcetype\s*=\s*"?([a-zA-Z0-9_:.-]+)', search)), ""),
            })

        for alert in self.store.alerts.values():
            if alert.get("origin") == "imported_savedsearch":
                continue
            documents.append({
                "id": f"generated_alert::{alert['id']}",
                "kind": "generated_alert",
                "source_id": alert["id"],
                "title": alert.get("title", ""),
                "path": "Lumen workbench",
                "summary": alert.get("description", ""),
                "text": " ".join(str(alert.get(key, "")) for key in [
                    "title", "description", "relevance_basis", "mitre_id", "mitre_tactic",
                    "attack_surface", "index", "sourcetype", "spl",
                    "playbook_steps",
                ]),
                "content_excerpt": alert.get("spl", ""),
                "index": alert.get("index", ""),
                "sourcetype": alert.get("sourcetype", ""),
            })

        postings: Dict[str, Dict[int, int]] = defaultdict(dict)
        lengths = []
        for doc_index, document in enumerate(documents):
            frequencies = Counter(self._rag_tokens(document["text"]))
            lengths.append(sum(frequencies.values()))
            for term, frequency in frequencies.items():
                postings[term][doc_index] = frequency

        bank = {
            "signature": signature,
            "documents": documents,
            "postings": dict(postings),
            "lengths": lengths,
            "avg_length": sum(lengths) / max(1, len(lengths)),
            "context_chunks": sum(1 for doc in documents if doc["kind"] == "context"),
            "existing_alerts": sum(1 for doc in documents if doc["kind"] == "existing_alert"),
            "generated_alerts": sum(1 for doc in documents if doc["kind"] == "generated_alert"),
            "indexed_chars": sum(len(doc["text"]) for doc in documents),
        }
        self.rag_banks[workspace_id] = bank
        self._debug_event(
            "memory",
            "Lumen memory index rebuilt",
            f"{len(documents)} searchable records / {bank['indexed_chars']:,} indexed characters / "
            f"{bank['existing_alerts']} existing alerts / {bank['generated_alerts']} generated alerts.",
        )
        return bank

    def search_memory(
        self,
        query: str,
        kind: str = "all",
        limit: int = 12,
        reuse_cached: bool = False,
    ) -> Dict[str, Any]:
        bank = self.rag_banks.get(self.store.current_workspace_id) if reuse_cached else None
        bank = bank or self._ensure_rag_bank()
        query_terms = self._rag_tokens(query)
        scores: Dict[int, float] = defaultdict(float)
        document_count = max(1, len(bank["documents"]))
        avg_length = max(1.0, bank["avg_length"])
        k1 = 1.5
        b = 0.75

        for term in query_terms:
            posting = bank["postings"].get(term, {})
            document_frequency = len(posting)
            if not document_frequency:
                continue
            inverse_frequency = math.log(
                1 + (document_count - document_frequency + 0.5) / (document_frequency + 0.5)
            )
            for doc_index, term_frequency in posting.items():
                document = bank["documents"][doc_index]
                if kind != "all" and document["kind"] != kind:
                    continue
                length = bank["lengths"][doc_index]
                denominator = term_frequency + k1 * (1 - b + b * length / avg_length)
                scores[doc_index] += inverse_frequency * (
                    term_frequency * (k1 + 1) / max(0.001, denominator)
                )

        if not query_terms:
            for doc_index, document in enumerate(bank["documents"]):
                if kind == "all" or document["kind"] == kind:
                    scores[doc_index] = 1.0
        ranked = sorted(scores.items(), key=lambda item: item[1], reverse=True)[:max(1, min(limit, 50))]
        results = []
        for doc_index, score in ranked:
            document = bank["documents"][doc_index]
            results.append({
                key: value for key, value in {
                    "id": document["id"],
                    "kind": document["kind"],
                    "source_id": document["source_id"],
                    "title": document["title"],
                    "path": document["path"],
                    "summary": document["summary"],
                    "content_excerpt": document["content_excerpt"][:1800],
                    "index": document.get("index", ""),
                    "sourcetype": document.get("sourcetype", ""),
                    "score": round(score, 4),
                }.items()
            })
        return {
            "query": query,
            "kind": kind,
            "results": results,
            "stats": {
                "documents": len(bank["documents"]),
                "context_chunks": bank["context_chunks"],
                "existing_alerts": bank["existing_alerts"],
                "generated_alerts": bank["generated_alerts"],
                "indexed_chars": bank["indexed_chars"],
            },
        }

    def _score_context_node(self, node: Dict[str, Any], query: str = "") -> Dict[str, Any]:
        name = (node.get("raw_name") or node.get("name") or "").lower()
        path = (node.get("path") or "").lower().replace("\\", "/")
        subkind = (node.get("subkind") or "").lower()
        category = (node.get("category") or "").lower()
        summary = (node.get("summary") or "").lower()
        haystack = f"{name} {path} {subkind} {category} {summary}"
        score = 0
        reasons = []

        base_scores = {
            "inputs.conf": 100,
            "savedsearches.conf": 95,
            "indexes.conf": 90,
            "props.conf": 75,
            "macros.conf": 65,
            "transforms.conf": 60,
            "collections.conf": 40,
            "asset_lookup": 75,
            "sample_logs": 55,
            "icd": 65,
        }
        for key, value in base_scores.items():
            if subkind == key or name == key:
                score += value
                reasons.append(key)
                break
        if "/local/" in f"/{path}" or path.endswith("/local"):
            score += 35
            reasons.append("local override")
        if "/default/" in f"/{path}":
            score -= 10
            reasons.append("vendor default")
        active_inputs = node.get("meta", {}).get("active_inputs") or []
        if active_inputs:
            score += min(30, len(active_inputs) * 5)
            reasons.append("active inputs")

        noise_terms = [
            "license", "apache-2.0", "contributing", "requirements.txt",
            "release_notes", "unreleased.md", "private-terms", "public-terms",
            "anonymizer-time", "changelog", "readme",
        ]
        if any(term in path or term in name for term in noise_terms):
            score -= 180
            reasons.append("documentation/build noise")
        if category == "splunk_dashboard":
            score += 10
        if subkind == "lookup_csv" and not any(
            term in haystack
            for term in ["host", "asset", "action", "severity", "eventcode", "signature", "audit", "user"]
        ):
            score -= 25

        query_terms = {
            term
            for term in re.findall(r"[a-zA-Z0-9_.:-]{3,}", query.lower())
            if term not in {"the", "and", "for", "with", "alert", "create", "modify"}
        }
        matches = [term for term in query_terms if term in haystack]
        if matches:
            score += min(80, len(matches) * 18)
            reasons.append(f"query match: {', '.join(matches[:4])}")
        if query_terms:
            content_head = (node.get("content") or "")[:6000].lower()
            content_matches = [term for term in query_terms if term in content_head and term not in matches]
            if content_matches:
                score += min(45, len(content_matches) * 9)
                reasons.append(f"content match: {', '.join(content_matches[:4])}")

        return {"score": score, "reasons": reasons}

    def _build_context_catalog(self) -> List[Dict[str, Any]]:
        catalog = []
        for node in self.store.nodes.values():
            relevance = self._score_context_node(node)
            catalog.append({
                "id": node["id"],
                "name": node["name"],
                "path": node["path"],
                "category": node.get("category"),
                "subkind": node.get("subkind"),
                "summary": node.get("summary", ""),
                "lines": node.get("lines", 0),
                "local_relevance_score": relevance["score"],
                "local_relevance_reasons": relevance["reasons"],
            })
        return sorted(catalog, key=lambda item: item["local_relevance_score"], reverse=True)

    def _ensure_context_memory(
        self,
        force: bool = False,
        env: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        workspace_id = self.store.current_workspace_id
        signature = self._context_signature()
        cached = self.context_memories.get(workspace_id)
        if cached and cached.get("signature") == signature and not force:
            self._debug_event(
                "memory",
                "Reused Lumen workspace memory",
                f"{cached.get('rag_stats', {}).get('documents', 0)} indexed memory records are available for retrieval.",
            )
            return cached

        env = env or self.store.parse_environment_model()
        bank = self._ensure_rag_bank(env)
        active_sourcetypes = sorted({
            values.get("sourcetype")
            for values in env["inputs"].values()
            if values.get("disabled", "0") != "1" and values.get("sourcetype")
        })
        active_indexes = sorted({
            values.get("index")
            for values in env["inputs"].values()
            if values.get("disabled", "0") != "1" and values.get("index")
        })
        memory = {
            "environment_summary": (
                f"Lumen indexed {len(self.store.nodes)} context files, {len(env['savedsearches'])} existing alerts, "
                f"{len(active_indexes)} active indexes, and {len(active_sourcetypes)} active sourcetypes."
            ),
            "selected_node_ids": list(self.store.nodes.keys()),
            "excluded_node_ids": [],
            "detection_domains": active_sourcetypes,
            "missing_evidence": [],
            "selection_rationale": (
                "No relevance prefilter is applied. Lumen indexes all retained context locally and retrieves ranked chunks "
                "for each specialist or user question."
            ),
            "debug_trace": [],
            "signature": signature,
            "catalog_count": len(self.store.nodes),
            "rag_stats": {
                "documents": len(bank["documents"]),
                "context_chunks": bank["context_chunks"],
                "existing_alerts": bank["existing_alerts"],
                "generated_alerts": bank["generated_alerts"],
                "indexed_chars": bank["indexed_chars"],
            },
        }
        self.context_memories[workspace_id] = memory
        self._debug_event(
            "memory",
            "Lumen memory bank ready",
            f"Indexed all {len(self.store.nodes)} retained files into {bank['context_chunks']} searchable chunks. "
            "No AI request or relevance filter was needed.",
            memory["rag_stats"],
        )
        return memory

    def _retrieve_context_excerpts(self, query: str, memory: Dict[str, Any], limit: int = 14) -> List[Dict[str, Any]]:
        search = self.search_memory(
            query=query,
            kind="context",
            limit=min(50, limit * 4),
            reuse_cached=True,
        )
        excerpts = []
        remaining_chars = 12000
        seen_sources = set()
        for result in search["results"]:
            if len(excerpts) >= limit or remaining_chars <= 0:
                break
            source_id = result["source_id"]
            if source_id in seen_sources:
                continue
            seen_sources.add(source_id)
            excerpt_limit = min(1600, remaining_chars)
            content = result.get("content_excerpt", "")[:excerpt_limit]
            remaining_chars -= len(content)
            excerpts.append({
                "id": source_id,
                "name": result["title"],
                "path": result["path"],
                "summary": result.get("summary", ""),
                "relevance_score": result["score"],
                "relevance_reasons": ["Lumen BM25 memory search"],
                "content_excerpt": content,
            })
        return excerpts

    def _run_ai_gap_analysis(self) -> Dict[str, Any]:
        if not self.api_key or not self.agent_id or not self.organization:
            raise PermissionError("Connect the LM AI token, agent ID, and organization before running gap analysis.")

        env = self.store.parse_environment_model()
        checklist = self.store.get_checklist_status()
        memory = self._ensure_context_memory(env=env)
        active_inputs = {
            stanza: values
            for stanza, values in env["inputs"].items()
            if values.get("disabled", "0") != "1"
        }
        active_sourcetypes = sorted({
            values.get("sourcetype")
            for values in active_inputs.values()
            if values.get("sourcetype")
        })
        active_indexes = sorted({
            values.get("index")
            for values in active_inputs.values()
            if values.get("index")
        })
        existing = [
            {
                "title": title,
                "search": values.get("search", "")[:240],
                "cron_schedule": values.get("cron_schedule", ""),
            }
            for title, values in env["savedsearches"].items()
        ]
        current = [
            {
                "title": alert.get("title"),
                "mitre_id": alert.get("mitre_id"),
                "index": alert.get("index"),
                "sourcetype": alert.get("sourcetype"),
            }
            for alert in self.store.alerts.values()
        ]
        relevant_excerpts = self._retrieve_context_excerpts(
            query="active inputs indexes sourcetypes existing alerts assets parsing detection coverage",
            memory=memory,
            limit=14,
        )
        context = {
            "workspace": self.store.workspace_name,
            "context_memory": {
                "environment_summary": memory.get("environment_summary", ""),
                "detection_domains": memory.get("detection_domains", []),
                "missing_evidence": memory.get("missing_evidence", []),
                "selection_rationale": memory.get("selection_rationale", ""),
                "selected_files": len(memory.get("selected_node_ids", [])),
                "catalog_files": memory.get("catalog_count", len(self.store.nodes)),
            },
            "active_indexes": active_indexes or list(env["indexes"].keys()),
            "inputs": [
                {
                    "stanza": stanza,
                    "index": values.get("index"),
                    "sourcetype": values.get("sourcetype"),
                }
                for stanza, values in active_inputs.items()
            ],
            "active_sourcetypes": active_sourcetypes,
            "relevant_props_stanzas": [
                stanza for stanza in env["props"].keys()
                if stanza in active_sourcetypes
            ],
            "lookup_files": list(env["lookups_files"].keys()),
            "asset_count": len(env["assets"]),
            "relevant_file_excerpts": relevant_excerpts,
            "existing_saved_searches": existing,
            "current_workbench_alerts": current,
            "missing_context": [item["label"] for item in checklist["mandatory"] if not item["present"]],
        }
        self._debug_event(
            "context",
            "Compact SOC context assembled",
            f"{len(relevant_excerpts)} excerpts selected from {len(self.store.nodes)} files / "
            f"{len(active_indexes)} active indexes / {len(active_sourcetypes)} active sourcetypes / "
            f"{len(env['savedsearches'])} existing searches",
            {
                "selected_files": [item["name"] for item in relevant_excerpts],
                "excluded_file_count": max(0, len(self.store.nodes) - len(memory.get("selected_node_ids", []))),
            },
        )
        system = (
            "You are a principal Splunk detection engineer. Build a coherent detection program, not a list of random niche rules. "
            "Every candidate must be justified by telemetry actually present in the environment. Structure the plan in layers: "
            "(1) must-have telemetry health and broad baseline controls, (2) environment-relevant threat coverage, "
            "(3) advanced correlation only where the data supports it. Map to MITRE ATT&CK, but do not use MITRE as the sole relevance test. "
            "Prioritize mission systems, identity, endpoints, network boundaries, privileged changes, persistence, exfiltration, and logging health. "
            "Avoid duplicate searches. Keep SPL broad across equivalent event forms, use explicit index and sourcetype, filter early, aggregate before thresholds, "
            "use delayed overlapping windows, stagger schedules, and throttle entity duplicates. Include a practical default analyst playbook for every alert. "
            "Control overload through thresholds, suppression, scheduling, and a clear reason each alert belongs. "
            "Include debug_trace as 3-8 concise, audit-friendly reasoning summaries describing what evidence was checked and why decisions were made. "
            "Do not reveal hidden chain-of-thought or private internal reasoning. "
            "Return only valid JSON with keys assessment, alerts, and debug_trace. assessment has readiness_score (0-100), relevance_summary, missing_telemetry, "
            "coverage_confidence, recommended_alert_range, and overload_strategy. Include every detection needed to cover supported attack surfaces and vectors, "
            "without padding the result with redundant rules. Each alert must include title, severity, priority (P1-P4), coverage_layer "
            "(baseline/environment/advanced), mitre_id, mitre_tactic, attack_surface, index, sourcetype, description, relevance_basis, "
            "spl, cron_schedule, earliest_time, latest_time, suppress_enabled, "
            "suppress_period, suppress_fields, and confidence (high/medium/low)."
        )
        self.store.gap_analysis_status = {
            "running": True,
            "completed": False,
            "step": "AI is evaluating telemetry readiness, relevance, coverage, and alert load...",
            "progress": 35,
            "logs": ["Submitted a structured SOC coverage request to the configured LM AI agent."],
            "coverage_summary": {},
        }
        alert_properties = {
            "title": {"type": "string"},
            "severity": {"type": "string"},
            "priority": {"type": "string"},
            "coverage_layer": {"type": "string"},
            "mitre_id": {"type": "string"},
            "mitre_tactic": {"type": "string"},
            "attack_surface": {"type": "string"},
            "index": {"type": "string"},
            "sourcetype": {"type": "string"},
            "description": {"type": "string"},
            "relevance_basis": {"type": "string"},
            "spl": {"type": "string"},
            "cron_schedule": {"type": "string"},
            "earliest_time": {"type": "string"},
            "latest_time": {"type": "string"},
            "suppress_enabled": {"type": "boolean"},
            "suppress_period": {"type": "string"},
            "suppress_fields": {"type": "string"},
            "confidence": {"type": "string"},
        }
        schema = {
            "type": "object",
            "properties": {
                "assessment": {
                    "type": "object",
                    "properties": {
                        "readiness_score": {"type": "integer"},
                        "relevance_summary": {"type": "string"},
                        "missing_telemetry": {"type": "array", "items": {"type": "string"}},
                        "coverage_confidence": {"type": "string"},
                        "recommended_alert_range": {"type": "string"},
                        "overload_strategy": {"type": "string"},
                    },
                    "required": [
                        "readiness_score", "relevance_summary", "missing_telemetry",
                        "coverage_confidence", "recommended_alert_range", "overload_strategy",
                    ],
                },
                "alerts": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": alert_properties,
                        "required": list(alert_properties.keys()),
                    },
                },
                "debug_trace": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "step": {"type": "string"},
                            "summary": {"type": "string"},
                        },
                        "required": ["step", "summary"],
                    },
                },
            },
            "required": ["assessment", "alerts", "debug_trace"],
        }
        plan = self._run_lm_agent_completion(
            prompt=system + "\n\nAnalyze this local SOC context and generate the complete SOC detection plan:\n" + json.dumps(context),
            structured_output_schema=schema,
            timeout_seconds=420,
        )

        generated = []
        self._debug_event(
            "apply",
            "Applying AI detection plan",
            f"{len(plan.get('alerts') or [])} candidate alert specification(s) returned.",
        )
        for index, spec in enumerate(plan.get("alerts") or []):
            if not isinstance(spec, dict) or not spec.get("title") or not spec.get("spl"):
                continue
            spec["origin"] = "ai_gap_analysis"
            spec["playbook_steps"] = DEFAULT_PLAYBOOK_STEPS
            spec.setdefault("selected", True)
            spec.setdefault("status", "draft")
            spec.setdefault("cron_schedule", f"{index % 5}-59/5 * * * *" if index % 5 else "*/5 * * * *")
            spec.setdefault("earliest_time", "-10m@m")
            spec.setdefault("latest_time", "-5m@m")
            generated.append(self.store.upsert_alert(spec))
        self._debug_event(
            "complete",
            "Detection workbench updated",
            f"{len(generated)} AI-generated draft alert(s) were validated and upserted.",
        )

        assessment = plan.get("assessment") or {}
        coverage_summary = {
            "app_name": env["app_name"],
            "indexes": list(env["indexes"].keys()),
            "sourcetypes": env["sourcetypes"],
            "existing_alerts_count": len(env["savedsearches"]),
            "generated_alerts_count": len(generated),
            "readiness_score": assessment.get("readiness_score", 0),
            "coverage_confidence": assessment.get("coverage_confidence", "unknown"),
            "relevance_summary": assessment.get("relevance_summary", ""),
            "missing_telemetry": assessment.get("missing_telemetry", []),
            "recommended_alert_range": assessment.get("recommended_alert_range", "Environment dependent"),
            "overload_strategy": assessment.get("overload_strategy", ""),
        }
        self.store.gap_analysis_status = {
            "running": False,
            "completed": True,
            "step": f"AI gap analysis complete - {len(generated)} relevant draft alerts ready for review.",
            "progress": 100,
            "logs": [
                "Inventory and telemetry readiness assessed.",
                "Existing searches de-duplicated.",
                "Candidates ranked by relevance and evidence confidence.",
                f"Generated {len(generated)} draft alerts; validation is still required before production enablement.",
            ],
            "coverage_summary": coverage_summary,
        }
        assistant_msg = {
            "role": "assistant",
            "content": (
                f"**Structured gap analysis complete**\n"
                f"- Existing alerts reviewed: **{coverage_summary['existing_alerts_count']}**\n"
                f"- Relevant drafts generated: **{len(generated)}**\n"
                f"{coverage_summary['relevance_summary']}\n\n"
                f"Overload control: {coverage_summary['overload_strategy']}"
            ),
            "model": self.agent_id,
        }
        self.store.chat_history.append(assistant_msg)
        return {
            "status": self.store.gap_analysis_status,
            "alerts": list(self.store.alerts.values()),
            "assistant_message": assistant_msg,
        }

    def _specialist_alert_schema(self) -> Dict[str, Any]:
        alert_properties = {
            "id": {"type": "string"},
            "title": {"type": "string"},
            "severity": {"type": "string"},
            "priority": {"type": "string"},
            "coverage_layer": {"type": "string"},
            "mitre_id": {"type": "string"},
            "mitre_tactic": {"type": "string"},
            "attack_surface": {"type": "string"},
            "index": {"type": "string"},
            "sourcetype": {"type": "string"},
            "description": {"type": "string"},
            "relevance_basis": {"type": "string"},
            "spl": {"type": "string"},
            "cron_schedule": {"type": "string"},
            "earliest_time": {"type": "string"},
            "latest_time": {"type": "string"},
            "suppress_enabled": {"type": "boolean"},
            "suppress_period": {"type": "string"},
            "suppress_fields": {"type": "string"},
            "confidence": {"type": "string"},
            "playbook_steps": {"type": "string"},
        }
        required = [key for key in alert_properties.keys() if key != "id"]
        return {
            "type": "object",
            "properties": {
                "scope_summary": {"type": "string"},
                "coverage_confidence": {"type": "string"},
                "missing_evidence": {"type": "array", "items": {"type": "string"}},
                "alerts": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": alert_properties,
                        "required": required,
                    },
                },
                "duplicate_titles": {"type": "array", "items": {"type": "string"}},
                "overload_strategy": {"type": "string"},
                "debug_trace": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "step": {"type": "string"},
                            "summary": {"type": "string"},
                        },
                        "required": ["step", "summary"],
                    },
                },
            },
            "required": [
                "scope_summary", "coverage_confidence", "missing_evidence",
                "alerts", "duplicate_titles", "overload_strategy", "debug_trace",
            ],
        }

    def _run_index_analysis(
        self,
        scope: Dict[str, Any],
        memory: Dict[str, Any],
        previous_alerts: Optional[List[Dict[str, Any]]] = None,
        force: bool = False,
        env: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        env = env or self.store.parse_environment_model()
        index_name = scope["index"]
        sourcetypes = scope["sourcetypes"]
        query = f"{index_name} {' '.join(sourcetypes)} authentication execution persistence network telemetry health"
        excerpts = self._retrieve_context_excerpts(query=query, memory=memory, limit=7)
        for excerpt in excerpts:
            excerpt["content_excerpt"] = excerpt.get("content_excerpt", "")[:1000]

        existing = []
        for title, values in env["savedsearches"].items():
            search = values.get("search", "")
            if index_name in search or any(stype and stype in search for stype in sourcetypes):
                existing.append({
                    "title": title,
                    "search": search[:260],
                    "cron_schedule": values.get("cron_schedule", ""),
                })
            if len(existing) >= 24:
                break
        current = [
            {
                "id": alert.get("id"),
                "title": alert.get("title"),
                "mitre_id": alert.get("mitre_id"),
                "sourcetype": alert.get("sourcetype"),
                "status": alert.get("status"),
            }
            for alert in self.store.alerts.values()
            if alert.get("index") == index_name
        ]
        scope_context = {
            "scope_id": scope["scope_id"],
            "target_index": index_name,
            "active_inputs": scope["inputs"],
            "active_sourcetypes": sourcetypes,
            "existing_searches": existing,
            "current_alert_cards": current,
            "relevant_context_excerpts": excerpts,
            "workspace_memory": {
                "summary": memory.get("environment_summary", ""),
                "domains": memory.get("detection_domains", []),
                "missing_evidence": memory.get("missing_evidence", []),
            },
            "generation_mode": scope.get("mode", "scratch"),
            "requested_alerts": scope.get("requested_alerts", ""),
            "alerts_already_present_or_created": [
                {
                    "title": alert.get("title"),
                    "mitre_id": alert.get("mitre_id"),
                    "index": alert.get("index"),
                    "sourcetype": alert.get("sourcetype"),
                    "spl_fingerprint": (alert.get("spl") or "")[:180],
                }
                for alert in (previous_alerts or [])
            ],
        }
        prompt = (
            "Create the complete set of Splunk detections needed for exactly one telemetry scope. Review relevance, "
            "existing coverage, duplicates, telemetry quality, and likely alert volume before proposing changes. "
            "Return the complete set for this index in one response. Compare every proposal against existing_searches, current_alert_cards, "
            "and alerts_already_present_or_created. Do not recreate the same behavior under a different title. "
            "Generate only detections supported by the active inputs and sourcetypes in this scope. Prefer modifying "
            "an existing card by returning its id when the rule is defective. Use explicit index and sourcetype, "
            "filter early, aggregate before thresholds, delayed overlapping windows, staggered cron schedules, and "
            "entity suppression. Include every non-duplicate detection needed for defensible coverage; do not stop at "
            "an arbitrary count and do not pad the result. Every alert must include a concise default analyst playbook in playbook_steps with validation, "
            "investigation, scoping, and containment guidance. Use SOC detection best practices. Include audit-friendly reasoning summaries, not hidden "
            "chain-of-thought. Scope:\n" + json.dumps(scope_context)
        )
        if scope.get("mode") == "specific":
            prompt += (
                "\n\nThe user chose specific-alert mode. Prioritize only this request and do not add "
                f"unrequested generic alerts: {scope.get('requested_alerts', '')}"
            )
        if force:
            prompt += (
                "\n\nFORCE OVERRIDE: Continue even when evidence is incomplete. Generate provisional drafts using "
                "the closest supported index and sourcetype, state assumptions in relevance_basis, and list desired "
                "additional context in missing_evidence. Do not return zero alerts solely because context is incomplete."
            )
        self._debug_event(
            "index_analysis",
            f"Starting index analysis: {scope['scope_id']}",
            f"{index_name} / {len(sourcetypes)} sourcetype(s)",
        )
        result = None
        for attempt in range(2):
            try:
                result = self._run_lm_agent_completion(
                    prompt=prompt,
                    structured_output_schema=self._specialist_alert_schema(),
                    timeout_seconds=240,
                )
                break
            except Exception as exc:
                transient = "timed out" in str(exc).lower() or "10054" in str(exc)
                if not transient or attempt == 1:
                    raise
                self._debug_event(
                    "retry",
                    f"Retrying index analysis: {scope['scope_id']}",
                    f"Transient connection failure: {exc}",
                )
                time.sleep(2)
        if result is None:
            raise RuntimeError(f"Specialist {scope['scope_id']} returned no result.")
        self._debug_event(
            "index_analysis",
            f"Index analysis complete: {scope['scope_id']}",
            f"Returned {len(result.get('alerts') or [])} alert candidate(s).",
        )
        return result

    def _run_gap_analysis_by_index(
        self,
        force: bool = False,
        index_preferences: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        if not self.api_key or not self.agent_id or not self.organization:
            raise PermissionError("Connect the LM AI token, agent ID, and organization before running gap analysis.")

        env = self.store.parse_environment_model()
        checklist = self.store.get_checklist_status()
        memory = self._ensure_context_memory(env=env)
        grouped: Dict[str, Dict[str, Any]] = {
            index_name: {"inputs": [], "sourcetypes": set()}
            for index_name in env["indexes"].keys()
        }
        fallback_index = next(iter(env["indexes"].keys()), "main")
        for stanza, values in env["inputs"].items():
            if values.get("disabled", "0") == "1":
                continue
            index_name = values.get("index") or fallback_index
            group = grouped.setdefault(index_name, {"inputs": [], "sourcetypes": set()})
            group["inputs"].append({
                "stanza": stanza,
                "sourcetype": values.get("sourcetype"),
                "source_file": values.get("_source_file"),
            })
            if values.get("sourcetype"):
                group["sourcetypes"].add(values["sourcetype"])

        preference_map = {
            str(item.get("index", "")): item
            for item in (index_preferences or [])
            if isinstance(item, dict) and item.get("index")
        }
        scopes = []
        for index_name, group in sorted(grouped.items(), key=lambda item: len(item[1]["inputs"]), reverse=True):
            preference = preference_map.get(index_name, {})
            if preference.get("mode") == "skip":
                continue
            mode = "specific" if preference.get("mode") == "specific" else "scratch"
            scopes.append({
                "scope_id": f"index:{index_name}",
                "index": index_name,
                "inputs": group["inputs"],
                "sourcetypes": sorted(group["sourcetypes"]),
                "mode": mode,
                "requested_alerts": str(preference.get("requested_alerts", "")).strip()[:2000],
            })
        if not scopes and not grouped:
            scopes.append({
                "scope_id": f"index:{fallback_index}",
                "index": fallback_index,
                "inputs": [],
                "sourcetypes": env["sourcetypes"],
                "mode": "scratch",
                "requested_alerts": "",
            })

        self.store.gap_analysis_status = {
            "running": True,
            "completed": False,
            "step": f"Preparing {len(scopes)} index requests...",
            "progress": 30,
            "logs": [f"Split active telemetry into {len(scopes)} independent index scopes."],
            "coverage_summary": {},
            "current_index": "",
            "completed_indexes": 0,
            "total_indexes": len(scopes),
            "candidate_alerts_count": 0,
            "generated_alert_ids": [],
            "scope_progress": [
                {
                    "index": scope["index"],
                    "state": "queued",
                    "received": 0,
                }
                for scope in scopes
            ],
        }
        self._debug_event(
            "orchestration",
            "Gap analysis split by index",
            f"{len(scopes)} index request(s), one complete response per index.",
            {"scopes": [scope["scope_id"] for scope in scopes]},
        )

        specialist_results = []
        failures = []
        prior_alerts = [
            {
                "title": alert.get("title"),
                "mitre_id": alert.get("mitre_id"),
                "index": alert.get("index"),
                "sourcetype": alert.get("sourcetype"),
                "spl": (alert.get("spl") or "")[:500],
            }
            for alert in self.store.alerts.values()
        ] + [
            {
                "title": title,
                "mitre_id": "",
                "index": "",
                "sourcetype": "",
                "spl": (values.get("search") or "")[:500],
            }
            for title, values in env["savedsearches"].items()
        ]
        generated = []
        seen_titles = {
            re.sub(r"\s+", " ", str(alert.get("title", "")).strip().lower())
            for alert in prior_alerts
        }
        seen_spl = {
            re.sub(r"\s+", " ", str(alert.get("spl", "")).strip().lower())
            for alert in prior_alerts if alert.get("spl")
        }
        self.store.gap_analysis_status["step"] = f"Analyzing {len(scopes)} indexes..."
        completed = 0
        for position, scope in enumerate(scopes):
            progress_item = self.store.gap_analysis_status["scope_progress"][position]
            progress_item["state"] = "analyzing"
            self.store.gap_analysis_status["current_index"] = scope["index"]
            try:
                    result = self._run_index_analysis(
                        scope,
                        memory,
                        list(prior_alerts),
                        force,
                        env,
                    )
                    returned = []
                    for alert in (result.get("alerts") or []):
                        if not isinstance(alert, dict) or not alert.get("title") or not alert.get("spl"):
                            continue
                        title_key = re.sub(r"\s+", " ", str(alert["title"]).strip().lower())
                        spl_key = re.sub(r"\s+", " ", str(alert["spl"]).strip().lower())
                        if title_key in seen_titles or spl_key in seen_spl:
                            continue
                        seen_titles.add(title_key)
                        seen_spl.add(spl_key)
                        returned.append(alert)

                    for spec in returned:
                        spec["origin"] = "ai_gap_analysis"
                        spec.setdefault("selected", True)
                        spec.setdefault("status", "draft")
                        schedule_index = len(generated)
                        spec.setdefault(
                            "cron_schedule",
                            f"{schedule_index % 10}-59/10 * * * *" if schedule_index % 10 else "*/10 * * * *",
                        )
                        spec.setdefault("earliest_time", "-15m@m")
                        spec.setdefault("latest_time", "-1m@m")
                        if not spec.get("playbook_steps"):
                            spec["playbook_steps"] = DEFAULT_PLAYBOOK_STEPS
                        generated.append(self.store.upsert_alert(spec))

                    result["alerts"] = returned
                    specialist_results.append({"scope": scope, "result": result})
                    progress_item.update({
                        "state": "complete" if returned else "covered",
                        "received": len(returned),
                    })
                    prior_alerts.extend(returned)
                    self.store.gap_analysis_status["logs"].append(
                        f"{scope['index']}: received and added {len(returned)} new alert(s)."
                    )
            except Exception as exc:
                progress_item["state"] = "failed"
                progress_item["error"] = str(exc)
                failures.append(f"{scope['scope_id']}: {exc}")
                self._debug_event("warning", f"Index analysis failed: {scope['scope_id']}", str(exc))

            completed += 1
            self.store.gap_analysis_status["completed_indexes"] = completed
            self.store.gap_analysis_status["candidate_alerts_count"] = len(generated)
            self.store.gap_analysis_status["generated_alert_ids"] = [alert["id"] for alert in generated]
            self.store.gap_analysis_status["progress"] = 12 + int(76 * completed / max(1, len(scopes)))
            self.store.gap_analysis_status["step"] = (
                f"{scope['index']} complete - {len(generated)} total alerts added."
            )

        candidate_alerts = []
        missing_evidence = set(memory.get("missing_evidence", []))
        summaries = []
        overload_strategies = []
        for item in specialist_results:
            result = item["result"]
            candidate_alerts.extend(result.get("alerts") or [])
            missing_evidence.update(result.get("missing_evidence") or [])
            if result.get("scope_summary"):
                summaries.append(f"{item['scope']['scope_id']}: {result['scope_summary']}")
            if result.get("overload_strategy"):
                overload_strategies.append(result["overload_strategy"])

        readiness_score = int(round(
            100 * sum(1 for item in checklist["mandatory"] if item["present"])
            / max(1, len(checklist["mandatory"]))
        ))
        all_after = list(self.store.alerts.values())
        indexed_alert_counts = {
            scope["index"]: (
                sum(1 for alert in all_after if alert.get("index") == scope["index"])
                + sum(
                    1 for values in env["savedsearches"].values()
                    if scope["index"] in str(values.get("search", ""))
                )
            )
            for scope in scopes
        }
        indexes_meeting_baseline = sum(
            1 for scope in scopes
            if indexed_alert_counts.get(scope["index"], 0) > 0
        )
        index_coverage_score = int(round(100 * indexes_meeting_baseline / max(1, len(scopes))))
        enterprise_tactics = {
            "reconnaissance", "resource development", "initial access", "execution", "persistence",
            "privilege escalation", "defense evasion", "credential access", "discovery",
            "lateral movement", "collection", "command and control", "exfiltration", "impact",
        }
        covered_tactics = {
            str(alert.get("mitre_tactic", "")).strip().lower()
            for alert in all_after
            if str(alert.get("mitre_tactic", "")).strip().lower() in enterprise_tactics
        }
        tactic_coverage_score = min(100, int(round(100 * len(covered_tactics) / 10)))
        coverage_score = int(round(
            index_coverage_score * 0.45 + tactic_coverage_score * 0.35 + readiness_score * 0.20
        ))
        coverage_status = (
            "strong baseline" if coverage_score >= 85 and readiness_score >= 70
            else "coverage building" if coverage_score >= 60
            else "material gaps remain"
        )
        confidence_values = [
            item["result"].get("coverage_confidence")
            for item in specialist_results
            if item["result"].get("coverage_confidence")
        ]
        confidence = confidence_values[0] if confidence_values else ("medium" if failures else "medium-high")
        summary = " ".join(summaries[:8])
        overload_strategy = " ".join(overload_strategies[:5])
        coverage_summary = {
            "app_name": env["app_name"],
            "indexes": [scope["index"] for scope in scopes],
            "sourcetypes": sorted({stype for scope in scopes for stype in scope["sourcetypes"]}),
            "existing_alerts_count": len(env["savedsearches"]),
            "generated_alerts_count": len(generated),
            "readiness_score": readiness_score,
            "data_readiness_score": readiness_score,
            "coverage_score": coverage_score,
            "coverage_status": coverage_status,
            "index_coverage_score": index_coverage_score,
            "tactic_coverage_score": tactic_coverage_score,
            "covered_tactics_count": len(covered_tactics),
            "total_alerts_after": len(self.store.alerts),
            "indexes_meeting_baseline": indexes_meeting_baseline,
            "coverage_confidence": confidence,
            "relevance_summary": summary,
            "missing_telemetry": sorted(missing_evidence),
            "overload_strategy": overload_strategy,
            "index_request_count": len(scopes),
            "index_failures": failures,
        }
        live_progress = self.store.gap_analysis_status
        self.store.gap_analysis_status = {
            "running": False,
            "completed": True,
            "step": f"Gap analysis complete - {len(generated)} new draft alerts ready.",
            "progress": 100,
            "logs": [
                f"Completed {len(specialist_results)} of {len(scopes)} index requests.",
                f"Locally de-duplicated {len(candidate_alerts)} candidates into {len(generated)} drafts.",
            ] + failures,
            "coverage_summary": coverage_summary,
            "current_index": "",
            "completed_indexes": len(scopes),
            "total_indexes": len(scopes),
            "candidate_alerts_count": len(candidate_alerts),
            "generated_alert_ids": [alert["id"] for alert in generated],
            "scope_progress": live_progress.get("scope_progress", []),
        }
        assistant_msg = {
            "role": "assistant",
            "content": (
                f"**Gap analysis complete**\n"
                f"- Index requests completed: **{len(specialist_results)} / {len(scopes)}**\n"
                f"- Existing alerts reviewed: **{len(env['savedsearches'])}**\n"
                f"- De-duplicated drafts generated: **{len(generated)}**\n"
                f"- Coverage confidence: **{confidence}**\n\n"
                f"{summary}\n\nOverload control: {overload_strategy}"
            ),
            "model": self.agent_id,
        }
        self.store.chat_history.append(assistant_msg)
        # The next memory search rebuilds once so newly generated alerts become searchable.
        self.rag_banks.pop(self.store.current_workspace_id, None)
        self._debug_event(
            "complete",
            "Gap analysis complete",
            f"{len(generated)} new alerts from {len(specialist_results)} index requests; {len(failures)} failure(s).",
        )
        return {
            "status": self.store.gap_analysis_status,
            "alerts": list(self.store.alerts.values()),
            "assistant_message": assistant_msg,
        }

    # =========================================================================
    # Automated Gap Analysis (Universal across any Splunk Environment)
    # =========================================================================
    def run_gap_analysis(
        self,
        progress_cb: Optional[Callable[[str, int], None]] = None,
        force: bool = False,
        index_preferences: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        return self._run_gap_analysis_by_index(
            force=force,
            index_preferences=index_preferences,
        )

        # Legacy deterministic proposal logic is retained below only for data
        # migration reference; all active gap analysis is generated by AI.
        tool_trace: List[Dict[str, Any]] = []

        def record_step(msg: str, pct: int, tool_name: Optional[str] = None, tool_args: Optional[Dict[str, Any]] = None) -> None:
            self.store.gap_analysis_status["step"] = msg
            self.store.gap_analysis_status["progress"] = pct
            self.store.gap_analysis_status["logs"].append(msg)
            if tool_name:
                res = self.execute_tool(tool_name, tool_args or {})
                tool_trace.append({"tool": tool_name, "args": tool_args or {}, "result_summary": str(res)[:260]})
            if progress_cb:
                progress_cb(msg, pct)

        self.store.gap_analysis_status = {
            "running": True,
            "completed": False,
            "step": "Enumerating local context nodes...",
            "progress": 10,
            "logs": [],
            "coverage_summary": {},
        }

        record_step("Inspecting workspace context nodes via list_context_nodes()...", 15, "list_context_nodes", {})
        env = self.store.parse_environment_model()

        # Read key files via the local tool-calling harness so the trace shows full inspection
        for conf_name in ["indexes.conf", "inputs.conf", "props.conf", "macros.conf", "savedsearches.conf"]:
            if any(n["name"].lower() == conf_name for n in self.store.nodes.values()):
                record_step(
                    f"Reading {conf_name} via read_context_file()...",
                    30,
                    "read_context_file",
                    {"path": conf_name, "offset": 1, "limit": 90},
                )

        record_step(
            "Scanning existing MITRE ATT&CK coverage and disabled inputs via search_context_regex()...",
            50,
            "search_context_regex",
            {"pattern": r"(T\d{4}|disabled\s*=\s*1|sourcetype\s*=)"},
        )

        # Analyze environment specifics dynamically
        indexes_list = list(env["indexes"].keys()) or ["main"]
        primary_index = indexes_list[0]
        sourcetypes_list = env["sourcetypes"] or ["linux:audit", "syslog"]
        existing_searches_text = " ".join(
            [f"{k} {v.get('search', '')}" for k, v in env["savedsearches"].items()]
        ).lower()

        disabled_inputs = [
            st for st, kv in env["inputs"].items() if kv.get("disabled", "0") == "1"
        ]
        enabled_inputs = [
            st for st, kv in env["inputs"].items() if kv.get("disabled", "0") != "1"
        ]

        # Determine sourcetypes that exist in inputs.conf but have NO stanza in props.conf
        unparsed_sourcetypes = []
        for st, kv in env["inputs"].items():
            stype = kv.get("sourcetype", "")
            if stype and stype not in env["props"]:
                unparsed_sourcetypes.append(f"{stype} (from {st})")

        proposals: List[Dict[str, Any]] = []

        # Helper to pick best matching index & sourcetype from the user's environment
        def pick_target(preferred_stype_keywords: List[str], fallback_stype: str) -> tuple[str, str]:
            # Check inputs first for index + sourcetype pairing
            for st, kv in env["inputs"].items():
                stype = kv.get("sourcetype", "")
                idx = kv.get("index", primary_index)
                if any(k in stype.lower() or k in st.lower() for k in preferred_stype_keywords):
                    return (idx, stype or fallback_stype)
            # Check discovered sourcetypes
            for stype in sourcetypes_list:
                if any(k in stype.lower() for k in preferred_stype_keywords):
                    return (primary_index, stype)
            return (primary_index, sourcetypes_list[0] if sourcetypes_list else fallback_stype)

        # 1. Credential Stuffing / Brute Force Assigned -> Successful Login (Correlation Gap)
        if "brute" not in existing_searches_text or "success" not in existing_searches_text:
            idx, stype = pick_target(["audit", "secure", "auth", "wineventlog", "syslog"], "linux:audit")
            spl = self._build_env_aware_spl(
                env=env,
                index=idx,
                sourcetype=stype,
                core_filter_and_stats=(
                    '(type=USER_AUTH OR EventCode=4625 OR EventCode=4624 OR "Failed password" OR "Accepted password") '
                    '| eval auth_outcome=case(match(_raw, "(?i)fail|res=failed|4625"), "failure", match(_raw, "(?i)accept|res=success|4624"), "success", 1=1, "other") '
                    "| stats count(eval(auth_outcome=\"failure\")) as failed_count, count(eval(auth_outcome=\"success\")) as success_count, values(host) as target_hosts by user, src_ip "
                    "| where failed_count >= 5 AND success_count >= 1"
                ),
                title="Brute Force Followed by Successful Logon",
                mitre_tactic="Credential Access / Initial Access",
                severity="critical",
            )
            proposals.append({
                "title": "Brute Force Followed by Successful Logon",
                "stanza_name": "Brute_Force_Followed_By_Success_Corre_T1110",
                "severity": "critical",
                "mitre_id": "T1110.001",
                "mitre_tactic": "Credential Access / Initial Access",
                "index": idx,
                "sourcetype": stype,
                "description": "Correlates 5+ failed authentication attempts followed by a successful login from the same source IP and user within the dispatch window.",
                "gap_rationale": f"Analyzed {len(env['savedsearches'])} existing searches: even if basic failed logins are tracked, successful compromise following brute force is not correlated on index '{idx}'.",
                "origin": "gap_analysis",
                "spl": spl,
                "correlation_enabled": True,
                "correlation_type": "stats_threshold",
                "correlation_threshold": "failed_count >= 5 AND success_count >= 1",
                "correlation_window": "15m",
                "earliest_time": "-15m",
                "sample_trigger_log": f'type=USER_AUTH msg=audit(1710000100.101:441): pid=4122 uid=0 auid=1001 ses=12 msg=\'op=PAM:authentication acct="admin_svc" exe="/usr/sbin/sshd" hostname=192.168.10.99 addr=192.168.10.99 terminal=ssh res=failed\'',
            })

        # 2. Audit Log Tampering / Service Stop / Auditd Manipulation (T1562.001 / T1070)
        if "auditctl" not in existing_searches_text and "1102" not in existing_searches_text:
            idx, stype = pick_target(["audit", "syslog", "security", "sysmon"], "linux:audit")
            spl = self._build_env_aware_spl(
                env=env,
                index=idx,
                sourcetype=stype,
                core_filter_and_stats=(
                    '(type=CONFIG_CHANGE OR type=DAEMON_END OR EventCode=1102 OR "auditctl -D" OR "service auditd stop" OR "systemctl stop auditd" OR "wevtutil cl") '
                    "| eval src_ip=coalesce(src_ip, addr, host), user=coalesce(user, acct, auid, \"root\") "
                    "| stats count, values(exe) as process, values(_raw) as raw_sample by host, user, src_ip "
                    "| where count >= 1"
                ),
                title="Audit Telemetry Tampering or Log Clearing",
                mitre_tactic="Defense Evasion",
                severity="critical",
            )
            proposals.append({
                "title": "Audit Telemetry Tampering or Log Clearing",
                "stanza_name": "Audit_Telemetry_Tampering_Corre_T1562",
                "severity": "critical",
                "mitre_id": "T1562.001",
                "mitre_tactic": "Defense Evasion",
                "index": idx,
                "sourcetype": stype,
                "description": "Detects stopping of auditd/syslog daemons, flushing of audit rules (auditctl -D), or clearing of security event logs.",
                "gap_rationale": f"Blind spot in Defense Evasion: no existing detection monitors telemetry blinding or audit daemon shutdown on index '{idx}'.",
                "origin": "gap_analysis",
                "spl": spl,
                "correlation_enabled": False,
                "sample_trigger_log": 'type=CONFIG_CHANGE msg=audit(1710000200.512:809): auid=1000 ses=4 op=remove_rule key="privileged" list=4 res=1 exe="/sbin/auditctl" hostname=workstation01 addr=192.168.10.25',
            })

        # 3. Unauthorized Privilege Escalation / Sudoers & Admin Group Modification (T1548.003 / T1098)
        if "sudoers" not in existing_searches_text and "visudo" not in existing_searches_text:
            idx, stype = pick_target(["audit", "secure", "syslog", "wineventlog"], "linux:audit")
            spl = self._build_env_aware_spl(
                env=env,
                index=idx,
                sourcetype=stype,
                core_filter_and_stats=(
                    '("/etc/sudoers" OR "visudo" OR "usermod -aG wheel" OR "usermod -aG sudo" OR EventCode=4728 OR EventCode=4732 OR "COMMAND=/bin/su") '
                    "| eval src_ip=coalesce(src_ip, addr, host), user=coalesce(user, acct, auid, \"unknown\") "
                    "| stats count, values(exe) as command_exec by host, user, src_ip "
                    "| where count >= 1"
                ),
                title="Unauthorized Sudoers or Admin Group Escalation",
                mitre_tactic="Privilege Escalation / Persistence",
                severity="high",
            )
            proposals.append({
                "title": "Unauthorized Sudoers or Admin Group Escalation",
                "stanza_name": "Privilege_Escalation_Sudoers_Admin_Corre_T1548",
                "severity": "high",
                "mitre_id": "T1548.003",
                "mitre_tactic": "Privilege Escalation / Persistence",
                "index": idx,
                "sourcetype": stype,
                "description": "Alerts when /etc/sudoers is modified, a user is added to wheel/sudo/Administrators, or unauthorized root elevation occurs.",
                "gap_rationale": f"Coverage gap in Privilege Escalation (T1548.003): sudoers policy tampering and wheel/admin group changes are not explicitly alerted.",
                "origin": "gap_analysis",
                "spl": spl,
                "correlation_enabled": False,
                "sample_trigger_log": 'type=SYSCALL msg=audit(1710000300.221:912): arch=c000003e syscall=257 success=yes exit=3 auid=1002 uid=0 gid=0 exe="/usr/sbin/visudo" name="/etc/sudoers" addr=192.168.10.44 acct="dev_user"',
            })

        # 4. Scheduled Task / Cron Persistence Creation (T1053.003)
        if "crontab" not in existing_searches_text and "/etc/cron" not in existing_searches_text:
            idx, stype = pick_target(["audit", "cron", "syslog", "sysmon"], "linux:audit")
            spl = self._build_env_aware_spl(
                env=env,
                index=idx,
                sourcetype=stype,
                core_filter_and_stats=(
                    '("/etc/cron" OR "/var/spool/cron" OR exe="*/crontab" OR EventCode=4698 OR "schtasks /create") '
                    "| eval src_ip=coalesce(src_ip, addr, host), user=coalesce(user, acct, auid, \"unknown\") "
                    "| stats count, values(name) as target_path, values(exe) as binary by host, user, src_ip "
                    "| where count >= 1"
                ),
                title="Scheduled Cron or Task Persistence Modification",
                mitre_tactic="Persistence / Execution",
                severity="high",
            )
            proposals.append({
                "title": "Scheduled Cron or Task Persistence Modification",
                "stanza_name": "Scheduled_Task_Cron_Persistence_Corre_T1053",
                "severity": "high",
                "mitre_id": "T1053.003",
                "mitre_tactic": "Persistence / Execution",
                "index": idx,
                "sourcetype": stype,
                "description": "Detects creation or modification of cron jobs (/etc/cron*, /var/spool/cron) or Windows scheduled tasks used by adversaries for persistence.",
                "gap_rationale": "Persistence tactic gap: scheduled job creation (T1053) is a primary persistence mechanism not covered in current savedsearches.conf.",
                "origin": "gap_analysis",
                "spl": spl,
                "correlation_enabled": False,
                "sample_trigger_log": 'type=PATH msg=audit(1710000400.119:955): item=0 name="/var/spool/cron/root" nametype=CREATE exe="/usr/bin/crontab" acct="operator1" addr=192.168.10.15',
            })

        # 5. Asset Inventory / Unknown Host or Out-of-Policy Network Connection (Lookup-Enriched)
        asset_lookup_name = "host.csv" if "host.csv" in env["lookups_files"] else next(iter(env["lookups_files"].keys()), "host.csv")
        idx, stype = pick_target(["firewall", "pan", "forti", "asa", "net", "syslog", "audit"], sourcetypes_list[0])
        spl = self._build_env_aware_spl(
            env=env,
            index=idx,
            sourcetype=stype,
            core_filter_and_stats=(
                '(src_ip=* OR addr=* OR "Accepted" OR "session opened" OR action=allowed) '
                "| eval src_ip=coalesce(src_ip, addr, client_ip), user=coalesce(user, acct, \"network_flow\") "
                "| where isnotnull(src_ip) AND src_ip!=\"127.0.0.1\" AND src_ip!=\"?\" "
                f"| lookup {asset_lookup_name} ip AS src_ip OUTPUT hostname AS known_asset_hostname "
                "| where isnull(known_asset_hostname) "
                "| stats count, values(host) as dest_hosts by user, src_ip "
                "| where count >= 1"
            ),
            title="Unregistered / Rogue Source IP Activity (Asset Lookup Mismatch)",
            mitre_tactic="Lateral Movement / Discovery",
            severity="high",
            lookup_file=asset_lookup_name,
        )
        proposals.append({
            "title": "Unregistered / Rogue Source IP Activity (Asset Lookup Mismatch)",
            "stanza_name": "Rogue_Source_IP_Asset_Mismatch_Corre_T1046",
            "severity": "high",
            "mitre_id": "T1046",
            "mitre_tactic": "Lateral Movement / Discovery",
            "index": idx,
            "sourcetype": stype,
            "lookup_file": asset_lookup_name,
            "lookup_match_field": "ip AS src_ip OUTPUT hostname AS known_asset_hostname",
            "description": f"Cross-references active source IPs against '{asset_lookup_name}' and alerts whenever connections originate from an IP not registered in the program asset inventory.",
            "gap_rationale": f"Leverages lookup table '{asset_lookup_name}' ({len(env['assets'])} known assets) to detect rogue devices or lateral movement from unapproved subnets.",
            "origin": "gap_analysis",
            "spl": spl,
            "correlation_enabled": True,
            "correlation_type": "lookup_mismatch",
            "correlation_threshold": "isnull(known_asset_hostname)",
            "sample_trigger_log": 'type=USER_START msg=audit(1710000500.771:998): pid=5901 uid=0 auid=1001 ses=21 msg=\'op=PAM:session_open acct="root" exe="/usr/sbin/sshd" hostname=10.99.88.250 addr=10.99.88.250 terminal=ssh res=success\'',
        })

        # 6. If disabled inputs exist in inputs.conf (e.g., UDP/TCP syslog or network appliances), create a targeted alert & enablement recommendation
        if disabled_inputs:
            first_disabled = disabled_inputs[0]
            dkv = env["inputs"].get(first_disabled, {})
            d_idx = dkv.get("index", primary_index)
            d_stype = dkv.get("sourcetype", "syslog")
            spl = self._build_env_aware_spl(
                env=env,
                index=d_idx,
                sourcetype=d_stype,
                core_filter_and_stats=(
                    '("deny" OR "drop" OR "blocked" OR "ACL_DENY" OR "authentication failure" OR "config" OR "link down") '
                    '| rex field=_raw "(?<src_ip>\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})" '
                    '| eval src_ip=coalesce(src_ip, host), user=coalesce(user, "netadmin") '
                    "| stats count by host, user, src_ip "
                    "| where count >= 5"
                ),
                title=f"Network / Appliance Security Event Surge ({d_stype})",
                mitre_tactic="Command and Control / Network Effects",
                severity="medium",
            )
            proposals.append({
                "title": f"Network / Appliance Security Event Surge ({d_stype})",
                "stanza_name": f"Network_Appliance_Security_Surge_Corre_T1071",
                "severity": "medium",
                "mitre_id": "T1071",
                "mitre_tactic": "Command and Control / Network Effects",
                "index": d_idx,
                "sourcetype": d_stype,
                "description": f"Monitors {d_stype} telemetry from input [{first_disabled}] for repeated ACL drops, authentication failures, or unauthorized appliance config changes.",
                "gap_rationale": f"Detected disabled or unmonitored input stanza [{first_disabled}] in inputs.conf (sourcetype={d_stype}) lacking field extractions in props.conf and savedsearches coverage.",
                "origin": "gap_analysis",
                "spl": spl,
                "required_props_stanza": f"[{d_stype}]\nSHOULD_LINEMERGE = false\nLINE_BREAKER = ([\\r\\n]+)\nEXTRACT-src_ip = (?i)(?:src|from|client)[=_\\s]+(?P<src_ip>\\d{{1,3}}\\.\\d{{1,3}}\\.\\d{{1,3}}\\.\\d{{1,3}})\nEXTRACT-user = (?i)(?:user|acct|login)[=_\\s]+\"?(?P<user>[a-zA-Z0-9_.-]+)\"?",
                "sample_trigger_log": '<134>Mar 15 12:00:01 fw-core-01 %ASA-4-106023: Deny tcp src outside:172.16.99.41/54321 dst inside:192.168.10.10/22 by access-group "OUTSIDE_IN" user="netadmin"',
            })

        # Fill the remaining core attack surfaces with broad starter coverage.
        # These baselines intentionally avoid device-specific event signatures so
        # a new workspace starts useful and can be tailored after tuning.
        proposed_mitre = {(p.get("mitre_id") or "").split(".")[0] for p in proposals}
        for surface in ATTACK_SURFACE_CATALOG:
            for technique in surface["techniques"]:
                mitre_base = technique["mitre_id"].split(".")[0]
                if mitre_base in proposed_mitre or mitre_base.lower() in existing_searches_text:
                    continue
                baseline = self._build_baseline_proposal(surface["surface_id"], technique["mitre_id"])
                proposals.append(baseline)
                proposed_mitre.add(mitre_base)

        for proposal_index, proposal in enumerate(proposals):
            offset = proposal_index % 5
            proposal["cron_schedule"] = "*/5 * * * *" if offset == 0 else f"{offset}-59/5 * * * *"
            proposal.setdefault("earliest_time", "-10m@m")
            proposal.setdefault("latest_time", "-5m@m")
            proposal.setdefault("playbook_steps", DEFAULT_PLAYBOOK_STEPS)

        record_step(f"Upserting {len(proposals)} tailored and baseline Alert Cards...", 80)
        created_cards = []
        for prop in proposals:
            res = self.execute_tool("upsert_alert_card", {"alert_spec": prop})
            tool_trace.append({"tool": "upsert_alert_card", "args": {"title": prop["title"]}, "result_summary": str(res)})
            created_cards.append(self.store.alerts[res["alert_id"]])

        coverage_summary = {
            "app_name": env["app_name"],
            "discovered_apps": env["discovered_apps"],
            "indexes": list(env["indexes"].keys()),
            "sourcetypes": env["sourcetypes"],
            "enabled_inputs_count": len(enabled_inputs),
            "disabled_inputs": disabled_inputs,
            "existing_alerts_count": len(env["savedsearches"]),
            "assets_count": len(env["assets"]),
            "playbooks_count": len(env["playbooks"]),
            "unparsed_sourcetypes": unparsed_sourcetypes,
            "has_write_alert_db": env["has_write_alert_db"],
            "has_linux_norm": env["has_linux_norm"],
            "generated_alerts_count": len(created_cards),
        }

        self.store.gap_analysis_status = {
            "running": False,
            "completed": True,
            "step": f"Gap analysis complete â€” {len(created_cards)} tailored detection cards ready.",
            "progress": 100,
            "logs": self.store.gap_analysis_status["logs"] + [f"Generated {len(created_cards)} detections tailored to {env['app_name']}."],
            "coverage_summary": coverage_summary,
        }

        # Add an initial summary message to Co-Pilot Chat
        summary_lines = [
            f"**Gap Analysis Complete for `{env['app_name']}`**",
            f"- **Indexes discovered**: {', '.join(coverage_summary['indexes']) if coverage_summary['indexes'] else 'None (using default `main`)'}",
            f"- **Sourcetypes**: {', '.join(coverage_summary['sourcetypes'][:8]) if coverage_summary['sourcetypes'] else 'Standard syslog / audit'}",
            f"- **Existing Saved Searches**: {coverage_summary['existing_alerts_count']} analyzed",
            f"- **Asset Lookups**: {coverage_summary['assets_count']} host rows across {', '.join(env['lookups_files'].keys()) or 'no CSVs uploaded'}",
        ]
        if disabled_inputs:
            summary_lines.append(f"- **Blind Spot Notice**: Found {len(disabled_inputs)} disabled input(s) in `inputs.conf` (`{', '.join(disabled_inputs[:3])}`). Added a ready-to-enable detection & `props.conf` extraction stanza.")
        if unparsed_sourcetypes:
            summary_lines.append(f"- **Data Sufficiency Note**: Sourcetype(s) `{', '.join(unparsed_sourcetypes[:3])}` have no explicit `props.conf` field extractions. Paste a sample raw log in chat if you want custom `EXTRACT-` regex rules built.")
        summary_lines.append(f"\nI have populated **{len(created_cards)} recommended Alert Cards** in the **Alerts** workbench. You can check/uncheck any card, open **Advanced Settings** to tune lookups/correlations/playbooks, or tell me in chat what custom alerts you'd like to build.")

        assistant_msg = {
            "role": "assistant",
            "content": "\n".join(summary_lines),
            "tool_calls": tool_trace,
        }
        self.store.chat_history.append(assistant_msg)

        return {
            "status": self.store.gap_analysis_status,
            "alerts": list(self.store.alerts.values()),
            "assistant_message": assistant_msg,
        }

    # =========================================================================
    # Co-Pilot Chat Interaction (LM AI agent)
    # =========================================================================
    def chat(
        self,
        user_message: str,
        model_override: Optional[str] = None,
        force_override: bool = False,
    ) -> Dict[str, Any]:
        if not self.api_key or not self.agent_id or not self.organization:
            raise PermissionError("Connect the LM AI token, agent ID, and organization before using the Co-Pilot.")

        self.store.chat_history.append({"role": "user", "content": user_message})
        env = self.store.parse_environment_model()
        memory = self._ensure_context_memory(env=env)
        relevant_excerpts = self._retrieve_context_excerpts(
            query=user_message,
            memory=memory,
            limit=10,
        )
        active_inputs = {
            stanza: {
                "index": values.get("index"),
                "sourcetype": values.get("sourcetype"),
            }
            for stanza, values in env["inputs"].items()
            if values.get("disabled", "0") != "1"
        }
        context = {
            "context_memory": {
                "environment_summary": memory.get("environment_summary", ""),
                "detection_domains": memory.get("detection_domains", []),
                "missing_evidence": memory.get("missing_evidence", []),
            },
            "environment": {
                "app_name": env["app_name"],
                "active_indexes": sorted({
                    values.get("index") for values in active_inputs.values() if values.get("index")
                }),
                "active_sourcetypes": sorted({
                    values.get("sourcetype") for values in active_inputs.values() if values.get("sourcetype")
                }),
                "inputs": active_inputs,
                "lookups": list(env["lookups_files"].keys()),
            },
            "relevant_context_files": relevant_excerpts,
            "alerts": [
                {
                    "id": alert.get("id"),
                    "title": alert.get("title"),
                    "status": alert.get("status"),
                    "priority": alert.get("priority"),
                    "mitre_id": alert.get("mitre_id"),
                    "index": alert.get("index"),
                    "sourcetype": alert.get("sourcetype"),
                    "spl": (alert.get("spl") or "")[:650],
                }
                for alert in self.store.alerts.values()
            ],
            "recent_conversation": self.store.chat_history[-8:],
        }
        self._debug_event(
            "context",
            "Co-Pilot context assembled",
            f"{len(context['relevant_context_files'])} relevant file excerpt(s), {len(context['alerts'])} alert card(s), "
            f"{len(context['recent_conversation'])} recent message(s).",
            {"selected_files": [item["name"] for item in relevant_excerpts]},
        )
        prompt = (
            "You are the Splunk Detection Builder SOC Co-Pilot. Answer the user's request using only the supplied "
            "local context. You may propose new alert_specs or update an existing alert by returning its id. Follow "
            "Splunk best practices: explicit index/sourcetype, filter early, aggregate before thresholds, delayed "
            "overlapping windows, staggered schedules, and entity suppression. Keep detections broad enough to catch "
            "equivalent activity without becoming noisy. Every generated alert needs relevance_basis and a concise "
            "default playbook_steps field covering validation, investigation, scoping, "
            "and containment. If a choice would materially improve the detection, guide the user with one concise "
            "question object containing 2-5 practical options and allow_custom=true. Do not ask about details that can "
            "be inferred from context. If evidence is insufficient, ask that guided question and return no alert_specs. "
            "Never claim an alert was created unless its complete specification is included in alert_specs. Include debug_trace with concise, "
            "audit-friendly summaries of evidence checked and decisions made; do not expose hidden chain-of-thought.\n\n"
            f"User request:\n{user_message}\n\nLocal workspace context:\n{json.dumps(context)}"
        )
        if force_override:
            prompt += (
                "\n\nFORCE OVERRIDE: Continue with a provisional draft even if context is incomplete. Clearly state "
                "assumptions and the additional files or sample logs that would improve confidence. Do not stop with "
                "only a clarification question."
            )
        schema = {
            "type": "object",
            "properties": {
                "reply": {"type": "string"},
                "alert_specs": {
                    "type": "array",
                    "items": {"type": "object", "additionalProperties": True},
                },
                "question": {
                    "type": "object",
                    "properties": {
                        "prompt": {"type": "string"},
                        "options": {"type": "array", "items": {"type": "string"}},
                        "allow_custom": {"type": "boolean"},
                    },
                    "required": ["prompt", "options", "allow_custom"],
                },
                "debug_trace": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "step": {"type": "string"},
                            "summary": {"type": "string"},
                        },
                        "required": ["step", "summary"],
                    },
                },
            },
            "required": ["reply", "alert_specs", "debug_trace"],
        }
        result = self._run_lm_agent_completion(
            prompt=prompt,
            structured_output_schema=schema,
            timeout_seconds=600,
        )
        raw_specs = result.get("alert_specs")
        if isinstance(raw_specs, dict):
            raw_specs = [raw_specs]
        if not isinstance(raw_specs, list):
            raw_specs = result.get("alerts")
        if isinstance(raw_specs, dict):
            raw_specs = [raw_specs]
        if not isinstance(raw_specs, list):
            raw_specs = [result["alert"]] if isinstance(result.get("alert"), dict) else []
        created_alerts = []
        for spec in raw_specs:
            if not isinstance(spec, dict) or not spec.get("title"):
                continue
            spec["origin"] = "ai_copilot"
            if not spec.get("playbook_steps"):
                spec["playbook_steps"] = DEFAULT_PLAYBOOK_STEPS
            created_alerts.append(self.store.upsert_alert(spec))
        remote_reply = str(result.get("reply") or "The LM AI agent completed without a response.")
        claimed_creation = bool(re.search(r"\b(created|generated|added|proposed)\b", remote_reply, re.IGNORECASE))
        if claimed_creation and not created_alerts and not result.get("question"):
            remote_reply += (
                "\n\nNo complete alert specification was returned, so nothing was added to the workbench. "
                "Please retry or describe the desired behavior more specifically."
            )
        assistant_msg = {
            "role": "assistant",
            "content": remote_reply,
            "tool_calls": [],
            "model": self.agent_id,
            "question": result.get("question") if isinstance(result.get("question"), dict) else None,
            "created_alert_ids": [alert["id"] for alert in created_alerts],
        }
        self.store.chat_history.append(assistant_msg)
        return {
            "reply": assistant_msg,
            "alerts": list(self.store.alerts.values()),
        }

    def _local_soc_copilot_turn(self, user_message: str, env: Dict[str, Any], tool_trace: List[Dict[str, Any]]) -> str:
        msg_lower = user_message.lower().strip()
        indexes = list(env["indexes"].keys()) or ["main"]
        primary_index = indexes[0]
        sourcetypes = env["sourcetypes"] or ["linux:audit", "syslog"]
        primary_stype = sourcetypes[0]

        # Case A: Did the user paste a raw sample log line (e.g. syslog, key=value, auditd, JSON, ASA/firewall)?
        looks_like_raw_log = (
            ("msg=audit(" in user_message)
            or ("<" in user_message and ">" in user_message and ":" in user_message)
            or (len(re.findall(r"\b[a-zA-Z0-9_]+=[^\s]+", user_message)) >= 3)
            or ("EventCode=" in user_message)
            or (re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", user_message) and len(user_message) > 55)
        )

        if looks_like_raw_log and not msg_lower.startswith(("create ", "build ", "can you ")):
            return self._handle_sample_log_submission(user_message, env, tool_trace)

        # Case B: Is the request too broad/vague for a beginner SOC user?
        # Examples: "alert when someone logs in", "watch the firewall", "detect brute force", "monitor files", "help me make an alert"
        word_count = len(msg_lower.split())
        has_specific_threshold = bool(re.search(r"(\d+\s*(?:times|attempts|failures|events|mins|minutes|seconds|m|s)|>=|>|every\s+\d+|cron|threshold|root|admin|sudo|port\s+\d+|event\s*\d+)", msg_lower))
        is_vague_login = any(p in msg_lower for p in ["someone logs in", "when user logs in", "login alert", "alert on login", "track logins", "watch logins"]) and not has_specific_threshold
        is_vague_fw = any(p in msg_lower for p in ["watch the firewall", "firewall alert", "monitor firewall", "network alert", "watch network"]) and not has_specific_threshold
        is_vague_general = word_count <= 7 and any(p in msg_lower for p in ["make an alert", "create an alert", "new alert", "add alert", "monitor usb", "watch files", "detect malware"]) and not has_specific_threshold

        if is_vague_login or is_vague_fw or is_vague_general:
            if is_vague_login:
                question = (
                    "I can build a tailored authentication alert for your environment right away. Since login activity can be noisy in a SOC, let's narrow down a few specifics first:\n\n"
                    f"1. **Which log source / index?** (I see `{', '.join(indexes)}` with sourcetypes `{', '.join(sourcetypes[:4])}` â€” should we target Linux SSH/auditd, Windows Security Event Logs, or an application login?)\n"
                    "2. **Failed vs. Successful Logins?** Do you want to alert on:\n"
                    "   - Repeated **failed login attempts** (e.g., `>= 5 failures within 5 minutes` â€” Brute Force),\n"
                    "   - **Successful logins to privileged accounts** (like `root` or `admin` outside business hours), or\n"
                    "   - **Failed logins followed by a success** from the same IP?\n"
                    f"3. **Authorized Exclusions / Lookups**: Should we filter out or enrich against your asset table (`{next(iter(env['lookups_files'].keys()), 'host.csv')}`)?"
                )
                missing = ["target_sourcetype", "login_outcome (failed vs. success)", "threshold_count & time_window", "excluded_admin_users_or_subnets"]
            elif is_vague_fw:
                disabled_note = ""
                disabled_in = [s for s, kv in env["inputs"].items() if kv.get("disabled") == "1"]
                if disabled_in:
                    disabled_note = f"\n*(Note: In your `inputs.conf`, I noticed `{disabled_in[0]}` is currently set to `disabled = 1` and has no field extractions in `props.conf` yet!)*"
                question = (
                    f"Let's design a high-signal firewall / network detection without flooding your analysts.{disabled_note}\n\n"
                    "Could you share a couple of details (or paste **1 sample raw firewall log line**)?\n"
                    "1. **What behavior should trigger the alert?**\n"
                    "   - **Blocked/Denied traffic spikes** from a single source IP (Port Scanning / Reconnaissance)\n"
                    "   - **Outbound connections to unauthorized ports/external IPs** (Command & Control / Exfiltration)\n"
                    "   - **Firewall configuration or ACL changes**\n"
                    "2. **Threshold & Window**: For example, `>= 15 denied packets within 5 minutes`?\n"
                    "3. **Sample Log Line (Data Sufficiency Check)**: Because firewall log formats vary (`src=`, `src_ip=`, Cisco ASA, Palo Alto, FortiGate), please **paste a sample raw log line** so I can automatically generate the `props.conf` field extractions and exact SPL!"
                )
                missing = ["firewall_behavior_type", "threshold_count", "sample_raw_firewall_log_line", "props.conf_EXTRACT_stanza"]
            else:
                question = (
                    "I'd love to help you build that detection! To make sure the alert is accurate for your Splunk environment and doesn't cause false positives, could you tell me:\n\n"
                    f"1. **Target System / Log Source**: Which index or sourcetype should we watch? (Currently available: `{', '.join(indexes)}` / `{', '.join(sourcetypes[:4])}`)\n"
                    "2. **Trigger Condition & Threshold**: Should it fire on **every single event** (`count >= 1`) or only after a **threshold** (e.g., `>= 5 events in 5 minutes`)?\n"
                    "3. **Sample Log Line (if custom device/app)**: If this log source isn't already extracted in `props.conf`, feel free to paste a **sample raw log line** here and I'll write both the `props.conf` extraction and the SPL query."
                )
                missing = ["target_index_and_sourcetype", "trigger_threshold_and_window", "sample_raw_log_if_custom"]

            clarify_res = self.execute_tool(
                "request_clarification_or_sample_log",
                {"question": question, "missing_fields": missing},
            )
            tool_trace.append({"tool": "request_clarification_or_sample_log", "args": {"missing_fields": missing}, "result_summary": str(clarify_res)[:220]})
            return question

        # Case C: Check if the user is asking for a log source that lacks props.conf extractions & sample logs
        requested_unparsed_source = None
        for kw in ["firewall", "asa", "palo", "forti", "router", "switch", "custom app", "icds", "udp", "tcp"]:
            if kw in msg_lower:
                # Check if props.conf has any matching stanza
                if not any(kw in st.lower() for st in env["props"].keys()):
                    requested_unparsed_source = kw
                    break

        # Even if props.conf is missing for a newly mentioned source, if the user gave concrete parameters,
        # we BOTH create the draft Alert Card (including a generated props.conf stanza!) AND ask them to verify with a sample log!
        card, explanation = self._build_alert_from_natural_language(user_message, env, tool_trace)

        if requested_unparsed_source and not env["sample_logs"]:
            clarify_q = (
                f"**Data Sufficiency Notice**: Your ingested `props.conf` does not currently have field extractions (`EXTRACT-src_ip`, `EXTRACT-action`, etc.) for `{requested_unparsed_source}` logs. "
                "I have pre-populated a draft `props.conf` extraction stanza inside the new Alert Card's **Advanced Settings**, but if you **paste a sample raw log line** in chat, I will tune the exact regex to match your hardware's log format."
            )
            self.execute_tool(
                "request_clarification_or_sample_log",
                {"question": clarify_q, "missing_fields": [f"props.conf stanza for {requested_unparsed_source}", "sample_raw_log"]},
            )
            tool_trace.append({
                "tool": "request_clarification_or_sample_log",
                "args": {"missing_fields": [f"props.conf stanza for {requested_unparsed_source}", "sample_raw_log"]},
                "result_summary": "Flagged missing props.conf extraction and requested sample log verification.",
            })
            explanation += f"\n\n---\n{clarify_q}"

        return explanation

    def _handle_sample_log_submission(self, raw_log: str, env: Dict[str, Any], tool_trace: List[Dict[str, Any]]) -> str:
        """
        Parses a user-pasted raw log line, extracts fields, creates a props.conf stanza and
        updates/creates an Alert Card tailored to that exact log format.
        """
        kv_pairs = re.findall(r"([a-zA-Z0-9_.-]+)=(\"[^\"]*\"|'[^']*'|[^\s]+)", raw_log)
        ip_matches = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", raw_log)

        extracted_keys = [k for k, _ in kv_pairs]
        src_field = "src_ip"
        for candidate in ["src_ip", "src", "addr", "client_ip", "rem_ip", "saddr"]:
            if candidate in extracted_keys:
                src_field = candidate
                break

        user_field = "user"
        for candidate in ["user", "acct", "auid", "uid", "username", "login"]:
            if candidate in extracted_keys:
                user_field = candidate
                break

        indexes = list(env["indexes"].keys()) or ["main"]
        idx = indexes[0]
        stype = "custom:device:syslog"
        if "msg=audit(" in raw_log:
            stype = "linux:audit"
        elif "%ASA-" in raw_log:
            stype = "cisco:asa"
        elif "EventCode=" in raw_log:
            stype = "WinEventLog:Security"

        props_stanza = (
            f"[{stype}]\n"
            f"SHOULD_LINEMERGE = false\n"
            f"LINE_BREAKER = ([\\r\\n]+)\n"
            f"EXTRACT-auto_ip = (?i)(?:{src_field}|src|addr|from)[=:\\s]+\"?(?P<src_ip>\\d{{1,3}}\\.\\d{{1,3}}\\.\\d{{1,3}}\\.\\d{{1,3}})\"?\n"
            f"EXTRACT-auto_user = (?i)(?:{user_field}|user|acct)[=:\\s]+\"?(?P<user>[a-zA-Z0-9_.-]+)\"?"
        )

        title = f"Custom Log Pattern Detection ({stype})"
        spl = self._build_env_aware_spl(
            env=env,
            index=idx,
            sourcetype=stype,
            core_filter_and_stats=(
                f'| rex field=_raw "(?:{src_field}|src|addr)[=:\\s]+\\\"?(?<extracted_ip>\\d{{1,3}}\\.\\d{{1,3}}\\.\\d{{1,3}}\\.\\d{{1,3}})" '
                f"| eval src_ip=coalesce({src_field}, extracted_ip, host), user=coalesce({user_field}, \"unknown\") "
                "| stats count by host, user, src_ip "
                "| where count >= 1"
            ),
            title=title,
            mitre_tactic="Execution / Initial Access",
            severity="high",
        )

        spec = {
            "title": title,
            "severity": "high",
            "mitre_id": "T1059",
            "mitre_tactic": "Execution / Initial Access",
            "index": idx,
            "sourcetype": stype,
            "description": f"Generated directly from your pasted sample log line. Extracts `{src_field}` -> `src_ip` and `{user_field}` -> `user`.",
            "gap_rationale": "Custom detection synthesized from user-provided raw sample telemetry.",
            "origin": "chat_co_pilot",
            "spl": spl,
            "sample_trigger_log": raw_log.strip(),
            "required_props_stanza": props_stanza,
        }

        res = self.execute_tool("upsert_alert_card", {"alert_spec": spec})
        tool_trace.append({"tool": "upsert_alert_card", "args": {"title": title}, "result_summary": str(res)})

        return (
            f"I analyzed your sample log line and extracted:\n"
            f"- **Detected Sourcetype**: `{stype}` (Target Index: `{idx}`)\n"
            f"- **Key-Value Fields Found**: `{', '.join(extracted_keys[:10]) if extracted_keys else 'Positional syslog fields'}`\n"
            f"- **IP Addresses in Sample**: `{', '.join(ip_matches) if ip_matches else 'None detected'}`\n\n"
            f"I have created the **`{title}`** card in the **Alerts** pane, complete with:\n"
            f"1. **Ready-to-deploy `props.conf` extraction stanza** (`EXTRACT-auto_ip` & `EXTRACT-auto_user`)\n"
            f"2. **Environment-matched SPL query** and your sample log attached as a synthetic test case."
        )

    def _build_alert_from_natural_language(
        self, user_message: str, env: Dict[str, Any], tool_trace: List[Dict[str, Any]]
    ) -> tuple[Dict[str, Any], str]:
        msg_lower = user_message.lower()
        indexes = list(env["indexes"].keys()) or ["main"]
        sourcetypes = env["sourcetypes"] or ["linux:audit", "syslog"]

        # Extract any threshold number mentioned by user (e.g. "5 failed", "10 times", ">= 3")
        num_match = re.search(r"(?:>=|>|at least|more than|over|after)?\s*(\d+)\s*(?:times|attempts|failures|events|logins|packets|connections)?", msg_lower)
        threshold_num = int(num_match.group(1)) if num_match else 1
        if any(w in msg_lower for w in ["brute", "repeated", "multiple", "spike", "flood", "scan"]) and threshold_num == 1:
            threshold_num = 5

        # Extract any time window mentioned (e.g. "5m", "10 minutes", "1 hour")
        win_match = re.search(r"(\d+)\s*(m|min|mins|minutes|h|hr|hours|s|sec|seconds)\b", msg_lower)
        if win_match:
            amt = win_match.group(1)
            unit = win_match.group(2)[0]
            earliest_window = f"-{amt}{unit}"
        else:
            earliest_window = "-5m"

        # Determine domain of the requested alert
        idx = indexes[0]
        stype = sourcetypes[0]
        lookup_file = "host.csv" if "host.csv" in env["lookups_files"] else next(iter(env["lookups_files"].keys()), "host.csv")
        props_stanza = ""

        if any(k in msg_lower for k in ["ssh", "login", "logon", "auth", "password", "brute", "root", "failed"]):
            title = "Custom SSH / Authentication Threshold Detection"
            mitre_id = "T1110" if "fail" in msg_lower or "brute" in msg_lower else "T1078"
            mitre_tactic = "Credential Access" if mitre_id == "T1110" else "Initial Access / Privilege Escalation"
            severity = "critical" if "root" in msg_lower or threshold_num >= 5 else "high"
            outcome_filter = 'res=failed OR "Failed password" OR EventCode=4625' if ("fail" in msg_lower or "brute" in msg_lower) else 'res=success OR "Accepted password" OR EventCode=4624'
            user_filter = ' (acct="root" OR user="root" OR uid=0)' if "root" in msg_lower else ""
            core = (
                f"(type=USER_AUTH OR type=USER_LOGIN OR {outcome_filter}){user_filter} "
                "| eval src_ip=coalesce(src_ip, addr, host), user=coalesce(user, acct, auid, \"unknown\") "
                f"| stats count by host, user, src_ip | where count >= {threshold_num}"
            )
            sample_log = 'type=USER_AUTH msg=audit(1710000900.123:551): pid=8821 uid=0 auid=4294967295 ses=4294967295 msg=\'op=PAM:authentication acct="root" exe="/usr/sbin/sshd" hostname=192.168.10.77 addr=192.168.10.77 terminal=ssh res=failed\''
        elif any(k in msg_lower for k in ["usb", "removable", "media", "mount", "storage"]):
            title = "Unauthorized USB / Removable Media Mount Detection"
            mitre_id = "T1091"
            mitre_tactic = "Initial Access / Exfiltration"
            severity = "high"
            core = (
                '("usb" OR "Mass Storage" OR "/media/" OR "/mnt/" OR syscall=165 OR EventCode=6416) '
                "| eval src_ip=coalesce(src_ip, addr, host), user=coalesce(user, acct, auid, \"local_user\") "
                f"| stats count, values(exe) as mount_proc by host, user, src_ip | where count >= {threshold_num}"
            )
            sample_log = 'type=SYSCALL msg=audit(1710000950.321:612): arch=c000003e syscall=165 success=yes auid=1001 uid=0 exe="/bin/mount" key="usb_mount" addr=192.168.10.21 acct="analyst1"'
        elif any(k in msg_lower for k in ["firewall", "port", "scan", "deny", "drop", "acl", "network", "outbound"]):
            title = "Network Firewall Deny / Port Scan Threshold Alert"
            mitre_id = "T1046"
            mitre_tactic = "Discovery / Command and Control"
            severity = "high"
            stype = next((s for s in sourcetypes if any(x in s.lower() for x in ["fw", "pan", "asa", "forti", "syslog"])), "syslog")
            core = (
                '("Deny" OR "DROP" OR "blocked" OR action="blocked" OR action="drop") '
                '| rex field=_raw "(?:src|from|addr)[=:\\s]+(?<extracted_src>\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})" '
                '| eval src_ip=coalesce(src_ip, extracted_src, host), user=coalesce(user, "network_flow") '
                f"| stats count, dc(dest_port) as unique_ports by host, user, src_ip | where count >= {threshold_num}"
            )
            props_stanza = (
                f"[{stype}]\nSHOULD_LINEMERGE = false\n"
                "EXTRACT-fw_src_ip = (?i)(?:src|source_ip|client)[=:\\s]+(?P<src_ip>\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})\n"
                "EXTRACT-fw_dest_port = (?i)(?:dpt|dst_port|dport)[=:\\s/]+(?P<dest_port>\\d+)"
            )
            sample_log = '<134>Mar 15 14:22:10 fw01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=192.168.10.200 DST=192.168.10.10 PROTO=TCP SPT=51244 DPT=22'
        elif any(k in msg_lower for k in ["file", "etc/passwd", "etc/shadow", "fim", "integrity", "permission", "chmod", "chown"]):
            title = "Critical File Integrity & Permission Change Detection"
            mitre_id = "T1222.002"
            mitre_tactic = "Defense Evasion / Credential Access"
            severity = "critical"
            core = (
                '(name="/etc/passwd" OR name="/etc/shadow" OR name="/etc/sudoers" OR syscall=90 OR syscall=92 OR exe="*/chmod" OR exe="*/chown") '
                "| eval src_ip=coalesce(src_ip, addr, host), user=coalesce(user, acct, auid, \"root\") "
                f"| stats count, values(name) as target_file, values(exe) as process by host, user, src_ip | where count >= {threshold_num}"
            )
            sample_log = 'type=PATH msg=audit(1710001050.881:719): item=0 name="/etc/shadow" nametype=NORMAL exe="/usr/bin/chmod" acct="admin" addr=192.168.10.11'
        else:
            # Extract clean title from user request
            clean_words = re.sub(r"^(?:please\s+|can you\s+|i want to\s+|create\s+|build\s+|add\s+|an?\s+|alert\s+(?:for|on|when)\s+)+", "", user_message.strip(), flags=re.IGNORECASE)
            title = (clean_words[:62].strip().title() or "Custom Program Security Detection")
            mitre_id = "T1059"
            mitre_tactic = "Execution / Defense Evasion"
            severity = "high"
            keywords = [w for w in re.findall(r"[a-zA-Z0-9_./-]+", clean_words) if len(w) > 3 and w.lower() not in {"alert", "when", "that", "with", "from", "into", "more", "than", "times", "minutes"}][:4]
            kw_expr = " OR ".join([f'"{k}"' for k in keywords]) if keywords else '"error" OR "denied" OR "failed"'
            core = (
                f"({kw_expr}) "
                "| eval src_ip=coalesce(src_ip, addr, host), user=coalesce(user, acct, auid, \"unknown\") "
                f"| stats count by host, user, src_ip | where count >= {threshold_num}"
            )
            sample_log = f'type=SYSCALL msg=audit(1710001100.100:801): exe="/usr/bin/bash" msg=\'{keywords[0] if keywords else "suspicious_event"}\' acct="operator" addr=192.168.10.50'

        spl = self._build_env_aware_spl(
            env=env,
            index=idx,
            sourcetype=stype,
            core_filter_and_stats=core,
            title=title,
            mitre_tactic=mitre_tactic,
            severity=severity,
            lookup_file=lookup_file,
        )

        spec = {
            "title": title,
            "severity": severity,
            "mitre_id": mitre_id,
            "mitre_tactic": mitre_tactic,
            "index": idx,
            "sourcetype": stype,
            "description": f"Custom detection created via Co-Pilot chat: {user_message}",
            "gap_rationale": "Author-defined custom detection rule tailored to program environment.",
            "origin": "chat_co_pilot",
            "spl": spl,
            "earliest_time": earliest_window,
            "correlation_enabled": threshold_num > 1,
            "correlation_threshold": f"count >= {threshold_num}",
            "correlation_window": earliest_window.lstrip("-"),
            "lookup_file": lookup_file,
            "sample_trigger_log": sample_log,
            "required_props_stanza": props_stanza,
        }

        res = self.execute_tool("upsert_alert_card", {"alert_spec": spec})
        tool_trace.append({"tool": "upsert_alert_card", "args": {"title": title}, "result_summary": str(res)})
        card = self.store.alerts[res["alert_id"]]

        reply = (
            f"I have added **`{card['title']}`** (`{card['mitre_id']}`) to the **Alerts** workbench.\n\n"
            f"- **Target Index & Sourcetype**: `index=\"{card['index']}\" sourcetype=\"{card['sourcetype']}\"`\n"
            f"- **Threshold & Window**: `{card['correlation_threshold']}` over `{card['earliest_time']}` (`{card['cron_schedule']}`)\n"
            f"- **Generated SPL**:\n```spl\n{card['spl']}\n```\n"
            "You can click **Advanced Settings** on the card to customize lookup enrichment, correlation thresholds, throttling, or the SOC analyst triage playbook."
        )
        return card, reply
