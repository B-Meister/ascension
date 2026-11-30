import json
import mimetypes
import os
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict
from urllib.parse import parse_qs, unquote, urlparse

from backend.agent_harness import STRICT_ALLOWED_TOOLS, AgentHarness
from backend.config_parser import MANDATORY_SPLUNK_SPECS, ContextStore
from backend.packager import build_splunk_package

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
FONTS_DIR = Path(__file__).resolve().parent.parent / "fonts"

STORE = ContextStore()
HARNESS = AgentHarness(STORE)


def _load_starter_template(template_type: str = "universal_soc") -> list[Dict[str, Any]]:
    """
    Loads a clean, universal starter Splunk environment template for users who want
    to test or bootstrap a new program environment before dropping their own files.
    """
    added = []
    if template_type == "universal_soc":
        added.append(
            STORE.add_node(
                "indexes.conf",
                "etc/apps/Program_SOC_Monitoring/local/indexes.conf",
                (
                    "[endpoint_security_index]\n"
                    "homePath = $SPLUNK_DB/endpoint_security_index/db\n"
                    "coldPath = $SPLUNK_DB/endpoint_security_index/colddb\n"
                    "thawedPath = $SPLUNK_DB/endpoint_security_index/thaweddb\n\n"
                    "[network_telemetry_index]\n"
                    "homePath = $SPLUNK_DB/network_telemetry_index/db\n"
                    "coldPath = $SPLUNK_DB/network_telemetry_index/colddb\n"
                    "thawedPath = $SPLUNK_DB/network_telemetry_index/thaweddb\n"
                ),
                source_type="template",
            )
        )
        added.append(
            STORE.add_node(
                "inputs.conf",
                "etc/apps/Program_SOC_Monitoring/local/inputs.conf",
                (
                    "[monitor:///var/log/audit/audit.log]\n"
                    "disabled = 0\n"
                    "index = endpoint_security_index\n"
                    "sourcetype = linux:audit\n\n"
                    "[WinEventLog://Security]\n"
                    "disabled = 0\n"
                    "index = endpoint_security_index\n"
                    "sourcetype = WinEventLog:Security\n\n"
                    "[udp://5514]\n"
                    "disabled = 1\n"
                    "index = network_telemetry_index\n"
                    "sourcetype = firewall:syslog\n"
                ),
                source_type="template",
            )
        )
        added.append(
            STORE.add_node(
                "props.conf",
                "etc/apps/Program_SOC_Monitoring/local/props.conf",
                (
                    "[linux:audit]\n"
                    "SHOULD_LINEMERGE = false\n"
                    "LINE_BREAKER = ([\\r\\n]+)\n"
                    "EXTRACT-audit_fields = type=(?P<type>[^\\s]+).*?(?:acct=\"?(?P<acct>[^\"\\s]+)\"?)?.*?(?:addr=(?P<addr>[^\\s]+))?.*?(?:res=(?P<res>[^\\s'\"]+))?\n"
                    "LOOKUP-asset_enrichment = host_lookup ip AS addr OUTPUT hostname AS asset_hostname\n"
                ),
                source_type="template",
            )
        )
        added.append(
            STORE.add_node(
                "transforms.conf",
                "etc/apps/Program_SOC_Monitoring/local/transforms.conf",
                (
                    "[host_lookup]\n"
                    "filename = host.csv\n"
                    "case_sensitive_match = false\n\n"
                    "[playbook_look_up]\n"
                    "filename = playbook_look_up.csv\n"
                    "case_sensitive_match = false\n"
                ),
                source_type="template",
            )
        )
        added.append(
            STORE.add_node(
                "macros.conf",
                "etc/apps/Program_SOC_Monitoring/local/macros.conf",
                (
                    "[linux_log_normalization]\n"
                    "definition = eval user=coalesce(user, acct, auid, \"unknown\"), src_ip=coalesce(src_ip, addr, host)\n"
                    "iseval = 0\n\n"
                    "[write_alert_db(5)]\n"
                    "args = rule_name, tactic, severity, user_field, ip_field\n"
                    'definition = eval Rule="$rule_name$", Tactic="$tactic$", Severity="$severity$", User=$user_field$, IP=$ip_field$, Time=strftime(now(), "%Y-%m-%d %H:%M:%S"), Status="Unmitigated", Notes="", ID=md5(Rule.Time.User.IP) | lookup playbook_look_up.csv Rule OUTPUT Plan | table ID, Time, Rule, Tactic, Severity, User, IP, Status, Notes, Plan | outputlookup append=true alert_mitigation_db\n'
                    "iseval = 0\n"
                ),
                source_type="template",
            )
        )
        added.append(
            STORE.add_node(
                "collections.conf",
                "etc/apps/Program_SOC_Monitoring/local/collections.conf",
                (
                    "[alert_mitigation_db]\n"
                    "enforceTypes = false\n"
                    "field.ID = string\n"
                    "field.Time = string\n"
                    "field.Rule = string\n"
                    "field.Tactic = string\n"
                    "field.Severity = string\n"
                    "field.User = string\n"
                    "field.IP = string\n"
                    "field.Status = string\n"
                    "field.Notes = string\n"
                ),
                source_type="template",
            )
        )
        added.append(
            STORE.add_node(
                "savedsearches.conf",
                "etc/apps/Program_SOC_Monitoring/local/savedsearches.conf",
                (
                    "[Account_Created_Corre_T1136]\n"
                    "description = Detects local user account creation.\n"
                    "cron_schedule = */5 * * * *\n"
                    "dispatch.earliest_time = -5m\n"
                    "dispatch.latest_time = now\n"
                    'search = index="endpoint_security_index" sourcetype="linux:audit" (type=ADD_USER OR EventCode=4720) | `linux_log_normalization` | stats count by host, user, src_ip | where count >= 1 | `write_alert_db("Account Created", "Persistence", "medium", user, src_ip)`\n'
                ),
                source_type="template",
            )
        )
        added.append(
            STORE.add_node(
                "host.csv",
                "etc/apps/Program_SOC_Monitoring/lookups/host.csv",
                (
                    "ip,hostname,mac,subnet,role\n"
                    "192.168.10.10,srv-app-01,00:1A:2B:3C:4D:01,192.168.10.0/24,Application Server\n"
                    "192.168.10.20,wks-eng-01,00:1A:2B:3C:4D:02,192.168.10.0/24,Engineering Workstation\n"
                    "192.168.10.30,db-core-01,00:1A:2B:3C:4D:03,192.168.10.0/24,Database Server\n"
                ),
                source_type="template",
            )
        )
        added.append(
            STORE.add_node(
                "playbook_look_up.csv",
                "etc/apps/Program_SOC_Monitoring/lookups/playbook_look_up.csv",
                (
                    "Rule,Plan\n"
                    '"Account Created","1. Verify authorized change ticket for account creation.\n2. Inspect user creation command and parent process.\n3. Escalate unauthorized accounts to SOC Lead."\n'
                ),
                source_type="template",
            )
        )
    return added


class DetectionBuilderRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        # Keep console output clean
        pass

    def _send_json(self, data: Any, status: int = 200) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, data: bytes, content_type: str, filename: str = "", status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(data)

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8", errors="replace"))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        route = parsed.path

        try:
            if route == "/api/state":
                self._send_json({
                    "config": {
                        "configured": bool(HARNESS.api_key and HARNESS.agent_id and HARNESS.organization),
                        "masked_key": (HARNESS.api_key[:6] + "..." + HARNESS.api_key[-4:]) if len(HARNESS.api_key) > 10 else ("***" if HARNESS.api_key else ""),
                        "api_base": HARNESS.api_base,
                        "agent_id": HARNESS.agent_id,
                        "organization": HARNESS.organization,
                        "max_parallel_agents": HARNESS.max_parallel_agents,
                        "usage": HARNESS.usage,
                        "offline_guardrails": "LOCAL_CONTEXT_TOOLS_ONLY",
                        "allowed_tools": sorted(list(STRICT_ALLOWED_TOOLS)),
                    },
                    "nodes": STORE.list_public_nodes(),
                    "checklist": STORE.get_checklist_status(),
                    "mandatory_specs": MANDATORY_SPLUNK_SPECS,
                    "environment": STORE.parse_environment_model(),
                    "alerts": list(STORE.alerts.values()),
                    "can_undo": len(STORE.deleted_alerts_stack) > 0,
                    "undo_count": len(STORE.deleted_alerts_stack),
                    "chat_history": STORE.chat_history,
                    "gap_analysis": STORE.gap_analysis_status,
                    "context_memory": HARNESS.get_context_memory_state(),
                    "workspaces": STORE.list_workspaces(),
                    "workspace": {
                        "id": STORE.current_workspace_id,
                        "name": STORE.workspace_name,
                    },
                    "scan_report": STORE.last_scan_report,
                })
                return

            if route == "/api/debug":
                self._send_json(HARNESS.get_debug_state())
                return

            if route == "/api/gap-status":
                generated_ids = STORE.gap_analysis_status.get("generated_alert_ids", [])
                self._send_json({
                    "gap_analysis": STORE.gap_analysis_status,
                    "alerts": [
                        STORE.alerts[alert_id]
                        for alert_id in generated_ids
                        if alert_id in STORE.alerts
                    ],
                    "usage": HARNESS.usage,
                })
                return

            if route == "/api/memory/search":
                qs = parse_qs(parsed.query)
                query = (qs.get("q") or [""])[0]
                kind = (qs.get("kind") or ["all"])[0]
                limit = int((qs.get("limit") or ["20"])[0])
                if kind not in ("all", "context", "existing_alert", "generated_alert"):
                    self._send_json({"error": "Invalid memory kind"}, status=400)
                    return
                self._send_json(HARNESS.search_memory(query=query, kind=kind, limit=limit))
                return

            if route.startswith("/api/context/node-content"):
                qs = parse_qs(parsed.query)
                node_id = (qs.get("id") or [""])[0]
                node = STORE.nodes.get(node_id)
                if not node:
                    self._send_json({"error": "Node not found"}, status=404)
                    return
                self._send_json({
                    "id": node["id"],
                    "name": node["name"],
                    "path": node["path"],
                    "category": node["category"],
                    "subkind": node["subkind"],
                    "content": node["content"][:50000],
                })
                return

            # Serve static frontend files
            if route == "/" or route == "/index.html":
                target_file = FRONTEND_DIR / "index.html"
            elif route.startswith("/fonts/"):
                rel = unquote(route[len("/fonts/"):])
                target_file = (FONTS_DIR / rel).resolve()
                if not str(target_file).startswith(str(FONTS_DIR.resolve())):
                    self._send_json({"error": "Forbidden"}, status=403)
                    return
            else:
                rel = unquote(route.lstrip("/"))
                target_file = (FRONTEND_DIR / rel).resolve()
                if not str(target_file).startswith(str(FRONTEND_DIR.resolve())):
                    self._send_json({"error": "Forbidden"}, status=403)
                    return

            if target_file.exists() and target_file.is_file():
                ctype, _ = mimetypes.guess_type(str(target_file))
                if not ctype:
                    ctype = "application/octet-stream"
                self._send_bytes(target_file.read_bytes(), ctype)
                return

            self._send_json({"error": f"Not found: {route}"}, status=404)
        except Exception as e:
            traceback.print_exc()
            self._send_json({"error": str(e)}, status=500)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        route = parsed.path

        try:
            body = self._read_json_body()

            if route == "/api/config":
                api_key = str(body.get("token") or body.get("api_key")) if ("token" in body or "api_key" in body) else None
                api_base = body.get("api_base")
                agent_id = body.get("agent_id")
                organization = body.get("organization")
                max_parallel_agents = body.get("max_parallel_agents")
                res = HARNESS.configure(
                    api_key=api_key,
                    api_base=api_base,
                    agent_id=agent_id,
                    organization=organization,
                    max_parallel_agents=max_parallel_agents,
                )
                self._send_json(res)
                return

            if route == "/api/config/test":
                result = HARNESS.test_connection()
                self._send_json({**result, "usage": HARNESS.usage})
                return

            if route == "/api/debug/clear":
                HARNESS.clear_debug_state()
                self._send_json(HARNESS.get_debug_state())
                return

            if route == "/api/workspaces/select":
                workspace_id = str(body.get("id") or "")
                name = str(body.get("name") or "")
                create_new = bool(body.get("create_new", False))
                workspace = STORE.create_or_switch_workspace(
                    name=name,
                    workspace_id=workspace_id,
                    create_new=create_new,
                )
                HARNESS.clear_debug_state()
                self._send_json({
                    "workspace": workspace,
                    "workspaces": STORE.list_workspaces(),
                    "nodes": STORE.list_public_nodes(),
                    "checklist": STORE.get_checklist_status(),
                    "environment": STORE.parse_environment_model(),
                    "alerts": list(STORE.alerts.values()),
                    "chat_history": STORE.chat_history,
                    "gap_analysis": STORE.gap_analysis_status,
                    "usage": HARNESS.usage,
                })
                return

            if route == "/api/workspaces/rename":
                workspace = STORE.rename_current_workspace(str(body.get("name") or ""))
                self._send_json({"workspace": workspace, "workspaces": STORE.list_workspaces()})
                return

            if route == "/api/context/upload":
                # Accepts {"files": [{"name": "...", "path": "...", "content": "..."}]}
                files = body.get("files") or []
                added = []
                for f in files:
                    name = str(f.get("name") or "unnamed.txt")
                    path = str(f.get("path") or name)
                    content = str(f.get("content") or "")
                    added.append(STORE.add_node(name, path, content, source_type="upload"))
                self._send_json({
                    "added": added,
                    "nodes": STORE.list_public_nodes(),
                    "checklist": STORE.get_checklist_status(),
                    "environment": STORE.parse_environment_model(),
                    "alerts": list(STORE.alerts.values()),
                })
                return

            if route == "/api/context/scan-path":
                folder_path = str(body.get("path") or "").strip()
                if not folder_path:
                    self._send_json({"error": "Please provide a local file or directory path."}, status=400)
                    return
                added = STORE.scan_local_directory(folder_path)
                self._send_json({
                    "added_count": len(added),
                    "added": added,
                    "nodes": STORE.list_public_nodes(),
                    "checklist": STORE.get_checklist_status(),
                    "environment": STORE.parse_environment_model(),
                    "scan_report": STORE.last_scan_report,
                    "alerts": list(STORE.alerts.values()),
                })
                return

            if route == "/api/context/load-template":
                ttype = str(body.get("template") or "universal_soc")
                added = _load_starter_template(ttype)
                self._send_json({
                    "added_count": len(added),
                    "added": added,
                    "nodes": STORE.list_public_nodes(),
                    "checklist": STORE.get_checklist_status(),
                    "environment": STORE.parse_environment_model(),
                    "alerts": list(STORE.alerts.values()),
                })
                return

            if route == "/api/context/remove":
                node_id = str(body.get("id") or "")
                STORE.remove_node(node_id)
                self._send_json({
                    "nodes": STORE.list_public_nodes(),
                    "checklist": STORE.get_checklist_status(),
                    "environment": STORE.parse_environment_model(),
                })
                return

            if route == "/api/context/clear":
                STORE.clear_nodes()
                self._send_json({
                    "nodes": [],
                    "checklist": STORE.get_checklist_status(),
                    "environment": STORE.parse_environment_model(),
                })
                return

            if route == "/api/gap-analysis":
                result = HARNESS.run_gap_analysis(
                    force=bool(body.get("force", False)),
                    index_preferences=body.get("index_preferences"),
                )
                self._send_json({
                    "gap_analysis": result["status"],
                    "alerts": result["alerts"],
                    "chat_history": STORE.chat_history,
                    "environment": STORE.parse_environment_model(),
                    "usage": HARNESS.usage,
                    "context_memory": HARNESS.get_context_memory_state(),
                })
                return

            if route == "/api/index-review":
                self._send_json({
                    **HARNESS.review_index_relevance(),
                    "usage": HARNESS.usage,
                })
                return

            if route == "/api/alerts/upsert":
                spec = body.get("alert") or body
                card = STORE.upsert_alert(spec)
                self._send_json({
                    "alert": card,
                    "alerts": list(STORE.alerts.values()),
                })
                return

            if route == "/api/alerts/delete":
                alert_id = str(body.get("id") or "")
                removed = STORE.delete_alert(alert_id)
                self._send_json({
                    "removed": removed,
                    "alerts": list(STORE.alerts.values()),
                    "can_undo": len(STORE.deleted_alerts_stack) > 0,
                    "undo_count": len(STORE.deleted_alerts_stack),
                })
                return

            if route == "/api/alerts/delete-selected":
                requested_ids = {
                    str(alert_id) for alert_id in (body.get("ids") or [])
                }
                if not requested_ids:
                    requested_ids = {
                        alert_id
                        for alert_id, alert in STORE.alerts.items()
                        if alert.get("selected", False)
                    }
                removed = []
                for alert_id in list(requested_ids):
                    alert = STORE.delete_alert(alert_id)
                    if alert:
                        removed.append(alert)
                self._send_json({
                    "removed": removed,
                    "alerts": list(STORE.alerts.values()),
                    "can_undo": len(STORE.deleted_alerts_stack) > 0,
                    "undo_count": len(STORE.deleted_alerts_stack),
                })
                return

            if route == "/api/alerts/undo":
                restored = STORE.undo_delete_alert()
                self._send_json({
                    "restored": restored,
                    "alerts": list(STORE.alerts.values()),
                    "can_undo": len(STORE.deleted_alerts_stack) > 0,
                    "undo_count": len(STORE.deleted_alerts_stack),
                })
                return

            if route == "/api/chat":
                message = str(body.get("message") or "").strip()
                if not message:
                    self._send_json({"error": "Message cannot be empty."}, status=400)
                    return
                res = HARNESS.chat(
                    user_message=message,
                    force_override=bool(body.get("force", False)),
                )
                self._send_json({
                    "reply": res["reply"],
                    "chat_history": STORE.chat_history,
                    "alerts": res["alerts"],
                    "usage": HARNESS.usage,
                    "context_memory": HARNESS.get_context_memory_state(),
                })
                return

            if route == "/api/build":
                test_mode = str(body.get("test_mode") or "live_simulator")
                splunk_path = str(body.get("splunk_path") or r"C:\Program Files\Splunk")
                custom_app_name = str(body.get("app_name") or "")
                zip_bytes = build_splunk_package(
                    store=STORE,
                    test_mode=test_mode,
                    splunk_install_path=splunk_path,
                    custom_app_name=custom_app_name,
                )
                env = STORE.parse_environment_model()
                app_label = custom_app_name.strip() or env.get("app_name") or "Splunk_Program_Detections"
                filename = f"{app_label}_Detection_Bundle.zip"
                self._send_bytes(zip_bytes, "application/zip", filename=filename)
                return

            self._send_json({"error": f"Unknown endpoint: {route}"}, status=404)
        except FileNotFoundError as fnf:
            self._send_json({"error": str(fnf)}, status=404)
        except PermissionError as exc:
            self._send_json({"error": str(exc), "requires_ai": True}, status=401)
        except RuntimeError as exc:
            self._send_json({"error": str(exc)}, status=502)
        except Exception as e:
            traceback.print_exc()
            self._send_json({"error": str(e)}, status=500)


def run_server(host: str = "127.0.0.1", port: int = 8765) -> None:
    server = ThreadingHTTPServer((host, port), DetectionBuilderRequestHandler)
    print(f"Splunk Detection Builder running at http://{host}:{port}")
    server.serve_forever()


if __name__ == "__main__":
    port_env = int(os.environ.get("PORT", "8765"))
    run_server(host="127.0.0.1", port=port_env)
