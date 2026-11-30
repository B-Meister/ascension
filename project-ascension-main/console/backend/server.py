"""Live Console | Local Web Server.

A single-process, stdlib-only (`http.server`) HTTP server that serves both
the Live Console's JSON REST API and its own static frontend on one
localhost-only port — architecturally modeled on the Lumen reference tool.

Routes
------
GET  /                        Serve the frontend SPA shell.
GET  /api/state                Model/engine status, recording state, recent commands.
POST /api/exec                 {command, cwd?} -> start a shell command, returns {execution_id}.
GET  /api/exec/status?id=...   Poll a single execution's live status/output.
POST /api/recording/start      Start a new recording session.
POST /api/recording/stop       Stop the active recording session.
POST /api/chat                 {message} -> direct chat with the configured local AI model.
POST /api/report/generate      {program, contract, severity} -> generate+save a report
                                 from the current recording via `report_bridge`.
GET  /api/debug                AI Debug panel event feed.
POST /api/debug/clear          Clear the AI Debug panel.
POST /api/debug/diagnose       {error, context?} -> on-demand AI diagnosis of pasted error text.

Every route is wrapped so that unhandled exceptions are both returned to the
caller *and* fed to the AI Debugger for automatic diagnosis — this is the
"AI debug feature that debugs the application when there are errors".
"""

import json
import mimetypes
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict
from urllib.parse import parse_qs, unquote, urlparse

from console.backend.ai_debugger import get_shared_debugger
from console.backend.report_bridge import generate_report_from_session, recorded_commands_summary
from console.backend.session_recorder import get_shared_recorder
from modules import bridge
from modules.config import Config
from modules.logger import get_logger

logger = get_logger("ascension.console.server")

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

RECORDER = get_shared_recorder()

_ai_engine_instance = None
_ai_engine_lock = threading.Lock()
_ai_engine_init_error: str = ""


def _get_ai_engine():
    """Lazily constructs and caches the shared `AIEngine` instance.

    Initialization (embedding model, vector store, compliance engine) is
    deferred until the first command/chat/report action needs it, so the
    Live Console's HTTP server itself starts instantly.

    Returns:
        AIEngine: The shared engine instance.

    Raises:
        RuntimeError: If initialization failed; the original error is
            included and also logged to the AI Debug panel.
    """
    global _ai_engine_instance, _ai_engine_init_error
    if _ai_engine_instance is not None:
        return _ai_engine_instance
    with _ai_engine_lock:
        if _ai_engine_instance is None:
            try:
                from modules.ai_engine import get_shared_ai_engine

                _ai_engine_instance = get_shared_ai_engine()
            except Exception as exc:
                _ai_engine_init_error = str(exc)
                logger.error(f"AI engine initialization failed: {exc}")
                raise RuntimeError(f"AI engine initialization failed: {exc}") from exc
    return _ai_engine_instance


DEBUGGER = get_shared_debugger(ai_engine_provider=_get_ai_engine)


def _mirror_to_live_feed(event_type: str, detail: str, status: str) -> None:
    """Hook wired into `RECORDER.on_event` to mirror console activity.

    Posts to the same `modules.bridge` live feed consumed by the main
    Streamlit app's Live Ops tab, so terminal activity recorded here shows
    up there in real time (and vice versa, since both read the same file).
    """
    try:
        bridge.add_event(event_type, detail, status, source="LiveConsole")
    except Exception as exc:
        logger.debug(f"Live feed mirror failed: {exc}")


RECORDER.on_event = _mirror_to_live_feed


class LiveConsoleRequestHandler(BaseHTTPRequestHandler):
    """Routes Live Console HTTP requests to the JSON API or static frontend."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
        """Suppresses the default stdlib access log in favor of the app logger."""
        return

    # -- Response helpers -----------------------------------------------------

    def _send_json(self, data: Any, status: int = 200) -> None:
        body = json.dumps(data, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, data: bytes, content_type: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8", errors="replace") or "{}")

    def _handle_exception(self, exc: Exception, route: str) -> None:
        """Returns a JSON 500 and feeds the error to the AI Debugger."""
        tb = traceback.format_exc()
        logger.error(f"Unhandled error on {route}: {exc}\n{tb}")
        diagnosis = DEBUGGER.diagnose_error(tb, context=f"route={route}", source=route)
        self._send_json(
            {"error": str(exc), "ai_diagnosis": diagnosis["diagnosis"], "ai_used": diagnosis["ai_used"]},
            status=500,
        )

    # -- GET --------------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler naming
        parsed = urlparse(self.path)
        route = parsed.path
        try:
            if route == "/api/state":
                self._send_json(self._build_state())
                return

            if route == "/api/exec/status":
                qs = parse_qs(parsed.query)
                execution_id = (qs.get("id") or [""])[0]
                execution = RECORDER.get_execution(execution_id)
                if execution is None:
                    self._send_json({"error": "Unknown execution id"}, status=404)
                    return
                self._send_json(execution)
                return

            if route == "/api/debug":
                self._send_json(DEBUGGER.get_debug_state())
                return

            self._serve_static(route)
        except Exception as exc:
            self._handle_exception(exc, route)

    def _serve_static(self, route: str) -> None:
        """Serves a file from `FRONTEND_DIR`, defaulting to `index.html`."""
        if route in ("/", "/index.html"):
            target = FRONTEND_DIR / "index.html"
        else:
            rel = unquote(route.lstrip("/"))
            target = (FRONTEND_DIR / rel).resolve()
            if not str(target).startswith(str(FRONTEND_DIR.resolve())):
                self._send_json({"error": "Forbidden"}, status=403)
                return

        if target.exists() and target.is_file():
            ctype, _ = mimetypes.guess_type(str(target))
            self._send_bytes(target.read_bytes(), ctype or "application/octet-stream")
            return
        self._send_json({"error": f"Not found: {route}"}, status=404)

    def _build_state(self) -> Dict[str, Any]:
        """Assembles the `/api/state` payload."""
        recording_status = RECORDER.status()
        ai_available = False
        ai_error = ""
        try:
            engine = _get_ai_engine()
            ai_available = bool(engine.check_connection()) if hasattr(engine, "check_connection") else True
        except Exception as exc:
            ai_error = str(exc)

        return {
            "recording": recording_status,
            "model": {
                "name": Config.MODEL_NAME,
                "inference_engine": Config.INFERENCE_ENGINE,
                "available": ai_available,
                "error": ai_error,
            },
            "summary": recorded_commands_summary(recording_status["commands"]),
            "server": {
                "host": Config.CONSOLE_HOST,
                "port": Config.CONSOLE_PORT,
            },
        }

    # -- POST -------------------------------------------------------------

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler naming
        parsed = urlparse(self.path)
        route = parsed.path
        try:
            body = self._read_json_body()

            if route == "/api/exec":
                command = str(body.get("command") or "").strip()
                if not command:
                    self._send_json({"error": "Command cannot be empty."}, status=400)
                    return
                execution_id = RECORDER.execute(command, cwd=body.get("cwd"))
                self._send_json({"execution_id": execution_id})
                return

            if route == "/api/recording/start":
                self._send_json(RECORDER.start_recording())
                return

            if route == "/api/recording/stop":
                self._send_json(RECORDER.stop_recording())
                return

            if route == "/api/chat":
                self._handle_chat(body)
                return

            if route == "/api/report/generate":
                self._handle_report_generate(body)
                return

            if route == "/api/debug/clear":
                DEBUGGER.clear_debug_state()
                self._send_json(DEBUGGER.get_debug_state())
                return

            if route == "/api/debug/diagnose":
                error_text = str(body.get("error") or "").strip()
                if not error_text:
                    self._send_json({"error": "Provide error text to diagnose."}, status=400)
                    return
                result = DEBUGGER.diagnose_error(
                    error_text, context=str(body.get("context") or ""), source="manual"
                )
                self._send_json(result)
                return

            self._send_json({"error": f"Unknown endpoint: {route}"}, status=404)
        except Exception as exc:
            self._handle_exception(exc, route)

    def _handle_chat(self, body: Dict[str, Any]) -> None:
        """Direct chat with the configured local AI model (no RAG/report context)."""
        message = str(body.get("message") or "").strip()
        if not message:
            self._send_json({"error": "Message cannot be empty."}, status=400)
            return
        DEBUGGER.log_request("Chat request sent", message[:300])
        try:
            engine = _get_ai_engine()
            response = engine.provider.generate(
                prompt=message,
                system_prompt=(
                    "You are the Project ASCENSION Live Console assistant. Answer concisely "
                    "and technically; this is a penetration-testing and reporting tool."
                ),
                stream=False,
            )
            content = ""
            if isinstance(response, dict):
                content = str(response.get("message", {}).get("content", "")).strip()
            DEBUGGER.log_response("Chat response received", content[:300])
            self._send_json({"reply": content})
        except Exception as exc:
            diagnosis = DEBUGGER.diagnose_error(str(exc), context="chat request", source="/api/chat")
            self._send_json(
                {"error": str(exc), "ai_diagnosis": diagnosis["diagnosis"]}, status=502
            )

    def _handle_report_generate(self, body: Dict[str, Any]) -> None:
        """Generates and saves a report from the current recorded session."""
        program = str(body.get("program") or Config.DEFAULT_PROGRAM_NAME)
        contract = str(body.get("contract") or Config.DEFAULT_CONTRACT_ID)
        severity = str(body.get("severity") or "Medium")
        host = str(body.get("host") or "")
        user_notes = str(body.get("notes") or "")

        transcript = RECORDER.get_transcript()
        try:
            engine = _get_ai_engine()
        except Exception as exc:
            diagnosis = DEBUGGER.diagnose_error(
                str(exc), context="report generation - AI engine init", source="/api/report/generate"
            )
            self._send_json(
                {"success": False, "error": str(exc), "ai_diagnosis": diagnosis["diagnosis"]},
                status=502,
            )
            return

        result = generate_report_from_session(
            ai_engine=engine,
            transcript=transcript,
            program=program,
            contract=contract,
            severity=severity,
            host=host,
            user_notes=user_notes,
        )
        self._send_json(result, status=200 if result.get("success") else 502)


def run_server(host: str = "127.0.0.1", port: int = 8799) -> None:
    """Starts the Live Console HTTP server and blocks until interrupted.

    Args:
        host: Bind address. Must remain `127.0.0.1` (localhost-only) in any
            normal deployment — this server executes arbitrary shell commands
            submitted by whoever can reach it.
        port: TCP port to listen on.
    """
    server = ThreadingHTTPServer((host, port), LiveConsoleRequestHandler)
    logger.info(f"Live Console running at http://{host}:{port}")
    print(f"Project ASCENSION Live Console running at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Live Console shutting down.")
    finally:
        server.server_close()


if __name__ == "__main__":
    run_server(host=Config.CONSOLE_HOST, port=Config.CONSOLE_PORT)
