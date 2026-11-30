"""Live Console | AI Request/Error Debug Panel.

Tracks AI request activity (prompts, responses, retries, errors) in a ring
buffer for display in the frontend's debug panel, modeled on Lumen's
`agent_harness._debug_event` / `get_debug_state` pattern.

Beyond passive logging, this module adds an *active* diagnosis feature: when
the Live Console server catches an unhandled exception, it asks the
configured local AI model to explain the error and suggest a fix, so the
operator gets an actionable explanation instead of a bare traceback. If the
AI call itself fails (e.g. the model server is down), a static heuristic
summary is returned instead so error diagnosis can never itself crash the
debugger.
"""

import threading
import time
import uuid
from typing import Any, Dict, List, Optional

from modules.logger import get_logger

logger = get_logger("ascension.console.ai_debugger")

MAX_EVENTS_DEFAULT = 200


class AIDebugger:
    """Ring-buffer debug event log plus AI-assisted error diagnosis."""

    def __init__(self, ai_engine_provider=None, max_events: int = MAX_EVENTS_DEFAULT) -> None:
        """Initializes the debugger.

        Args:
            ai_engine_provider: A zero-argument callable returning the shared
                `AIEngine` instance (lazily resolved, so the console server
                can start before model initialization completes).
            max_events: Maximum number of debug events retained in memory.
        """
        self._lock = threading.Lock()
        self._max_events = max_events
        self.events: List[Dict[str, Any]] = []
        self._ai_engine_provider = ai_engine_provider

    def _event(
        self, event_type: str, title: str, detail: str = "", data: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Appends a debug event to the ring buffer.

        Args:
            event_type: Short category tag (e.g. 'request', 'error', 'ai_diagnosis').
            title: Short human-readable summary line.
            detail: Longer free-text detail (truncated for safety).
            data: Optional structured metadata.

        Returns:
            Dict[str, Any]: The created event.
        """
        event = {
            "id": f"dbg_{uuid.uuid4().hex[:10]}",
            "timestamp": time.time(),
            "type": event_type,
            "title": title,
            "detail": str(detail)[:4000],
            "data": data or {},
        }
        with self._lock:
            self.events.append(event)
            if len(self.events) > self._max_events:
                self.events = self.events[-self._max_events :]
        return event

    def log_info(self, title: str, detail: str = "", data: Optional[Dict[str, Any]] = None) -> None:
        """Records an informational debug event (request/response/activity)."""
        self._event("info", title, detail, data)

    def log_request(self, title: str, detail: str = "", data: Optional[Dict[str, Any]] = None) -> None:
        """Records an outbound AI request event."""
        self._event("request", title, detail, data)

    def log_response(self, title: str, detail: str = "", data: Optional[Dict[str, Any]] = None) -> None:
        """Records an AI response event."""
        self._event("response", title, detail, data)

    def log_retry(self, title: str, detail: str = "", data: Optional[Dict[str, Any]] = None) -> None:
        """Records a retry event."""
        self._event("retry", title, detail, data)

    def log_error(self, title: str, detail: str = "", data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Records an error event and returns it (for chaining into diagnosis)."""
        return self._event("error", title, detail, data)

    def get_debug_state(self) -> Dict[str, Any]:
        """Returns the current debug panel state for the frontend.

        Returns:
            Dict[str, Any]: Event list plus a coarse activity summary.
        """
        with self._lock:
            events = list(self.events)
        error_count = sum(1 for e in events if e["type"] in ("error", "ai_diagnosis_error"))
        return {
            "events": events[::-1],  # newest first, matches the terminal-log reading order
            "event_count": len(events),
            "error_count": error_count,
        }

    def clear_debug_state(self) -> None:
        """Clears all recorded debug events."""
        with self._lock:
            self.events = []

    # -- Active AI diagnosis ------------------------------------------------

    def diagnose_error(
        self, error_text: str, context: str = "", source: str = "exception"
    ) -> Dict[str, Any]:
        """Asks the configured local AI model to explain an error and suggest a fix.

        Falls back to a short heuristic explanation (no AI call) if the model
        provider is unavailable, so a broken AI backend can never prevent the
        operator from at least seeing *something* actionable.

        Args:
            error_text: The exception message/traceback or pasted error text.
            context: Optional extra context (e.g. the failing route, recent
                commands) to include in the diagnosis prompt.
            source: Short label for where the error came from (e.g. a route
                name), recorded alongside the diagnosis.

        Returns:
            Dict[str, Any]: `{"diagnosis": str, "ai_used": bool}`.
        """
        self.log_error("Error captured", error_text, {"source": source})

        provider = None
        try:
            if self._ai_engine_provider:
                engine = self._ai_engine_provider()
                provider = getattr(engine, "provider", None)
        except Exception as exc:
            logger.debug(f"AI engine unavailable for diagnosis: {exc}")

        if provider is None or not hasattr(provider, "generate"):
            diagnosis = self._heuristic_diagnosis(error_text)
            self._event(
                "ai_diagnosis",
                "Heuristic diagnosis (AI model unavailable)",
                diagnosis,
                {"source": source, "ai_used": False},
            )
            return {"diagnosis": diagnosis, "ai_used": False}

        prompt = (
            "You are an application debugging assistant embedded in a local, air-gapped "
            "security tool called Project ASCENSION. Explain the following error in plain "
            "language: what most likely caused it, and a concrete, specific next step to fix "
            "it. Be concise (3-6 sentences). Do not ask clarifying questions; make your best "
            "diagnosis from the information given.\n\n"
            f"Context: {context or 'none provided'}\n\n"
            f"Error:\n{error_text[:6000]}"
        )
        try:
            response = provider.generate(
                prompt=prompt,
                system_prompt=(
                    "You are a terse, accurate software debugging assistant. "
                    "Never fabricate file names or line numbers that are not in the input."
                ),
                stream=False,
            )
            content = ""
            if isinstance(response, dict):
                content = str(response.get("message", {}).get("content", "")).strip()
            diagnosis = content or self._heuristic_diagnosis(error_text)
            self._event(
                "ai_diagnosis",
                "AI diagnosis",
                diagnosis,
                {"source": source, "ai_used": True},
            )
            return {"diagnosis": diagnosis, "ai_used": True}
        except Exception as exc:
            logger.warning(f"AI error diagnosis failed, falling back to heuristic: {exc}")
            diagnosis = self._heuristic_diagnosis(error_text)
            self._event(
                "ai_diagnosis_error",
                "AI diagnosis failed; using heuristic",
                f"{exc}\n\n{diagnosis}",
                {"source": source, "ai_used": False},
            )
            return {"diagnosis": diagnosis, "ai_used": False}

    @staticmethod
    def _heuristic_diagnosis(error_text: str) -> str:
        """Best-effort, AI-free explanation used when the model is unreachable.

        Args:
            error_text: The raw error/traceback text.

        Returns:
            str: A short, rule-based explanation.
        """
        text = error_text.lower()
        if "connection" in text and ("refused" in text or "unreachable" in text):
            return (
                "The AI inference server appears to be unreachable. Verify the configured "
                "inference engine is running (e.g. `llama-server` for INFERENCE_ENGINE=llamacpp_server, "
                "or `ollama serve`) and that Config.LLAMACPP_SERVER_ENDPOINT / OLLAMA_HOST matches."
            )
        if "timeout" in text or "timed out" in text:
            return (
                "The operation timed out. If this was a terminal command, it may still be running "
                "or genuinely slow (e.g. a long scan) — consider raising CONSOLE_EXEC_TIMEOUT. If "
                "this was an AI request, the model server may be overloaded or not loaded yet."
            )
        if "permission" in text or "access is denied" in text:
            return (
                "A permission error occurred. Check that the current user has rights to the "
                "referenced file/path/port, and that no other process is holding it open."
            )
        if "no such file" in text or "not found" in text or "cannot find the path" in text:
            return (
                "A referenced file or path does not exist. Double-check the path used in the "
                "command or configuration value, and that any expected working directory is correct."
            )
        if "traceback" in text or "exception" in text or "error" in text:
            return (
                "An unhandled exception occurred. Review the traceback for the first line naming a "
                "project module (not a third-party library) — that is almost always where the root "
                "cause lives. Re-run with the AI model online for a more specific diagnosis."
            )
        return (
            "An error occurred, but the message didn't match a known pattern. Re-run with the "
            "configured AI model online (see Config.INFERENCE_ENGINE) for a more specific diagnosis."
        )


_shared_debugger: Optional[AIDebugger] = None
_shared_lock = threading.Lock()


def get_shared_debugger(ai_engine_provider=None) -> AIDebugger:
    """Returns the process-wide `AIDebugger` singleton used by the server.

    Args:
        ai_engine_provider: Zero-argument callable returning the shared
            `AIEngine`, used only the first time the singleton is created.

    Returns:
        AIDebugger: The shared debugger instance.
    """
    global _shared_debugger
    if _shared_debugger is None:
        with _shared_lock:
            if _shared_debugger is None:
                _shared_debugger = AIDebugger(ai_engine_provider=ai_engine_provider)
    return _shared_debugger
