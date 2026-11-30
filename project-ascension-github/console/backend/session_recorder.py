"""Live Console | Terminal Session Recorder.

Executes shell commands submitted from the browser-based terminal panel and,
when recording is active, assembles them (with their captured output) into a
transcript that `console/backend/report_bridge.py` feeds directly into the
existing `modules.ai_engine.AIEngine.generate_report()` pipeline.

Security note: this module executes whatever command string the operator
submits, exactly like a real local terminal. The Live Console server is
bound to 127.0.0.1 only (see `console/backend/server.py`) and must never be
exposed beyond localhost — anyone who can reach the port can run commands as
the user running the server. This mirrors the trust model of opening a
terminal on your own machine, not a new remote-execution attack surface.
"""

import os
import subprocess  # nosec B404 - operator-authorized local terminal; see module docstring
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from modules.config import Config
from modules.logger import get_logger

logger = get_logger("ascension.console.session_recorder")


@dataclass
class CommandExecution:
    """A single executed command and its captured lifecycle/output."""

    id: str
    command: str
    cwd: str
    start_time: float
    status: str = "running"  # running | completed | failed | timeout
    end_time: Optional[float] = None
    exit_code: Optional[int] = None
    output: str = ""
    recorded: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """Serializes this execution for the JSON API.

        Returns:
            Dict[str, Any]: A plain-dict view safe to pass to `json.dumps`.
        """
        return {
            "id": self.id,
            "command": self.command,
            "cwd": self.cwd,
            "start_time": self.start_time,
            "status": self.status,
            "end_time": self.end_time,
            "exit_code": self.exit_code,
            "output": self.output,
            "recorded": self.recorded,
            "duration_seconds": round((self.end_time or time.time()) - self.start_time, 2),
        }


class SessionRecorder:
    """Runs terminal commands and manages start/stop recording for reports.

    Every submitted command runs immediately regardless of recording state
    (so the panel always behaves like a live terminal), but only commands
    run while `recording` is True are included in the transcript handed to
    the report generator. This lets an operator freely explore before
    deciding exactly which activity should be documented.
    """

    def __init__(self, max_history: Optional[int] = None) -> None:
        self._lock = threading.Lock()
        self.recording: bool = False
        self.session_id: str = ""
        self.session_started_at: Optional[float] = None
        self.session_ended_at: Optional[float] = None
        default_max_history = int(getattr(Config, "CONSOLE_RECORDING_MAX_COMMANDS", 500))
        self._max_history: int = max_history if max_history is not None else default_max_history
        self.executions: Dict[str, CommandExecution] = {}
        self.history_order: List[str] = []
        self.recorded_ids: List[str] = []
        # Optional hook invoked as on_event(event_type, detail, status) whenever
        # a command starts/finishes, used by the server to mirror activity into
        # the shared ASCENSION live feed (modules.bridge).
        self.on_event: Optional[Callable[[str, str, str], None]] = None

    # -- Recording lifecycle -------------------------------------------------

    def start_recording(self) -> Dict[str, Any]:
        """Starts a new recording session, clearing any prior transcript.

        Returns:
            Dict[str, Any]: The new session's status payload.
        """
        with self._lock:
            self.recording = True
            self.session_id = f"sess_{uuid.uuid4().hex[:10]}"
            self.session_started_at = time.time()
            self.session_ended_at = None
            self.recorded_ids = []
        logger.info(f"Recording started: {self.session_id}")
        return self.status()

    def stop_recording(self) -> Dict[str, Any]:
        """Stops the active recording session without clearing its transcript.

        Returns:
            Dict[str, Any]: The finalized session's status payload.
        """
        with self._lock:
            self.recording = False
            self.session_ended_at = time.time()
        logger.info(
            f"Recording stopped: {self.session_id} "
            f"({len(self.recorded_ids)} command(s) captured)"
        )
        return self.status()

    def status(self) -> Dict[str, Any]:
        """Returns the current recording status and recent command list.

        Returns:
            Dict[str, Any]: Recording state plus the most recent executions.
        """
        with self._lock:
            recent_ids = self.history_order[-100:]
            return {
                "recording": self.recording,
                "session_id": self.session_id,
                "session_started_at": self.session_started_at,
                "session_ended_at": self.session_ended_at,
                "recorded_count": len(self.recorded_ids),
                "commands": [
                    self.executions[eid].to_dict()
                    for eid in recent_ids
                    if eid in self.executions
                ],
            }

    # -- Execution -------------------------------------------------------------

    def execute(self, command: str, cwd: Optional[str] = None) -> str:
        """Starts a shell command in a background thread and returns its id.

        Args:
            command: The raw shell command string to execute, exactly as the
                operator typed it.
            cwd: Optional working directory; defaults to the console server's
                own working directory if omitted or invalid.

        Returns:
            str: The execution id used to poll status via `get_execution`.
        """
        command = command.strip()
        effective_cwd = cwd if cwd and os.path.isdir(cwd) else os.getcwd()
        execution = CommandExecution(
            id=f"exec_{uuid.uuid4().hex[:10]}",
            command=command,
            cwd=effective_cwd,
            start_time=time.time(),
        )
        with self._lock:
            self.executions[execution.id] = execution
            self.history_order.append(execution.id)
            if len(self.history_order) > self._max_history:
                stale_id = self.history_order.pop(0)
                self.executions.pop(stale_id, None)

        if self.on_event:
            try:
                self.on_event("Command Executed", command[:200], "PENDING")
            except Exception as e:
                logger.debug(f"on_event hook failed (start): {e}")

        thread = threading.Thread(
            target=self._run_command, args=(execution,), daemon=True
        )
        thread.start()
        return execution.id

    def _run_command(self, execution: CommandExecution) -> None:
        """Worker thread body: runs the subprocess and records its result."""
        timeout = getattr(Config, "CONSOLE_EXEC_TIMEOUT", 600)
        try:
            proc = subprocess.run(  # nosec B602 - operator-authorized local terminal
                execution.command,
                shell=True,
                cwd=execution.cwd,
                capture_output=True,
                text=True,
                timeout=timeout,
                errors="replace",
            )
            execution.output = str(proc.stdout or "") + str(proc.stderr or "")
            execution.exit_code = proc.returncode
            execution.status = "completed" if proc.returncode == 0 else "failed"
        except subprocess.TimeoutExpired as exc:
            execution.output = (
                str(exc.stdout or "") + str(exc.stderr or "")
                + f"\n[Live Console] Command exceeded {timeout}s timeout and was terminated."
            )
            execution.status = "timeout"
            execution.exit_code = None
        except Exception as exc:  # defensive: never let a bad command kill the thread silently
            execution.output = f"[Live Console] Failed to execute command: {exc}"
            execution.status = "failed"
            execution.exit_code = None
            logger.error(f"Command execution error for '{execution.command}': {exc}")
        finally:
            execution.end_time = time.time()
            with self._lock:
                if self.recording:
                    execution.recorded = True
                    self.recorded_ids.append(execution.id)

        if self.on_event:
            try:
                status = "BLOCKED" if execution.status in ("failed", "timeout") else "DETECTED"
                self.on_event(
                    "Command Completed",
                    f"{execution.command[:160]} (exit={execution.exit_code})",
                    status,
                )
            except Exception as e:
                logger.debug(f"on_event hook failed (end): {e}")

    def get_execution(self, execution_id: str) -> Optional[Dict[str, Any]]:
        """Returns the current status/output of a single execution by id.

        Args:
            execution_id: The id returned by `execute()`.

        Returns:
            Optional[Dict[str, Any]]: The execution's serialized state, or
                None if the id is unknown (e.g. aged out of history).
        """
        execution = self.executions.get(execution_id)
        return execution.to_dict() if execution else None

    # -- Transcript for report generation ---------------------------------

    def get_transcript(self) -> str:
        """Formats all recorded commands and their output as prompt text.

        Returns:
            str: A chronological, human-readable transcript suitable for
                `AIEngine.generate_report()`'s `user_notes` parameter.
        """
        lines: List[str] = []
        for execution_id in self.recorded_ids:
            execution = self.executions.get(execution_id)
            if not execution:
                continue
            lines.append(f"$ {execution.command}")
            if execution.output.strip():
                lines.append(execution.output.strip())
            lines.append(
                f"[exit_code={execution.exit_code} status={execution.status}]"
            )
            lines.append("")
        return "\n".join(lines).strip()

    def recorded_commands(self) -> List[Dict[str, Any]]:
        """Returns the serialized list of commands captured in this recording.

        Returns:
            List[Dict[str, Any]]: Ordered list of recorded command executions.
        """
        return [
            self.executions[eid].to_dict()
            for eid in self.recorded_ids
            if eid in self.executions
        ]


_shared_recorder: Optional[SessionRecorder] = None
_shared_lock = threading.Lock()


def get_shared_recorder() -> SessionRecorder:
    """Returns the process-wide `SessionRecorder` singleton used by the server.

    Returns:
        SessionRecorder: The shared recorder instance.
    """
    global _shared_recorder
    if _shared_recorder is None:
        with _shared_lock:
            if _shared_recorder is None:
                _shared_recorder = SessionRecorder()
    return _shared_recorder
