"""Tests for console/backend/session_recorder.py.

Validates command execution, start/stop recording semantics, transcript
assembly, and the live-feed event hook used to mirror activity into the
main Streamlit app's Live Ops tab.
"""

import sys
import time

import pytest

from console.backend.session_recorder import SessionRecorder


def _wait_for_completion(recorder: SessionRecorder, execution_id: str, timeout: float = 5.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        execution = recorder.get_execution(execution_id)
        if execution and execution["status"] != "running":
            return execution
        time.sleep(0.02)
    raise AssertionError(f"Execution {execution_id} did not complete within {timeout}s")


def _echo_command(text: str) -> str:
    if sys.platform.startswith("win"):
        return f"echo {text}"
    return f"echo '{text}'"


class TestExecution:
    def test_execute_runs_command_and_captures_output(self):
        recorder = SessionRecorder()
        execution_id = recorder.execute(_echo_command("hello_ascension"))
        result = _wait_for_completion(recorder, execution_id)
        assert result["status"] == "completed"
        assert result["exit_code"] == 0
        assert "hello_ascension" in result["output"]

    def test_execute_without_recording_is_not_captured_in_transcript(self):
        recorder = SessionRecorder()
        execution_id = recorder.execute(_echo_command("not_recorded"))
        _wait_for_completion(recorder, execution_id)
        assert recorder.get_transcript() == ""
        assert recorder.recorded_commands() == []

    def test_unknown_execution_id_returns_none(self):
        recorder = SessionRecorder()
        assert recorder.get_execution("does-not-exist") is None

    def test_history_is_bounded_by_max_history(self):
        recorder = SessionRecorder(max_history=2)
        ids = []
        for i in range(4):
            execution_id = recorder.execute(_echo_command(f"cmd{i}"))
            # Wait for each command to finish before submitting the next so
            # eviction is deterministic (older ids may otherwise be evicted
            # before their own background thread has run at all).
            _wait_for_completion(recorder, execution_id)
            ids.append(execution_id)
        # Only the most recent max_history executions remain addressable.
        assert recorder.get_execution(ids[0]) is None
        assert recorder.get_execution(ids[1]) is None
        assert recorder.get_execution(ids[-1]) is not None


class TestRecordingLifecycle:
    def test_start_recording_sets_state(self):
        recorder = SessionRecorder()
        status = recorder.start_recording()
        assert status["recording"] is True
        assert status["session_id"]
        assert recorder.recording is True

    def test_stop_recording_clears_active_flag_but_keeps_transcript(self):
        recorder = SessionRecorder()
        recorder.start_recording()
        execution_id = recorder.execute(_echo_command("captured"))
        _wait_for_completion(recorder, execution_id)

        status = recorder.stop_recording()
        assert status["recording"] is False
        assert recorder.recording is False
        assert "captured" in recorder.get_transcript()

    def test_commands_run_while_recording_are_captured(self):
        recorder = SessionRecorder()
        recorder.start_recording()
        execution_id = recorder.execute(_echo_command("flagged"))
        result = _wait_for_completion(recorder, execution_id)
        assert result["recorded"] is True
        assert execution_id in recorder.recorded_ids

    def test_starting_a_new_recording_clears_prior_transcript(self):
        recorder = SessionRecorder()
        recorder.start_recording()
        first_id = recorder.execute(_echo_command("first_session"))
        _wait_for_completion(recorder, first_id)
        recorder.stop_recording()
        assert "first_session" in recorder.get_transcript()

        recorder.start_recording()
        assert recorder.get_transcript() == ""
        assert recorder.recorded_commands() == []


class TestTranscriptAndEvents:
    def test_transcript_includes_command_and_output_and_exit_status(self):
        recorder = SessionRecorder()
        recorder.start_recording()
        execution_id = recorder.execute(_echo_command("transcript_check"))
        _wait_for_completion(recorder, execution_id)
        recorder.stop_recording()

        transcript = recorder.get_transcript()
        assert "transcript_check" in transcript
        assert "exit_code=0" in transcript
        assert "status=completed" in transcript

    def test_on_event_hook_is_called_for_start_and_completion(self):
        recorder = SessionRecorder()
        events = []
        recorder.on_event = lambda event_type, detail, status: events.append(
            (event_type, detail, status)
        )
        execution_id = recorder.execute(_echo_command("hooked"))
        _wait_for_completion(recorder, execution_id)

        event_types = [e[0] for e in events]
        assert "Command Executed" in event_types
        assert "Command Completed" in event_types

    def test_failing_on_event_hook_does_not_break_execution(self):
        recorder = SessionRecorder()

        def _raising_hook(*_args, **_kwargs):
            raise RuntimeError("boom")

        recorder.on_event = _raising_hook
        execution_id = recorder.execute(_echo_command("resilient"))
        result = _wait_for_completion(recorder, execution_id)
        assert result["status"] == "completed"


class TestTimeoutAndFailureHandling:
    def test_failed_command_is_marked_failed_with_nonzero_exit(self):
        recorder = SessionRecorder()
        # A command guaranteed to fail on both POSIX shells and Windows cmd.exe.
        command = "exit 7" if not sys.platform.startswith("win") else "exit /b 7"
        execution_id = recorder.execute(command)
        result = _wait_for_completion(recorder, execution_id)
        assert result["status"] == "failed"
        assert result["exit_code"] == 7


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
