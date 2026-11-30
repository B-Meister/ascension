"""Tests for console/backend/ai_debugger.py.

Validates the debug event ring buffer and the AI-assisted error diagnosis
feature, including its heuristic fallback when no AI provider is available
and when the AI provider itself raises.
"""

from unittest.mock import MagicMock

import pytest

from console.backend.ai_debugger import AIDebugger


class TestDebugEventLog:
    def test_log_methods_append_events(self):
        debugger = AIDebugger(max_events=50)
        debugger.log_info("info title", "info detail")
        debugger.log_request("request title")
        debugger.log_response("response title")
        debugger.log_retry("retry title")
        debugger.log_error("error title", "error detail")

        state = debugger.get_debug_state()
        assert state["event_count"] == 5
        types = {event["type"] for event in state["events"]}
        assert types == {"info", "request", "response", "retry", "error"}

    def test_events_are_returned_newest_first(self):
        debugger = AIDebugger()
        debugger.log_info("first")
        debugger.log_info("second")
        state = debugger.get_debug_state()
        assert state["events"][0]["title"] == "second"
        assert state["events"][1]["title"] == "first"

    def test_ring_buffer_trims_to_max_events(self):
        debugger = AIDebugger(max_events=3)
        for i in range(10):
            debugger.log_info(f"event-{i}")
        state = debugger.get_debug_state()
        assert state["event_count"] == 3
        # The three most recent events should be retained.
        titles = {event["title"] for event in state["events"]}
        assert titles == {"event-7", "event-8", "event-9"}

    def test_clear_debug_state_empties_the_log(self):
        debugger = AIDebugger()
        debugger.log_info("will be cleared")
        debugger.clear_debug_state()
        assert debugger.get_debug_state()["event_count"] == 0

    def test_error_count_reflects_error_type_events(self):
        debugger = AIDebugger()
        debugger.log_info("ok")
        debugger.log_error("bad")
        assert debugger.get_debug_state()["error_count"] == 1


class TestHeuristicDiagnosis:
    def test_no_provider_falls_back_to_heuristic(self):
        debugger = AIDebugger(ai_engine_provider=None)
        result = debugger.diagnose_error("Connection refused")
        assert result["ai_used"] is False
        assert "unreachable" in result["diagnosis"].lower() or "server" in result["diagnosis"].lower()

    def test_heuristic_recognizes_timeout(self):
        debugger = AIDebugger()
        result = debugger.diagnose_error("Operation timed out after 30s")
        assert "timed out" in result["diagnosis"].lower() or "timeout" in result["diagnosis"].lower()

    def test_heuristic_recognizes_permission_error(self):
        debugger = AIDebugger()
        result = debugger.diagnose_error("PermissionError: Access is denied")
        assert "permission" in result["diagnosis"].lower()

    def test_heuristic_handles_unrecognized_text(self):
        debugger = AIDebugger()
        result = debugger.diagnose_error("totally unrecognized gibberish 12345")
        assert isinstance(result["diagnosis"], str) and result["diagnosis"]


class TestAIAssistedDiagnosis:
    def test_uses_ai_provider_when_available(self):
        mock_engine = MagicMock()
        mock_engine.provider.generate.return_value = {
            "message": {"content": "The root cause is a missing config value."}
        }
        debugger = AIDebugger(ai_engine_provider=lambda: mock_engine)

        result = debugger.diagnose_error("Traceback: KeyError: 'MODEL_NAME'", context="server startup")

        assert result["ai_used"] is True
        assert "root cause" in result["diagnosis"].lower()
        mock_engine.provider.generate.assert_called_once()

    def test_falls_back_to_heuristic_when_ai_call_raises(self):
        mock_engine = MagicMock()
        mock_engine.provider.generate.side_effect = RuntimeError("model unreachable")
        debugger = AIDebugger(ai_engine_provider=lambda: mock_engine)

        result = debugger.diagnose_error("Connection refused on port 8080")

        assert result["ai_used"] is False
        assert result["diagnosis"]

    def test_falls_back_to_heuristic_when_provider_resolution_raises(self):
        def _broken_provider():
            raise RuntimeError("AI engine not initialized")

        debugger = AIDebugger(ai_engine_provider=_broken_provider)
        result = debugger.diagnose_error("Some error")
        assert result["ai_used"] is False

    def test_diagnose_error_records_events(self):
        mock_engine = MagicMock()
        mock_engine.provider.generate.return_value = {"message": {"content": "Fix: restart the service."}}
        debugger = AIDebugger(ai_engine_provider=lambda: mock_engine)

        debugger.diagnose_error("boom", source="/api/test")

        state = debugger.get_debug_state()
        event_types = [event["type"] for event in state["events"]]
        assert "error" in event_types
        assert "ai_diagnosis" in event_types


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
