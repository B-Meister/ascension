"""Tests for console/backend/report_bridge.py.

Validates finding-title heuristics derived from a command transcript, and
that session-to-report generation correctly delegates to (and only to) the
existing `AIEngine.generate_report()` / `modules.reporting.save_report()`
pipeline -- the "synergy" between the Live Console and the main reporting
system under test here is that no separate/duplicate reporting logic exists.
"""

from unittest.mock import MagicMock, patch

import pytest

from console.backend.report_bridge import (
    generate_report_from_session,
    recorded_commands_summary,
    summarize_session_title,
)


class TestSummarizeSessionTitle:
    def test_recognizes_nmap(self):
        title = summarize_session_title("$ nmap -sV 10.0.0.5\nPORT STATE SERVICE\n")
        assert "Nmap" in title

    def test_recognizes_sqlmap(self):
        title = summarize_session_title("$ sqlmap -u http://target/login --batch")
        assert "sqlmap" in title.lower()

    def test_falls_back_when_no_tool_recognized(self):
        title = summarize_session_title("$ echo hello\nhello\n")
        assert title == "Live Terminal Session Analysis"

    def test_empty_transcript_falls_back(self):
        assert summarize_session_title("") == "Live Terminal Session Analysis"

    def test_picks_most_frequent_tool_as_primary(self):
        transcript = "\n".join(["$ nmap -sV host"] * 3 + ["$ nikto -h host"] * 1)
        title = summarize_session_title(transcript)
        assert "Nmap" in title
        assert "+1 other technique" in title


class TestRecordedCommandsSummary:
    def test_counts_failures_and_duration(self):
        commands = [
            {"status": "completed", "duration_seconds": 1.5},
            {"status": "failed", "duration_seconds": 2.0},
            {"status": "timeout", "duration_seconds": 10.0},
        ]
        summary = recorded_commands_summary(commands)
        assert summary["command_count"] == 3
        assert summary["failed_count"] == 2
        assert summary["total_duration_seconds"] == pytest.approx(13.5)

    def test_handles_empty_list(self):
        summary = recorded_commands_summary([])
        assert summary["command_count"] == 0
        assert summary["failed_count"] == 0
        assert summary["total_duration_seconds"] == 0


class TestGenerateReportFromSession:
    def test_empty_transcript_returns_error_without_calling_ai_engine(self):
        mock_engine = MagicMock()
        result = generate_report_from_session(
            ai_engine=mock_engine,
            transcript="   ",
            program="ProgA",
            contract="CTR-1",
        )
        assert result["success"] is False
        assert "error" in result
        mock_engine.generate_report.assert_not_called()

    @patch("console.backend.report_bridge.reporting")
    @patch("console.backend.report_bridge.bridge")
    def test_successful_generation_saves_report(self, mock_bridge, mock_reporting):
        mock_engine = MagicMock()

        class _FakeResult(str):
            success = True
            error = None

        mock_engine.generate_report.return_value = _FakeResult("## Executive Summary\n...")
        mock_reporting.save_report.return_value = True

        result = generate_report_from_session(
            ai_engine=mock_engine,
            transcript="$ nmap -sV host\nPORT 80/tcp open http\n[exit_code=0 status=completed]",
            program="ProgA",
            contract="CTR-1",
            severity="High",
        )

        assert result["success"] is True
        assert result["saved"] is True
        mock_engine.generate_report.assert_called_once()
        call_kwargs = mock_engine.generate_report.call_args.kwargs
        assert call_kwargs["program"] == "ProgA"
        assert call_kwargs["contract"] == "CTR-1"
        assert call_kwargs["severity"] == "High"
        assert "nmap" in call_kwargs["user_notes"].lower()
        mock_reporting.save_report.assert_called_once()
        assert mock_bridge.add_event.call_count >= 2  # started + generated

    @patch("console.backend.report_bridge.reporting")
    @patch("console.backend.report_bridge.bridge")
    def test_generation_failure_is_reported_without_saving(self, mock_bridge, mock_reporting):
        mock_engine = MagicMock()
        mock_engine.generate_report.side_effect = RuntimeError("model unavailable")

        result = generate_report_from_session(
            ai_engine=mock_engine,
            transcript="$ nmap host",
            program="ProgA",
            contract="CTR-1",
        )

        assert result["success"] is False
        assert "model unavailable" in result["error"]
        mock_reporting.save_report.assert_not_called()

    @patch("console.backend.report_bridge.reporting")
    @patch("console.backend.report_bridge.bridge")
    def test_explicit_finding_title_overrides_heuristic(self, mock_bridge, mock_reporting):
        mock_engine = MagicMock()

        class _FakeResult(str):
            success = True
            error = None

        mock_engine.generate_report.return_value = _FakeResult("content")
        mock_reporting.save_report.return_value = True

        result = generate_report_from_session(
            ai_engine=mock_engine,
            transcript="$ nmap host",
            program="ProgA",
            contract="CTR-1",
            finding_title="Custom Finding Title",
        )
        assert result["finding"] == "Custom Finding Title"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
